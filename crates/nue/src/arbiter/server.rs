use super::controller::{ArbiterStatus, Target};
use super::{ArbiterError, SystemArbiter};
use crate::files::sha256_hex;
use crate::host::config::{HostConfig, Timeouts};
use crate::host::http::{Call, Connection, Endpoint, Request, Response, Stream, WireError};
use crate::host::state::{PRIVATE_FILE_MODE, ensure_private_parent, remove_dead_socket};
use crate::host::values::Slug;
use serde::Deserialize;
use serde_json::{Map, Value as Json, json};
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Read};
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_POLL_MS: libc::c_int = 250;
const SHUTDOWN_POLL: Duration = Duration::from_millis(20);
const MAX_CONNECTIONS: usize = 32;
const MIN_TOKEN_CHARACTERS: usize = 32;
const MAX_TOKEN_BYTES: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Status,
    Health,
    Switch { target: Target, hard_stop: bool },
    Recover,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct SwitchBody {
    profile: Option<Slug>,
    hard_stop: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    status: u16,
    code: &'static str,
    reason: String,
}

impl Refusal {
    fn new(status: u16, code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            status,
            code,
            reason: reason.into(),
        }
    }

    fn document(&self) -> Json {
        json!({"error": {"code": self.code, "message": self.reason}})
    }
}

impl From<ArbiterError> for Refusal {
    fn from(error: ArbiterError) -> Self {
        let status = if error.is_conflict() { 409 } else { 503 };
        Self::new(status, error.code(), error.to_string())
    }
}

impl From<WireError> for Refusal {
    fn from(error: WireError) -> Self {
        let status = match error {
            WireError::TimedOut => 408,
            WireError::TooLarge => 413,
            _ => 400,
        };
        Self::new(status, "bad_request", error.to_string())
    }
}

impl Command {
    fn route(&self) -> (&'static str, &'static str) {
        match self {
            Self::Status => ("GET", "/v1/status"),
            Self::Health => ("GET", "/v1/health"),
            Self::Switch { target, .. } => (
                "POST",
                match target {
                    Target::Wild => "/v1/mode/wild",
                    Target::Inference(_) => "/v1/mode/inference",
                    Target::Parked => "/v1/park",
                },
            ),
            Self::Recover => ("POST", "/v1/recover"),
        }
    }

    fn body(&self) -> Option<Json> {
        match self {
            Self::Switch {
                target: Target::Inference(Some(profile)),
                hard_stop,
            } => Some(json!({"profile": profile, "hard_stop": hard_stop})),
            Self::Switch { hard_stop, .. } => Some(json!({"hard_stop": hard_stop})),
            _ => None,
        }
    }

    pub fn send(&self, socket: &Path, timeouts: &Timeouts) -> Result<Response, String> {
        let (method, target) = self.route();
        let timeout = match self {
            Self::Status | Self::Health => 12 * timeouts.health() + REQUEST_TIMEOUT,
            _ => timeouts.longest_transition(),
        };
        Call {
            endpoint: &Endpoint::Unix(socket.to_owned()),
            method,
            target,
            body: self.body().as_ref(),
            timeout,
        }
        .send()
    }

    fn parse(request: &Request) -> Result<Self, Refusal> {
        let body = || -> Result<SwitchBody, Refusal> {
            if request.body.is_empty() {
                return Ok(SwitchBody::default());
            }
            serde_json::from_slice::<Map<String, Json>>(&request.body)
                .and_then(|object| serde_json::from_value(Json::Object(object)))
                .map_err(|error| {
                    Refusal::new(400, "bad_request", format!("invalid JSON body: {error}"))
                })
        };
        let switch = |target: fn(Option<Slug>) -> Target, takes_profile: bool| {
            let SwitchBody { profile, hard_stop } = body()?;
            if profile.is_some() && !takes_profile {
                let reason = "profile is only allowed for /v1/mode/inference";
                return Err(Refusal::new(400, "bad_request", reason));
            }
            Ok(Self::Switch {
                target: target(profile),
                hard_stop,
            })
        };
        let (allowed, command) = match request.target.as_str() {
            "/v1/status" => ("GET", Ok(Self::Status)),
            "/v1/health" => ("GET", Ok(Self::Health)),
            "/v1/mode/inference" => ("POST", switch(Target::Inference, true)),
            "/v1/mode/wild" => ("POST", switch(|_| Target::Wild, false)),
            "/v1/park" => ("POST", switch(|_| Target::Parked, false)),
            "/v1/recover" => ("POST", Ok(Self::Recover)),
            target => {
                let reason = format!("{target} is not an arbiter endpoint");
                return Err(Refusal::new(404, "not_found", reason));
            }
        };
        if request.method == allowed {
            command
        } else {
            let reason = format!("{} only accepts {allowed}", request.target);
            Err(Refusal::new(405, "method_not_allowed", reason))
        }
    }

    pub fn run(&self, arbiter: &SystemArbiter) -> (u16, Json) {
        let changed: Result<ArbiterStatus, ArbiterError> = match self {
            Self::Status => Ok(arbiter.status()),
            Self::Health => {
                let health = arbiter.health();
                return (if health.healthy { 200 } else { 503 }, json!(health));
            }
            Self::Switch {
                target: Target::Parked,
                hard_stop,
            } => arbiter.park(*hard_stop),
            Self::Switch { target, hard_stop } => arbiter.switch(target.clone(), *hard_stop),
            Self::Recover => arbiter.recover(),
        };
        match changed {
            Ok(status) => (200, json!(status)),
            Err(error) => {
                let refusal = Refusal::from(error);
                (refusal.status, refusal.document())
            }
        }
    }
}

struct Token {
    digest: String,
}

impl Token {
    fn load(path: &Path) -> Result<Self, String> {
        let name = path.display();
        let describe = |error: io::Error| format!("cannot read the token {name}: {error}");
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(describe)?;
        let facts = file.metadata().map_err(describe)?;
        let user = unsafe { libc::geteuid() };
        if !facts.is_file() || facts.uid() != user || facts.mode() & 0o177 != 0 {
            return Err(format!(
                "the token {name} must be a regular file of user {user} with mode 0600"
            ));
        }
        let mut text = String::new();
        file.take(MAX_TOKEN_BYTES)
            .read_to_string(&mut text)
            .map_err(describe)?;
        let token = text.trim();
        if token.len() < MIN_TOKEN_CHARACTERS || !token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(format!(
                "the token {name} needs at least {MIN_TOKEN_CHARACTERS} printable characters"
            ));
        }
        Ok(Self {
            digest: sha256_hex(token.as_bytes()),
        })
    }

    fn matches(&self, offered: &str) -> bool {
        let offered = sha256_hex(offered.as_bytes());
        let difference = self
            .digest
            .bytes()
            .zip(offered.bytes())
            .fold(0, |difference, (left, right)| difference | (left ^ right));
        std::hint::black_box(difference) == 0
    }
}

pub type Log<'a> = dyn Fn(&str) + Sync + 'a;

pub struct ArbiterServer {
    unix: UnixListener,
    socket: PathBuf,
    tcp: Option<(TcpListener, Token)>,
    timeout: Duration,
    max_requests: Option<usize>,
}

enum Peer {
    Local,
    Network,
}

struct Slot<'a>(&'a AtomicUsize);

impl<'a> Slot<'a> {
    fn reserve(connections: &'a AtomicUsize) -> Option<Self> {
        let slot = Self(connections);
        (connections.fetch_add(1, Ordering::SeqCst) < MAX_CONNECTIONS).then_some(slot)
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ArbiterServer {
    pub fn bind(config: &HostConfig, max_requests: Option<usize>) -> Result<Self, String> {
        let tcp = match (&config.arbiter.http_bind, &config.arbiter.auth_token_file) {
            (Some(bind), Some(token)) => {
                let token = Token::load(token.as_path())?;
                let address = bind.address();
                let listener = TcpListener::bind(address)
                    .and_then(|listener| listener.set_nonblocking(true).map(|()| listener))
                    .map_err(|error| format!("cannot listen on {address}: {error}"))?;
                Some((listener, token))
            }
            (Some(_), None) => {
                return Err("arbiter.auth_token_file is required for http_bind".to_owned());
            }
            (None, _) => None,
        };
        let socket = config.arbiter.socket_path.as_path().to_owned();
        ensure_private_parent(&socket)?;
        remove_dead_socket(&socket)?;
        let unix = UnixListener::bind(&socket)
            .and_then(|listener| {
                fs::set_permissions(&socket, Permissions::from_mode(PRIVATE_FILE_MODE))?;
                listener.set_nonblocking(true)?;
                Ok(listener)
            })
            .map_err(|error| format!("cannot listen on {}: {error}", socket.display()))?;
        Ok(Self {
            unix,
            socket,
            tcp,
            timeout: REQUEST_TIMEOUT,
            max_requests,
        })
    }

    pub fn addresses(&self) -> Vec<String> {
        let tcp = self
            .tcp
            .as_ref()
            .and_then(|(listener, _)| listener.local_addr().ok())
            .map(|address| format!("http://{address}"));
        std::iter::once(self.socket.display().to_string())
            .chain(tcp)
            .collect()
    }

    pub fn serve(
        &self,
        arbiter: &SystemArbiter,
        stop: &AtomicBool,
        log: &Log<'_>,
    ) -> Result<(), String> {
        let connections = AtomicUsize::new(0);
        let served = AtomicUsize::new(0);
        let is_done = || {
            stop.load(Ordering::SeqCst)
                || self
                    .max_requests
                    .is_some_and(|limit| served.load(Ordering::SeqCst) >= limit)
        };
        thread::scope(|scope| {
            let mut outcome = Ok(());
            while outcome.is_ok() && !is_done() {
                let streams = self.wait_for_streams();
                outcome = streams.as_ref().map(drop).map_err(String::clone);
                for (stream, peer) in streams.unwrap_or_default() {
                    if is_done() {
                        break;
                    }
                    let Some(slot) = Slot::reserve(&connections) else {
                        continue;
                    };
                    let served = &served;
                    let answer = move || {
                        let _slot = slot;
                        if self.answer(stream, &peer, arbiter, log) {
                            served.fetch_add(1, Ordering::SeqCst);
                        }
                    };
                    if self.max_requests.is_none() {
                        scope.spawn(answer);
                    } else {
                        answer();
                    }
                }
            }
            while connections.load(Ordering::SeqCst) > 0 {
                arbiter.cancel_drain();
                thread::sleep(SHUTDOWN_POLL);
            }
            outcome
        })
    }

    fn wait_for_streams(&self) -> Result<Vec<(Stream, Peer)>, String> {
        let watched = |descriptor| libc::pollfd {
            fd: descriptor,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut descriptors = vec![watched(self.unix.as_raw_fd())];
        if let Some((listener, _)) = &self.tcp {
            descriptors.push(watched(listener.as_raw_fd()));
        }
        let count = libc::nfds_t::try_from(descriptors.len()).map_err(|error| error.to_string())?;
        if unsafe { libc::poll(descriptors.as_mut_ptr(), count, STOP_POLL_MS) } < 0 {
            let error = io::Error::last_os_error();
            return if error.kind() == io::ErrorKind::Interrupted {
                Ok(Vec::new())
            } else {
                Err(format!("cannot wait for requests: {error}"))
            };
        }
        let mut streams = Vec::new();
        if let Ok((stream, _)) = self.unix.accept() {
            streams.push((Stream::Unix(stream), Peer::Local));
        }
        if let Some((listener, _)) = &self.tcp
            && let Ok((stream, _)) = listener.accept()
        {
            streams.push((Stream::Tcp(stream), Peer::Network));
        }
        Ok(streams)
    }

    fn answer(&self, stream: Stream, peer: &Peer, arbiter: &SystemArbiter, log: &Log<'_>) -> bool {
        let Ok(mut connection) = Connection::accepted(stream, self.timeout) else {
            return false;
        };
        let command = match connection.receive_request() {
            Ok(request) => self.authorized(&request, peer),
            Err(WireError::Closed) => return false,
            Err(error) => Err(error.into()),
        };
        let (status, document) = match command {
            Ok(command) => {
                let (status, document) = command.run(arbiter);
                let (method, target) = command.route();
                if method != "GET" {
                    log(&format!("{method} {target}: {status} {document}"));
                }
                (status, document)
            }
            Err(refusal) => (refusal.status, refusal.document()),
        };
        if let Err(problem) = connection.respond(status, &document) {
            log(&format!("cannot answer a request: {problem}"));
        }
        true
    }

    fn authorized(&self, request: &Request, peer: &Peer) -> Result<Command, Refusal> {
        let is_trusted = match (peer, &self.tcp) {
            (Peer::Local, _) => true,
            (Peer::Network, _) if request.method == "GET" => true,
            (Peer::Network, Some((_, token))) => request
                .bearer_token()
                .is_some_and(|offered| token.matches(offered)),
            (Peer::Network, None) => false,
        };
        if is_trusted {
            Command::parse(request)
        } else {
            let reason = "this request needs the arbiter bearer token";
            Err(Refusal::new(401, "unauthorized", reason))
        }
    }
}

impl Drop for ArbiterServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket);
    }
}

pub fn shutdown_on_signals() -> &'static AtomicBool {
    static STOP: AtomicBool = AtomicBool::new(false);
    extern "C" fn request_stop(_signal: libc::c_int) {
        STOP.store(true, Ordering::SeqCst);
    }
    let handler: extern "C" fn(libc::c_int) = request_stop;
    for signal in [libc::SIGTERM, libc::SIGINT] {
        unsafe {
            libc::signal(signal, handler as libc::sighandler_t);
        }
    }
    &STOP
}

#[cfg(test)]
mod tests {
    use super::super::admission::AdmissionFence;
    use super::super::controller::Target;
    use super::super::engine::{EngineState, InferenceEngine};
    use super::super::journal::ArbiterState;
    use super::super::testing::{Fault, World};
    use super::super::turns::ActiveTurnProbe;
    use super::super::{ArbiterController, SystemArbiter};
    use super::{ArbiterServer, Command, MAX_CONNECTIONS, Slot, Token};
    use crate::host::clock::SystemClock;
    use crate::host::config::HostConfig;
    use crate::host::http::{Call, Connection, Endpoint, MAX_MESSAGE_BYTES, Response};
    use crate::hypervisor::{HypervisorDriver, VmState};
    use serde_json::{Value as Json, json};
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const PATIENCE: Duration = Duration::from_secs(20);

    struct Site {
        world: Arc<World>,
        config: HostConfig,
        arbiter: SystemArbiter,
        log: Mutex<Vec<String>>,
    }

    impl Site {
        fn new(vm: VmState, engine: EngineState) -> Self {
            let clock = Arc::new(SystemClock::new());
            let world = World::new(vm, engine, clock.clone());
            let mut config = world.sandbox.config.clone();
            config.timeouts.drain_poll_interval_ms = 1;
            config.timeouts.drain_timeout_secs = 10;
            config.arbiter.http_bind = Some("127.0.0.1:0".to_owned().try_into().expect("bind"));
            write_token(&world, TOKEN, 0o600);
            let arbiter: SystemArbiter = ArbiterController::new(
                &config,
                world.clone() as Arc<dyn HypervisorDriver>,
                world.clone() as Arc<dyn InferenceEngine>,
                world.clone() as Arc<dyn ActiveTurnProbe>,
                world.clone() as Arc<dyn AdmissionFence>,
                clock,
            );
            arbiter.reconcile().expect("a clean host");
            Self {
                world,
                config,
                arbiter,
                log: Mutex::default(),
            }
        }

        fn record(&self, line: &str) {
            self.log.lock().expect("log").push(line.to_owned());
        }

        fn unix(&self) -> Endpoint {
            Endpoint::Unix(self.config.arbiter.socket_path.as_path().to_owned())
        }

        fn serving<T>(&self, limit: Option<usize>, visit: impl FnOnce(&Endpoint) -> T) -> T {
            let server = ArbiterServer::bind(&self.config, limit).expect("bound");
            let (listener, _) = server.tcp.as_ref().expect("TCP listener");
            let tcp = Endpoint::Tcp(listener.local_addr().expect("address"));
            let stop = AtomicBool::new(false);
            thread::scope(|scope| {
                let _release = StopOnPanic(&stop);
                let served =
                    scope.spawn(|| server.serve(&self.arbiter, &stop, &|line| self.record(line)));
                let visited = visit(&tcp);
                if limit.is_none() {
                    stop.store(true, Ordering::SeqCst);
                }
                served.join().expect("server thread").expect("served");
                visited
            })
        }
    }

    struct StopOnPanic<'a>(&'a AtomicBool);

    impl Drop for StopOnPanic<'_> {
        fn drop(&mut self) {
            if thread::panicking() {
                self.0.store(true, Ordering::SeqCst);
            }
        }
    }

    fn write_token(world: &World, token: &str, mode: u32) {
        let path = world.sandbox.path("state/arbiter.token");
        fs::write(&path, format!("{token}\n")).expect("token");
        fs::set_permissions(&path, Permissions::from_mode(mode)).expect("mode");
    }

    fn call(endpoint: &Endpoint, method: &str, target: &str, body: Option<&Json>) -> Response {
        Call {
            endpoint,
            method,
            target,
            body,
            timeout: PATIENCE,
        }
        .send()
        .expect("an answer")
    }

    fn raw(endpoint: &Endpoint, request: &str) -> (u16, Json) {
        let mut connection = Connection::open(endpoint, PATIENCE).expect("connected");
        connection.send(request.as_bytes()).expect("sent");
        let response = connection.receive_response().expect("an answer");
        let document = response.json().expect("JSON");
        (response.status, document)
    }

    fn post_with(token: Option<&str>, target: &str) -> String {
        let credentials = token
            .map(|token| format!("Authorization: Bearer {token}\r\n"))
            .unwrap_or_default();
        format!("POST {target} HTTP/1.1\r\n{credentials}Content-Length: 0\r\n\r\n")
    }

    #[test]
    fn the_unix_socket_serves_every_endpoint_without_a_token() {
        let site = Site::new(VmState::Running, EngineState::Stopped);
        site.serving(None, |_| {
            let unix = site.unix();
            let socket = site.config.arbiter.socket_path.as_path();
            let mode = fs::metadata(socket).expect("socket").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);

            let status = call(&unix, "GET", "/v1/status", None);
            assert_eq!(status.status, 200);
            let status = status.json().expect("JSON");
            assert_eq!(status["state"], "wild_active");
            assert_eq!(status["accepting_turns"], true);
            assert_eq!(status["draining"], false);
            assert_eq!(status["vm"]["state"], "running");
            assert_eq!(call(&unix, "GET", "/v1/health", None).status, 200);

            for (target, body, state) in [
                (
                    "/v1/mode/inference",
                    json!({"profile": "large", "hard_stop": true}),
                    "inference_active",
                ),
                ("/v1/park", json!({"hard_stop": false}), "parked"),
                ("/v1/mode/wild", json!({}), "wild_active"),
                ("/v1/recover", json!({}), "wild_active"),
            ] {
                let answer = call(&unix, "POST", target, Some(&body));
                assert_eq!(answer.status, 200, "{target}");
                assert_eq!(answer.json().expect("JSON")["state"], state);
            }
            let calls = site.world.take_calls();
            assert!(calls.contains(&"vm stop --force".to_owned()), "{calls:?}");
            assert!(calls.contains(&"engine start large".to_owned()));
        });
        assert!(!site.config.arbiter.socket_path.as_path().exists());
    }

    #[test]
    fn loopback_requests_change_nothing_without_the_token() {
        let site = Site::new(VmState::Running, EngineState::Stopped);
        site.serving(None, |tcp| {
            site.world.take_calls();
            for target in ["/v1/status", "/v1/health"] {
                assert_eq!(call(tcp, "GET", target, None).status, 200);
            }
            let longer = format!("{TOKEN}0");
            for token in [None, Some(""), Some("wrong"), Some(longer.as_str())] {
                for target in [
                    "/v1/mode/inference",
                    "/v1/mode/wild",
                    "/v1/park",
                    "/v1/recover",
                    "/v1/absent",
                ] {
                    let (status, document) = raw(tcp, &post_with(token, target));
                    assert_eq!(status, 401, "{target} {token:?}");
                    assert_eq!(document["error"]["code"], "unauthorized");
                }
            }
            let twice = format!(
                "POST /v1/park HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"
            );
            assert_eq!(raw(tcp, &twice).0, 401);
            assert_eq!(site.world.take_calls(), Vec::<String>::new());

            let (status, document) = raw(tcp, &post_with(Some(TOKEN), "/v1/park"));
            assert_eq!((status, &document["state"]), (200, &json!("parked")));
        });
        let log = site.log.lock().expect("log").join("\n");
        assert!(log.starts_with("POST /v1/park: 200 "), "{log}");
        assert!(!log.contains(TOKEN));
    }

    #[test]
    fn bad_requests_get_a_reason_and_reach_no_driver() {
        let site = Site::new(VmState::Running, EngineState::Stopped);
        site.serving(None, |_| {
            let unix = site.unix();
            site.world.take_calls();
            for (method, target, body, status) in [
                ("GET", "/", None, 404),
                ("GET", "/v1/status/", None, 404),
                ("GET", "/v1/park", None, 405),
                ("POST", "/v1/status", None, 405),
                ("DELETE", "/v1/park", None, 405),
                ("POST", "/v1/park", Some(json!({"hard": true})), 400),
                ("POST", "/v1/park", Some(json!({"profile": "x"})), 400),
                ("POST", "/v1/park", Some(json!([])), 400),
                (
                    "POST",
                    "/v1/mode/inference",
                    Some(json!({"profile": "a b"})),
                    400,
                ),
            ] {
                let answer = call(&unix, method, target, body.as_ref());
                assert_eq!(answer.status, status, "{method} {target}");
                let document = answer.json().expect("JSON");
                assert!(document["error"]["message"].is_string(), "{document}");
            }
            let huge = format!(
                "POST /v1/park HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                MAX_MESSAGE_BYTES + 1
            );
            assert_eq!(raw(&unix, &huge).0, 413);
            assert_eq!(raw(&unix, "nonsense\r\n\r\n").0, 400);
            assert_eq!(site.world.take_calls(), Vec::<String>::new());
        });
    }

    #[test]
    fn refused_transitions_report_their_code_and_health_its_status() {
        let site = Site::new(VmState::Running, EngineState::Stopped);
        site.world.break_with(Fault::TurnProbeIsDisabled);
        site.serving(None, |_| {
            let unix = site.unix();
            let answer = call(&unix, "POST", "/v1/mode/inference", None);
            assert_eq!(answer.status, 503);
            let document = answer.json().expect("JSON");
            assert_eq!(document["error"]["code"], "turns_unverified");

            site.world.facts().engine = EngineState::Running;
            let answer = call(&unix, "GET", "/v1/health", None);
            assert_eq!(answer.status, 503);
            assert_eq!(answer.json().expect("JSON")["healthy"], false);
        });
    }

    #[test]
    fn a_drain_over_http_is_visible_and_ends_when_wild_is_requested() {
        let site = Site::new(VmState::Running, EngineState::Stopped);
        site.world.facts().active_turns = 1;
        site.serving(None, |_| {
            let unix = site.unix();
            thread::scope(|scope| {
                let drain = scope.spawn(|| call(&unix, "POST", "/v1/mode/inference", None));
                await_drain(&unix);
                let rival = call(&unix, "POST", "/v1/park", None);
                assert_eq!(rival.status, 409);
                let wild = call(&unix, "POST", "/v1/mode/wild", None);
                assert_eq!(wild.status, 200);
                assert_eq!(wild.json().expect("JSON")["accepting_turns"], true);
                let drained = drain.join().expect("drain");
                assert_eq!(drained.status, 409);
                let document = drained.json().expect("JSON");
                assert_eq!(document["error"]["code"], "drain_cancelled");
            });
        });
    }

    #[test]
    fn a_shutdown_cancels_the_drain_and_answers_its_client() {
        let site = Site::new(VmState::Running, EngineState::Stopped);
        site.world.facts().active_turns = 1;
        let unix = site.unix();
        thread::scope(|scope| {
            let drain = site.serving(None, |_| {
                let drain = scope.spawn(|| call(&unix, "POST", "/v1/mode/inference", None));
                await_drain(&unix);
                drain
            });
            assert_eq!(drain.join().expect("drain").status, 409);
        });
        let journal = site.world.journal();
        assert_eq!(journal.state, ArbiterState::WildActive);
        assert_eq!(journal.active_operation, None);
        assert!(site.world.facts().is_admitting);
    }

    fn await_drain(endpoint: &Endpoint) {
        let begun = Instant::now();
        loop {
            let status = call(endpoint, "GET", "/v1/status", None);
            if status.json().expect("JSON")["draining"] == true {
                return;
            }
            assert!(begun.elapsed() < PATIENCE, "the drain never began");
        }
    }

    #[test]
    fn a_request_limit_ends_the_server_after_its_last_answer() {
        let site = Site::new(VmState::Stopped, EngineState::Stopped);
        site.serving(Some(2), |tcp| {
            drop(Connection::open(tcp, PATIENCE).expect("a silent visitor"));
            assert_eq!(call(tcp, "GET", "/v1/status", None).status, 200);
            assert_eq!(call(&site.unix(), "GET", "/v1/status", None).status, 200);
        });
        assert!(Connection::open(&site.unix(), PATIENCE).is_err());
    }

    #[test]
    fn a_request_limit_ends_the_server_when_both_listeners_are_ready() {
        let site = Site::new(VmState::Stopped, EngineState::Stopped);
        let server = ArbiterServer::bind(&site.config, Some(1)).expect("bound");
        let (listener, _) = server.tcp.as_ref().expect("TCP listener");
        let tcp = Endpoint::Tcp(listener.local_addr().expect("address"));
        let visitors = [site.unix(), tcp].map(|endpoint| {
            let mut visitor = Connection::open(&endpoint, PATIENCE).expect("connected");
            visitor
                .send(b"GET /v1/status HTTP/1.1\r\n\r\n")
                .expect("sent");
            visitor
        });
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let served = server.serve(&site.arbiter, &AtomicBool::new(false), &|_| {});
            drop(server);
            sender.send(served).expect("a waiting test");
        });
        let served = receiver.recv_timeout(PATIENCE).expect("the server ended");
        assert_eq!(served, Ok(()));
        let answers = visitors.map(|mut visitor| visitor.receive_response().is_ok());
        assert_eq!(answers, [true, false]);
    }

    #[test]
    fn a_connection_slot_is_returned_on_every_path() {
        let connections = AtomicUsize::new(0);
        let slots: Vec<Slot> = (0..MAX_CONNECTIONS)
            .map(|_| Slot::reserve(&connections).expect("a free slot"))
            .collect();
        assert!(Slot::reserve(&connections).is_none());
        assert_eq!(connections.load(Ordering::SeqCst), MAX_CONNECTIONS);
        thread::scope(|scope| {
            let crash = scope.spawn(|| {
                let _slots = slots;
                panic!("simulated handler crash");
            });
            assert!(crash.join().is_err());
        });
        assert_eq!(connections.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_live_socket_is_never_taken_over() {
        let site = Site::new(VmState::Stopped, EngineState::Stopped);
        let first = ArbiterServer::bind(&site.config, None).expect("bound");
        let second = ArbiterServer::bind(&site.config, None);
        assert!(second.err().expect("taken").contains("is served by"));
        assert_eq!(first.addresses().len(), 2);
        std::mem::forget(first);
    }

    #[test]
    fn tokens_must_be_private_long_and_exact() {
        let site = Site::new(VmState::Stopped, EngineState::Stopped);
        let path = site.world.sandbox.path("state/arbiter.token");
        let token = Token::load(&path).expect("valid token");
        assert!(token.matches(TOKEN));
        assert!(!token.matches(&TOKEN.to_uppercase()));
        assert!(!token.matches(""));

        for mode in [0o640, 0o604, 0o700] {
            write_token(&site.world, TOKEN, mode);
            assert!(Token::load(&path).is_err(), "{mode:o}");
        }
        for token in ["", "short", "0123456789abcdef 0123456789abcdef"] {
            write_token(&site.world, token, 0o600);
            assert!(Token::load(&path).is_err(), "{token:?}");
        }
        write_token(&site.world, TOKEN, 0o600);
        let link = site.world.sandbox.path("state/link");
        symlink(&path, &link).expect("symlink");
        assert!(Token::load(&link).is_err());
        fs::remove_file(&path).expect("remove");
        let refused = ArbiterServer::bind(&site.config, None);
        assert!(refused.err().expect("no token").contains("token"));
    }

    #[test]
    fn commands_survive_the_trip_through_their_own_requests() {
        let site = Site::new(VmState::Stopped, EngineState::Stopped);
        site.serving(None, |_| {
            let socket = site.config.arbiter.socket_path.as_path();
            for (command, state) in [
                (
                    Command::Switch {
                        target: Target::Inference(Some(
                            "large".to_owned().try_into().expect("slug"),
                        )),
                        hard_stop: true,
                    },
                    "inference_active",
                ),
                (
                    Command::Switch {
                        target: Target::Wild,
                        hard_stop: false,
                    },
                    "wild_active",
                ),
                (
                    Command::Switch {
                        target: Target::Parked,
                        hard_stop: true,
                    },
                    "parked",
                ),
                (Command::Recover, "parked"),
                (Command::Status, "parked"),
                (Command::Health, "parked"),
            ] {
                let answer = command
                    .send(socket, &site.config.timeouts)
                    .expect("answered");
                assert_eq!(answer.status, 200, "{command:?}");
                assert_eq!(answer.json().expect("JSON")["state"], state);
            }
        });
        assert!(
            site.world
                .take_calls()
                .contains(&"engine start large".to_owned())
        );
    }
}
