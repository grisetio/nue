use crate::host::config::HostConfig;
use crate::host::http::{Call, CallError, Endpoint};
use crate::host::token::BearerToken;
use crate::host::values::{HostPath, LoopbackUrl};
use serde::de::DeserializeOwned;
use serde_json::Value as Json;
use std::time::Duration;

pub struct GuestApi {
    auth_token_file: Option<HostPath>,
    timeout: Duration,
}

impl GuestApi {
    pub fn new(config: &HostConfig, auth_token_file: Option<&HostPath>) -> Self {
        Self {
            auth_token_file: auth_token_file.cloned(),
            timeout: config.timeouts.health(),
        }
    }

    pub fn check_credentials(&self) -> Result<(), String> {
        self.token().map(drop)
    }

    fn token(&self) -> Result<Option<BearerToken>, String> {
        self.auth_token_file
            .as_ref()
            .map(|path| BearerToken::load(path.as_path()))
            .transpose()
    }

    pub fn fetch<T: DeserializeOwned>(
        &self,
        method: &str,
        url: &LoopbackUrl,
        body: Option<&Json>,
        within: Duration,
    ) -> Result<T, CallError> {
        let token = self.token().map_err(CallError::Permanent)?;
        Call {
            endpoint: &Endpoint::Tcp(url.address()),
            method,
            target: url.target(),
            token: token.as_ref(),
            body,
            timeout: self.timeout.min(within),
        }
        .fetch()
    }
}

#[cfg(test)]
mod tests {
    use super::super::ArbiterError;
    use super::super::admission::{self, AdmissionFence, FenceAck};
    use super::super::controller::{ArbiterController, ArbiterStatus, Target};
    use super::super::engine::EngineState;
    use super::super::journal::ArbiterState;
    use super::super::testing::World;
    use super::super::turns::{self, ActiveTurnProbe};
    use crate::host::clock::fixtures::FakeClock;
    use crate::host::clock::{Clock, SystemClock};
    use crate::host::config::HostConfig;
    use crate::host::http::fixtures::{ClosedPort, serve, serve_replies};
    use crate::host::http::{CallError, Request};
    use crate::host::token::fixtures::write_token;
    use crate::hypervisor::VmState;
    use serde_json::{Value as Json, json};
    use std::fs;
    use std::net::{SocketAddr, TcpListener};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    const TOKEN: &str = "guest-0123456789abcdef0123456789";

    type Boot = Box<dyn FnOnce() + Send>;
    type GuestRig<C> = ArbiterController<World, World, dyn ActiveTurnProbe, dyn AdmissionFence, C>;

    struct BootClock {
        clock: FakeClock,
        boots_at: Duration,
        boot: Mutex<Option<Boot>>,
    }

    impl Clock for BootClock {
        fn now(&self) -> Duration {
            self.clock.now()
        }

        fn unix_ms(&self) -> u64 {
            self.clock.unix_ms()
        }

        fn sleep(&self, duration: Duration) {
            self.clock.sleep(duration);
            if self.now() >= self.boots_at
                && let Some(boot) = self.boot.lock().expect("boot").take()
            {
                boot();
            }
        }
    }

    struct Site {
        world: Arc<World>,
        clock: Arc<BootClock>,
        config: HostConfig,
    }

    impl Site {
        fn new(
            address: SocketAddr,
            boots_at: Duration,
            boot: impl FnOnce() + Send + 'static,
        ) -> Self {
            let clock = Arc::new(BootClock {
                clock: FakeClock::default(),
                boots_at,
                boot: Mutex::new(Some(Box::new(boot))),
            });
            let world = World::new(VmState::Stopped, EngineState::Stopped, clock.clone());
            let url = |target: &str| {
                let url = format!("http://{address}/api/arbiter/{target}");
                Some(url.try_into().expect("loopback URL"))
            };
            let token = world.sandbox.path("guest.token");
            write_token(&token, format!("{TOKEN}\n"), 0o600);
            let token = token.to_str().expect("UTF-8 path").to_owned();
            let token = Some(token.try_into().expect("host path"));
            let mut config = world.sandbox.config.clone();
            config.admission.close_url = url("admission/close");
            config.admission.open_url = url("admission/open");
            config.admission.auth_token_file.clone_from(&token);
            config.turns.url = url("turns");
            config.turns.auth_token_file = token;
            Self {
                world,
                clock,
                config,
            }
        }

        fn serving(replies: Vec<(u16, Json)>) -> (Self, JoinHandle<Vec<Request>>) {
            let (address, server) = serve_replies(replies);
            (Self::new(address, Duration::MAX, || {}), server)
        }

        fn token(&self) -> PathBuf {
            self.world.sandbox.path("guest.token")
        }

        fn arbiter<C: Clock + 'static>(&self, clock: Arc<C>) -> GuestRig<C> {
            ArbiterController::new(
                &self.config,
                self.world.clone(),
                self.world.clone(),
                turns::probe(&self.config, clock.clone()),
                admission::fence(&self.config),
                clock,
            )
        }

        fn wild(address: SocketAddr) -> Self {
            let site = Self::new(address, Duration::MAX, || {});
            site.world.facts().vm = VmState::Running;
            site
        }

        fn switch_to_wild(&self) -> (Result<ArbiterStatus, ArbiterError>, ArbiterStatus) {
            let arbiter = self.arbiter(self.clock.clone());
            let result = arbiter.switch(Target::Wild, false);
            (result, arbiter.status())
        }

        #[track_caller]
        fn assert_faulted(&self, reason: &str) {
            let (result, status) = self.switch_to_wild();
            let error = result.expect_err(reason);
            assert_eq!(error.code(), "faulted");
            assert!(error.to_string().contains(reason), "{error}");
            assert_eq!(self.world.journal().state, ArbiterState::Faulted);
            assert_eq!(self.world.facts().vm, VmState::Running);
            let journal = fs::read_to_string(self.world.sandbox.path("state/journal.json"));
            for text in [
                format!("{error} {error:?} {status:?}"),
                json!(status).to_string(),
                journal.expect("journal"),
            ] {
                assert!(text.contains(reason), "{text}");
                assert!(!text.contains(TOKEN), "{text}");
            }
        }
    }

    fn acknowledged(request: &Request) -> (u16, Json) {
        if request.bearer_token() == Some(TOKEN) {
            (200, serde_json::from_slice(&request.body).expect("JSON"))
        } else {
            (401, json!({"error": "unauthorized"}))
        }
    }

    #[test]
    fn the_fence_and_the_probe_send_the_token_of_the_moment() {
        let now = FakeClock::default().unix_ms();
        let snapshot = json!({"active_turns": 1, "observed_at_unix_ms": now});
        let ack = json!({"generation": 4});
        let (site, server) = Site::serving(vec![
            (200, ack.clone()),
            (200, ack.clone()),
            (200, snapshot.clone()),
            (200, ack),
            (200, snapshot),
        ]);
        let fence = admission::fence(&site.config);
        let probe = turns::probe(&site.config, site.clock.clone());
        assert_eq!(fence.close(4), Ok(FenceAck { generation: 4 }));
        assert_eq!(fence.open(4, Duration::MAX), Ok(()));
        assert_eq!(probe.snapshot().expect("snapshot").active_turns, 1);
        write_token(&site.token(), "rotated\r\n", 0o600);
        assert_eq!(fence.open(4, Duration::MAX), Ok(()));
        assert_eq!(probe.snapshot().expect("snapshot").active_turns, 1);
        let requests = server.join().expect("server");
        let seen: Vec<_> = requests
            .iter()
            .map(|request| (request.target.as_str(), request.bearer_token()))
            .collect();
        assert_eq!(
            seen,
            [
                ("/api/arbiter/admission/close", Some(TOKEN)),
                ("/api/arbiter/admission/open", Some(TOKEN)),
                ("/api/arbiter/turns", Some(TOKEN)),
                ("/api/arbiter/admission/open", Some("rotated")),
                ("/api/arbiter/turns", Some("rotated")),
            ]
        );
    }

    #[test]
    fn an_unusable_token_stops_every_request_before_it_is_sent() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let address = listener.local_addr().expect("address");
        let site = Site::new(address, Duration::MAX, || {});
        let fence = admission::fence(&site.config);
        let probe = turns::probe(&site.config, site.clock.clone());
        assert_eq!(fence.check_credentials(), Ok(()));
        assert_eq!(probe.check_credentials(), Ok(()));
        for (contents, mode) in [
            (Some(String::new()), 0o600),
            (Some("\r\n".to_owned()), 0o600),
            (Some(" \t\n".to_owned()), 0o600),
            (Some(format!("{TOKEN}\r\nX-Injected: 1")), 0o600),
            (Some(format!("{TOKEN}\x07")), 0o600),
            (Some(TOKEN.to_owned()), 0o644),
            (None, 0),
        ] {
            match &contents {
                Some(contents) => write_token(&site.token(), contents, mode),
                None => fs::remove_file(site.token()).expect("remove"),
            }
            let refusals = [
                fence.open(1, Duration::MAX).expect_err("unusable"),
                fence.close(1).expect_err("unusable"),
                probe.snapshot().expect_err("unusable"),
            ]
            .map(|error| match error {
                CallError::Permanent(problem) => problem,
                CallError::Transient(problem) => panic!("{contents:?} is retried: {problem}"),
            });
            for problem in refusals.into_iter().chain([
                fence.check_credentials().expect_err("unusable"),
                probe.check_credentials().expect_err("unusable"),
            ]) {
                assert!(problem.contains("guest.token"), "{problem}");
                assert!(!problem.contains(TOKEN), "{problem}");
            }
            let (result, _) = site.switch_to_wild();
            let refusal = result.expect_err("unusable");
            assert_eq!(refusal.code(), "admission_fence_unverified");
            assert_eq!(site.world.take_calls(), Vec::<String>::new());
        }
        let untouched = listener.accept().expect_err("no visitor");
        assert_eq!(untouched.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[test]
    fn a_switch_to_wild_waits_until_the_guest_listens_and_is_ready() {
        let port = ClosedPort::reserve();
        let boots_at = Duration::from_secs(3);
        let (sender, receiver) = mpsc::channel();
        let mut site = Site::new(port.address(), boots_at, move || {
            let server = serve(port.open(), 4, |index, request| match index {
                0 => (503, json!({"error": "starting"})),
                1 => (502, json!({})),
                2 => (504, json!({})),
                _ => acknowledged(request),
            });
            sender.send(server).expect("a waiting test");
        });
        site.config.timeouts.guest_ready_poll_interval_ms = 250;
        let status = site.switch_to_wild().0.expect("the guest came up");
        assert_eq!(status.state, ArbiterState::WildActive);
        assert!(status.accepting_turns);
        assert_eq!(status.last_error, None);
        assert_eq!(site.clock.now(), boots_at + Duration::from_millis(750));
        assert_eq!(site.world.journal().active_operation, None);
        let server = receiver.recv().expect("the guest booted");
        for request in server.join().expect("server") {
            assert_eq!(request.target, "/api/arbiter/admission/open");
            assert_eq!(request.bearer_token(), Some(TOKEN));
            let body: Json = serde_json::from_slice(&request.body).expect("JSON");
            assert_eq!(body, json!({"generation": status.generation}));
        }
    }

    #[test]
    fn a_guest_that_refuses_the_request_faults_at_once() {
        for status in [400, 401, 403, 404, 405, 409, 422, 500] {
            let echo = json!({"error": format!("Bearer {TOKEN} is refused")});
            let (site, server) = Site::serving(vec![(status, echo)]);
            site.assert_faulted(&format!("answered {status}"));
            assert_eq!(site.clock.now(), Duration::ZERO, "{status} was retried");
            assert_eq!(server.join().expect("server").len(), 1);
        }
    }

    #[test]
    fn a_guest_that_never_listens_faults_when_the_window_ends() {
        let port = ClosedPort::reserve();
        let mut site = Site::new(port.address(), Duration::MAX, || {});
        site.config.timeouts.guest_ready_timeout_secs = 7;
        site.config.timeouts.guest_ready_poll_interval_ms = 2000;
        site.assert_faulted("gave up after 7s");
        assert_eq!(site.clock.now(), Duration::from_secs(7));
        let reason = site.world.journal().last_error.expect("a reason");
        assert!(reason.contains("cannot connect to"), "{reason}");
    }

    #[test]
    fn a_guest_that_refuses_a_drain_keeps_its_vm_at_once() {
        const CLOSE: &str = "/api/arbiter/admission/close";
        const TURNS: &str = "/api/arbiter/turns";
        const OPEN: &str = "/api/arbiter/admission/open";
        for (refused, code, asked) in [
            (CLOSE, "admission_fence_unverified", &[CLOSE, OPEN][..]),
            (TURNS, "turns_unverified", &[CLOSE, TURNS, OPEN]),
        ] {
            for (status, target) in [(401, Target::Inference(None)), (403, Target::Parked)] {
                let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
                let address = listener.local_addr().expect("address");
                let site = Site::wild(address);
                let server = serve(listener, 2 + asked.len(), move |_, request| {
                    if request.target == refused {
                        (status, json!({"error": "refused"}))
                    } else {
                        acknowledged(request)
                    }
                });
                let arbiter = site.arbiter(site.clock.clone());
                arbiter.reconcile().expect("a running guest");

                let error = arbiter.switch(target, false).expect_err("refused");
                assert_eq!(error.code(), code, "{error}");
                let answer = format!("{refused} at {address} answered {status}");
                assert!(error.to_string().contains(&answer), "{error}");
                assert_eq!(site.clock.now(), Duration::ZERO, "the drain went on");
                let kept = arbiter.status();
                assert_eq!(kept.state, ArbiterState::WildActive);
                assert!(kept.accepting_turns);
                assert_eq!(kept.last_error, Some(error.to_string()));
                assert_eq!(site.world.journal().active_operation, None);
                assert_eq!(site.world.take_calls(), Vec::<String>::new());
                let requests = server.join().expect("server");
                let targets: Vec<_> = requests[2..]
                    .iter()
                    .map(|request| request.target.as_str())
                    .collect();
                assert_eq!(targets, asked);
            }
        }
    }

    #[test]
    fn a_token_lost_during_a_drain_faults_at_once_and_recovers() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let site = Site::wild(listener.local_addr().expect("address"));
        let token = site.token();
        let server = serve(listener, 5, move |index, request| {
            if index == 2 {
                fs::remove_file(&token).expect("remove");
            }
            acknowledged(request)
        });
        let arbiter = site.arbiter(site.clock.clone());
        arbiter.reconcile().expect("a running guest");
        let error = arbiter
            .switch(Target::Inference(None), false)
            .expect_err("a lost token");
        assert_eq!(error.code(), "faulted");
        assert!(
            error.to_string().contains("cannot read the token"),
            "{error}"
        );
        assert_eq!(site.clock.now(), Duration::ZERO, "the drain went on");
        assert_eq!(site.world.journal().state, ArbiterState::Faulted);
        assert_eq!(site.world.take_calls(), Vec::<String>::new());

        write_token(&site.token(), TOKEN, 0o600);
        let status = arbiter.recover().expect("a restored token");
        assert!(status.accepting_turns);
        server.join().expect("server");
    }

    #[test]
    fn a_reply_that_outlasts_the_readiness_window_is_never_accepted() {
        const STALL: Duration = Duration::from_secs(4);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let (release, stalled) = mpsc::channel::<()>();
        let server = serve(listener, 1, move |_, request| {
            let _ = stalled.recv_timeout(STALL);
            acknowledged(request)
        });
        let mut site = Site::new(address, Duration::MAX, || {});
        site.config.timeouts.guest_ready_timeout_secs = 1;
        site.config.timeouts.health_timeout_secs = 5;
        let arbiter = site.arbiter(Arc::new(SystemClock::new()));
        let begun = Instant::now();
        let error = arbiter
            .switch(Target::Wild, false)
            .expect_err("a late reply");
        let waited = begun.elapsed();
        release.send(()).expect("a stalled guest");
        assert_eq!(error.code(), "faulted");
        let reason = "no complete message arrived in time; gave up after 1s";
        assert!(error.to_string().contains(reason), "{error}");
        assert!(waited >= Duration::from_secs(1), "{waited:?}");
        assert!(waited < STALL, "{waited:?}");
        assert!(!arbiter.status().accepting_turns);
        assert_eq!(server.join().expect("server").len(), 1);
    }
}
