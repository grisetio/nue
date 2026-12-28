use super::backend::{Ending, Execution, Invocation, Session, last_line};
use serde_json::Value as Json;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

const MAX_CAPTURE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;
const MAX_ERROR_TAIL_BYTES: usize = 64 * 1024;
const READ_CHUNK_BYTES: usize = 64 * 1024;
const EXIT_POLL: Duration = Duration::from_millis(10);
const LINGERING_OUTPUT: Duration = Duration::from_millis(500);
const DEVTOOLS_LAUNCHER: &str = r#"exec "$@" 3<&0 4>&1 </dev/null >/dev/null"#;

pub const LINE_DELIMITER: u8 = b'\n';
pub const DEVTOOLS_DELIMITER: u8 = 0;

struct ProcessGroup {
    child: Child,
    ended: Option<ExitStatus>,
}

impl ProcessGroup {
    fn spawn(command: &mut Command) -> io::Result<Self> {
        let child = command.process_group(0).spawn()?;
        Ok(Self { child, ended: None })
    }

    fn poll(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.ended.is_none() {
            self.ended = self.child.try_wait()?;
        }
        Ok(self.ended)
    }

    fn wait_until(&mut self, deadline: Instant) -> io::Result<Option<ExitStatus>> {
        loop {
            if let Some(status) = self.poll()? {
                return Ok(Some(status));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            thread::sleep(EXIT_POLL);
        }
    }

    fn kill(&self) {
        if let Ok(group) = libc::pid_t::try_from(self.child.id()) {
            unsafe {
                libc::kill(-group, libc::SIGKILL);
            }
        }
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if self.ended.is_none() {
            self.kill();
            let _ = self.child.wait();
        }
    }
}

fn command_for(invocation: &Invocation) -> Command {
    let mut command = Command::new(&invocation.program);
    command.args(&invocation.arguments);
    if let Some(directory) = &invocation.directory {
        command.current_dir(directory);
    }
    for (name, value) in &invocation.environment {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    command
}

pub fn run(invocation: &Invocation) -> Execution {
    let deadline = Instant::now() + invocation.timeout;
    let mut command = command_for(invocation);
    command
        .stdin(if invocation.input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut group = match ProcessGroup::spawn(&mut command) {
        Ok(group) => group,
        Err(error) => return not_started(&error),
    };
    if let Some(mut stdin) = group.child.stdin.take() {
        let input = invocation.input.clone();
        thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
    }
    let stdout = group.child.stdout.take().map(Capture::start);
    let stderr = group.child.stderr.take().map(Capture::start);

    let ending = match group.wait_until(deadline) {
        Err(error) => return not_started(&error),
        Ok(None) => {
            group.kill();
            Ending::TimedOut(invocation.timeout)
        }
        Ok(Some(status)) => status.code().map_or(Ending::Signalled, Ending::Exited),
    };
    let output_deadline = Instant::now() + LINGERING_OUTPUT;
    let collect = |capture: Option<Capture>| {
        capture.map_or_else(Vec::new, |capture| capture.collect(output_deadline))
    };
    let stdout = collect(stdout);
    let stderr = collect(stderr);
    Execution {
        ending,
        stdout,
        stderr,
    }
}

fn not_started(error: &io::Error) -> Execution {
    Execution {
        ending: Ending::NotStarted(error.to_string()),
        stdout: Vec::new(),
        stderr: Vec::new(),
    }
}

struct Capture {
    collected: Arc<Mutex<Vec<u8>>>,
    ended: Receiver<()>,
}

impl Capture {
    fn start(reader: impl Read + Send + 'static) -> Self {
        let collected = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::clone(&collected);
        let (sender, ended) = channel();
        thread::spawn(move || {
            let mut reader = reader.take(MAX_CAPTURE_BYTES);
            let mut chunk = vec![0; READ_CHUNK_BYTES];
            while let Ok(count) = reader.read(&mut chunk) {
                if count == 0 {
                    break;
                }
                shared
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(&chunk[..count]);
            }
            let _ = sender.send(());
        });
        Self { collected, ended }
    }

    fn collect(self, deadline: Instant) -> Vec<u8> {
        let _ = self
            .ended
            .recv_timeout(deadline.saturating_duration_since(Instant::now()));
        std::mem::take(
            &mut *self
                .collected
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }
}

struct Frames {
    chunks: Receiver<Vec<u8>>,
    pending: Vec<u8>,
    delimiter: u8,
}

enum FrameError {
    TimedOut,
    Closed,
    TooLarge,
}

impl Frames {
    fn start(mut reader: impl Read + Send + 'static, delimiter: u8) -> Self {
        let (sender, chunks) = channel();
        thread::spawn(move || {
            let mut chunk = vec![0; READ_CHUNK_BYTES];
            while let Ok(count) = reader.read(&mut chunk) {
                if count == 0 || sender.send(chunk[..count].to_vec()).is_err() {
                    break;
                }
            }
        });
        Self {
            chunks,
            pending: Vec::new(),
            delimiter,
        }
    }

    fn next(&mut self, timeout: Duration) -> Result<Vec<u8>, FrameError> {
        let deadline = Instant::now() + timeout;
        loop {
            let end = self.pending.iter().position(|byte| *byte == self.delimiter);
            if let Some(end) = end {
                let rest = self.pending.split_off(end + 1);
                let mut frame = std::mem::replace(&mut self.pending, rest);
                frame.pop();
                return Ok(frame);
            }
            if self.pending.len() > MAX_FRAME_BYTES {
                return Err(FrameError::TooLarge);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match self.chunks.recv_timeout(left) {
                Ok(chunk) => self.pending.extend_from_slice(&chunk),
                Err(RecvTimeoutError::Timeout) => return Err(FrameError::TimedOut),
                Err(RecvTimeoutError::Disconnected) => return Err(FrameError::Closed),
            }
        }
    }
}

fn encode(message: &Json, delimiter: u8) -> Vec<u8> {
    let mut frame = message.to_string().into_bytes();
    frame.push(delimiter);
    frame
}

fn decode(frame: &[u8]) -> Result<Json, String> {
    serde_json::from_slice(frame).map_err(|error| {
        let start = last_line(frame).unwrap_or_default();
        format!("the reply is not JSON ({error}): {start}")
    })
}

fn describe(error: &FrameError, timeout: Duration) -> String {
    match error {
        FrameError::TimedOut => format!("no reply within {}s", timeout.as_secs()),
        FrameError::Closed => "the connection closed".to_owned(),
        FrameError::TooLarge => format!("a reply exceeds {MAX_FRAME_BYTES} bytes"),
    }
}

struct ErrorBuffer {
    bytes: Vec<u8>,
    closed: bool,
}

struct ErrorTail {
    state: Arc<(Mutex<ErrorBuffer>, Condvar)>,
}

impl ErrorTail {
    fn start(mut reader: impl Read + Send + 'static) -> Self {
        let initial = ErrorBuffer {
            bytes: Vec::new(),
            closed: false,
        };
        let state = Arc::new((Mutex::new(initial), Condvar::new()));
        let shared = Arc::clone(&state);
        thread::spawn(move || {
            let mut chunk = vec![0; READ_CHUNK_BYTES];
            while let Ok(count) = reader.read(&mut chunk) {
                if count == 0 {
                    break;
                }
                let mut guard = shared.0.lock().unwrap_or_else(PoisonError::into_inner);
                guard.bytes.extend_from_slice(&chunk[..count]);
                let excess = guard.bytes.len().saturating_sub(MAX_ERROR_TAIL_BYTES);
                guard.bytes.drain(..excess);
            }
            let mut guard = shared.0.lock().unwrap_or_else(PoisonError::into_inner);
            guard.closed = true;
            shared.1.notify_all();
        });
        Self { state }
    }

    fn last_line(&self, drain_for: Option<Duration>) -> Option<String> {
        let mut guard = self.state.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(budget) = drain_for {
            let deadline = Instant::now() + budget;
            while !guard.closed {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                let (next, timed_out) = self
                    .state
                    .1
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(PoisonError::into_inner);
                guard = next;
                if timed_out.timed_out() {
                    break;
                }
            }
        }
        last_line(&guard.bytes)
    }
}

pub struct ChildSession {
    group: ProcessGroup,
    input: Option<ChildStdin>,
    frames: Frames,
    errors: ErrorTail,
    delimiter: u8,
}

impl ChildSession {
    pub fn over_standard_streams(invocation: &Invocation) -> Result<Self, String> {
        Self::spawn(command_for(invocation), LINE_DELIMITER)
    }

    pub fn over_devtools_pipe(invocation: &Invocation) -> Result<Self, String> {
        let mut arguments = vec![
            "-c".to_owned(),
            DEVTOOLS_LAUNCHER.to_owned(),
            "sh".to_owned(),
            invocation.program.clone(),
        ];
        arguments.extend(invocation.arguments.iter().cloned());
        let launcher = Invocation {
            program: "/bin/sh".to_owned(),
            arguments,
            ..invocation.clone()
        };
        Self::spawn(command_for(&launcher), DEVTOOLS_DELIMITER)
    }

    fn spawn(mut command: Command, delimiter: u8) -> Result<Self, String> {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut group = ProcessGroup::spawn(&mut command)
            .map_err(|error| format!("cannot start the process: {error}"))?;
        let missing = || "the process has no pipes".to_owned();
        let input = group.child.stdin.take().ok_or_else(missing)?;
        let output = group.child.stdout.take().ok_or_else(missing)?;
        let errors = group.child.stderr.take().ok_or_else(missing)?;
        Ok(Self {
            group,
            input: Some(input),
            frames: Frames::start(output, delimiter),
            errors: ErrorTail::start(errors),
            delimiter,
        })
    }

    fn with_error_tail(&self, reason: String, drain: bool) -> String {
        let budget = drain.then_some(LINGERING_OUTPUT);
        match self.errors.last_line(budget) {
            Some(line) => format!("{reason}: {line}"),
            None => reason,
        }
    }
}

impl Session for ChildSession {
    fn send(&mut self, message: &Json) -> Result<(), String> {
        let frame = encode(message, self.delimiter);
        let written = match &mut self.input {
            Some(input) => input.write_all(&frame).and_then(|()| input.flush()),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        };
        written.map_err(|error| {
            let exited = matches!(
                self.group.wait_until(Instant::now() + LINGERING_OUTPUT),
                Ok(Some(_))
            );
            self.with_error_tail(format!("the process stopped reading ({error})"), exited)
        })
    }

    fn receive(&mut self, timeout: Duration) -> Result<Json, String> {
        match self.frames.next(timeout) {
            Ok(frame) => decode(&frame),
            Err(error) => {
                let exited = matches!(error, FrameError::Closed)
                    && matches!(
                        self.group.wait_until(Instant::now() + LINGERING_OUTPUT),
                        Ok(Some(_))
                    );
                Err(self.with_error_tail(describe(&error, timeout), exited))
            }
        }
    }

    fn finish(mut self: Box<Self>, patience: Duration) -> Result<(), String> {
        self.input = None;
        match self.group.wait_until(Instant::now() + patience) {
            Ok(Some(status)) if status.success() => Ok(()),
            Ok(Some(status)) => Err(self.with_error_tail(format!("exited with {status}"), true)),
            Ok(None) => Err(format!("still running after {}s", patience.as_secs())),
            Err(error) => Err(format!("cannot wait for the process: {error}")),
        }
    }
}

pub struct SocketSession {
    stream: UnixStream,
    frames: Frames,
}

impl SocketSession {
    const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

    pub fn connect(path: &Path) -> Result<Self, String> {
        let describe = |error: io::Error| format!("no answer at {}: {error}", path.display());
        let stream = UnixStream::connect(path).map_err(describe)?;
        stream
            .set_write_timeout(Some(Self::WRITE_TIMEOUT))
            .map_err(describe)?;
        let reader = stream.try_clone().map_err(describe)?;
        Ok(Self {
            stream,
            frames: Frames::start(reader, LINE_DELIMITER),
        })
    }
}

impl Session for SocketSession {
    fn send(&mut self, message: &Json) -> Result<(), String> {
        self.stream
            .write_all(&encode(message, LINE_DELIMITER))
            .map_err(|error| format!("cannot write to the socket: {error}"))
    }

    fn receive(&mut self, timeout: Duration) -> Result<Json, String> {
        match self.frames.next(timeout) {
            Ok(frame) => decode(&frame),
            Err(error) => Err(describe(&error, timeout)),
        }
    }

    fn finish(self: Box<Self>, _patience: Duration) -> Result<(), String> {
        Ok(())
    }
}

impl Drop for SocketSession {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::super::backend::{Ending, Invocation, Session};
    use super::{ChildSession, SocketSession, run};
    use serde_json::json;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::thread;
    use std::time::{Duration, Instant};

    const PATIENCE: Duration = Duration::from_secs(20);

    fn shell(script: &str) -> Invocation {
        Invocation::new("/bin/sh", ["-c", script]).within_seconds(20)
    }

    #[test]
    fn captures_output_status_input_and_environment() {
        let invocation = shell("cat; printf '%s' \"$PROBE\"; echo problem >&2; exit 3")
            .with_input(b"input ".to_vec())
            .set("PROBE", "value");
        let execution = run(&invocation);
        assert_eq!(execution.ending, Ending::Exited(3));
        assert_eq!(execution.stdout, b"input value");
        assert_eq!(execution.failure(), "exit 3: problem");
    }

    #[test]
    fn unset_removes_an_inherited_variable() {
        let probe = shell("printf '%s' \"${CARGO_MANIFEST_DIR-absent}\"");
        assert_eq!(run(&probe).text(), env!("CARGO_MANIFEST_DIR"));
        let execution = run(&probe.unset("CARGO_MANIFEST_DIR"));
        assert_eq!(execution.text(), "absent");
    }

    #[test]
    fn a_missing_program_did_not_start() {
        let execution = run(&Invocation::new("/nonexistent/program", ["x"]));
        assert!(matches!(execution.ending, Ending::NotStarted(_)));
    }

    #[test]
    fn a_timeout_kills_the_whole_group() {
        let started = Instant::now();
        let mut invocation = shell("echo partial; sleep 60 & sleep 60");
        invocation.timeout = Duration::from_millis(300);
        let execution = run(&invocation);
        assert!(matches!(execution.ending, Ending::TimedOut(_)));
        assert_eq!(execution.text(), "partial");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_background_child_holding_the_pipe_does_not_block() {
        let started = Instant::now();
        let execution = run(&shell("sleep 5 & echo done"));
        assert_eq!(execution.ending, Ending::Exited(0));
        assert_eq!(execution.text(), "done");
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn standard_stream_sessions_exchange_json_lines() {
        let mut session: Box<dyn Session> = Box::new(
            ChildSession::over_standard_streams(&shell(
                "while read -r line; do echo \"$line\"; done",
            ))
            .expect("session"),
        );
        for id in 0..3 {
            session.send(&json!({"id": id})).expect("send");
            assert_eq!(session.receive(PATIENCE), Ok(json!({"id": id})));
        }
        assert_eq!(session.finish(PATIENCE), Ok(()));
    }

    #[test]
    fn devtools_sessions_use_descriptors_three_and_four() {
        let echo = "head -c 10 <&3 >&4; printf '{\"stdout\":0}'";
        let mut session: Box<dyn Session> =
            Box::new(ChildSession::over_devtools_pipe(&shell(echo)).expect("session"));
        session.send(&json!({"id": 10})).expect("send");
        assert_eq!(session.receive(PATIENCE), Ok(json!({"id": 10})));
        session.finish(PATIENCE).expect("clean exit");
    }

    #[test]
    fn a_dead_process_reports_its_last_error_line() {
        let mut session = ChildSession::over_standard_streams(&shell("echo broken >&2; exit 1"))
            .expect("session");
        let error = session.receive(PATIENCE).expect_err("closed");
        assert_eq!(error, "the connection closed: broken");
        let exit_error = Box::new(session)
            .finish(PATIENCE)
            .expect_err("nonzero exit");
        assert!(exit_error.contains("exited with"), "{exit_error}");
        assert!(exit_error.contains("broken"), "{exit_error}");
    }

    #[test]
    fn finish_rejects_a_process_that_crashes_after_replying() {
        let mut session = ChildSession::over_standard_streams(&shell(
            "read -r line; echo \"$line\"; echo crashed >&2; exit 1",
        ))
        .expect("session");
        session.send(&json!({"ok": true})).expect("send");
        assert_eq!(session.receive(PATIENCE), Ok(json!({"ok": true})));
        let error = Box::new(session).finish(PATIENCE).expect_err("crash fails");
        assert!(error.contains("exited with"), "{error}");
        assert!(error.contains("crashed"), "{error}");
    }

    #[test]
    fn silence_and_malformed_replies_are_errors() {
        let mut silent = ChildSession::over_standard_streams(&shell("sleep 30")).expect("session");
        let error = silent
            .receive(Duration::from_millis(50))
            .expect_err("timeout");
        assert!(error.contains("no reply"), "{error}");
        let error = Box::new(silent)
            .finish(Duration::from_millis(50))
            .expect_err("still running");
        assert!(error.contains("still running"), "{error}");
        let mut malformed = ChildSession::over_standard_streams(&shell("echo nonsense; sleep 30"))
            .expect("session");
        let error = malformed.receive(PATIENCE).expect_err("not JSON");
        assert!(error.contains("not JSON"), "{error}");
    }

    #[test]
    fn socket_sessions_exchange_json_lines() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("ctl.sock");
        assert!(SocketSession::connect(&path).is_err());
        let listener = UnixListener::bind(&path).expect("bind");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            reader.read_line(&mut line).expect("read");
            (&stream).write_all(line.as_bytes()).expect("write");
            line.clear();
            reader
                .read_line(&mut line)
                .expect("wait for the client to close")
        });
        let mut session = SocketSession::connect(&path).expect("connect");
        session.send(&json!({"op": "list"})).expect("send");
        assert_eq!(session.receive(PATIENCE), Ok(json!({"op": "list"})));
        drop(session);
        assert_eq!(server.join().expect("server"), 0);
    }
}
