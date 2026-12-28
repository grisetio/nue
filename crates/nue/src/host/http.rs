use super::token::BearerToken;
use serde::de::DeserializeOwned;
use serde_json::Value as Json;
use std::fmt;
use std::io::{self, Read, Write};
use std::mem;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

const READ_CHUNK_BYTES: usize = 8 * 1024;
const HEAD_END: &[u8] = b"\r\n\r\n";
const LINE_END: &[u8] = b"\r\n";
const CONTENT_LENGTH: &str = "content-length";
const TRANSFER_ENCODING: &str = "transfer-encoding";
const LINGER: Duration = Duration::from_millis(500);

#[cfg(target_os = "linux")]
const STREAM_SOCKET: libc::c_int = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
#[cfg(not(target_os = "linux"))]
const STREAM_SOCKET: libc::c_int = libc::SOCK_STREAM;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Unix(PathBuf),
    Tcp(SocketAddr),
}

impl fmt::Display for Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unix(path) => write!(formatter, "{}", path.display()),
            Self::Tcp(address) => write!(formatter, "{address}"),
        }
    }
}

pub enum Stream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl Stream {
    fn connect(endpoint: &Endpoint, timeout: Duration) -> io::Result<Self> {
        match endpoint {
            Endpoint::Unix(path) => connect_unix(path).map(Self::Unix),
            Endpoint::Tcp(address) => TcpStream::connect_timeout(address, timeout).map(Self::Tcp),
        }
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        match self {
            Self::Unix(stream) => stream.set_nonblocking(nonblocking),
            Self::Tcp(stream) => stream.set_nonblocking(nonblocking),
        }
    }

    fn raw_fd(&self) -> RawFd {
        match self {
            Self::Unix(stream) => stream.as_raw_fd(),
            Self::Tcp(stream) => stream.as_raw_fd(),
        }
    }

    fn wait_ready(&self, events: libc::c_short, left: Duration) -> Result<(), WireError> {
        let millis = i32::try_from(left.as_millis().max(1)).unwrap_or(i32::MAX);
        let mut descriptor = libc::pollfd {
            fd: self.raw_fd(),
            events,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&raw mut descriptor, 1, millis) };
        if ready > 0 {
            Ok(())
        } else if ready == 0 {
            Err(WireError::TimedOut)
        } else {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                Ok(())
            } else {
                Err(error.into())
            }
        }
    }

    fn read(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.read(chunk),
            Self::Tcp(stream) => stream.read(chunk),
        }
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Unix(stream) => stream.write(bytes),
            Self::Tcp(stream) => stream.write(bytes),
        }
    }

    fn stop_writing(&self) -> io::Result<()> {
        match self {
            Self::Unix(stream) => stream.shutdown(Shutdown::Write),
            Self::Tcp(stream) => stream.shutdown(Shutdown::Write),
        }
    }
}

fn connect_unix(path: &Path) -> io::Result<UnixStream> {
    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { mem::zeroed() };
    if bytes.is_empty() || bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    address.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).map_err(io::Error::other)?;
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = libc::c_char::from_ne_bytes([*byte]);
    }
    let length =
        libc::socklen_t::try_from(mem::size_of::<libc::sockaddr_un>()).map_err(io::Error::other)?;

    let descriptor = unsafe { libc::socket(libc::AF_UNIX, STREAM_SOCKET, 0) };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = unsafe { UnixStream::from_raw_fd(descriptor) };
    if unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    stream.set_nonblocking(true)?;
    let connected = unsafe { libc::connect(descriptor, (&raw const address).cast(), length) };
    if connected != 0 {
        return Err(io::Error::last_os_error());
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

#[derive(Debug, PartialEq, Eq)]
pub enum WireError {
    TimedOut,
    Closed,
    TooLarge,
    Malformed(&'static str),
    Failed(String),
}

impl WireError {
    fn is_transient(&self) -> bool {
        matches!(self, Self::TimedOut | Self::Closed)
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimedOut => write!(formatter, "no complete message arrived in time"),
            Self::Closed => write!(formatter, "the peer closed the connection early"),
            Self::TooLarge => write!(formatter, "the message exceeds {MAX_MESSAGE_BYTES} bytes"),
            Self::Malformed(reason) => write!(formatter, "the message is malformed: {reason}"),
            Self::Failed(reason) => write!(formatter, "the connection failed: {reason}"),
        }
    }
}

impl From<io::Error> for WireError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Self::TimedOut,
            io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => Self::Closed,
            _ => Self::Failed(error.to_string()),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CallError {
    Transient(String),
    Permanent(String),
}

impl CallError {
    fn new(is_transient: bool, problem: String) -> Self {
        if is_transient {
            Self::Transient(problem)
        } else {
            Self::Permanent(problem)
        }
    }
}

impl From<CallError> for String {
    fn from(error: CallError) -> Self {
        match error {
            CallError::Transient(problem) | CallError::Permanent(problem) => problem,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub target: String,
    headers: Headers,
    pub body: Vec<u8>,
}

impl Request {
    pub fn bearer_token(&self) -> Option<&str> {
        self.headers
            .single("authorization")
            .ok()
            .flatten()?
            .strip_prefix("Bearer ")
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn json(&self) -> Result<Json, String> {
        serde_json::from_slice(&self.body)
            .map_err(|error| format!("status {} without a JSON body: {error}", self.status))
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Headers(Vec<(String, String)>);

impl Headers {
    fn single(&self, name: &str) -> Result<Option<&str>, WireError> {
        let mut values = self
            .0
            .iter()
            .filter(|(candidate, _)| candidate == name)
            .map(|(_, value)| value.as_str());
        match (values.next(), values.next()) {
            (value, None) => Ok(value),
            _ => Err(WireError::Malformed("a header is repeated")),
        }
    }

    fn content_length(&self) -> Result<Option<usize>, WireError> {
        let Some(text) = self.single(CONTENT_LENGTH)? else {
            return Ok(None);
        };
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(WireError::Malformed("the content length is not a number"));
        }
        match text.parse() {
            Ok(length) if length <= MAX_MESSAGE_BYTES => Ok(Some(length)),
            _ => Err(WireError::TooLarge),
        }
    }
}

pub struct Connection {
    stream: Stream,
    timeout: Duration,
    deadline: Instant,
    pending: Vec<u8>,
    received: usize,
}

impl Connection {
    fn new(stream: Stream, timeout: Duration) -> Self {
        let _ = stream.set_nonblocking(true);
        Self {
            stream,
            timeout,
            deadline: Instant::now() + timeout,
            pending: Vec::new(),
            received: 0,
        }
    }

    pub fn accepted(stream: Stream, timeout: Duration) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        Ok(Self::new(stream, timeout))
    }

    pub fn open(endpoint: &Endpoint, timeout: Duration) -> Result<Self, CallError> {
        let deadline = Instant::now() + timeout;
        let stream = Stream::connect(endpoint, timeout)
            .and_then(|stream| {
                stream.set_nonblocking(true)?;
                Ok(stream)
            })
            .map_err(|error| {
                let problem = format!("cannot connect to {endpoint}: {error}");
                let is_refused = error.kind() == io::ErrorKind::ConnectionRefused;
                CallError::new(is_refused || WireError::from(error).is_transient(), problem)
            })?;
        Ok(Self {
            deadline,
            ..Self::new(stream, timeout)
        })
    }

    fn left(&self) -> Result<Duration, WireError> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(WireError::TimedOut)
        } else {
            Ok(left)
        }
    }

    pub fn send(&mut self, mut bytes: &[u8]) -> Result<(), WireError> {
        while !bytes.is_empty() {
            let left = self.left()?;
            match self.stream.write(bytes) {
                Ok(0) => return Err(WireError::Closed),
                Ok(count) => bytes = &bytes[count..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.stream.wait_ready(libc::POLLOUT, left)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn receive(&mut self) -> Result<bool, WireError> {
        let mut chunk = [0; READ_CHUNK_BYTES];
        loop {
            let left = self.left()?;
            match self.stream.read(&mut chunk) {
                Ok(count) => {
                    self.received += count;
                    if self.received > MAX_MESSAGE_BYTES {
                        return Err(WireError::TooLarge);
                    }
                    self.pending.extend_from_slice(&chunk[..count]);
                    return Ok(count > 0);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.stream.wait_ready(libc::POLLIN, left)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn receive_more(&mut self) -> Result<(), WireError> {
        if self.receive()? {
            Ok(())
        } else {
            Err(WireError::Closed)
        }
    }

    fn take_until(&mut self, delimiter: &[u8]) -> Result<Vec<u8>, WireError> {
        loop {
            let end = self
                .pending
                .windows(delimiter.len())
                .position(|window| window == delimiter);
            if let Some(end) = end {
                let rest = self.pending.split_off(end + delimiter.len());
                let mut taken = mem::replace(&mut self.pending, rest);
                taken.truncate(end);
                return Ok(taken);
            }
            self.receive_more()?;
        }
    }

    fn take_exactly(&mut self, length: usize) -> Result<Vec<u8>, WireError> {
        while self.pending.len() < length {
            self.receive_more()?;
        }
        let rest = self.pending.split_off(length);
        Ok(mem::replace(&mut self.pending, rest))
    }

    pub fn receive_line(&mut self) -> Result<Vec<u8>, WireError> {
        self.take_until(b"\n")
    }

    fn receive_head(&mut self) -> Result<(String, Headers), WireError> {
        let head = String::from_utf8(self.take_until(HEAD_END)?)
            .map_err(|_| WireError::Malformed("the header is not UTF-8"))?;
        let mut lines = head.split("\r\n");
        let start = lines.next().unwrap_or_default().to_owned();
        let headers = lines
            .map(|line| {
                line.split_once(':')
                    .filter(|(name, _)| {
                        !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_graphic())
                    })
                    .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
                    .ok_or(WireError::Malformed("a header line has no name"))
            })
            .collect::<Result<_, _>>()?;
        Ok((start, Headers(headers)))
    }

    pub fn receive_request(&mut self) -> Result<Request, WireError> {
        let (start, headers) = self.receive_head()?;
        let words: Vec<&str> = start.split(' ').collect();
        let [method, target, "HTTP/1.1" | "HTTP/1.0"] = words.as_slice() else {
            return Err(WireError::Malformed("the request line is not HTTP/1.1"));
        };
        if headers.single(TRANSFER_ENCODING)?.is_some() {
            return Err(WireError::Malformed("a request body needs Content-Length"));
        }
        let length = headers.content_length()?.unwrap_or(0);
        let body = self.take_exactly(length)?;
        Ok(Request {
            method: (*method).to_owned(),
            target: (*target).to_owned(),
            headers,
            body,
        })
    }

    pub fn receive_response(&mut self) -> Result<Response, WireError> {
        let (start, headers) = self.receive_head()?;
        let status = start
            .strip_prefix("HTTP/1.")
            .and_then(|rest| rest.split(' ').nth(1))
            .filter(|status| status.len() == 3)
            .and_then(|status| status.parse().ok())
            .ok_or(WireError::Malformed("the status line is not HTTP/1.1"))?;
        let body = if matches!(status, 100..200 | 204 | 304) {
            Vec::new()
        } else if let Some(encoding) = headers.single(TRANSFER_ENCODING)? {
            if !encoding.eq_ignore_ascii_case("chunked") {
                return Err(WireError::Malformed("the transfer encoding is unsupported"));
            }
            self.receive_chunks()?
        } else if let Some(length) = headers.content_length()? {
            self.take_exactly(length)?
        } else {
            while self.receive()? {}
            mem::take(&mut self.pending)
        };
        Ok(Response { status, body })
    }

    fn receive_chunks(&mut self) -> Result<Vec<u8>, WireError> {
        let invalid = WireError::Malformed("a chunk size is invalid");
        let mut body = Vec::new();
        loop {
            let line = self.take_until(LINE_END)?;
            let size = std::str::from_utf8(&line)
                .ok()
                .and_then(|line| line.split(';').next())
                .and_then(|size| usize::from_str_radix(size.trim(), 16).ok());
            let Some(size) = size else {
                return Err(invalid);
            };
            if size == 0 {
                return Ok(body);
            }
            if size > MAX_MESSAGE_BYTES {
                return Err(WireError::TooLarge);
            }
            body.extend(self.take_exactly(size)?);
            if !self.take_until(LINE_END)?.is_empty() {
                return Err(invalid);
            }
        }
    }

    pub fn respond(&mut self, status: u16, document: &Json) -> Result<(), WireError> {
        let body = format!("{document}\n");
        let head = format!(
            "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            reason_phrase(status),
            body.len()
        );
        self.deadline = Instant::now() + self.timeout;
        self.send(&[head.as_bytes(), body.as_bytes()].concat())?;
        let _ = self.stream.stop_writing();
        self.deadline = Instant::now() + LINGER;
        while matches!(self.receive(), Ok(true)) {
            self.pending.clear();
        }
        Ok(())
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Content Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

pub struct Call<'a> {
    pub endpoint: &'a Endpoint,
    pub method: &'a str,
    pub target: &'a str,
    pub token: Option<&'a BearerToken>,
    pub body: Option<&'a Json>,
    pub timeout: Duration,
}

impl Call<'_> {
    pub fn send(&self) -> Result<Response, CallError> {
        let Self {
            endpoint,
            method,
            target,
            ..
        } = self;
        let host = match endpoint {
            Endpoint::Unix(_) => "localhost".to_owned(),
            Endpoint::Tcp(address) => address.to_string(),
        };
        let mut request = format!(
            "{method} {target} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n"
        );
        if let Some(token) = self.token {
            request.push_str(&token.header());
        }
        let body = self.body.map(Json::to_string);
        if let Some(body) = &body {
            request.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        } else if *method != "GET" {
            request.push_str("Content-Length: 0\r\n");
        }
        request.push_str("\r\n");
        request.push_str(body.as_deref().unwrap_or_default());

        let mut connection = Connection::open(endpoint, self.timeout)?;
        connection
            .send(request.as_bytes())
            .and_then(|()| connection.receive_response())
            .map_err(|error| {
                let problem = format!("{method} {target} at {endpoint}: {error}");
                CallError::new(error.is_transient(), problem)
            })
    }

    pub fn require_success(&self) -> Result<Response, CallError> {
        let response = self.send()?;
        if response.is_success() {
            return Ok(response);
        }
        let reason = String::from_utf8_lossy(&response.body)
            .chars()
            .filter(|character| !character.is_control())
            .take(200)
            .collect::<String>();
        Err(CallError::new(
            matches!(response.status, 502..=504),
            self.describe(&response.status.to_string(), &reason),
        ))
    }

    pub fn fetch<T: DeserializeOwned>(&self) -> Result<T, CallError> {
        let response = self.require_success()?;
        serde_json::from_slice(&response.body).map_err(|error| {
            CallError::Permanent(self.describe("unexpected JSON", &error.to_string()))
        })
    }

    fn describe(&self, answer: &str, quotation: &str) -> String {
        let problem = format!(
            "{} {} at {} answered {answer}",
            self.method, self.target, self.endpoint
        );
        if self.token.is_some() {
            problem
        } else {
            format!("{problem}: {quotation}")
        }
    }
}

#[cfg(test)]
pub mod fixtures {
    use super::{Connection, Request, Stream};
    use serde_json::Value as Json;
    use std::mem;
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    const PATIENCE: Duration = Duration::from_secs(20);

    pub fn serve(
        listener: TcpListener,
        requests: usize,
        answer: impl Fn(usize, &Request) -> (u16, Json) + Send + 'static,
    ) -> JoinHandle<Vec<Request>> {
        thread::spawn(move || {
            (0..requests)
                .map(|index| {
                    let (stream, _) = listener.accept().expect("connection");
                    let mut connection =
                        Connection::accepted(Stream::Tcp(stream), PATIENCE).expect("stream");
                    let request = connection.receive_request().expect("request");
                    let (status, reply) = answer(index, &request);
                    connection.respond(status, &reply).expect("response");
                    request
                })
                .collect()
        })
    }

    pub fn serve_replies(replies: Vec<(u16, Json)>) -> (SocketAddr, JoinHandle<Vec<Request>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let server = serve(listener, replies.len(), move |index, _| {
            replies[index].clone()
        });
        (address, server)
    }

    pub struct ClosedPort(TcpListener);

    impl ClosedPort {
        pub fn reserve() -> Self {
            let mut address: libc::sockaddr_in = unsafe { mem::zeroed() };
            address.sin_family = libc::sa_family_t::try_from(libc::AF_INET).expect("family");
            address.sin_addr.s_addr = u32::from(Ipv4Addr::LOCALHOST).to_be();
            let length = libc::socklen_t::try_from(mem::size_of_val(&address)).expect("length");
            let descriptor = unsafe { libc::socket(libc::AF_INET, super::STREAM_SOCKET, 0) };
            assert!(descriptor >= 0, "socket");
            let port = Self(unsafe { TcpListener::from_raw_fd(descriptor) });
            let flagged = unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) };
            let bound = unsafe { libc::bind(descriptor, (&raw const address).cast(), length) };
            assert_eq!((flagged, bound), (0, 0));
            port
        }

        pub fn address(&self) -> SocketAddr {
            self.0.local_addr().expect("address")
        }

        pub fn open(self) -> TcpListener {
            assert_eq!(unsafe { libc::listen(self.0.as_raw_fd(), 8) }, 0);
            self.0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::token::fixtures::write_token;
    use super::fixtures::{ClosedPort, serve_replies};
    use super::*;
    use serde_json::json;
    use std::net::TcpListener;
    use std::os::unix::net::UnixListener;
    use std::thread;

    const PATIENCE: Duration = Duration::from_secs(20);

    fn answered_with(reply: &'static [u8]) -> (Result<Response, CallError>, Vec<u8>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let endpoint = Endpoint::Tcp(listener.local_addr().expect("address"));
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut connection = Connection::new(Stream::Tcp(stream), PATIENCE);
            let mut request = connection.take_until(HEAD_END).expect("request");
            connection.send(reply).expect("reply");
            connection.stream.stop_writing().expect("half close");
            while connection.receive().unwrap_or(false) {}
            request.extend(&connection.pending);
            request
        });
        let response = Call {
            endpoint: &endpoint,
            method: "POST",
            target: "/close",
            token: None,
            body: Some(&json!({"generation": 7})),
            timeout: PATIENCE,
        }
        .send();
        (response, server.join().expect("server"))
    }

    fn received(bytes: &[u8]) -> Result<Request, WireError> {
        let (mut client, server) = UnixStream::pair().expect("pair");
        client.write_all(bytes).expect("write");
        client.shutdown(Shutdown::Write).expect("half close");
        Connection::new(Stream::Unix(server), PATIENCE).receive_request()
    }

    #[test]
    fn sends_one_complete_request() {
        let (response, request) = answered_with(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
        assert_eq!(response.expect("response").body, b"{}");
        let request = String::from_utf8(request).expect("text");
        assert!(
            request.starts_with("POST /close HTTP/1.1\r\nHost: 127.0.0.1:"),
            "{request}"
        );
        assert!(request.contains("\r\nContent-Length: 16"), "{request}");
        assert!(request.ends_with("{\"generation\":7}"), "{request}");
    }

    #[test]
    fn reads_every_response_framing() {
        for (reply, status, body) in [
            (
                &b"HTTP/1.1 200 \r\nServer: Cloud Hypervisor API\r\nConnection: keep-alive\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\ntrue"[..],
                200,
                &b"true"[..],
            ),
            (b"HTTP/1.1 204 \r\nServer: x\r\n\r\n", 204, b""),
            (b"HTTP/1.0 200 OK\r\n\r\nuntil close", 200, b"until close"),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n",
                200,
                b"abcde",
            ),
        ] {
            let response = answered_with(reply).0.expect("response");
            assert_eq!((response.status, response.body.as_slice()), (status, body));
        }
    }

    #[test]
    fn rejects_broken_responses() {
        for (reply, reason) in [
            (&b"HTTP/2 200\r\n\r\n"[..], "status line"),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort",
                "closed the connection",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n",
                "exceeds",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
                "repeated",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
                "chunk size",
            ),
            (b"", "closed the connection"),
        ] {
            let problem = String::from(answered_with(reply).0.expect_err("broken"));
            assert!(problem.contains(reason), "{problem}");
        }
    }

    #[test]
    fn requests_are_parsed_strictly() {
        let request = received(
            b"POST /v1/park HTTP/1.1\r\nAUTHORIZATION: Bearer secret\r\nContent-Length: 2\r\n\r\n{}",
        )
        .expect("request");
        assert_eq!(request.method, "POST");
        assert_eq!(request.target, "/v1/park");
        assert_eq!(request.bearer_token(), Some("secret"));
        assert_eq!(request.body, b"{}");
        for (bytes, error) in [
            (
                &b"GET / HTTP/9\r\n\r\n"[..],
                WireError::Malformed("the request line is not HTTP/1.1"),
            ),
            (
                b"GET  / HTTP/1.1\r\n\r\n",
                WireError::Malformed("the request line is not HTTP/1.1"),
            ),
            (
                b"GET / HTTP/1.1\r\nbroken\r\n\r\n",
                WireError::Malformed("a header line has no name"),
            ),
            (
                b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                WireError::Malformed("a request body needs Content-Length"),
            ),
            (
                b"POST / HTTP/1.1\r\nContent-Length: +2\r\n\r\n{}",
                WireError::Malformed("the content length is not a number"),
            ),
            (
                b"POST / HTTP/1.1\r\nContent-Length: 99999999999999999999\r\n\r\n",
                WireError::TooLarge,
            ),
            (b"GET / HTT", WireError::Closed),
        ] {
            assert_eq!(received(bytes), Err(error));
        }
    }

    #[test]
    fn repeated_credentials_are_ignored() {
        let request = received(
            b"GET / HTTP/1.1\r\nAuthorization: Bearer a\r\nAuthorization: Bearer b\r\n\r\n",
        )
        .expect("request");
        assert_eq!(request.bearer_token(), None);
    }

    #[test]
    fn a_header_flood_and_a_slow_peer_are_bounded() {
        let (mut client, server) = UnixStream::pair().expect("pair");
        let writer = thread::spawn(move || {
            let _ = client.write_all(&vec![b'a'; 2 * MAX_MESSAGE_BYTES]);
        });
        let mut connection = Connection::new(Stream::Unix(server), PATIENCE);
        assert_eq!(connection.receive_request(), Err(WireError::TooLarge));
        drop(connection);
        writer.join().expect("writer");

        let (client, server) = UnixStream::pair().expect("pair");
        let mut connection = Connection::new(Stream::Unix(server), Duration::from_millis(50));
        assert_eq!(connection.receive_request(), Err(WireError::TimedOut));
        drop(client);
    }

    #[test]
    fn a_full_backlog_fails_instead_of_blocking() {
        let root = tempfile::tempdir().expect("temporary directory");
        let path = root.path().join("api.sock");
        assert!(connect_unix(&path).is_err());
        let listener = UnixListener::bind(&path).expect("bind");
        unsafe {
            libc::listen(std::os::fd::AsRawFd::as_raw_fd(&listener), 1);
        }
        let started = Instant::now();
        let connections: Vec<_> = (0..64).map(|_| connect_unix(&path)).collect();
        assert!(connections[0].is_ok());
        assert!(connections.iter().any(Result::is_err));
        assert!(started.elapsed() < PATIENCE);
    }

    #[test]
    fn failures_quote_the_server() {
        let (address, server) = serve_replies(vec![(503, json!({"error": "busy"}))]);
        let problem = String::from(fetch(address, None, PATIENCE).expect_err("busy"));
        assert!(
            problem.ends_with("answered 503: {\"error\":\"busy\"}"),
            "{problem}"
        );
        server.join().expect("server");
    }

    fn fetch(
        address: SocketAddr,
        token: Option<&BearerToken>,
        timeout: Duration,
    ) -> Result<u64, CallError> {
        Call {
            endpoint: &Endpoint::Tcp(address),
            method: "GET",
            target: "/turns",
            token,
            body: None,
            timeout,
        }
        .fetch()
    }

    #[test]
    fn only_a_server_that_may_still_come_up_is_transient() {
        for (status, is_transient) in [
            (400, false),
            (401, false),
            (403, false),
            (404, false),
            (405, false),
            (409, false),
            (422, false),
            (500, false),
            (502, true),
            (503, true),
            (504, true),
        ] {
            let (address, server) = serve_replies(vec![(status, json!({}))]);
            let error = fetch(address, None, PATIENCE).expect_err("a failure");
            assert_eq!(
                matches!(error, CallError::Transient(_)),
                is_transient,
                "{error:?}"
            );
            server.join().expect("server");
        }
        let (address, server) = serve_replies(vec![(200, json!("ready"))]);
        let error = fetch(address, None, PATIENCE).expect_err("not a number");
        assert!(matches!(error, CallError::Permanent(_)), "{error:?}");
        server.join().expect("server");
        for (reply, is_transient) in [
            (&b""[..], true),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort", true),
            (b"SSH-2.0-x\r\n\r\n", false),
        ] {
            let error = answered_with(reply).0.expect_err("a broken reply");
            assert_eq!(
                matches!(error, CallError::Transient(_)),
                is_transient,
                "{error:?}"
            );
        }
        let closed = ClosedPort::reserve();
        let refused = fetch(closed.address(), None, PATIENCE).expect_err("refused");
        assert!(matches!(refused, CallError::Transient(_)), "{refused:?}");
        let silent = closed.open();
        let address = silent.local_addr().expect("address");
        let late = fetch(address, None, Duration::from_millis(50)).expect_err("silence");
        assert!(matches!(late, CallError::Transient(_)), "{late:?}");
    }

    #[test]
    fn a_slow_connection_and_a_slow_reply_share_one_deadline() {
        let timeout = Duration::from_millis(1500);
        let accepted_after = Duration::from_millis(500);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let address = listener.local_addr().expect("address");
        let _first = TcpStream::connect(address).expect("a full backlog");
        let begun = Instant::now();
        let error = thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(accepted_after);
                listener.accept().expect("the first visitor")
            });
            fetch(address, None, timeout).expect_err("silence")
        });
        let waited = begun.elapsed();
        assert!(matches!(error, CallError::Transient(_)), "{error:?}");
        assert!(waited < timeout + accepted_after, "{waited:?}");
    }

    #[test]
    fn a_call_with_a_token_sends_it_once_and_never_quotes_the_reply() {
        let root = tempfile::tempdir().expect("temporary directory");
        let path = root.path().join("token");
        let secret = "s3cret/+\"\\-0123456789";
        write_token(&path, format!("{secret}\n"), 0o600);
        let token = BearerToken::load(&path).expect("valid token");
        let echo = json!({"error": secret, secret: [secret]});
        for (status, reply, answer) in [
            (401, echo.clone(), "answered 401"),
            (503, json!(secret), "answered 503"),
            (200, echo, "answered unexpected JSON"),
            (200, json!(secret), "answered unexpected JSON"),
        ] {
            let (address, server) = serve_replies(vec![(status, reply)]);
            let error = fetch(address, Some(&token), PATIENCE).expect_err("a failure");
            let problem = String::from(error);
            assert_eq!(problem, format!("GET /turns at {address} {answer}"));
            let requests = server.join().expect("server");
            assert_eq!(requests[0].bearer_token(), Some(secret));
        }
    }

    #[test]
    fn buffered_responses_remain_readable_after_the_peer_closes() {
        let (client, mut server) = UnixStream::pair().expect("pair");
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
            .expect("write");
        drop(server);
        let mut connection = Connection::new(Stream::Unix(client), PATIENCE);
        let response = connection.receive_response().expect("buffered response");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"{}");
    }
}
