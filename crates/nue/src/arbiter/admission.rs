use crate::host::command::Job;
use crate::host::config::{AdmissionMode, HostConfig};
use crate::host::http::{Call, Endpoint};
use crate::host::values::{Argv, LoopbackUrl};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

const GENERATION_VARIABLE: &str = "NUE_ADMISSION_GENERATION";
const FENCE_IS_ABSENT: &str =
    "admission.mode is \"none\", but arbiter.require_admission_fence is true";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FenceAck {
    pub generation: u64,
}

impl FenceAck {
    fn require(self, generation: u64) -> Result<Self, String> {
        if self.generation == generation {
            Ok(self)
        } else {
            Err(format!(
                "the admission fence acknowledged generation {}, not {generation}",
                self.generation
            ))
        }
    }
}

pub trait AdmissionFence: Send + Sync {
    fn close(&self, generation: u64) -> Result<FenceAck, String>;
    fn open(&self, generation: u64) -> Result<(), String>;
    fn unavailable(&self) -> Option<&'static str> {
        None
    }
}

struct HttpAdmissionFence {
    close_url: LoopbackUrl,
    open_url: LoopbackUrl,
    timeout: Duration,
}

impl HttpAdmissionFence {
    fn post(&self, url: &LoopbackUrl, generation: u64) -> Result<FenceAck, String> {
        let document = Call {
            endpoint: &Endpoint::Tcp(url.address()),
            method: "POST",
            target: url.target(),
            body: Some(&json!({"generation": generation})),
            timeout: self.timeout,
        }
        .require_success()?
        .json()?;
        serde_json::from_value::<FenceAck>(document)
            .map_err(|error| format!("the admission fence answered unexpected JSON: {error}"))?
            .require(generation)
    }
}

impl AdmissionFence for HttpAdmissionFence {
    fn close(&self, generation: u64) -> Result<FenceAck, String> {
        self.post(&self.close_url, generation)
    }

    fn open(&self, generation: u64) -> Result<(), String> {
        self.post(&self.open_url, generation).map(drop)
    }
}

struct CommandAdmissionFence {
    close_cmd: Argv,
    open_cmd: Argv,
    timeout: Duration,
}

impl CommandAdmissionFence {
    fn run(&self, argv: &Argv, generation: u64) -> Result<FenceAck, String> {
        Job {
            argv,
            environment: &[(GENERATION_VARIABLE, Some(generation.to_string()))],
            timeout: self.timeout,
        }
        .json::<FenceAck>()?
        .require(generation)
    }
}

impl AdmissionFence for CommandAdmissionFence {
    fn close(&self, generation: u64) -> Result<FenceAck, String> {
        self.run(&self.close_cmd, generation)
    }

    fn open(&self, generation: u64) -> Result<(), String> {
        self.run(&self.open_cmd, generation).map(drop)
    }
}

struct NoopAdmissionFence {
    is_required: bool,
}

impl AdmissionFence for NoopAdmissionFence {
    fn close(&self, generation: u64) -> Result<FenceAck, String> {
        match self.unavailable() {
            Some(reason) => Err(reason.to_owned()),
            None => Ok(FenceAck { generation }),
        }
    }

    fn open(&self, _generation: u64) -> Result<(), String> {
        Ok(())
    }

    fn unavailable(&self) -> Option<&'static str> {
        self.is_required.then_some(FENCE_IS_ABSENT)
    }
}

pub fn fence(config: &HostConfig) -> Arc<dyn AdmissionFence> {
    let admission = &config.admission;
    let timeout = config.timeouts.health();
    match admission.mode {
        AdmissionMode::Http => {
            if let (Some(close_url), Some(open_url)) = (&admission.close_url, &admission.open_url) {
                return Arc::new(HttpAdmissionFence {
                    close_url: close_url.clone(),
                    open_url: open_url.clone(),
                    timeout,
                });
            }
        }
        AdmissionMode::Command => {
            if let (Some(close_cmd), Some(open_cmd)) = (&admission.close_cmd, &admission.open_cmd) {
                return Arc::new(CommandAdmissionFence {
                    close_cmd: close_cmd.clone(),
                    open_cmd: open_cmd.clone(),
                    timeout,
                });
            }
        }
        AdmissionMode::None => {}
    }
    Arc::new(NoopAdmissionFence {
        is_required: config.arbiter.require_admission_fence,
    })
}

#[cfg(test)]
pub mod fixtures {
    use crate::host::http::{Connection, Stream};
    use serde_json::Value as Json;
    use std::net::{SocketAddr, TcpListener};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    pub fn serve_once(
        status: u16,
        reply: Json,
    ) -> (SocketAddr, JoinHandle<(String, String, Vec<u8>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connection");
            let mut connection = Connection::accepted(Stream::Tcp(stream), Duration::from_secs(5))
                .expect("blocking stream");
            let request = connection.receive_request().expect("request");
            connection.respond(status, &reply).expect("response");
            (request.method, request.target, request.body)
        });
        (address, server)
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::serve_once;
    use super::{AdmissionFence, FenceAck, fence};
    use crate::host::config::{AdmissionMode, HostConfig};
    use crate::host::fixtures::linux;
    use crate::host::values::Argv;
    use serde_json::{Value as Json, json};
    use std::sync::Arc;

    fn shell(script: &str) -> Option<Argv> {
        let words = ["/bin/sh", "-c", script].map(str::to_owned).to_vec();
        Some(Argv::try_from(words).expect("command"))
    }

    fn command_fence(script: &str) -> Arc<dyn AdmissionFence> {
        let mut config = linux();
        config.admission.mode = AdmissionMode::Command;
        config.admission.close_cmd = shell(script);
        config.admission.open_cmd = shell(script);
        fence(&config)
    }

    fn without_fence(is_required: bool) -> HostConfig {
        let mut config = linux();
        config.admission.mode = AdmissionMode::None;
        config.arbiter.require_admission_fence = is_required;
        config
    }

    #[test]
    fn the_http_fence_posts_the_generation_and_checks_the_reply() {
        for (reply, is_accepted) in [
            (json!({"generation": 9}), true),
            (json!({"generation": 8}), false),
            (json!({}), false),
        ] {
            let mut config = linux();
            let (address, server) = serve_once(200, reply);
            config.admission.close_url =
                Some(format!("http://{address}/close").try_into().expect("URL"));
            let ack = fence(&config).close(9);
            assert_eq!(ack.is_ok(), is_accepted, "{ack:?}");
            let (method, target, body) = server.join().expect("server");
            assert_eq!((method.as_str(), target.as_str()), ("POST", "/close"));
            let body: Json = serde_json::from_slice(&body).expect("JSON");
            assert_eq!(body, json!({"generation": 9}));
        }
        let mut config = linux();
        let (address, server) = serve_once(200, json!({"generation": 10}));
        config.admission.open_url = Some(format!("http://{address}/open").try_into().expect("URL"));
        fence(&config).open(10).expect("opened");
        assert_eq!(server.join().expect("server").1, "/open");
    }

    #[test]
    fn the_command_fence_gets_the_generation_in_its_environment() {
        let fence = command_fence("printf '{\"generation\": %s}' \"$NUE_ADMISSION_GENERATION\"");
        assert_eq!(fence.close(12), Ok(FenceAck { generation: 12 }));
        assert_eq!(fence.open(13), Ok(()));
        assert_eq!(fence.unavailable(), None);
        let stuck = command_fence("echo '{\"generation\": 1}'");
        assert!(stuck.close(12).expect_err("old").contains("not 12"));
        assert!(stuck.open(12).is_err());
        assert!(command_fence("exit 1").close(1).is_err());
        assert!(command_fence("echo ok").close(1).is_err());
    }

    #[test]
    fn an_absent_fence_closes_only_when_it_is_optional() {
        let required = fence(&without_fence(true));
        let problem = required.close(1).expect_err("unverified");
        assert!(problem.contains("require_admission_fence"), "{problem}");
        assert!(required.unavailable().is_some());
        assert_eq!(required.open(1), Ok(()));

        let optional = fence(&without_fence(false));
        assert_eq!(optional.close(1), Ok(FenceAck { generation: 1 }));
        assert_eq!(optional.unavailable(), None);
    }
}
