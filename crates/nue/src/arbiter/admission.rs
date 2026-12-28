use super::guest::GuestApi;
use crate::host::command::Job;
use crate::host::config::{AdmissionMode, HostConfig};
use crate::host::http::CallError;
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
    fn close(&self, generation: u64) -> Result<FenceAck, CallError>;
    fn open(&self, generation: u64, within: Duration) -> Result<(), CallError>;
    fn unavailable(&self) -> Option<&'static str> {
        None
    }
    fn check_credentials(&self) -> Result<(), String> {
        Ok(())
    }
}

struct HttpAdmissionFence {
    close_url: LoopbackUrl,
    open_url: LoopbackUrl,
    guest: GuestApi,
}

impl HttpAdmissionFence {
    fn post(
        &self,
        url: &LoopbackUrl,
        generation: u64,
        within: Duration,
    ) -> Result<FenceAck, CallError> {
        let body = json!({"generation": generation});
        self.guest.fetch("POST", url, Some(&body), within)
    }
}

impl AdmissionFence for HttpAdmissionFence {
    fn close(&self, generation: u64) -> Result<FenceAck, CallError> {
        self.post(&self.close_url, generation, Duration::MAX)?
            .require(generation)
            .map_err(CallError::Transient)
    }

    fn open(&self, generation: u64, within: Duration) -> Result<(), CallError> {
        self.post(&self.open_url, generation, within)?
            .require(generation)
            .map(drop)
            .map_err(CallError::Permanent)
    }

    fn check_credentials(&self) -> Result<(), String> {
        self.guest.check_credentials()
    }
}

struct CommandAdmissionFence {
    close_cmd: Argv,
    open_cmd: Argv,
    timeout: Duration,
}

impl CommandAdmissionFence {
    fn run(&self, argv: &Argv, generation: u64, within: Duration) -> Result<FenceAck, String> {
        Job {
            argv,
            environment: &[(GENERATION_VARIABLE, Some(generation.to_string()))],
            timeout: self.timeout.min(within),
        }
        .json::<FenceAck>()?
        .require(generation)
    }
}

impl AdmissionFence for CommandAdmissionFence {
    fn close(&self, generation: u64) -> Result<FenceAck, CallError> {
        self.run(&self.close_cmd, generation, Duration::MAX)
            .map_err(CallError::Transient)
    }

    fn open(&self, generation: u64, within: Duration) -> Result<(), CallError> {
        self.run(&self.open_cmd, generation, within)
            .map(drop)
            .map_err(CallError::Permanent)
    }
}

struct NoopAdmissionFence {
    is_required: bool,
}

impl AdmissionFence for NoopAdmissionFence {
    fn close(&self, generation: u64) -> Result<FenceAck, CallError> {
        match self.unavailable() {
            Some(reason) => Err(CallError::Permanent(reason.to_owned())),
            None => Ok(FenceAck { generation }),
        }
    }

    fn open(&self, _generation: u64, _within: Duration) -> Result<(), CallError> {
        Ok(())
    }

    fn unavailable(&self) -> Option<&'static str> {
        self.is_required.then_some(FENCE_IS_ABSENT)
    }
}

pub fn fence(config: &HostConfig) -> Arc<dyn AdmissionFence> {
    let admission = &config.admission;
    match admission.mode {
        AdmissionMode::Http => {
            if let (Some(close_url), Some(open_url)) = (&admission.close_url, &admission.open_url) {
                return Arc::new(HttpAdmissionFence {
                    close_url: close_url.clone(),
                    open_url: open_url.clone(),
                    guest: GuestApi::new(config, admission.auth_token_file.as_ref()),
                });
            }
        }
        AdmissionMode::Command => {
            if let (Some(close_cmd), Some(open_cmd)) = (&admission.close_cmd, &admission.open_cmd) {
                return Arc::new(CommandAdmissionFence {
                    close_cmd: close_cmd.clone(),
                    open_cmd: open_cmd.clone(),
                    timeout: config.timeouts.health(),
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
mod tests {
    use super::{AdmissionFence, FenceAck, fence};
    use crate::host::config::{AdmissionMode, HostConfig};
    use crate::host::fixtures::linux;
    use crate::host::http::CallError;
    use crate::host::http::fixtures::serve_replies;
    use crate::host::values::Argv;
    use serde_json::{Value as Json, json};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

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
            let (address, server) = serve_replies(vec![(200, reply)]);
            config.admission.close_url =
                Some(format!("http://{address}/close").try_into().expect("URL"));
            let ack = fence(&config).close(9);
            assert_eq!(ack.is_ok(), is_accepted, "{ack:?}");
            let request = server.join().expect("server").remove(0);
            assert_eq!(
                (request.method.as_str(), request.target.as_str()),
                ("POST", "/close")
            );
            assert_eq!(request.bearer_token(), None);
            let body: Json = serde_json::from_slice(&request.body).expect("JSON");
            assert_eq!(body, json!({"generation": 9}));
        }
        let mut config = linux();
        let (address, server) = serve_replies(vec![(200, json!({"generation": 10}))]);
        config.admission.open_url = Some(format!("http://{address}/open").try_into().expect("URL"));
        fence(&config).open(10, Duration::MAX).expect("opened");
        assert_eq!(server.join().expect("server")[0].target, "/open");
    }

    #[test]
    fn the_command_fence_gets_the_generation_in_its_environment() {
        let fence = command_fence("printf '{\"generation\": %s}' \"$NUE_ADMISSION_GENERATION\"");
        assert_eq!(fence.close(12), Ok(FenceAck { generation: 12 }));
        assert_eq!(fence.open(13, Duration::MAX), Ok(()));
        assert_eq!(fence.unavailable(), None);
        for (script, reason) in [
            ("echo '{\"generation\": 1}'", "not 12"),
            ("exit 1", "failed"),
            ("echo ok", "unexpected JSON"),
        ] {
            let stuck = command_fence(script);
            let closed = stuck.close(12).expect_err(script);
            assert!(matches!(closed, CallError::Transient(_)), "{closed:?}");
            assert!(String::from(closed).contains(reason), "{script}");
            let opened = stuck.open(12, Duration::MAX).expect_err(script);
            assert!(matches!(opened, CallError::Permanent(_)), "{opened:?}");
        }
    }

    #[test]
    fn a_command_that_opens_admission_ends_with_its_window() {
        let begun = Instant::now();
        let late = command_fence("sleep 60").open(1, Duration::from_millis(50));
        assert!(late.is_err());
        assert!(begun.elapsed() < linux().timeouts.health(), "{late:?}");
    }

    #[test]
    fn an_absent_fence_closes_only_when_it_is_optional() {
        let required = fence(&without_fence(true));
        let CallError::Permanent(problem) = required.close(1).expect_err("unverified") else {
            panic!("an absent fence is retried");
        };
        assert!(problem.contains("require_admission_fence"), "{problem}");
        assert!(required.unavailable().is_some());
        assert_eq!(required.open(1, Duration::MAX), Ok(()));

        let optional = fence(&without_fence(false));
        assert_eq!(optional.close(1), Ok(FenceAck { generation: 1 }));
        assert_eq!(optional.unavailable(), None);
    }
}
