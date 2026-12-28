use super::ArbiterError;
use crate::host::command::Job;
use crate::host::config::{HostConfig, Inference};
use crate::host::state::StateDirectory;
use crate::host::values::{Argv, Slug};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

const PROFILE_VARIABLE: &str = "NUE_INFERENCE_PROFILE";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    Stopped,
    Running,
    ParkedResident,
    Unhealthy,
    Unknown,
}

impl fmt::Display for EngineState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Stopped => "stopped",
            Self::Running => "running",
            Self::ParkedResident => "parked but resident",
            Self::Unhealthy => "unhealthy",
            Self::Unknown => "unknown",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EngineHealth {
    pub state: EngineState,
    #[serde(default)]
    pub profile: Option<Slug>,
    #[serde(default)]
    pub detail: String,
}

impl EngineHealth {
    fn unknown(detail: impl Into<String>) -> Self {
        Self {
            state: EngineState::Unknown,
            profile: None,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryFootprint {
    pub resident_bytes: u64,
    #[serde(default)]
    pub reserved_bytes: Option<u64>,
}

impl MemoryFootprint {
    pub fn held_bytes(&self) -> u64 {
        self.resident_bytes.max(self.reserved_bytes.unwrap_or(0))
    }
}

pub trait InferenceEngine: Send + Sync {
    fn start(&self, profile: &Slug) -> Result<(), ArbiterError>;
    fn park(&self, profile: &Slug) -> Result<(), ArbiterError>;
    fn resume(&self, profile: &Slug) -> Result<(), ArbiterError>;
    fn stop(&self, profile: &Slug) -> Result<(), ArbiterError>;
    fn health(&self) -> Result<EngineHealth, ArbiterError>;
    fn memory(&self) -> Result<MemoryFootprint, ArbiterError>;
}

pub struct EngineView {
    pub health: EngineHealth,
    pub memory: Option<MemoryFootprint>,
}

impl EngineView {
    pub fn probe<E: InferenceEngine + ?Sized>(engine: &E) -> Self {
        let mut health = engine
            .health()
            .unwrap_or_else(|problem| EngineHealth::unknown(problem.to_string()));
        let memory = match engine.memory() {
            Ok(footprint) => {
                if health.state == EngineState::Stopped && footprint.held_bytes() > 0 {
                    health.state = EngineState::Unhealthy;
                    health.detail =
                        format!("it stopped but holds {} bytes", footprint.held_bytes());
                }
                Some(footprint)
            }
            Err(problem) => {
                if health.state == EngineState::Stopped {
                    health = EngineHealth::unknown(problem.to_string());
                }
                None
            }
        };
        Self { health, memory }
    }

    pub fn is_released(&self) -> bool {
        self.health.state == EngineState::Stopped
    }

    pub fn runs(&self, profile: &Slug) -> bool {
        self.health.state == EngineState::Running
            && self
                .health
                .profile
                .as_ref()
                .is_none_or(|active| active == profile)
    }

    pub fn describe(&self) -> String {
        let EngineHealth {
            state,
            profile,
            detail,
        } = &self.health;
        let mut text = format!("the inference engine is {state}");
        if let Some(profile) = profile {
            text.push_str(&format!(" for {profile}"));
        }
        if !detail.is_empty() {
            text.push_str(&format!(" ({detail})"));
        }
        text
    }
}

pub struct CommandInferenceEngine {
    commands: Inference,
    log: PathBuf,
    start_timeout: Duration,
    stop_timeout: Duration,
    probe_timeout: Duration,
}

impl CommandInferenceEngine {
    pub fn new(config: &HostConfig) -> Self {
        let timeouts = &config.timeouts;
        Self {
            commands: config.inference.clone(),
            log: StateDirectory::new(&config.host.state_dir).inference_log(),
            start_timeout: Duration::from_secs(timeouts.inference_start_timeout_secs),
            stop_timeout: Duration::from_secs(timeouts.inference_stop_timeout_secs),
            probe_timeout: timeouts.health(),
        }
    }

    fn act(&self, argv: &Argv, profile: &Slug, timeout: Duration) -> Result<(), ArbiterError> {
        Job {
            argv,
            environment: &[(PROFILE_VARIABLE, Some(profile.to_string()))],
            timeout,
        }
        .logged(&self.log)
        .map_err(ArbiterError::Engine)
    }

    fn report<T: DeserializeOwned>(&self, argv: &Argv) -> Result<T, ArbiterError> {
        Job {
            argv,
            environment: &[(PROFILE_VARIABLE, None)],
            timeout: self.probe_timeout,
        }
        .json()
        .map_err(ArbiterError::Engine)
    }
}

impl InferenceEngine for CommandInferenceEngine {
    fn start(&self, profile: &Slug) -> Result<(), ArbiterError> {
        self.act(&self.commands.start_cmd, profile, self.start_timeout)
    }

    fn park(&self, profile: &Slug) -> Result<(), ArbiterError> {
        self.act(&self.commands.park_cmd, profile, self.stop_timeout)
    }

    fn resume(&self, profile: &Slug) -> Result<(), ArbiterError> {
        self.act(&self.commands.resume_cmd, profile, self.start_timeout)
    }

    fn stop(&self, profile: &Slug) -> Result<(), ArbiterError> {
        self.act(&self.commands.stop_cmd, profile, self.stop_timeout)
    }

    fn health(&self) -> Result<EngineHealth, ArbiterError> {
        self.report(&self.commands.health_cmd)
    }

    fn memory(&self) -> Result<MemoryFootprint, ArbiterError> {
        self.report(&self.commands.memory_cmd)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ArbiterError, CommandInferenceEngine, EngineHealth, EngineState, EngineView,
        InferenceEngine, MemoryFootprint,
    };
    use crate::host::values::{Argv, Slug};
    use crate::hypervisor::testing::Sandbox;
    use std::fs;
    use std::time::{Duration, Instant};

    const ENGINE: &str = r#"
        state="$1/engine"
        case "$2" in
            start) echo "$NUE_INFERENCE_PROFILE" >"$state"; echo "loading $NUE_INFERENCE_PROFILE" ;;
            stop) rm -f "$state" ;;
            park | resume) echo "$2 $NUE_INFERENCE_PROFILE" >>"$1/calls" ;;
            health)
                if [ -f "$state" ]; then
                    printf '{"state": "running", "profile": "%s"}' "$(cat "$state")"
                else
                    echo '{"state": "stopped", "detail": "nothing is loaded"}'
                fi ;;
            memory) echo '{"resident_bytes": 4096, "reserved_bytes": 8192}' ;;
        esac"#;

    fn slug(name: &str) -> Slug {
        name.to_owned().try_into().expect("slug")
    }

    fn argv(words: &[&str]) -> Argv {
        let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        Argv::try_from(words).expect("valid command")
    }

    fn engine(sandbox: &mut Sandbox, script: &str) -> CommandInferenceEngine {
        sandbox.create_state();
        let root = sandbox.path("");
        let root = root.to_str().expect("UTF-8");
        let verb = |verb: &str| argv(&["/bin/sh", "-c", script, "engine", root, verb]);
        let inference = &mut sandbox.config.inference;
        inference.start_cmd = verb("start");
        inference.park_cmd = verb("park");
        inference.resume_cmd = verb("resume");
        inference.stop_cmd = verb("stop");
        inference.health_cmd = verb("health");
        inference.memory_cmd = verb("memory");
        CommandInferenceEngine::new(&sandbox.config)
    }

    #[test]
    fn every_verb_runs_its_command_with_the_given_profile() {
        let mut sandbox = Sandbox::linux();
        let engine = engine(&mut sandbox, ENGINE);
        let [default, large] = ["default", "large-context"].map(slug);
        assert_eq!(
            engine.health(),
            Ok(EngineHealth {
                state: EngineState::Stopped,
                profile: None,
                detail: "nothing is loaded".to_owned(),
            })
        );
        engine.park(&default).expect("parked");
        engine.start(&large).expect("started");
        let health = engine.health().expect("health");
        assert_eq!(health.state, EngineState::Running);
        assert_eq!(health.profile.as_ref(), Some(&large));
        engine.resume(&large).expect("resumed");
        assert_eq!(
            engine.memory(),
            Ok(MemoryFootprint {
                resident_bytes: 4096,
                reserved_bytes: Some(8192),
            })
        );
        engine.stop(&large).expect("stopped");
        let health = engine.health().expect("health");
        assert_eq!(health.state, EngineState::Stopped);
        let calls = fs::read_to_string(sandbox.path("calls")).expect("calls");
        assert_eq!(calls, "park default\nresume large-context\n");
        let log = fs::read_to_string(sandbox.path("state/inference.log")).expect("log");
        assert_eq!(log, "loading large-context\n");
    }

    #[test]
    fn arguments_reach_the_command_without_a_shell() {
        let mut sandbox = Sandbox::linux();
        engine(&mut sandbox, ENGINE);
        let marker = sandbox.path("injected");
        sandbox.config.inference.health_cmd = argv(&[
            "echo",
            "{\"state\": \"unhealthy\", \"detail\": \"$(touch",
            marker.to_str().expect("UTF-8"),
            ")\"}",
        ]);
        let health = CommandInferenceEngine::new(&sandbox.config)
            .health()
            .expect("health");
        assert_eq!(health.state, EngineState::Unhealthy);
        assert!(health.detail.starts_with("$(touch"), "{}", health.detail);
        assert!(!marker.exists());
    }

    #[test]
    fn malformed_and_failing_reports_are_errors() {
        for (script, reason) in [
            ("echo '{\"state\": \"idle\"}'", "unexpected JSON"),
            ("echo '{\"state\": \"stopped\", \"ok\": 1}'", "unexpected"),
            (
                "echo '{\"state\": \"running\", \"profile\": \"a b\"}'",
                "not a lowercase name",
            ),
            ("echo", "unexpected JSON"),
            ("echo broken >&2; exit 4", "broken"),
        ] {
            let mut sandbox = Sandbox::linux();
            let engine = engine(&mut sandbox, script);
            let Err(ArbiterError::Engine(problem)) = engine.health() else {
                panic!("{script}");
            };
            assert!(problem.contains(reason), "{problem}");
            assert!(engine.memory().is_err());
        }
    }

    #[test]
    fn a_hung_command_is_killed_at_its_timeout() {
        let mut sandbox = Sandbox::linux();
        sandbox.config.timeouts.health_timeout_secs = 1;
        sandbox.config.timeouts.inference_stop_timeout_secs = 1;
        let engine = engine(&mut sandbox, "sleep 60");
        let begun = Instant::now();
        engine.stop(&slug("default")).expect_err("a hung stop");
        engine.health().expect_err("a hung probe");
        assert!(begun.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn an_engine_is_released_only_when_it_stopped_and_holds_no_memory() {
        const STOPPED: &str = r#"echo '{"state": "stopped"}'"#;
        const RUNNING: &str = r#"echo '{"state": "running", "profile": "large"}'"#;
        const NAMELESS: &str = r#"echo '{"state": "running"}'"#;
        const EMPTY: &str = r#"echo '{"resident_bytes": 0}'"#;
        const RESIDENT: &str = r#"echo '{"resident_bytes": 7}'"#;
        const RESERVED: &str = r#"echo '{"resident_bytes": 0, "reserved_bytes": 7}'"#;
        for (health, memory, state, text) in [
            (STOPPED, EMPTY, EngineState::Stopped, "is stopped"),
            (STOPPED, RESIDENT, EngineState::Unhealthy, "holds 7 bytes"),
            (STOPPED, RESERVED, EngineState::Unhealthy, "holds 7 bytes"),
            (STOPPED, "exit 3", EngineState::Unknown, "exit 3"),
            ("exit 3", EMPTY, EngineState::Unknown, "exit 3"),
            (RUNNING, EMPTY, EngineState::Running, "running for large"),
            (RUNNING, "exit 3", EngineState::Running, "running for large"),
            (NAMELESS, RESIDENT, EngineState::Running, "is running"),
        ] {
            let mut sandbox = Sandbox::linux();
            let script = format!("case \"$2\" in health) {health} ;; memory) {memory} ;; esac");
            let view = EngineView::probe(&engine(&mut sandbox, &script));
            assert_eq!(view.health.state, state, "{script}");
            assert_eq!(view.is_released(), state == EngineState::Stopped);
            assert_eq!(view.memory.is_none(), memory == "exit 3", "{script}");
            assert!(view.describe().contains(text), "{}", view.describe());
            let is_named = view.health.profile == Some(slug("large"));
            assert_eq!(is_named, health == RUNNING, "{script}");
        }
    }

    #[test]
    fn a_footprint_counts_the_larger_claim() {
        for (resident_bytes, reserved_bytes, held) in
            [(0, None, 0), (0, Some(7), 7), (9, Some(7), 9), (9, None, 9)]
        {
            let footprint = MemoryFootprint {
                resident_bytes,
                reserved_bytes,
            };
            assert_eq!(footprint.held_bytes(), held);
        }
    }
}
