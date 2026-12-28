use super::guest::GuestApi;
use crate::host::clock::Clock;
use crate::host::command::Job;
use crate::host::config::{HostConfig, TurnsMode};
use crate::host::http::CallError;
use crate::host::values::{Argv, LoopbackUrl};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;

const PROBE_IS_DISABLED: &str = "active-turn probe is disabled";
const MAX_CLOCK_LEAD_MS: u64 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TurnSnapshot {
    pub active_turns: usize,
    pub observed_at_unix_ms: u64,
    #[serde(default)]
    pub generation: Option<u64>,
}

impl TurnSnapshot {
    fn require_fresh(self, now_unix_ms: u64, max_stale: Duration) -> Result<Self, String> {
        if self.observed_at_unix_ms > now_unix_ms.saturating_add(MAX_CLOCK_LEAD_MS) {
            return Err("the turn snapshot is dated in the future".to_owned());
        }
        let age = Duration::from_millis(now_unix_ms.saturating_sub(self.observed_at_unix_ms));
        if age > max_stale {
            return Err(format!(
                "the turn snapshot is {}s old, and {}s is the limit",
                age.as_secs(),
                max_stale.as_secs()
            ));
        }
        Ok(self)
    }
}

pub trait ActiveTurnProbe: Send + Sync {
    fn snapshot(&self) -> Result<TurnSnapshot, CallError>;
    fn unavailable(&self) -> Option<&'static str> {
        None
    }
    fn check_credentials(&self) -> Result<(), String> {
        Ok(())
    }
}

struct Freshness {
    clock: Arc<dyn Clock>,
    max_stale: Duration,
}

impl Freshness {
    fn check(&self, snapshot: TurnSnapshot) -> Result<TurnSnapshot, CallError> {
        snapshot
            .require_fresh(self.clock.unix_ms(), self.max_stale)
            .map_err(CallError::Transient)
    }
}

struct HttpTurnProbe {
    url: LoopbackUrl,
    guest: GuestApi,
    freshness: Freshness,
}

impl ActiveTurnProbe for HttpTurnProbe {
    fn snapshot(&self) -> Result<TurnSnapshot, CallError> {
        let snapshot = self.guest.fetch("GET", &self.url, None, Duration::MAX)?;
        self.freshness.check(snapshot)
    }

    fn check_credentials(&self) -> Result<(), String> {
        self.guest.check_credentials()
    }
}

struct CommandTurnProbe {
    argv: Argv,
    timeout: Duration,
    freshness: Freshness,
}

impl ActiveTurnProbe for CommandTurnProbe {
    fn snapshot(&self) -> Result<TurnSnapshot, CallError> {
        let snapshot = Job {
            argv: &self.argv,
            environment: &[],
            timeout: self.timeout,
        }
        .json()
        .map_err(CallError::Transient)?;
        self.freshness.check(snapshot)
    }
}

struct DisabledTurnProbe;

impl ActiveTurnProbe for DisabledTurnProbe {
    fn snapshot(&self) -> Result<TurnSnapshot, CallError> {
        Err(CallError::Permanent(PROBE_IS_DISABLED.to_owned()))
    }

    fn unavailable(&self) -> Option<&'static str> {
        Some(PROBE_IS_DISABLED)
    }
}

pub fn probe(config: &HostConfig, clock: Arc<dyn Clock>) -> Arc<dyn ActiveTurnProbe> {
    let turns = &config.turns;
    let freshness = Freshness {
        clock,
        max_stale: Duration::from_secs(turns.max_stale_secs),
    };
    match (turns.mode, &turns.url, &turns.command) {
        (TurnsMode::Http, Some(url), _) => Arc::new(HttpTurnProbe {
            url: url.clone(),
            guest: GuestApi::new(config, turns.auth_token_file.as_ref()),
            freshness,
        }),
        (TurnsMode::Command, _, Some(argv)) => Arc::new(CommandTurnProbe {
            argv: argv.clone(),
            timeout: config.timeouts.health(),
            freshness,
        }),
        _ => Arc::new(DisabledTurnProbe),
    }
}

#[cfg(test)]
mod tests {
    use super::{ActiveTurnProbe, TurnSnapshot, probe};
    use crate::host::clock::Clock;
    use crate::host::clock::fixtures::FakeClock;
    use crate::host::config::{HostConfig, TurnsMode};
    use crate::host::fixtures::linux;
    use crate::host::http::CallError;
    use crate::host::http::fixtures::serve_replies;
    use crate::host::values::Argv;
    use serde_json::{Value as Json, json};
    use std::sync::Arc;
    use std::time::Duration;

    fn answering(config: &mut HostConfig, reply: &str) -> Arc<dyn ActiveTurnProbe> {
        config.turns.mode = TurnsMode::Command;
        let words = ["printf", "%s", reply].map(str::to_owned).to_vec();
        config.turns.command = Some(Argv::try_from(words).expect("command"));
        probe(config, Arc::new(FakeClock::default()))
    }

    fn now() -> u64 {
        FakeClock::default().unix_ms()
    }

    fn document(observed_at_unix_ms: u64) -> Json {
        json!({"active_turns": 2, "observed_at_unix_ms": observed_at_unix_ms, "generation": 7})
    }

    #[test]
    fn a_fresh_snapshot_is_accepted_up_to_the_limit() {
        for observed in [now(), now() - 10_000, now() + 1000] {
            let snapshot = answering(&mut linux(), &document(observed).to_string()).snapshot();
            assert_eq!(
                snapshot,
                Ok(TurnSnapshot {
                    active_turns: 2,
                    observed_at_unix_ms: observed,
                    generation: Some(7),
                })
            );
        }
        let without_generation = json!({"active_turns": 0, "observed_at_unix_ms": now()});
        let snapshot = answering(&mut linux(), &without_generation.to_string())
            .snapshot()
            .expect("snapshot");
        assert_eq!(snapshot.generation, None);
    }

    #[test]
    fn stale_future_and_malformed_snapshots_are_refused() {
        for (reply, reason) in [
            (document(now() - 10_001).to_string(), "10s old"),
            (document(0).to_string(), "s old"),
            (document(now() + 1001).to_string(), "in the future"),
            ("{}".to_owned(), "unexpected JSON"),
            ("{\"active_turns\": -1}".to_owned(), "unexpected JSON"),
            (String::new(), "unexpected JSON"),
        ] {
            let refused = answering(&mut linux(), &reply).snapshot();
            let CallError::Transient(problem) = refused.expect_err(reason) else {
                panic!("{reply} is never asked again");
            };
            assert!(problem.contains(reason), "{problem}");
        }
    }

    #[test]
    fn a_disabled_probe_never_answers() {
        let mut config = linux();
        config.turns.mode = TurnsMode::Disabled;
        let probe = probe(&config, Arc::new(FakeClock::default()));
        assert_eq!(
            probe.snapshot(),
            Err(CallError::Permanent(
                "active-turn probe is disabled".to_owned()
            ))
        );
        assert_eq!(probe.unavailable(), Some("active-turn probe is disabled"));
    }

    #[test]
    fn the_http_probe_reads_its_loopback_url() {
        let mut config = linux();
        config.timeouts.health_timeout_secs = 5;
        let (address, server) = serve_replies(vec![(200, document(now()))]);
        config.turns.url = Some(
            format!("http://{address}/v1/turns")
                .try_into()
                .expect("loopback URL"),
        );
        let turns = probe(&config, Arc::new(FakeClock::default()));
        assert_eq!(turns.unavailable(), None);
        assert_eq!(turns.snapshot().expect("snapshot").active_turns, 2);
        let request = server.join().expect("server").remove(0);
        assert_eq!(
            (request.method.as_str(), request.target.as_str()),
            ("GET", "/v1/turns")
        );
        assert_eq!(request.bearer_token(), None);

        let gone = turns.snapshot().expect_err("nothing listens anymore");
        assert!(matches!(gone, CallError::Transient(_)), "{gone:?}");
        for (status, is_transient) in [(503, true), (401, false), (403, false)] {
            let (address, server) = serve_replies(vec![(status, json!({"error": "no"}))]);
            config.turns.url = Some(format!("http://{address}/").try_into().expect("URL"));
            let error = probe(&config, Arc::new(FakeClock::default()))
                .snapshot()
                .expect_err("a refusal");
            assert_eq!(matches!(error, CallError::Transient(_)), is_transient);
            let problem = String::from(error);
            assert!(problem.contains(&status.to_string()), "{problem}");
            server.join().expect("server");
        }
        assert_eq!(config.timeouts.health(), Duration::from_secs(5));
    }
}
