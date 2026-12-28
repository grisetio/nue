use crate::host::clock::Clock;
use crate::host::command::Job;
use crate::host::config::{HostConfig, TurnsMode};
use crate::host::http::{Call, Endpoint};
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
    fn snapshot(&self) -> Result<TurnSnapshot, String>;
    fn unavailable(&self) -> Option<&'static str> {
        None
    }
}

struct Freshness {
    clock: Arc<dyn Clock>,
    max_stale: Duration,
}

impl Freshness {
    fn check(&self, snapshot: TurnSnapshot) -> Result<TurnSnapshot, String> {
        snapshot.require_fresh(self.clock.unix_ms(), self.max_stale)
    }
}

struct HttpTurnProbe {
    url: LoopbackUrl,
    timeout: Duration,
    freshness: Freshness,
}

impl ActiveTurnProbe for HttpTurnProbe {
    fn snapshot(&self) -> Result<TurnSnapshot, String> {
        let document = Call {
            endpoint: &Endpoint::Tcp(self.url.address()),
            method: "GET",
            target: self.url.target(),
            body: None,
            timeout: self.timeout,
        }
        .require_success()?
        .json()?;
        let snapshot = serde_json::from_value(document)
            .map_err(|error| format!("the turn probe answered unexpected JSON: {error}"))?;
        self.freshness.check(snapshot)
    }
}

struct CommandTurnProbe {
    argv: Argv,
    timeout: Duration,
    freshness: Freshness,
}

impl ActiveTurnProbe for CommandTurnProbe {
    fn snapshot(&self) -> Result<TurnSnapshot, String> {
        let snapshot = Job {
            argv: &self.argv,
            environment: &[],
            timeout: self.timeout,
        }
        .json()?;
        self.freshness.check(snapshot)
    }
}

struct DisabledTurnProbe;

impl ActiveTurnProbe for DisabledTurnProbe {
    fn snapshot(&self) -> Result<TurnSnapshot, String> {
        Err(PROBE_IS_DISABLED.to_owned())
    }

    fn unavailable(&self) -> Option<&'static str> {
        Some(PROBE_IS_DISABLED)
    }
}

pub fn probe(config: &HostConfig, clock: Arc<dyn Clock>) -> Arc<dyn ActiveTurnProbe> {
    let turns = &config.turns;
    let timeout = config.timeouts.health();
    let freshness = Freshness {
        clock,
        max_stale: Duration::from_secs(turns.max_stale_secs),
    };
    match (turns.mode, &turns.url, &turns.command) {
        (TurnsMode::Http, Some(url), _) => Arc::new(HttpTurnProbe {
            url: url.clone(),
            timeout,
            freshness,
        }),
        (TurnsMode::Command, _, Some(argv)) => Arc::new(CommandTurnProbe {
            argv: argv.clone(),
            timeout,
            freshness,
        }),
        _ => Arc::new(DisabledTurnProbe),
    }
}

#[cfg(test)]
mod tests {
    use super::{ActiveTurnProbe, TurnSnapshot, probe};
    use crate::arbiter::admission::fixtures::serve_once;
    use crate::host::clock::Clock;
    use crate::host::clock::fixtures::FakeClock;
    use crate::host::config::{HostConfig, TurnsMode};
    use crate::host::fixtures::linux;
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
            let problem = answering(&mut linux(), &reply)
                .snapshot()
                .expect_err(reason);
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
            Err("active-turn probe is disabled".to_owned())
        );
        assert_eq!(probe.unavailable(), Some("active-turn probe is disabled"));
    }

    #[test]
    fn the_http_probe_reads_its_loopback_url() {
        let mut config = linux();
        config.timeouts.health_timeout_secs = 5;
        let (address, server) = serve_once(200, document(now()));
        config.turns.url = Some(
            format!("http://{address}/v1/turns")
                .try_into()
                .expect("loopback URL"),
        );
        let turns = probe(&config, Arc::new(FakeClock::default()));
        assert_eq!(turns.unavailable(), None);
        assert_eq!(turns.snapshot().expect("snapshot").active_turns, 2);
        let request = server.join().expect("server");
        assert_eq!(
            (request.0.as_str(), request.1.as_str()),
            ("GET", "/v1/turns")
        );

        assert!(turns.snapshot().is_err(), "nothing listens anymore");
        let (address, server) = serve_once(503, json!({"error": "starting"}));
        config.turns.url = Some(format!("http://{address}/").try_into().expect("URL"));
        let problem = probe(&config, Arc::new(FakeClock::default()))
            .snapshot()
            .expect_err("status 503");
        assert!(problem.contains("503"), "{problem}");
        server.join().expect("server");
        assert_eq!(config.timeouts.health(), Duration::from_secs(5));
    }
}
