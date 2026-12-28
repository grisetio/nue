use crate::files::write_atomically;
use crate::host::values::Slug;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::PathBuf;

const SCHEMA_VERSION: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArbiterState {
    WildActive,
    Draining,
    InferenceActive,
    Parked,
    Faulted,
}

impl fmt::Display for ArbiterState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::WildActive => "wild_active",
            Self::Draining => "draining",
            Self::InferenceActive => "inference_active",
            Self::Parked => "parked",
            Self::Faulted => "faulted",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    FenceClosing,
    WaitingForTurns,
    StoppingSource,
    VerifyingRelease,
    StartingTarget,
    VerifyingTarget,
    FenceOpening,
}

impl fmt::Display for Phase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::FenceClosing => "fence_closing",
            Self::WaitingForTurns => "waiting_for_turns",
            Self::StoppingSource => "stopping_source",
            Self::VerifyingRelease => "verifying_release",
            Self::StartingTarget => "starting_target",
            Self::VerifyingTarget => "verifying_target",
            Self::FenceOpening => "fence_opening",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionRecord {
    pub generation: u64,
    pub source: ArbiterState,
    pub target: ArbiterState,
    pub profile: Option<Slug>,
    pub phase: Phase,
    pub hard_stop: bool,
    pub started_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub schema_version: u64,
    pub generation: u64,
    pub state: ArbiterState,
    pub profile: Option<Slug>,
    pub known_profiles: BTreeSet<Slug>,
    pub active_operation: Option<TransitionRecord>,
    pub last_error: Option<String>,
    pub updated_at_unix_ms: u64,
}

impl Journal {
    pub fn parked(generation: u64, updated_at_unix_ms: u64) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            generation,
            state: ArbiterState::Parked,
            profile: None,
            known_profiles: BTreeSet::new(),
            active_operation: None,
            last_error: None,
            updated_at_unix_ms,
        }
    }

    pub fn settle(
        &mut self,
        state: ArbiterState,
        profile: Option<Slug>,
        last_error: Option<String>,
    ) {
        self.state = state;
        self.profile = profile;
        if state != ArbiterState::InferenceActive {
            self.known_profiles.clear();
        }
        self.active_operation = None;
        self.last_error = last_error;
    }

    pub fn tracked_profiles(&self, default: &Slug) -> BTreeSet<Slug> {
        let target = self
            .active_operation
            .as_ref()
            .and_then(|operation| operation.profile.as_ref());
        [Some(default), self.profile.as_ref(), target]
            .into_iter()
            .flatten()
            .chain(&self.known_profiles)
            .cloned()
            .collect()
    }

    pub fn interruption(&self) -> Option<String> {
        self.active_operation.as_ref().map(|operation| {
            format!(
                "the switch from {} to {} was interrupted in phase {}",
                operation.source, operation.target, operation.phase
            )
        })
    }
}

pub struct JournalStore {
    path: PathBuf,
}

impl JournalStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn load(&self) -> Result<Option<Journal>, String> {
        let name = self.path.display();
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("cannot read {name}: {error}")),
        };
        let journal: Journal =
            serde_json::from_str(&text).map_err(|error| format!("{name} is invalid: {error}"))?;
        if journal.schema_version == SCHEMA_VERSION {
            Ok(Some(journal))
        } else {
            Err(format!(
                "{name} has schema version {}, not {SCHEMA_VERSION}",
                journal.schema_version
            ))
        }
    }

    pub fn save(&self, journal: &Journal) -> Result<(), String> {
        serde_json::to_vec_pretty(journal)
            .map_err(io::Error::other)
            .and_then(|bytes| write_atomically(&self.path, &bytes))
            .map_err(|error| format!("cannot write {}: {error}", self.path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::{ArbiterState, Journal, JournalStore, Phase, TransitionRecord};
    use crate::host::values::Slug;
    use serde_json::json;
    use std::collections::BTreeSet;
    use std::fs;

    fn slug(name: &str) -> Slug {
        name.to_owned().try_into().expect("slug")
    }

    fn journal() -> Journal {
        Journal {
            state: ArbiterState::Draining,
            known_profiles: BTreeSet::from([slug("old")]),
            active_operation: Some(TransitionRecord {
                generation: 4,
                source: ArbiterState::WildActive,
                target: ArbiterState::InferenceActive,
                profile: Some(slug("large")),
                phase: Phase::WaitingForTurns,
                hard_stop: false,
                started_at_unix_ms: 11,
            }),
            last_error: Some("late".to_owned()),
            ..Journal::parked(4, 12)
        }
    }

    #[test]
    fn a_journal_survives_a_round_trip_in_its_documented_form() {
        let root = tempfile::tempdir().expect("temporary directory");
        let path = root.path().join("journal.json");
        let store = JournalStore::new(path.clone());
        assert_eq!(store.load(), Ok(None));
        store.save(&journal()).expect("saved");
        assert_eq!(store.load(), Ok(Some(journal())));
        let document: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("journal")).expect("JSON");
        assert_eq!(
            document,
            json!({
                "schema_version": 1,
                "generation": 4,
                "state": "draining",
                "profile": null,
                "known_profiles": ["old"],
                "active_operation": {
                    "generation": 4,
                    "source": "wild_active",
                    "target": "inference_active",
                    "profile": "large",
                    "phase": "waiting_for_turns",
                    "hard_stop": false,
                    "started_at_unix_ms": 11,
                },
                "last_error": "late",
                "updated_at_unix_ms": 12,
            })
        );
        assert_eq!(fs::read_dir(root.path()).expect("directory").count(), 1);
    }

    #[test]
    fn damaged_and_newer_journals_are_errors() {
        let root = tempfile::tempdir().expect("temporary directory");
        let path = root.path().join("journal.json");
        let store = JournalStore::new(path.clone());
        for damage in ["", "{", "{}", "null"] {
            fs::write(&path, damage).expect("damage");
            assert!(store.load().is_err(), "{damage:?}");
        }
        let mut newer = journal();
        newer.schema_version = 2;
        store.save(&newer).expect("saved");
        assert!(store.load().expect_err("newer").contains("version 2"));
    }

    #[test]
    fn every_profile_that_may_be_loaded_is_tracked() {
        let default = slug("default");
        let idle = Journal::parked(1, 1).tracked_profiles(&default);
        assert_eq!(idle, BTreeSet::from([default.clone()]));
        let mut busy = journal();
        busy.profile = Some(slug("small"));
        assert_eq!(
            busy.tracked_profiles(&default),
            ["default", "large", "old", "small"].map(slug).into()
        );
    }

    #[test]
    fn interruptions_name_their_phase() {
        assert_eq!(Journal::parked(1, 1).interruption(), None);
        assert_eq!(
            journal().interruption().expect("interrupted"),
            "the switch from wild_active to inference_active was interrupted in phase waiting_for_turns"
        );
    }
}
