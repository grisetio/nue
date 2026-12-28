use super::ArbiterError;
use super::admission::{AdmissionFence, FenceAck};
use super::controller::ArbiterController;
use super::engine::{EngineHealth, EngineState, InferenceEngine, MemoryFootprint};
use super::journal::{Journal, JournalStore};
use super::turns::{ActiveTurnProbe, TurnSnapshot};
use crate::host::clock::Clock;
use crate::host::config::HostConfig;
use crate::host::http::CallError;
use crate::host::values::Slug;
use crate::hypervisor::testing::Sandbox;
use crate::hypervisor::{
    Check, HypervisorDriver, Preflight, StopMethod, VmHealth, VmState, VmStatus,
};
use std::collections::BTreeSet;
use std::ops::DerefMut;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

const LOADED_BYTES: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fault {
    PreflightFails,
    VmStartFails,
    VmStartLeavesItUnknown,
    VmResumeFails,
    VmResumeIsIgnored,
    VmStopFails,
    VmStopIsIgnored,
    VmHealthFails,
    EngineStartFails,
    EngineNeverSettles,
    EngineStopFails,
    EngineStopIsIgnored,
    EngineStopOnlyParks,
    EngineStopLeavesMemory,
    EngineParkFails,
    EngineHealthFails,
    EngineMemoryFails,
    EngineOmitsItsProfile,
    FenceCloseFails,
    FenceCloseIsRefused,
    FenceOpenFails,
    FenceCredentialsFail,
    VmDiesWhileBooting,
    FenceAcknowledgesAnother,
    FenceIsAbsent,
    TurnProbeFails,
    TurnProbeIsRefused,
    TurnProbeIsDisabled,
    TurnCredentialsFail,
    TurnsPredateTheFence,
    TurnsComeFromAnotherGeneration,
}

pub struct Facts {
    pub vm: VmState,
    pub engine: EngineState,
    pub profile: Option<Slug>,
    pub memory: u64,
    pub is_admitting: bool,
    pub fence_generation: u64,
    pub active_turns: usize,
    pub idle_after: Option<Duration>,
    pub guest_ready_at: Duration,
    pub open_windows: Vec<Duration>,
    pub faults: BTreeSet<Fault>,
    pub calls: Vec<String>,
    pub violations: Vec<String>,
    pub calls_before_crash: Option<usize>,
}

pub struct World {
    pub sandbox: Sandbox,
    clock: Arc<dyn Clock>,
    facts: Mutex<Facts>,
}

pub fn slug(name: &str) -> Slug {
    name.to_owned().try_into().expect("slug")
}

pub type Rig<C> = ArbiterController<World, World, World, World, C>;

impl World {
    pub fn new(vm: VmState, engine: EngineState, clock: Arc<dyn Clock>) -> Arc<Self> {
        let has_engine = engine != EngineState::Stopped;
        let world = Self {
            sandbox: Sandbox::linux(),
            clock,
            facts: Mutex::new(Facts {
                vm,
                engine,
                profile: has_engine.then(|| slug("default")),
                memory: if has_engine { LOADED_BYTES } else { 0 },
                is_admitting: vm == VmState::Running,
                fence_generation: 0,
                active_turns: 0,
                idle_after: None,
                guest_ready_at: Duration::ZERO,
                open_windows: Vec::new(),
                faults: BTreeSet::new(),
                calls: Vec::new(),
                violations: Vec::new(),
                calls_before_crash: None,
            }),
        };
        world.sandbox.create_state();
        Arc::new(world)
    }

    pub fn controller<C: Clock>(self: &Arc<Self>, clock: Arc<C>) -> Rig<C> {
        self.controller_with(&self.sandbox.config, clock)
    }

    pub fn controller_with<C: Clock>(
        self: &Arc<Self>,
        config: &HostConfig,
        clock: Arc<C>,
    ) -> Rig<C> {
        ArbiterController::new(
            config,
            self.clone(),
            self.clone(),
            self.clone(),
            self.clone(),
            clock,
        )
    }

    pub fn facts(&self) -> impl DerefMut<Target = Facts> + '_ {
        self.facts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn break_with(&self, fault: Fault) {
        self.facts().faults.insert(fault);
    }

    pub fn repair(&self) {
        self.facts().faults.clear();
    }

    pub fn journal(&self) -> Journal {
        JournalStore::new(self.sandbox.path("state/journal.json"))
            .load()
            .expect("readable journal")
            .expect("a journal")
    }

    pub fn take_calls(&self) -> Vec<String> {
        std::mem::take(&mut self.facts().calls)
    }

    fn has(&self, fault: Fault) -> bool {
        self.facts().faults.contains(&fault)
    }

    fn observe(&self) {
        let mut facts = self.facts();
        if let Some(left) = facts.calls_before_crash {
            if left == 0 {
                facts.calls_before_crash = None;
                drop(facts);
                panic!("simulated arbiter crash");
            }
            facts.calls_before_crash = Some(left - 1);
        }
    }

    fn act(&self, call: impl Into<String>) {
        self.observe();
        self.facts().calls.push(call.into());
    }

    fn require(&self, holds: impl FnOnce(&Facts) -> bool, rule: &str) {
        let mut facts = self.facts();
        if !holds(&facts) {
            facts.violations.push(rule.to_owned());
        }
    }

    fn engine_becomes(&self, state: EngineState) {
        let mut facts = self.facts();
        facts.engine = state;
        facts.memory = if state == EngineState::Stopped {
            0
        } else {
            LOADED_BYTES
        };
    }

    fn has_loaded(&self, profile: &Slug) -> bool {
        self.facts().profile.as_ref() == Some(profile)
    }

    fn vm_status(&self) -> VmStatus {
        VmStatus {
            state: self.facts().vm,
            pid: None,
            detail: "a fake VM".to_owned(),
        }
    }
}

impl HypervisorDriver for World {
    fn plan(&self) -> Preflight {
        Preflight::default()
    }

    fn preflight(&self) -> Preflight {
        self.observe();
        let ok = !self.has(Fault::PreflightFails);
        Preflight {
            checks: vec![Check {
                id: "network.boundary",
                ok,
                detail: "the table is missing".to_owned(),
            }],
            ..Preflight::default()
        }
    }

    fn start(&self) -> Result<VmStatus, String> {
        self.act("vm start");
        self.require(
            |facts| facts.memory == 0,
            "the VM started while the engine held memory",
        );
        if self.has(Fault::VmStartFails) {
            return Err("cannot start".to_owned());
        }
        self.facts().vm = if self.has(Fault::VmStartLeavesItUnknown) {
            VmState::Unknown
        } else {
            VmState::Running
        };
        Ok(self.vm_status())
    }

    fn stop(&self, _timeout: Duration, force: bool) -> Result<StopMethod, String> {
        self.act(if force { "vm stop --force" } else { "vm stop" });
        if self.has(Fault::VmStopFails) {
            return Err("cannot stop".to_owned());
        }
        if !self.has(Fault::VmStopIsIgnored) {
            self.facts().vm = VmState::Stopped;
        }
        Ok(StopMethod::PowerButton)
    }

    fn pause(&self) -> Result<VmStatus, String> {
        self.act("vm pause");
        self.facts().vm = VmState::Paused;
        Ok(self.vm_status())
    }

    fn resume(&self) -> Result<VmStatus, String> {
        self.act("vm resume");
        if self.has(Fault::VmResumeFails) {
            return Err("cannot resume".to_owned());
        }
        if !self.has(Fault::VmResumeIsIgnored) {
            self.facts().vm = VmState::Running;
        }
        Ok(self.vm_status())
    }

    fn status(&self) -> Result<VmStatus, String> {
        self.observe();
        Ok(self.vm_status())
    }

    fn health(&self) -> Result<VmHealth, String> {
        self.observe();
        if self.has(Fault::VmHealthFails) {
            return Err("the API does not answer".to_owned());
        }
        let VmStatus { state, detail, .. } = self.vm_status();
        Ok(VmHealth {
            healthy: matches!(state, VmState::Running | VmState::Paused),
            state,
            detail,
        })
    }
}

impl InferenceEngine for World {
    fn start(&self, profile: &Slug) -> Result<(), ArbiterError> {
        self.act(format!("engine start {profile}"));
        self.require(
            |facts| facts.vm == VmState::Stopped,
            "the engine started while the VM ran",
        );
        self.require(
            |facts| facts.memory == 0,
            "the engine started while another profile held memory",
        );
        if self.has(Fault::EngineStartFails) {
            return Err(ArbiterError::Engine("no weights".to_owned()));
        }
        self.facts().profile = Some(profile.clone());
        self.engine_becomes(if self.has(Fault::EngineNeverSettles) {
            EngineState::Unhealthy
        } else {
            EngineState::Running
        });
        Ok(())
    }

    fn park(&self, profile: &Slug) -> Result<(), ArbiterError> {
        self.act(format!("engine park {profile}"));
        if self.has(Fault::EngineParkFails) {
            return Err(ArbiterError::Engine("cannot park".to_owned()));
        }
        if self.has_loaded(profile) {
            self.engine_becomes(EngineState::ParkedResident);
        }
        Ok(())
    }

    fn resume(&self, profile: &Slug) -> Result<(), ArbiterError> {
        self.act(format!("engine resume {profile}"));
        self.engine_becomes(EngineState::Running);
        Ok(())
    }

    fn stop(&self, profile: &Slug) -> Result<(), ArbiterError> {
        self.act(format!("engine stop {profile}"));
        if self.has(Fault::EngineStopFails) {
            return Err(ArbiterError::Engine("cannot stop".to_owned()));
        }
        if self.has(Fault::EngineStopIsIgnored) || !self.has_loaded(profile) {
            return Ok(());
        }
        self.engine_becomes(if self.has(Fault::EngineStopOnlyParks) {
            EngineState::ParkedResident
        } else {
            EngineState::Stopped
        });
        if self.has(Fault::EngineStopLeavesMemory) {
            self.facts().memory = 4096;
        }
        Ok(())
    }

    fn health(&self) -> Result<EngineHealth, ArbiterError> {
        self.observe();
        if self.has(Fault::EngineHealthFails) {
            return Err(ArbiterError::Engine("no health report".to_owned()));
        }
        let state = self.facts().engine;
        let is_named = state != EngineState::Stopped && !self.has(Fault::EngineOmitsItsProfile);
        Ok(EngineHealth {
            state,
            profile: self.facts().profile.clone().filter(|_| is_named),
            detail: "a fake engine".to_owned(),
        })
    }

    fn memory(&self) -> Result<MemoryFootprint, ArbiterError> {
        self.observe();
        if self.has(Fault::EngineMemoryFails) {
            return Err(ArbiterError::Engine("no memory report".to_owned()));
        }
        Ok(MemoryFootprint {
            resident_bytes: self.facts().memory,
            reserved_bytes: None,
        })
    }
}

impl ActiveTurnProbe for World {
    fn snapshot(&self) -> Result<TurnSnapshot, CallError> {
        self.observe();
        if self.has(Fault::TurnProbeFails) {
            return Err(CallError::Transient("the turn probe is down".to_owned()));
        }
        if self.has(Fault::TurnProbeIsRefused) {
            return Err(CallError::Permanent("the turn token is wrong".to_owned()));
        }
        let mut observed_at_unix_ms = self.clock.unix_ms();
        if self.has(Fault::TurnsPredateTheFence) {
            let elapsed = self.clock.now().as_millis();
            observed_at_unix_ms -= u64::try_from(elapsed).expect("milliseconds") + 1;
        }
        let facts = self.facts();
        let is_idle = facts
            .idle_after
            .is_some_and(|idle_after| self.clock.now() >= idle_after);
        Ok(TurnSnapshot {
            active_turns: if is_idle { 0 } else { facts.active_turns },
            observed_at_unix_ms,
            generation: Some(
                if facts
                    .faults
                    .contains(&Fault::TurnsComeFromAnotherGeneration)
                {
                    facts.fence_generation - 1
                } else {
                    facts.fence_generation
                },
            ),
        })
    }

    fn unavailable(&self) -> Option<&'static str> {
        self.has(Fault::TurnProbeIsDisabled)
            .then_some("the turn probe is disabled")
    }

    fn check_credentials(&self) -> Result<(), String> {
        if self.has(Fault::TurnCredentialsFail) {
            return Err("the turn token is missing".to_owned());
        }
        Ok(())
    }
}

impl AdmissionFence for World {
    fn close(&self, generation: u64) -> Result<FenceAck, CallError> {
        self.act("fence close");
        if self.has(Fault::FenceCloseFails) {
            return Err(CallError::Transient("the fence is down".to_owned()));
        }
        if self.has(Fault::FenceCloseIsRefused) {
            return Err(CallError::Permanent("the fence token is wrong".to_owned()));
        }
        self.require(
            |facts| generation >= facts.fence_generation,
            "the fence generation went back",
        );
        let mut facts = self.facts();
        facts.is_admitting = false;
        facts.fence_generation = generation;
        let is_confused = facts.faults.contains(&Fault::FenceAcknowledgesAnother);
        Ok(FenceAck {
            generation: if is_confused {
                generation - 1
            } else {
                generation
            },
        })
    }

    fn open(&self, generation: u64, within: Duration) -> Result<(), CallError> {
        self.act("fence open");
        self.facts().open_windows.push(within);
        self.require(
            |facts| facts.vm == VmState::Running && facts.memory == 0,
            "admission opened without a sole running VM",
        );
        self.require(
            |facts| generation > facts.fence_generation,
            "the fence reopened with an old generation",
        );
        if self.has(Fault::FenceOpenFails) {
            return Err(CallError::Permanent("the fence is stuck".to_owned()));
        }
        if self.has(Fault::VmDiesWhileBooting) {
            self.facts().vm = VmState::Stopped;
            return Err(CallError::Transient("the guest is gone".to_owned()));
        }
        if self.clock.now() < self.facts().guest_ready_at {
            return Err(CallError::Transient("the guest is booting".to_owned()));
        }
        let mut facts = self.facts();
        facts.is_admitting = true;
        facts.fence_generation = generation;
        Ok(())
    }

    fn unavailable(&self) -> Option<&'static str> {
        self.has(Fault::FenceIsAbsent)
            .then_some("there is no admission fence")
    }

    fn check_credentials(&self) -> Result<(), String> {
        if self.has(Fault::FenceCredentialsFail) {
            return Err("the fence token is missing".to_owned());
        }
        Ok(())
    }
}
