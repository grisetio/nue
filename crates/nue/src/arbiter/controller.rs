use super::ArbiterError;
use super::admission::AdmissionFence;
use super::engine::{EngineHealth, EngineState, EngineView, InferenceEngine, MemoryFootprint};
use super::journal::{ArbiterState, Journal, JournalStore, Phase, TransitionRecord};
use super::turns::ActiveTurnProbe;
use crate::host::clock::{Clock, wait_for};
use crate::host::config::HostConfig;
use crate::host::http::CallError;
use crate::host::state::{FileLock, StateDirectory};
use crate::host::values::Slug;
use crate::hypervisor::{HypervisorDriver, VmHealth, VmState, VmStatus};
use serde::Serialize;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError, RwLock, TryLockError};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Wild,
    Inference(Option<Slug>),
    Parked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArbiterStatus {
    pub state: ArbiterState,
    pub profile: Option<Slug>,
    pub generation: u64,
    pub draining: bool,
    pub accepting_turns: bool,
    pub active_operation: Option<TransitionRecord>,
    pub last_error: Option<String>,
    pub updated_at_unix_ms: u64,
    pub vm: VmStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArbiterHealth {
    pub healthy: bool,
    pub state: ArbiterState,
    pub vm: VmHealth,
    pub engine: EngineHealth,
    pub memory: Option<MemoryFootprint>,
    pub problems: Vec<String>,
}

pub struct ArbiterController<H: ?Sized, E: ?Sized, T: ?Sized, F: ?Sized, C: ?Sized> {
    hypervisor: Arc<H>,
    engine: Arc<E>,
    turns: Arc<T>,
    fence: Arc<F>,
    clock: Arc<C>,
    state: StateDirectory,
    store: JournalStore,
    default_profile: Slug,
    patience: Patience,
    journal: RwLock<Journal>,
    operation: Mutex<()>,
    drain: Mutex<DrainGate>,
}

struct Patience {
    poll: Duration,
    drain: Duration,
    vm_stop: Duration,
    engine_start: Duration,
    engine_stop: Duration,
    guest_ready: Duration,
    guest_poll: Duration,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DrainGate {
    Closed,
    Open,
    Cancelled,
}

enum DrainEnd {
    Idle,
    Abandoned(ArbiterError),
}

enum Obstacle {
    Passing(String),
    Lasting(ArbiterError),
}

enum Owner {
    Wild { is_running: bool },
    Inference(EngineHealth),
    Nobody,
}

impl<H, E, T, F, C> ArbiterController<H, E, T, F, C>
where
    H: HypervisorDriver + ?Sized,
    E: InferenceEngine + ?Sized,
    T: ActiveTurnProbe + ?Sized,
    F: AdmissionFence + ?Sized,
    C: Clock + ?Sized,
{
    pub fn new(
        config: &HostConfig,
        hypervisor: Arc<H>,
        engine: Arc<E>,
        turns: Arc<T>,
        fence: Arc<F>,
        clock: Arc<C>,
    ) -> Self {
        let state = StateDirectory::new(&config.host.state_dir);
        let timeouts = &config.timeouts;
        let now = clock.unix_ms();
        Self {
            hypervisor,
            engine,
            turns,
            fence,
            store: JournalStore::new(state.journal()),
            state,
            default_profile: config.inference.default_profile.clone(),
            patience: Patience {
                poll: timeouts.poll_interval(),
                drain: Duration::from_secs(timeouts.drain_timeout_secs),
                vm_stop: Duration::from_secs(timeouts.vm_shutdown_timeout_secs),
                engine_start: Duration::from_secs(timeouts.inference_start_timeout_secs),
                engine_stop: Duration::from_secs(timeouts.inference_stop_timeout_secs),
                guest_ready: Duration::from_secs(timeouts.guest_ready_timeout_secs),
                guest_poll: Duration::from_millis(timeouts.guest_ready_poll_interval_ms),
            },
            journal: RwLock::new(Journal::parked(now, now)),
            operation: Mutex::new(()),
            drain: Mutex::new(DrainGate::Closed),
            clock,
        }
    }

    pub fn load(&self) {
        match self.store.load() {
            Ok(None) => {}
            Ok(Some(mut journal)) => {
                if let Some(interruption) = journal.interruption() {
                    journal.state = ArbiterState::Faulted;
                    journal.last_error = Some(interruption);
                }
                self.publish(journal);
            }
            Err(problem) => {
                let mut journal = self.journal();
                journal.state = ArbiterState::Faulted;
                journal.last_error = Some(problem);
                self.publish(journal);
            }
        }
    }

    pub fn status(&self) -> ArbiterStatus {
        let vm = self.vm_status();
        let journal = self.journal();
        let is_settled = journal.active_operation.is_none();
        ArbiterStatus {
            draining: journal.active_operation.as_ref().is_some_and(|operation| {
                journal.state == ArbiterState::Draining
                    && matches!(
                        operation.phase,
                        Phase::FenceClosing | Phase::WaitingForTurns
                    )
            }),
            accepting_turns: is_settled
                && journal.state == ArbiterState::WildActive
                && vm.state == VmState::Running,
            state: journal.state,
            profile: journal.profile,
            generation: journal.generation,
            active_operation: journal.active_operation,
            last_error: journal.last_error,
            updated_at_unix_ms: journal.updated_at_unix_ms,
            vm,
        }
    }

    pub fn health(&self) -> ArbiterHealth {
        let vm = self.hypervisor.health().unwrap_or_else(|problem| VmHealth {
            healthy: false,
            state: VmState::Unknown,
            detail: problem,
        });
        let engine = self.engine_view();
        let journal = self.journal();
        let vm_is_stopped = vm.state == VmState::Stopped;
        let matches = match journal.state {
            ArbiterState::Faulted => false,
            _ if journal.active_operation.is_some() => vm_is_stopped || engine.is_released(),
            ArbiterState::WildActive => vm.healthy && engine.is_released(),
            ArbiterState::InferenceActive => {
                vm_is_stopped && engine.health.state == EngineState::Running
            }
            ArbiterState::Parked => vm_is_stopped && engine.is_released(),
            ArbiterState::Draining => false,
        };
        let mut problems = Vec::new();
        if !matches {
            problems.push(format!("the arbiter state is {}", journal.state));
            problems.push(format!("the VM is {} ({})", vm.state, vm.detail));
            problems.push(engine.describe());
            problems.extend(journal.last_error);
        }
        ArbiterHealth {
            healthy: problems.is_empty(),
            state: journal.state,
            vm,
            engine: engine.health,
            memory: engine.memory,
            problems,
        }
    }

    pub fn switch(&self, target: Target, hard_stop: bool) -> Result<ArbiterStatus, ArbiterError> {
        self.exclusively(target == Target::Wild, || {
            self.require_operable()?;
            match target {
                Target::Wild => self.activate_wild(hard_stop),
                Target::Inference(profile) => {
                    let profile = profile.unwrap_or_else(|| self.default_profile.clone());
                    self.activate_inference(&profile, hard_stop)
                }
                Target::Parked => self.deactivate(hard_stop),
            }?;
            Ok(self.status())
        })
    }

    pub fn park(&self, hard_stop: bool) -> Result<ArbiterStatus, ArbiterError> {
        self.switch(Target::Parked, hard_stop)
    }

    pub fn cancel_drain(&self) -> bool {
        let mut gate = self.drain.lock().unwrap_or_else(PoisonError::into_inner);
        if *gate == DrainGate::Closed {
            return false;
        }
        *gate = DrainGate::Cancelled;
        true
    }

    pub fn reconcile(&self) -> Result<ArbiterStatus, ArbiterError> {
        self.exclusively(false, || {
            self.load();
            self.adopt_loaded()
        })
    }

    pub fn prepare_switch(&self, target: &Target) -> Result<(), ArbiterError> {
        self.exclusively(false, || {
            self.load();
            let mut journal = self.journal();
            if journal.state != ArbiterState::Faulted {
                if *target == Target::Wild {
                    self.require_fence_credentials()?;
                } else if let Ok(Owner::Wild { .. }) = self.observe_owner() {
                    journal.settle(ArbiterState::WildActive, None, None);
                    self.publish(journal);
                    return Ok(());
                }
            }
            self.adopt_loaded().map(drop)
        })
    }

    pub fn recover(&self) -> Result<ArbiterStatus, ArbiterError> {
        self.exclusively(false, || {
            let state = self.journal().state;
            if state == ArbiterState::Faulted {
                let fence_problem = self.close_admission()?;
                self.adopt(state, fence_problem)
            } else {
                Ok(self.status())
            }
        })
    }

    fn exclusively<R>(
        &self,
        cancels_drain: bool,
        change: impl FnOnce() -> Result<R, ArbiterError>,
    ) -> Result<R, ArbiterError> {
        let crashed = || ArbiterError::Faulted("a transition crashed".to_owned());
        let _operation = match self.operation.try_lock() {
            Ok(operation) => operation,
            Err(TryLockError::Poisoned(_)) => return Err(crashed()),
            Err(TryLockError::WouldBlock) => {
                if !cancels_drain || !self.cancel_drain() {
                    let reason = "another transition is in progress".to_owned();
                    return Err(ArbiterError::Busy(reason));
                }
                self.operation.lock().map_err(|_| crashed())?
            }
        };
        self.state.ensure().map_err(ArbiterError::Journal)?;
        let path = self.state.host_lock();
        let _host = FileLock::acquire(&path)
            .map_err(ArbiterError::Journal)?
            .ok_or_else(|| {
                ArbiterError::Busy(format!("another nue process holds {}", path.display()))
            })?;
        change()
    }

    fn journal(&self) -> Journal {
        self.journal
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn publish(&self, journal: Journal) {
        *self.journal.write().unwrap_or_else(PoisonError::into_inner) = journal;
    }

    fn update(&self, change: impl FnOnce(&mut Journal)) -> Result<Journal, ArbiterError> {
        let mut journal = self.journal();
        change(&mut journal);
        journal.updated_at_unix_ms = self.clock.unix_ms();
        self.store.save(&journal).map_err(ArbiterError::Journal)?;
        self.publish(journal.clone());
        Ok(journal)
    }

    fn fault(&self, cause: ArbiterError) -> ArbiterError {
        let reason = match cause {
            ArbiterError::Faulted(reason) => reason,
            cause => cause.to_string(),
        };
        let mut journal = self.journal();
        journal.state = ArbiterState::Faulted;
        journal.last_error = Some(reason.clone());
        journal.updated_at_unix_ms = self.clock.unix_ms();
        self.publish(journal.clone());
        ArbiterError::Faulted(match self.store.save(&journal) {
            Ok(()) => reason,
            Err(problem) => format!("{reason}; {problem}"),
        })
    }

    fn require_operable(&self) -> Result<(), ArbiterError> {
        let journal = self.journal();
        if journal.state == ArbiterState::Faulted {
            let reason = journal.last_error.unwrap_or_else(|| "no reason".to_owned());
            Err(ArbiterError::Faulted(reason))
        } else {
            Ok(())
        }
    }

    fn vm_status(&self) -> VmStatus {
        self.hypervisor.status().unwrap_or_else(|problem| VmStatus {
            state: VmState::Unknown,
            pid: None,
            detail: problem,
        })
    }

    fn engine_view(&self) -> EngineView {
        EngineView::probe(self.engine.as_ref())
    }

    fn is_recorded(&self, profile: &Slug) -> bool {
        let journal = self.journal();
        journal.state == ArbiterState::InferenceActive && journal.profile.as_ref() == Some(profile)
    }

    fn track_loaded(&self, engine: &EngineHealth) -> Result<BTreeSet<Slug>, ArbiterError> {
        let mut profiles = self.journal().tracked_profiles(&self.default_profile);
        profiles.extend(engine.profile.clone());
        self.track_profiles(profiles.clone())?;
        Ok(profiles)
    }

    fn track_profiles(&self, profiles: BTreeSet<Slug>) -> Result<(), ArbiterError> {
        self.update(|journal| journal.known_profiles = profiles)
            .map(drop)
            .map_err(|problem| self.fault(problem))
    }

    fn observe_owner(&self) -> Result<Owner, String> {
        let vm = self.vm_status();
        let engine = self.engine_view();
        let is_running = vm.state == VmState::Running;
        match (vm.state, engine.health.state) {
            (VmState::Running | VmState::Paused, EngineState::Stopped) => {
                Ok(Owner::Wild { is_running })
            }
            (VmState::Stopped, EngineState::Stopped) => Ok(Owner::Nobody),
            (VmState::Stopped, EngineState::Running | EngineState::ParkedResident) => {
                Ok(Owner::Inference(engine.health))
            }
            _ => Err(format!(
                "the host has no clear single owner: the VM is {} ({}), and {}",
                vm.state,
                vm.detail,
                engine.describe()
            )),
        }
    }

    fn adopt_loaded(&self) -> Result<ArbiterStatus, ArbiterError> {
        let journal = self.journal();
        let recorded_fault = (journal.state == ArbiterState::Faulted)
            .then(|| journal.last_error.unwrap_or_else(|| "no reason".to_owned()));
        let fence_problem = self.close_admission()?;
        if let Some(fault) = recorded_fault {
            return Err(self.fault(ArbiterError::Faulted(fault)));
        }
        self.adopt(journal.state, fence_problem)
    }

    fn adopt(
        &self,
        recorded: ArbiterState,
        fence_problem: Option<String>,
    ) -> Result<ArbiterStatus, ArbiterError> {
        let owner = self
            .observe_owner()
            .map_err(|problem| self.fault(ArbiterError::Faulted(problem)))?;
        let (state, profile) = match owner {
            Owner::Wild { is_running } => {
                if is_running {
                    self.open_admission(Duration::ZERO)?;
                }
                (ArbiterState::WildActive, None)
            }
            Owner::Inference(engine) => {
                self.track_loaded(&engine)?;
                let recorded = self
                    .journal()
                    .profile
                    .filter(|_| recorded == ArbiterState::InferenceActive);
                (ArbiterState::InferenceActive, engine.profile.or(recorded))
            }
            Owner::Nobody => (ArbiterState::Parked, None),
        };
        let drift = (recorded != state && recorded != ArbiterState::Faulted)
            .then(|| format!("the journal said {recorded}, but the host was {state}"));
        let notes: Vec<String> = drift.into_iter().chain(fence_problem).collect();
        let notes = (!notes.is_empty()).then(|| notes.join("; "));
        self.finish(state, profile, notes)?;
        Ok(self.status())
    }

    fn close_admission(&self) -> Result<Option<String>, ArbiterError> {
        let generation = self
            .next_generation()
            .map_err(|problem| self.fault(problem))?;
        if self.fence.unavailable().is_some() {
            return Ok(None);
        }
        let problem = self.close_fence(generation).err().map(String::from);
        Ok(problem.map(|problem| format!("the admission fence did not close: {problem}")))
    }

    fn close_fence(&self, generation: u64) -> Result<(), CallError> {
        let ack = self.fence.close(generation)?;
        if ack.generation == generation {
            Ok(())
        } else {
            Err(CallError::Transient(format!(
                "it acknowledged generation {}, not {generation}",
                ack.generation
            )))
        }
    }

    fn open_admission(&self, patience: Duration) -> Result<(), ArbiterError> {
        self.next_generation()
            .and_then(|generation| {
                self.open_fence(generation, patience)
                    .map_err(ArbiterError::AdmissionFenceUnverified)
            })
            .map_err(|problem| self.fault(problem))
    }

    fn open_fence(&self, generation: u64, patience: Duration) -> Result<(), String> {
        let deadline = self.clock.now() + patience;
        let mut last = String::new();
        let opened = wait_for(
            self.clock.as_ref(),
            patience,
            self.patience.guest_poll,
            || {
                let left = if patience.is_zero() {
                    Duration::MAX
                } else {
                    deadline.saturating_sub(self.clock.now())
                };
                if left.is_zero() {
                    return None;
                }
                match self.fence.open(generation, left) {
                    Ok(()) => return Some(Ok(())),
                    Err(CallError::Permanent(problem)) => return Some(Err(problem)),
                    Err(CallError::Transient(problem)) => last = problem,
                }
                let vm = self.vm_status();
                (vm.state == VmState::Stopped)
                    .then(|| Err(format!("{last}; the VM is stopped ({})", vm.detail)))
            },
        );
        opened.unwrap_or_else(|| Err(format!("{last}; gave up after {}s", patience.as_secs())))
    }

    fn next_generation(&self) -> Result<u64, ArbiterError> {
        self.update(|journal| journal.generation += 1)
            .map(|journal| journal.generation)
    }

    fn begin(
        &self,
        target: ArbiterState,
        profile: Option<&Slug>,
        hard_stop: bool,
        phase: Phase,
    ) -> Result<(), ArbiterError> {
        let started_at_unix_ms = self.clock.unix_ms();
        self.update(|journal| {
            journal.generation += 1;
            journal.last_error = None;
            journal.active_operation = Some(TransitionRecord {
                generation: journal.generation,
                source: journal.state,
                target,
                profile: profile.cloned(),
                phase,
                hard_stop,
                started_at_unix_ms,
            });
            if phase == Phase::FenceClosing {
                journal.state = ArbiterState::Draining;
            }
        })
        .map(drop)
    }

    fn advance(&self, phase: Phase) -> Result<(), ArbiterError> {
        self.update(|journal| {
            if let Some(operation) = &mut journal.active_operation {
                operation.phase = phase;
            }
        })
        .map(drop)
        .map_err(|problem| self.fault(problem))
    }

    fn finish(
        &self,
        state: ArbiterState,
        profile: Option<Slug>,
        last_error: Option<String>,
    ) -> Result<(), ArbiterError> {
        self.update(|journal| journal.settle(state, profile, last_error))
            .map(drop)
            .map_err(|problem| self.fault(problem))
    }

    fn activate_inference(&self, profile: &Slug, hard_stop: bool) -> Result<(), ArbiterError> {
        let vm = self.vm_status().state;
        let engine = self.engine_view();
        if matches!(
            engine.health.state,
            EngineState::Unhealthy | EngineState::Unknown
        ) {
            return Err(ArbiterError::Engine(engine.describe()));
        }
        if vm == VmState::Stopped && self.is_recorded(profile) && engine.runs(profile) {
            return Ok(());
        }
        let state = self.journal().state;
        let target = ArbiterState::InferenceActive;
        if state == ArbiterState::WildActive || vm != VmState::Stopped {
            self.require_drainable(hard_stop)?;
            self.begin(target, Some(profile), hard_stop, Phase::FenceClosing)?;
            self.vacate_vm(hard_stop)?;
        } else {
            self.begin(target, Some(profile), hard_stop, Phase::StartingTarget)?;
        }
        self.place_engine(profile, hard_stop)?;
        self.finish(target, Some(profile.clone()), None)
    }

    fn activate_wild(&self, hard_stop: bool) -> Result<(), ArbiterError> {
        let vm = self.vm_status().state;
        if self.journal().state == ArbiterState::WildActive && vm == VmState::Running {
            return Ok(());
        }
        if !matches!(vm, VmState::Running | VmState::Paused) {
            self.hypervisor
                .preflight()
                .require()
                .map_err(ArbiterError::Hypervisor)?;
        }
        self.require_fence_credentials()?;
        let target = ArbiterState::WildActive;
        if self.engine_view().is_released() {
            self.begin(target, None, hard_stop, Phase::StartingTarget)?;
        } else {
            self.begin(target, None, hard_stop, Phase::StoppingSource)?;
            self.vacate_engine(hard_stop)?;
        }
        self.place_vm(vm)?;
        self.advance(Phase::FenceOpening)?;
        self.open_admission(self.patience.guest_ready)?;
        self.finish(target, None, None)
    }

    fn deactivate(&self, hard_stop: bool) -> Result<(), ArbiterError> {
        let vm = self.vm_status().state;
        let state = self.journal().state;
        if state == ArbiterState::Parked
            && vm == VmState::Stopped
            && self.engine_view().is_released()
        {
            return Ok(());
        }
        let target = ArbiterState::Parked;
        if state == ArbiterState::WildActive || vm != VmState::Stopped {
            self.require_drainable(hard_stop)?;
            self.begin(target, None, hard_stop, Phase::FenceClosing)?;
            self.vacate_vm(hard_stop)?;
        } else {
            self.begin(target, None, hard_stop, Phase::StoppingSource)?;
        }
        if !self.engine_view().is_released() {
            self.vacate_engine(hard_stop)?;
        }
        self.finish(target, None, None)
    }

    fn require_fence_credentials(&self) -> Result<(), ArbiterError> {
        self.fence
            .check_credentials()
            .map_err(ArbiterError::AdmissionFenceUnverified)
    }

    fn require_drainable(&self, hard_stop: bool) -> Result<(), ArbiterError> {
        if hard_stop {
            return Ok(());
        }
        if let Some(reason) = self.fence.unavailable() {
            return Err(ArbiterError::AdmissionFenceUnverified(reason.to_owned()));
        }
        self.require_fence_credentials()?;
        if let Some(reason) = self.turns.unavailable() {
            return Err(ArbiterError::TurnsUnverified(reason.to_owned()));
        }
        self.turns
            .check_credentials()
            .map_err(ArbiterError::TurnsUnverified)
    }

    fn vacate_vm(&self, hard_stop: bool) -> Result<(), ArbiterError> {
        if hard_stop {
            let _ = self.fence.close(self.journal().generation);
        } else {
            self.set_drain_gate(DrainGate::Open);
            let end = self.drain();
            self.set_drain_gate(DrainGate::Closed);
            if let DrainEnd::Abandoned(cause) = end? {
                return Err(self.keep_vm(cause));
            }
        }
        self.advance(Phase::StoppingSource)?;
        self.hypervisor
            .stop(self.patience.vm_stop, hard_stop)
            .map_err(|problem| self.fault(ArbiterError::Hypervisor(problem)))?;
        self.advance(Phase::VerifyingRelease)?;
        let vm = self.vm_status();
        if vm.state == VmState::Stopped {
            Ok(())
        } else {
            let problem = format!("it is {} after the stop: {}", vm.state, vm.detail);
            Err(self.fault(ArbiterError::Hypervisor(problem)))
        }
    }

    fn set_drain_gate(&self, gate: DrainGate) {
        *self.drain.lock().unwrap_or_else(PoisonError::into_inner) = gate;
    }

    fn drain(&self) -> Result<DrainEnd, ArbiterError> {
        let generation = self.journal().generation;
        let mut closed_at = None;
        let mut last = String::new();
        let end = wait_for(
            self.clock.as_ref(),
            self.patience.drain,
            self.patience.poll,
            || {
                if *self.drain.lock().unwrap_or_else(PoisonError::into_inner)
                    == DrainGate::Cancelled
                {
                    return Some(Ok(DrainEnd::Abandoned(ArbiterError::DrainCancelled)));
                }
                let obstacle = match self.drain_obstacle(generation, &mut closed_at) {
                    Err(problem) => return Some(Err(problem)),
                    Ok(None) => return Some(Ok(self.commit_drain())),
                    Ok(Some(obstacle)) => obstacle,
                };
                if self.vm_status().state == VmState::Stopped {
                    return Some(Ok(self.commit_drain()));
                }
                match obstacle {
                    Obstacle::Passing(reason) => {
                        last = reason;
                        None
                    }
                    Obstacle::Lasting(cause) => Some(Ok(DrainEnd::Abandoned(cause))),
                }
            },
        );
        end.unwrap_or(Ok(DrainEnd::Abandoned(ArbiterError::DrainTimeout(last))))
    }

    fn commit_drain(&self) -> DrainEnd {
        let mut gate = self.drain.lock().unwrap_or_else(PoisonError::into_inner);
        if *gate == DrainGate::Cancelled {
            DrainEnd::Abandoned(ArbiterError::DrainCancelled)
        } else {
            *gate = DrainGate::Closed;
            DrainEnd::Idle
        }
    }

    fn drain_obstacle(
        &self,
        generation: u64,
        fence_closed_at: &mut Option<u64>,
    ) -> Result<Option<Obstacle>, ArbiterError> {
        let closed_at = match *fence_closed_at {
            Some(closed_at) => closed_at,
            None => {
                match self.close_fence(generation) {
                    Ok(()) => {}
                    Err(CallError::Transient(problem)) => {
                        let reason = format!("the admission fence did not close: {problem}");
                        return Ok(Some(Obstacle::Passing(reason)));
                    }
                    Err(CallError::Permanent(problem)) => {
                        let cause = ArbiterError::AdmissionFenceUnverified(problem);
                        return Ok(Some(Obstacle::Lasting(cause)));
                    }
                }
                let now = self.clock.unix_ms();
                *fence_closed_at = Some(now);
                self.advance(Phase::WaitingForTurns)?;
                now
            }
        };
        Ok(match self.turns.snapshot() {
            Err(CallError::Transient(problem)) => Some(Obstacle::Passing(format!(
                "active turns are unverified: {problem}"
            ))),
            Err(CallError::Permanent(problem)) => {
                Some(Obstacle::Lasting(ArbiterError::TurnsUnverified(problem)))
            }
            Ok(snapshot)
                if snapshot.observed_at_unix_ms < closed_at
                    || snapshot.generation.is_some_and(|seen| seen < generation) =>
            {
                let reason = "the turn snapshot predates the closed fence".to_owned();
                Some(Obstacle::Passing(reason))
            }
            Ok(snapshot) if snapshot.active_turns > 0 => Some(Obstacle::Passing(format!(
                "{} active turns remain",
                snapshot.active_turns
            ))),
            Ok(_) => None,
        })
    }

    fn keep_vm(&self, cause: ArbiterError) -> ArbiterError {
        let obstacle = match self.hypervisor.health() {
            Ok(health) if health.healthy && health.state == VmState::Running => {
                let reopened = self
                    .advance(Phase::FenceOpening)
                    .and_then(|()| self.open_admission(Duration::ZERO))
                    .and_then(|()| {
                        self.update(|journal| {
                            journal.state = ArbiterState::WildActive;
                            journal.active_operation = None;
                            journal.last_error = Some(cause.to_string());
                        })
                        .map(drop)
                        .map_err(|problem| self.fault(problem))
                    });
                return reopened.err().unwrap_or(cause);
            }
            Ok(health) => format!("the VM is {} ({})", health.state, health.detail),
            Err(problem) => problem,
        };
        self.fault(ArbiterError::Faulted(format!("{cause}, but {obstacle}")))
    }

    fn vacate_engine(&self, hard_stop: bool) -> Result<(), ArbiterError> {
        self.advance(Phase::StoppingSource)?;
        let engine = self.engine_view().health;
        let profiles = self.track_loaded(&engine)?;
        let mut problems = Vec::new();
        if !hard_stop && engine.state == EngineState::Running {
            problems.extend(
                profiles
                    .iter()
                    .filter_map(|profile| self.engine.park(profile).err()),
            );
        }
        problems.extend(
            profiles
                .iter()
                .filter_map(|profile| self.engine.stop(profile).err()),
        );
        self.advance(Phase::VerifyingRelease)?;
        self.await_engine(self.patience.engine_stop, EngineView::is_released)
            .map_err(|view| {
                let mut reasons = vec![view.describe()];
                reasons.extend(problems.iter().map(ArbiterError::to_string));
                self.fault(ArbiterError::Engine(reasons.join("; ")))
            })?;
        self.track_profiles(BTreeSet::new())
    }

    fn await_engine(
        &self,
        patience: Duration,
        is_ready: impl Fn(&EngineView) -> bool,
    ) -> Result<(), EngineView> {
        let mut last = None;
        let ready = wait_for(self.clock.as_ref(), patience, self.patience.poll, || {
            let view = self.engine_view();
            if is_ready(&view) {
                return Some(());
            }
            last = Some(view);
            None
        });
        match (ready, last) {
            (None, Some(view)) => Err(view),
            _ => Ok(()),
        }
    }

    fn place_engine(&self, profile: &Slug, hard_stop: bool) -> Result<(), ArbiterError> {
        let view = self.engine_view();
        let is_loaded = match &view.health.profile {
            Some(active) => active == profile,
            None => self.is_recorded(profile),
        };
        let kept = match view.health.state {
            state @ (EngineState::Running | EngineState::ParkedResident) if is_loaded => state,
            EngineState::Stopped => EngineState::Stopped,
            _ => {
                self.vacate_engine(hard_stop)?;
                EngineState::Stopped
            }
        };
        self.advance(Phase::StartingTarget)?;
        let started = match kept {
            EngineState::Running => Ok(()),
            EngineState::ParkedResident => self.engine.resume(profile),
            _ => self.engine.start(profile),
        };
        if let Err(problem) = started {
            return Err(self.abandon_engine(profile, problem));
        }
        self.advance(Phase::VerifyingTarget)?;
        self.await_engine(self.patience.engine_start, |view| view.runs(profile))
            .map_err(|view| self.abandon_engine(profile, ArbiterError::Engine(view.describe())))
    }

    fn abandon_engine(&self, profile: &Slug, cause: ArbiterError) -> ArbiterError {
        let stopped = self.engine.stop(profile);
        match self.await_engine(self.patience.engine_stop, EngineView::is_released) {
            Ok(()) => self.settle_parked(cause),
            Err(view) => {
                let mut reasons = vec![cause.to_string(), view.describe()];
                reasons.extend(stopped.err().map(|problem| problem.to_string()));
                self.fault(ArbiterError::Faulted(reasons.join("; ")))
            }
        }
    }

    fn place_vm(&self, observed: VmState) -> Result<(), ArbiterError> {
        self.advance(Phase::StartingTarget)?;
        let started = match observed {
            VmState::Paused => self.hypervisor.resume(),
            _ => self.hypervisor.start(),
        };
        let abandon = |problem| {
            let cause = ArbiterError::Hypervisor(problem);
            if observed == VmState::Stopped {
                self.abandon_vm(cause)
            } else {
                self.fault(cause)
            }
        };
        started.map_err(abandon)?;
        self.advance(Phase::VerifyingTarget)?;
        let problem = match self.hypervisor.health() {
            Ok(health) if health.healthy && health.state == VmState::Running => return Ok(()),
            Ok(health) => format!("it is {} after the start: {}", health.state, health.detail),
            Err(problem) => problem,
        };
        Err(abandon(problem))
    }

    fn abandon_vm(&self, cause: ArbiterError) -> ArbiterError {
        let stopped = self.hypervisor.stop(self.patience.vm_stop, true);
        let vm = self.vm_status();
        if vm.state == VmState::Stopped {
            return self.settle_parked(cause);
        }
        let mut reasons = vec![
            cause.to_string(),
            format!("the VM is {} ({})", vm.state, vm.detail),
        ];
        reasons.extend(stopped.err());
        self.fault(ArbiterError::Faulted(reasons.join("; ")))
    }

    fn settle_parked(&self, cause: ArbiterError) -> ArbiterError {
        self.finish(ArbiterState::Parked, None, Some(cause.to_string()))
            .err()
            .unwrap_or(cause)
    }
}

#[cfg(test)]
mod tests {
    use super::super::engine::EngineState;
    use super::super::journal::{ArbiterState, Phase};
    use super::super::testing::{Fault, Rig, World, slug};
    use super::{ArbiterError, ArbiterStatus, Target};
    use crate::host::clock::Clock;
    use crate::host::clock::fixtures::FakeClock;
    use crate::host::state::FileLock;
    use crate::hypervisor::VmState;
    use std::collections::BTreeSet;
    use std::fmt::Debug;
    use std::fs;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Arc;
    use std::time::Duration;

    const INFERENCE: Target = Target::Inference(None);

    fn large() -> Target {
        Target::Inference(Some(slug("large")))
    }

    struct Scene {
        world: Arc<World>,
        clock: Arc<FakeClock>,
        arbiter: Rig<FakeClock>,
    }

    impl Scene {
        fn new(vm: VmState, engine: EngineState) -> Self {
            let clock = Arc::new(FakeClock::default());
            let world = World::new(vm, engine, clock.clone());
            let arbiter = world.controller(clock.clone());
            Self {
                world,
                clock,
                arbiter,
            }
        }

        fn settled(vm: VmState, engine: EngineState) -> Self {
            let scene = Self::new(vm, engine);
            scene.arbiter.reconcile().expect("a clean host");
            scene.world.take_calls();
            scene
        }

        fn wild() -> Self {
            Self::settled(VmState::Running, EngineState::Stopped)
        }

        fn inference() -> Self {
            Self::settled(VmState::Stopped, EngineState::Running)
        }

        fn parked() -> Self {
            Self::settled(VmState::Stopped, EngineState::Stopped)
        }

        fn switch(&self, target: Target) -> Result<ArbiterStatus, ArbiterError> {
            self.arbiter.switch(target, false)
        }

        fn restart(&mut self) {
            self.arbiter = self.world.controller(self.clock.clone());
        }

        #[track_caller]
        fn assert_settled(&self, state: ArbiterState) {
            let status = self.arbiter.status();
            assert_eq!(status.state, state, "{:?}", status.last_error);
            assert_eq!(status.active_operation, None);
            assert!(!status.draining);
            let journal = self.world.journal();
            assert_eq!(journal.state, state);
            assert_eq!(journal.active_operation, None);
            assert_eq!(journal.generation, status.generation);
            assert_eq!(self.world.facts().violations, Vec::<String>::new());
        }

        #[track_caller]
        fn assert_faulted(&self, reason: &str) {
            let status = self.arbiter.status();
            assert_eq!(status.state, ArbiterState::Faulted);
            assert!(!status.accepting_turns);
            let last_error = status.last_error.expect("a reason");
            assert!(last_error.contains(reason), "{last_error}");
            assert!(!self.arbiter.health().healthy);
            assert_eq!(self.world.journal().state, ArbiterState::Faulted);
            for target in [Target::Wild, INFERENCE, Target::Parked] {
                let calls = self.world.facts().calls.len();
                let refusal = self.arbiter.switch(target, true).expect_err("faulted");
                assert_eq!(refusal.code(), "faulted");
                assert_eq!(self.world.facts().calls.len(), calls);
            }
        }
    }

    #[track_caller]
    fn assert_fails<T: Debug>(result: Result<T, ArbiterError>, code: &str, reason: &str) {
        let error = result.expect_err(reason);
        assert_eq!(error.code(), code, "{error}");
        assert!(error.to_string().contains(reason), "{error}");
    }

    #[test]
    fn a_soft_switch_drains_stops_and_verifies_before_the_engine_starts() {
        let scene = Scene::wild();
        let before = scene.arbiter.status();
        assert!(before.accepting_turns);
        scene.world.facts().active_turns = 2;
        scene.world.facts().idle_after = Some(Duration::from_secs(90));

        let status = scene.switch(INFERENCE).expect("switched");
        assert_eq!(status.state, ArbiterState::InferenceActive);
        assert_eq!(status.profile.expect("profile").as_str(), "default");
        assert_eq!(status.vm.state, VmState::Stopped);
        assert!(!status.accepting_turns);
        assert!(status.generation > before.generation);
        assert!(scene.clock.now() >= Duration::from_secs(90));
        assert_eq!(
            scene.world.take_calls(),
            ["fence close", "vm stop", "engine start default"]
        );
        scene.assert_settled(ArbiterState::InferenceActive);
        assert!(!scene.world.facts().is_admitting);
        assert!(scene.arbiter.health().healthy);
    }

    #[test]
    fn returning_to_wild_releases_the_engine_before_the_vm_starts() {
        let scene = Scene::inference();
        let status = scene.switch(Target::Wild).expect("switched");
        assert!(status.accepting_turns);
        assert_eq!(status.profile, None);
        assert_eq!(
            scene.world.take_calls(),
            [
                "engine park default",
                "engine stop default",
                "vm start",
                "fence open"
            ]
        );
        scene.assert_settled(ArbiterState::WildActive);
        assert!(scene.world.facts().is_admitting);
        assert!(scene.arbiter.health().healthy);

        let scene = Scene::inference();
        scene
            .arbiter
            .switch(Target::Wild, true)
            .expect("switched hard");
        assert_eq!(
            scene.world.take_calls(),
            ["engine stop default", "vm start", "fence open"]
        );
    }

    #[test]
    fn a_failed_park_does_not_block_a_verified_stop() {
        let scene = Scene::inference();
        scene.world.break_with(Fault::EngineParkFails);
        scene.switch(Target::Wild).expect("switched");
        scene.assert_settled(ArbiterState::WildActive);
    }

    #[test]
    fn repeating_the_active_mode_changes_nothing() {
        for (scene, target) in [
            (Scene::wild(), Target::Wild),
            (Scene::inference(), INFERENCE),
            (Scene::parked(), Target::Parked),
        ] {
            let before = scene.world.journal();
            scene.switch(target).expect("already there");
            assert_eq!(scene.world.take_calls(), Vec::<String>::new());
            assert_eq!(scene.world.journal(), before);
        }
    }

    #[test]
    fn parking_releases_whichever_side_is_active() {
        for (scene, calls) in [
            (Scene::wild(), vec!["fence close", "vm stop"]),
            (
                Scene::inference(),
                vec!["engine park default", "engine stop default"],
            ),
        ] {
            let status = scene.arbiter.park(false).expect("parked");
            assert_eq!(status.state, ArbiterState::Parked);
            assert_eq!(scene.world.take_calls(), calls);
            scene.assert_settled(ArbiterState::Parked);
            assert!(scene.arbiter.health().healthy);
        }
        let scene = Scene::parked();
        scene.switch(INFERENCE).expect("engine only");
        assert_eq!(scene.world.take_calls(), ["engine start default"]);
        let scene = Scene::parked();
        scene.switch(Target::Wild).expect("VM only");
        assert_eq!(scene.world.take_calls(), ["vm start", "fence open"]);
    }

    #[test]
    fn another_profile_replaces_the_loaded_one() {
        let scene = Scene::inference();
        let status = scene.switch(large()).expect("switched");
        assert_eq!(status.profile.expect("profile").as_str(), "large");
        assert_eq!(
            scene.world.take_calls(),
            [
                "engine park default",
                "engine park large",
                "engine stop default",
                "engine stop large",
                "engine start large"
            ]
        );
        scene.assert_settled(ArbiterState::InferenceActive);
    }

    #[test]
    fn a_nameless_engine_is_replaced_unless_the_journal_proves_its_profile() {
        let mut scene = Scene::inference();
        scene.world.break_with(Fault::EngineOmitsItsProfile);
        scene.switch(INFERENCE).expect("the journal names it");
        assert_eq!(scene.world.take_calls(), Vec::<String>::new());

        let status = scene.switch(large()).expect("replaced");
        assert_eq!(status.profile, Some(slug("large")));
        let calls = scene.world.take_calls();
        assert!(
            calls.contains(&"engine stop default".to_owned()),
            "{calls:?}"
        );
        assert_eq!(calls.last().expect("a call"), "engine start large");
        assert_eq!(scene.world.facts().profile, Some(slug("large")));
        scene.assert_settled(ArbiterState::InferenceActive);

        scene.restart();
        let status = scene.arbiter.reconcile().expect("a settled journal");
        assert_eq!(status.profile, Some(slug("large")));
        scene.world.take_calls();
        scene.switch(large()).expect("already there");
        assert_eq!(scene.world.take_calls(), Vec::<String>::new());
        scene.switch(Target::Wild).expect("released");
        scene.assert_settled(ArbiterState::WildActive);
    }

    #[test]
    fn an_adopted_engine_without_a_name_is_never_taken_for_the_default() {
        let scene = Scene::new(VmState::Stopped, EngineState::Running);
        scene.world.break_with(Fault::EngineOmitsItsProfile);
        let status = scene.arbiter.reconcile().expect("one owner");
        assert_eq!(status.state, ArbiterState::InferenceActive);
        assert_eq!(status.profile, None);
        scene.world.take_calls();
        let status = scene.switch(INFERENCE).expect("replaced");
        assert_eq!(status.profile, Some(slug("default")));
        assert_eq!(
            scene.world.take_calls(),
            [
                "engine park default",
                "engine stop default",
                "engine start default"
            ]
        );
    }

    #[test]
    fn an_adopted_engine_without_a_name_is_stopped_by_the_requested_one() {
        let scene = Scene::new(VmState::Stopped, EngineState::Running);
        scene.world.facts().profile = Some(slug("large"));
        scene.world.break_with(Fault::EngineOmitsItsProfile);
        scene.arbiter.reconcile().expect("one owner");
        scene.world.take_calls();
        let status = scene.switch(large()).expect("replaced");
        assert_eq!(status.profile, Some(slug("large")));
        assert_eq!(
            scene.world.take_calls(),
            [
                "engine park default",
                "engine park large",
                "engine stop default",
                "engine stop large",
                "engine start large"
            ]
        );
        scene.assert_settled(ArbiterState::InferenceActive);
    }

    #[test]
    fn an_interrupted_start_of_another_profile_is_remembered_and_stopped_by_name() {
        let tracked = BTreeSet::from(["default", "large"].map(slug));
        let mut scene = Scene::parked();
        scene.world.break_with(Fault::EngineOmitsItsProfile);
        let started = |scene: &Scene| scene.world.facts().profile == Some(slug("large"));
        for calls_before_crash in 0.. {
            scene.world.facts().calls_before_crash = Some(calls_before_crash);
            let crash = catch_unwind(AssertUnwindSafe(|| scene.switch(large()).is_ok()));
            assert!(crash.is_err(), "the switch ended before the crash");
            if started(&scene) {
                break;
            }
            scene.restart();
            scene.arbiter.reconcile().ok();
            scene.arbiter.recover().expect("nothing was started");
            scene.assert_settled(ArbiterState::Parked);
        }
        scene.world.facts().vm = VmState::Unknown;
        scene.restart();
        assert_fails(scene.arbiter.reconcile(), "faulted", "interrupted in phase");
        assert_fails(scene.arbiter.recover(), "faulted", "engine is running");
        assert_fails(scene.arbiter.recover(), "faulted", "engine is running");
        scene.world.facts().vm = VmState::Stopped;
        scene.restart();
        assert_fails(scene.arbiter.reconcile(), "faulted", "interrupted in phase");
        let status = scene.arbiter.recover().expect("one owner");
        assert_eq!(status.state, ArbiterState::InferenceActive);
        assert_eq!(status.profile, None);
        assert_eq!(scene.world.journal().known_profiles, tracked);
        scene.restart();
        let status = scene.arbiter.reconcile().expect("a settled journal");
        assert_eq!(status.profile, None);
        assert_eq!(scene.world.journal().known_profiles, tracked);

        scene.world.take_calls();
        scene.switch(Target::Wild).expect("released");
        assert_eq!(
            scene.world.take_calls(),
            [
                "engine park default",
                "engine park large",
                "engine stop default",
                "engine stop large",
                "vm start",
                "fence open"
            ]
        );
        scene.assert_settled(ArbiterState::WildActive);
        let journal = scene.world.journal();
        assert_eq!(journal.profile, None);
        assert_eq!(journal.known_profiles, BTreeSet::new());
    }

    #[test]
    fn a_profile_that_keeps_memory_stays_tracked_until_it_is_released() {
        let tracked = BTreeSet::from(["default", "large"].map(slug));
        let mut scene = Scene::parked();
        scene.switch(large()).expect("switched");
        scene.world.break_with(Fault::EngineStopLeavesMemory);
        let reason = "it stopped but holds 4096 bytes";
        assert_fails(scene.switch(Target::Wild), "faulted", reason);
        assert_eq!(scene.world.journal().known_profiles, tracked);
        scene.restart();
        assert_fails(scene.arbiter.reconcile(), "faulted", "interrupted in phase");
        assert_fails(scene.arbiter.recover(), "faulted", reason);
        assert_eq!(scene.world.journal().known_profiles, tracked);
        assert_eq!(scene.world.facts().vm, VmState::Stopped);

        scene.world.facts().memory = 0;
        let status = scene.arbiter.recover().expect("released");
        assert_eq!(status.state, ArbiterState::Parked);
        scene.assert_settled(ArbiterState::Parked);
        assert_eq!(scene.world.journal().known_profiles, BTreeSet::new());
    }

    #[test]
    fn a_parked_resident_engine_resumes_for_inference_and_never_counts_as_released() {
        let scene = Scene::inference();
        scene.world.facts().engine = EngineState::ParkedResident;
        assert!(!scene.arbiter.health().healthy);
        scene.switch(INFERENCE).expect("resumed");
        assert_eq!(scene.world.take_calls(), ["engine resume default"]);

        for fault in [
            Fault::EngineStopOnlyParks,
            Fault::EngineStopLeavesMemory,
            Fault::EngineStopIsIgnored,
            Fault::EngineStopFails,
        ] {
            let scene = Scene::inference();
            scene.world.break_with(fault);
            assert_fails(scene.switch(Target::Wild), "faulted", "inference engine");
            scene.assert_faulted("inference engine");
            assert_eq!(scene.world.facts().vm, VmState::Stopped, "{fault:?}");
            assert_eq!(scene.world.facts().violations, Vec::<String>::new());
        }
    }

    #[test]
    fn a_drain_that_never_finishes_leaves_the_vm_and_reopens_admission() {
        for (fault, turns, reason) in [
            (None, 3, "3 active turns remain"),
            (Some(Fault::TurnProbeFails), 0, "the turn probe is down"),
            (Some(Fault::TurnsPredateTheFence), 0, "predates the closed"),
            (
                Some(Fault::TurnsComeFromAnotherGeneration),
                0,
                "predates the closed",
            ),
            (Some(Fault::FenceCloseFails), 0, "the fence is down"),
            (
                Some(Fault::FenceAcknowledgesAnother),
                0,
                "acknowledged generation",
            ),
        ] {
            for target in [INFERENCE, Target::Parked] {
                let scene = Scene::wild();
                scene.world.facts().active_turns = turns;
                scene.world.facts().faults.extend(fault);
                let generation = scene.arbiter.status().generation;
                assert_fails(scene.switch(target), "drain_timeout", reason);
                assert_eq!(scene.clock.now(), Duration::from_secs(1800));
                scene.assert_settled(ArbiterState::WildActive);
                let status = scene.arbiter.status();
                assert!(status.accepting_turns);
                assert!(status.last_error.expect("error").contains(reason));
                assert_eq!(status.generation, generation + 2);
                assert!(scene.world.facts().is_admitting);
                let calls = scene.world.take_calls();
                assert!(!calls.iter().any(|call| call.contains("vm")), "{calls:?}");
                assert_eq!(calls.last().expect("a call"), "fence open");
            }
        }
    }

    #[test]
    fn a_drain_that_can_never_be_verified_ends_at_once() {
        for (fault, code, reason) in [
            (
                Fault::FenceCloseIsRefused,
                "admission_fence_unverified",
                "the fence token is wrong",
            ),
            (
                Fault::TurnProbeIsRefused,
                "turns_unverified",
                "the turn token is wrong",
            ),
        ] {
            for target in [INFERENCE, Target::Parked] {
                let scene = Scene::wild();
                scene.world.break_with(fault);
                let generation = scene.arbiter.status().generation;
                assert_fails(scene.switch(target.clone()), code, reason);
                assert_eq!(scene.clock.now(), Duration::ZERO);
                assert_eq!(scene.world.take_calls(), ["fence close", "fence open"]);
                scene.assert_settled(ArbiterState::WildActive);
                let status = scene.arbiter.status();
                assert!(status.accepting_turns);
                assert!(status.last_error.expect("error").contains(reason));
                assert_eq!(status.generation, generation + 2);
                assert!(scene.world.facts().is_admitting);

                scene.world.break_with(Fault::FenceOpenFails);
                assert_fails(scene.switch(target), "faulted", "the fence is stuck");
                assert_eq!(scene.clock.now(), Duration::ZERO);
                scene.assert_faulted("the fence is stuck");
            }
            let scene = Scene::wild();
            scene.world.break_with(fault);
            scene.world.facts().vm = VmState::Stopped;
            scene.switch(INFERENCE).expect("nothing is left to drain");
            scene.assert_settled(ArbiterState::InferenceActive);
        }
    }

    #[test]
    fn an_unverifiable_drain_is_refused_before_anything_changes() {
        for (fault, code) in [
            (Fault::TurnProbeIsDisabled, "turns_unverified"),
            (Fault::FenceIsAbsent, "admission_fence_unverified"),
        ] {
            let scene = Scene::wild();
            scene.world.break_with(fault);
            let before = scene.world.journal();
            for target in [INFERENCE, Target::Parked] {
                let refusal = scene.switch(target).expect_err("unverifiable");
                assert_eq!(refusal.code(), code);
            }
            assert_eq!(scene.world.take_calls(), Vec::<String>::new());
            assert_eq!(scene.world.journal(), before);
            assert_eq!(scene.clock.now(), Duration::ZERO);
            scene
                .arbiter
                .switch(INFERENCE, true)
                .expect("a hard stop needs no drain");
            scene.assert_settled(ArbiterState::InferenceActive);
        }
    }

    #[test]
    fn a_hard_stop_overrides_active_turns_and_broken_probes() {
        let scene = Scene::wild();
        scene.world.facts().active_turns = 5;
        scene.world.break_with(Fault::TurnProbeFails);
        scene.world.break_with(Fault::FenceCloseFails);
        scene.arbiter.switch(INFERENCE, true).expect("switched");
        assert_eq!(scene.clock.now(), Duration::ZERO);
        assert_eq!(
            scene.world.take_calls(),
            ["fence close", "vm stop --force", "engine start default"]
        );
        scene.assert_settled(ArbiterState::InferenceActive);
    }

    #[test]
    fn a_vm_lost_while_draining_faults_or_counts_as_drained() {
        let scene = Scene::wild();
        scene.world.facts().active_turns = 1;
        scene.world.break_with(Fault::VmHealthFails);
        assert_fails(scene.switch(INFERENCE), "faulted", "the API does not");
        scene.assert_faulted("the API does not answer");
        assert!(!scene.world.facts().is_admitting);

        let scene = Scene::wild();
        scene.world.facts().active_turns = 1;
        scene.world.facts().vm = VmState::Stopped;
        scene.switch(INFERENCE).expect("nothing is left to drain");
        scene.assert_settled(ArbiterState::InferenceActive);
    }

    #[test]
    fn a_vm_that_does_not_stop_keeps_the_engine_away() {
        for (fault, reason) in [
            (Fault::VmStopFails, "cannot stop"),
            (Fault::VmStopIsIgnored, "running after the stop"),
        ] {
            let scene = Scene::wild();
            scene.world.break_with(fault);
            assert_fails(scene.switch(INFERENCE), "faulted", reason);
            scene.assert_faulted(reason);
            assert_eq!(scene.world.facts().engine, EngineState::Stopped);
        }
    }

    #[test]
    fn a_failed_target_ends_parked_when_its_cleanup_is_verified() {
        for (scene, target, fault, code) in [
            (Scene::wild(), INFERENCE, Fault::EngineStartFails, "engine"),
            (
                Scene::wild(),
                INFERENCE,
                Fault::EngineNeverSettles,
                "engine",
            ),
            (
                Scene::inference(),
                Target::Wild,
                Fault::VmStartFails,
                "hypervisor",
            ),
            (
                Scene::inference(),
                Target::Wild,
                Fault::VmStartLeavesItUnknown,
                "hypervisor",
            ),
        ] {
            scene.world.break_with(fault);
            let error = scene.switch(target.clone()).expect_err("a broken target");
            assert_eq!(error.code(), code, "{fault:?}");
            scene.assert_settled(ArbiterState::Parked);
            let status = scene.arbiter.status();
            assert_eq!(status.last_error, Some(error.to_string()));
            assert_eq!(status.vm.state, VmState::Stopped);
            assert_eq!(scene.world.facts().memory, 0);
            assert!(!scene.world.facts().is_admitting);
            scene.world.repair();
            scene.switch(target).expect("a repaired target");
        }
    }

    #[test]
    fn a_failed_target_without_a_clean_stop_faults() {
        let scene = Scene::wild();
        scene.world.break_with(Fault::EngineNeverSettles);
        scene.world.break_with(Fault::EngineStopIsIgnored);
        assert_fails(scene.switch(INFERENCE), "faulted", "is unhealthy");
        scene.assert_faulted("is unhealthy");

        let scene = Scene::inference();
        scene.world.break_with(Fault::VmStartLeavesItUnknown);
        scene.world.break_with(Fault::VmStopFails);
        assert_fails(scene.switch(Target::Wild), "faulted", "the VM is unknown");
        scene.assert_faulted("the VM is unknown");

        let scene = Scene::inference();
        scene.world.break_with(Fault::FenceOpenFails);
        assert_fails(scene.switch(Target::Wild), "faulted", "the fence is stuck");
        assert_eq!(scene.clock.now(), Duration::ZERO);
        scene.assert_faulted("the fence is stuck");
        assert!(!scene.world.facts().is_admitting);
    }

    #[test]
    fn a_started_vm_gets_time_to_open_admission() {
        let ready_at = Duration::from_secs(30);
        let scene = Scene::inference();
        scene.world.facts().guest_ready_at = ready_at;
        let generation = scene.arbiter.status().generation;
        let status = scene.switch(Target::Wild).expect("the guest came up");
        assert!(status.accepting_turns);
        assert_eq!(status.generation, generation + 2);
        assert_eq!(scene.clock.now(), ready_at);
        let calls = scene.world.take_calls();
        let opened = calls.iter().filter(|call| *call == "fence open").count();
        assert_eq!(opened, 61);
        scene.assert_settled(ArbiterState::WildActive);
    }

    #[test]
    fn a_guest_that_never_opens_admission_faults_after_its_window() {
        let scene = Scene::inference();
        scene.world.facts().guest_ready_at = Duration::MAX;
        let reason = "the guest is booting; gave up after 120s";
        assert_fails(scene.switch(Target::Wild), "faulted", reason);
        let window = Duration::from_secs(120);
        assert_eq!(scene.clock.now(), window);
        let left: Vec<_> = (0..240)
            .map(|poll| window - poll * Duration::from_millis(500))
            .collect();
        assert_eq!(std::mem::take(&mut scene.world.facts().open_windows), left);
        scene.assert_faulted(reason);
        assert!(!scene.world.facts().is_admitting);
        assert_eq!(scene.world.facts().vm, VmState::Running);

        assert_fails(scene.arbiter.recover(), "faulted", "gave up after 0s");
        assert_eq!(scene.clock.now(), window);
        assert_eq!(scene.world.facts().open_windows, [Duration::MAX]);
        scene.world.facts().guest_ready_at = Duration::ZERO;
        scene.arbiter.recover().expect("the guest came up");
        scene.assert_settled(ArbiterState::WildActive);
    }

    #[test]
    fn a_vm_that_dies_while_booting_ends_the_wait() {
        let scene = Scene::inference();
        scene.world.break_with(Fault::VmDiesWhileBooting);
        let reason = "the guest is gone; the VM is stopped (a fake VM)";
        assert_fails(scene.switch(Target::Wild), "faulted", reason);
        assert_eq!(scene.clock.now(), Duration::ZERO);
        scene.assert_faulted(reason);
        let status = scene.arbiter.recover().expect("nothing runs");
        assert_eq!(status.state, ArbiterState::Parked);
    }

    #[test]
    fn a_crash_while_the_guest_boots_is_an_interrupted_opening() {
        let mut scene = Scene::parked();
        scene.world.facts().guest_ready_at = Duration::from_secs(60);
        scene.world.facts().calls_before_crash = Some(40);
        let crash = catch_unwind(AssertUnwindSafe(|| scene.switch(Target::Wild).is_ok()));
        assert!(crash.is_err(), "the switch ended before the crash");
        assert!(scene.clock.now() > Duration::ZERO, "nothing was awaited");
        scene.restart();
        let reason = "interrupted in phase fence_opening";
        assert_fails(scene.arbiter.reconcile(), "faulted", reason);
        scene.assert_faulted(reason);
        assert!(!scene.world.facts().is_admitting);
        scene.clock.sleep(Duration::from_secs(60));
        scene.arbiter.recover().expect("the guest came up");
        scene.assert_settled(ArbiterState::WildActive);
    }

    #[test]
    fn a_vm_that_already_ran_is_not_awaited() {
        let scene = Scene::new(VmState::Running, EngineState::Stopped);
        scene.world.facts().guest_ready_at = Duration::MAX;
        assert_fails(scene.arbiter.reconcile(), "faulted", "is booting");
        assert_eq!(scene.clock.now(), Duration::ZERO);

        let scene = Scene::wild();
        scene.world.facts().active_turns = 1;
        scene.world.facts().guest_ready_at = Duration::MAX;
        assert_fails(scene.switch(INFERENCE), "faulted", "is booting");
        assert_eq!(scene.clock.now(), Duration::from_secs(1800));
    }

    #[test]
    fn unusable_credentials_are_refused_before_anything_changes() {
        let fence = (Fault::FenceCredentialsFail, "admission_fence_unverified");
        let turns = (Fault::TurnCredentialsFail, "turns_unverified");
        for (scene, target, (fault, code)) in [
            (Scene::inference(), Target::Wild, fence),
            (Scene::parked(), Target::Wild, fence),
            (Scene::wild(), INFERENCE, fence),
            (Scene::wild(), Target::Parked, fence),
            (Scene::wild(), INFERENCE, turns),
        ] {
            scene.world.break_with(fault);
            let before = scene.world.journal();
            assert_fails(scene.switch(target.clone()), code, "token is missing");
            assert_eq!(scene.world.take_calls(), Vec::<String>::new());
            assert_eq!(scene.world.journal(), before);
            assert_eq!(scene.clock.now(), Duration::ZERO);
            scene.world.repair();
            scene.switch(target).expect("a repaired token");
        }
        let scene = Scene::wild();
        scene.world.break_with(Fault::FenceCredentialsFail);
        scene
            .arbiter
            .switch(INFERENCE, true)
            .expect("a hard stop needs no token");
        scene.assert_settled(ArbiterState::InferenceActive);
    }

    #[test]
    fn a_switch_away_from_a_running_vm_is_prepared_without_its_fence() {
        for vm in [VmState::Running, VmState::Paused] {
            for target in [INFERENCE, Target::Parked] {
                let mut scene = Scene::inference();
                let before = scene.world.journal();
                let mut facts = scene.world.facts();
                facts.vm = vm;
                facts.engine = EngineState::Stopped;
                facts.memory = 0;
                facts.profile = None;
                facts.faults.insert(Fault::FenceCredentialsFail);
                facts.faults.insert(Fault::FenceCloseIsRefused);
                facts.faults.insert(Fault::FenceOpenFails);
                drop(facts);
                scene.restart();
                scene.arbiter.prepare_switch(&target).expect("one owner");
                assert_fails(
                    scene.switch(target.clone()),
                    "admission_fence_unverified",
                    "token is missing",
                );
                assert_eq!(scene.world.take_calls(), Vec::<String>::new());
                assert_eq!(scene.world.journal(), before);

                scene.restart();
                scene.arbiter.prepare_switch(&target).expect("one owner");
                let status = scene.arbiter.switch(target, true).expect("forced");
                assert_eq!(status.generation, before.generation + 1);
                assert_eq!(status.last_error, None);
                let calls = scene.world.take_calls();
                assert_eq!(calls[..2], ["fence close", "vm stop --force"]);
                scene.assert_settled(status.state);
            }
        }
    }

    #[test]
    fn preparing_a_switch_still_adopts_the_host_and_refuses_a_conflict() {
        let scene = Scene::new(VmState::Running, EngineState::Stopped);
        scene.world.break_with(Fault::FenceCredentialsFail);
        assert_fails(
            scene.arbiter.prepare_switch(&Target::Wild),
            "admission_fence_unverified",
            "token is missing",
        );
        assert_eq!(scene.world.take_calls(), Vec::<String>::new());
        scene.world.repair();
        scene.arbiter.prepare_switch(&Target::Wild).expect("open");
        assert_eq!(scene.world.take_calls(), ["fence close", "fence open"]);
        scene.assert_settled(ArbiterState::WildActive);

        for target in [Target::Wild, INFERENCE, Target::Parked] {
            let mut scene = Scene::wild();
            scene.world.facts().vm = VmState::Stopped;
            scene.restart();
            scene.arbiter.prepare_switch(&target).expect("no owner");
            scene.assert_settled(ArbiterState::Parked);

            let scene = Scene::new(VmState::Running, EngineState::Running);
            let reason = "no clear single owner";
            assert_fails(scene.arbiter.prepare_switch(&target), "faulted", reason);
            scene.assert_faulted(reason);

            let mut scene = Scene::wild();
            scene.world.facts().calls_before_crash = Some(6);
            let crash = catch_unwind(AssertUnwindSafe(|| scene.switch(INFERENCE).is_ok()));
            assert!(crash.is_err(), "the switch ended before the crash");
            scene.restart();
            let reason = "interrupted in phase";
            assert_fails(scene.arbiter.prepare_switch(&target), "faulted", reason);
            scene.assert_faulted(reason);
        }
    }

    #[test]
    fn a_target_that_cannot_start_is_refused_while_the_source_still_runs() {
        let scene = Scene::inference();
        scene.world.break_with(Fault::PreflightFails);
        assert_fails(
            scene.switch(Target::Wild),
            "hypervisor",
            "the table is missing",
        );
        assert_eq!(scene.world.take_calls(), Vec::<String>::new());
        scene.assert_settled(ArbiterState::InferenceActive);

        let scene = Scene::wild();
        scene.world.break_with(Fault::EngineHealthFails);
        assert_fails(scene.switch(INFERENCE), "engine", "no health report");
        assert_eq!(scene.world.take_calls(), Vec::<String>::new());
        scene.assert_settled(ArbiterState::WildActive);
    }

    #[test]
    fn reconciliation_adopts_every_clean_reality() {
        for (vm, engine, state, calls) in [
            (
                VmState::Running,
                EngineState::Stopped,
                ArbiterState::WildActive,
                vec!["fence close", "fence open"],
            ),
            (
                VmState::Paused,
                EngineState::Stopped,
                ArbiterState::WildActive,
                vec!["fence close"],
            ),
            (
                VmState::Stopped,
                EngineState::Running,
                ArbiterState::InferenceActive,
                vec!["fence close"],
            ),
            (
                VmState::Stopped,
                EngineState::ParkedResident,
                ArbiterState::InferenceActive,
                vec!["fence close"],
            ),
            (
                VmState::Stopped,
                EngineState::Stopped,
                ArbiterState::Parked,
                vec!["fence close"],
            ),
        ] {
            let scene = Scene::new(vm, engine);
            let status = scene.arbiter.reconcile().expect("a clean host");
            assert_eq!(status.accepting_turns, vm == VmState::Running);
            assert_eq!(scene.world.take_calls(), calls);
            scene.assert_settled(state);
        }
    }

    #[test]
    fn a_paused_vm_is_resumed_before_admission_opens() {
        let scene = Scene::settled(VmState::Paused, EngineState::Stopped);
        let status = scene.switch(Target::Wild).expect("resumed");
        assert!(status.accepting_turns);
        assert_eq!(scene.world.take_calls(), ["vm resume", "fence open"]);
        scene.assert_settled(ArbiterState::WildActive);
    }

    #[test]
    fn a_vm_that_was_already_there_survives_a_failed_switch_to_wild() {
        for (vm, fault, call, reason) in [
            (
                VmState::Paused,
                Fault::VmResumeFails,
                "vm resume",
                "cannot resume",
            ),
            (
                VmState::Paused,
                Fault::VmResumeIsIgnored,
                "vm resume",
                "it is paused after the start",
            ),
            (
                VmState::Running,
                Fault::VmHealthFails,
                "vm start",
                "the API does not answer",
            ),
        ] {
            let scene = Scene::parked();
            scene.world.facts().vm = vm;
            scene.world.break_with(fault);
            assert_fails(scene.switch(Target::Wild), "faulted", reason);
            assert_eq!(scene.world.take_calls(), [call]);
            assert_eq!(scene.world.facts().vm, vm, "{fault:?}");
            scene.assert_faulted(reason);

            scene.world.repair();
            scene.arbiter.recover().expect("the VM is still there");
            scene.switch(Target::Wild).expect("a repaired VM");
            scene.assert_settled(ArbiterState::WildActive);
            let calls = scene.world.take_calls().join(" ");
            assert!(!calls.contains("vm stop"), "{calls}");
        }
    }

    #[test]
    fn reconciliation_faults_on_any_unclear_owner() {
        for (vm, engine) in [
            (VmState::Running, EngineState::Running),
            (VmState::Paused, EngineState::Running),
            (VmState::Running, EngineState::ParkedResident),
            (VmState::Running, EngineState::Unhealthy),
            (VmState::Running, EngineState::Unknown),
            (VmState::Stopped, EngineState::Unhealthy),
            (VmState::Stopped, EngineState::Unknown),
            (VmState::Unknown, EngineState::Stopped),
            (VmState::Starting, EngineState::Stopped),
            (VmState::Stopping, EngineState::Stopped),
            (VmState::Unknown, EngineState::Running),
        ] {
            let scene = Scene::new(vm, engine);
            let result = scene.arbiter.reconcile();
            assert_fails(result, "faulted", "no clear single owner");
            assert_eq!(scene.world.take_calls(), ["fence close"]);
            scene.assert_faulted("no clear single owner");
            assert_fails(scene.arbiter.recover(), "faulted", "no clear single");
            assert!(!scene.world.facts().is_admitting);
        }
        for fault in [
            Fault::EngineHealthFails,
            Fault::EngineMemoryFails,
            Fault::FenceOpenFails,
        ] {
            let scene = Scene::new(VmState::Running, EngineState::Stopped);
            scene.world.break_with(fault);
            assert_eq!(
                scene.arbiter.reconcile().expect_err("unverified").code(),
                "faulted"
            );
            scene.world.repair();
            scene.arbiter.recover().expect("recovered");
            scene.assert_settled(ArbiterState::WildActive);
        }
    }

    #[test]
    fn a_fence_that_is_down_at_startup_is_reported_without_a_fault() {
        let scene = Scene::new(VmState::Stopped, EngineState::Stopped);
        scene.world.break_with(Fault::FenceCloseFails);
        let status = scene.arbiter.reconcile().expect("a parked host");
        assert_eq!(status.state, ArbiterState::Parked);
        let note = status.last_error.expect("a note");
        assert!(note.contains("the fence is down"), "{note}");
    }

    #[test]
    fn a_restart_follows_the_host_and_reports_the_drift() {
        let mut scene = Scene::wild();
        scene.world.facts().vm = VmState::Stopped;
        assert!(!scene.arbiter.status().accepting_turns);
        assert!(!scene.arbiter.health().healthy);
        scene.restart();
        let status = scene.arbiter.reconcile().expect("the VM is gone");
        assert_eq!(status.state, ArbiterState::Parked);
        let note = status.last_error.expect("a note");
        assert!(note.contains("the journal said wild_active"), "{note}");
    }

    #[test]
    fn a_damaged_journal_faults_until_it_is_recovered() {
        let mut scene = Scene::wild();
        let path = scene.world.sandbox.path("state/journal.json");
        fs::write(&path, b"{\"schema_version\": 1").expect("damage");
        scene.clock.sleep(Duration::from_secs(1));
        scene.restart();
        assert_fails(scene.arbiter.reconcile(), "faulted", "is invalid");
        scene.assert_faulted("is invalid");
        let status = scene.arbiter.recover().expect("recovered");
        assert!(status.accepting_turns);
        scene.assert_settled(ArbiterState::WildActive);
        assert_eq!(status.last_error, None);
    }

    #[test]
    fn recovery_waits_for_the_operator_and_then_adopts_the_host() {
        let mut scene = Scene::new(VmState::Running, EngineState::Running);
        scene.arbiter.reconcile().expect_err("two owners");
        scene.world.facts().vm = VmState::Stopped;
        scene.restart();
        let result = scene.arbiter.reconcile();
        assert_fails(result, "faulted", "no clear single owner");
        let status = scene.arbiter.recover().expect("one owner is left");
        assert_eq!(status.state, ArbiterState::InferenceActive);
        scene.assert_settled(ArbiterState::InferenceActive);
        let generation = scene.world.journal().generation;
        scene.arbiter.recover().expect("nothing to recover");
        assert_eq!(scene.world.journal().generation, generation);
    }

    #[test]
    fn a_crash_at_any_step_faults_closed_and_recovers_to_the_host_state() {
        let mut phases = BTreeSet::new();
        let nameless = Some(Fault::EngineOmitsItsProfile);
        for (vm, engine, target, active_turns, fault) in [
            (VmState::Running, EngineState::Stopped, INFERENCE, 0, None),
            (VmState::Running, EngineState::Stopped, INFERENCE, 1, None),
            (VmState::Running, EngineState::Stopped, large(), 0, None),
            (VmState::Running, EngineState::Stopped, large(), 0, nameless),
            (
                VmState::Running,
                EngineState::Stopped,
                Target::Parked,
                0,
                None,
            ),
            (
                VmState::Stopped,
                EngineState::Running,
                Target::Wild,
                0,
                None,
            ),
            (VmState::Stopped, EngineState::Running, large(), 0, None),
            (VmState::Stopped, EngineState::Running, large(), 0, nameless),
            (
                VmState::Stopped,
                EngineState::Running,
                Target::Parked,
                0,
                None,
            ),
            (
                VmState::Stopped,
                EngineState::Stopped,
                Target::Wild,
                0,
                None,
            ),
            (VmState::Stopped, EngineState::Stopped, INFERENCE, 0, None),
        ] {
            for calls_before_crash in 0.. {
                let mut scene = Scene::settled(vm, engine);
                scene.world.facts().faults.extend(fault);
                scene.world.facts().active_turns = active_turns;
                scene.world.facts().idle_after = Some(Duration::from_secs(1));
                scene.world.facts().calls_before_crash = Some(calls_before_crash);
                let outcome =
                    catch_unwind(AssertUnwindSafe(|| scene.switch(target.clone()).is_ok()));
                if outcome.is_ok() {
                    assert!(calls_before_crash > 5, "{target:?} made few calls");
                    break;
                }
                assert!(
                    scene.switch(Target::Wild).is_err(),
                    "the crashed arbiter still switches"
                );
                let interrupted = scene.world.journal().active_operation;
                let is_named = fault.is_none() || interrupted.is_none();
                scene.world.take_calls();
                scene.restart();
                let reconciled = scene.arbiter.reconcile();
                if let Some(operation) = interrupted {
                    phases.insert(format!("{}", operation.phase));
                    let reason = format!("interrupted in phase {}", operation.phase);
                    assert_fails(reconciled, "faulted", &reason);
                    scene.assert_faulted(&reason);
                    assert_eq!(scene.world.take_calls(), ["fence close"]);
                    assert!(!scene.world.facts().is_admitting);
                    scene.arbiter.recover().expect("a single owner");
                } else {
                    reconciled.expect("nothing was interrupted");
                }
                let facts = scene.world.facts();
                let loaded = facts
                    .profile
                    .clone()
                    .filter(|_| is_named && facts.engine != EngineState::Stopped);
                let expected = match (facts.vm, facts.engine) {
                    (VmState::Running, EngineState::Stopped) => ArbiterState::WildActive,
                    (VmState::Stopped, EngineState::Stopped) => ArbiterState::Parked,
                    (VmState::Stopped, _) => ArbiterState::InferenceActive,
                    owners => panic!("two owners after a crash: {owners:?}"),
                };
                drop(facts);
                scene.assert_settled(expected);
                assert_eq!(scene.arbiter.status().profile, loaded);
                scene.switch(Target::Wild).expect("a recovered host");
                scene.assert_settled(ArbiterState::WildActive);
            }
        }
        let all = [
            Phase::FenceClosing,
            Phase::WaitingForTurns,
            Phase::StoppingSource,
            Phase::VerifyingRelease,
            Phase::StartingTarget,
            Phase::VerifyingTarget,
            Phase::FenceOpening,
        ];
        assert_eq!(phases, all.map(|phase| phase.to_string()).into());
    }

    #[test]
    fn a_journal_that_cannot_be_written_stops_before_the_first_change() {
        let scene = Scene::wild();
        let path = scene.world.sandbox.path("state/journal.json");
        fs::remove_file(&path).expect("remove");
        fs::create_dir(&path).expect("block the journal");
        assert_fails(scene.switch(INFERENCE), "journal", "cannot write");
        assert_eq!(scene.world.take_calls(), Vec::<String>::new());
        assert!(scene.arbiter.status().accepting_turns);
    }

    #[test]
    fn another_process_with_the_host_lock_makes_the_arbiter_busy() {
        let scene = Scene::wild();
        let path = scene.world.sandbox.path("state/host.lock");
        let lock = FileLock::acquire(&path).expect("lockable").expect("free");
        assert_fails(scene.switch(INFERENCE), "busy", "host.lock");
        assert_eq!(scene.world.take_calls(), Vec::<String>::new());
        drop(lock);
        scene.switch(INFERENCE).expect("free again");
    }

    mod concurrent {
        use super::{INFERENCE, assert_fails};
        use crate::arbiter::controller::Target;
        use crate::arbiter::engine::EngineState;
        use crate::arbiter::journal::{ArbiterState, Phase};
        use crate::arbiter::testing::World;
        use crate::host::clock::SystemClock;
        use crate::hypervisor::VmState;
        use std::sync::Arc;
        use std::thread;
        use std::time::{Duration, Instant};

        const PATIENCE: Duration = Duration::from_secs(20);

        #[test]
        fn a_drain_serves_status_refuses_rivals_and_can_be_cancelled() {
            let clock = Arc::new(SystemClock::new());
            let world = World::new(VmState::Running, EngineState::Stopped, clock.clone());
            let mut config = world.sandbox.config.clone();
            config.timeouts.drain_poll_interval_ms = 1;
            config.timeouts.drain_timeout_secs = 10;
            let arbiter = world.controller_with(&config, clock);
            arbiter.reconcile().expect("a clean host");
            assert!(!arbiter.cancel_drain(), "nothing drains yet");
            world.facts().active_turns = 1;

            thread::scope(|scope| {
                let drain = scope.spawn(|| arbiter.switch(INFERENCE, false));
                let begun = Instant::now();
                let status = loop {
                    let status = arbiter.status();
                    let phase = status.active_operation.as_ref().map(|active| active.phase);
                    if phase == Some(Phase::WaitingForTurns) {
                        break status;
                    }
                    assert!(begun.elapsed() < PATIENCE, "the drain never began");
                };
                assert_eq!(status.state, ArbiterState::Draining);
                assert!(status.draining);
                assert!(!status.accepting_turns);
                assert!(arbiter.health().healthy);
                assert_fails(arbiter.switch(INFERENCE, true), "busy", "in progress");
                assert_fails(arbiter.park(true), "busy", "in progress");
                assert_fails(arbiter.recover(), "busy", "in progress");

                let status = arbiter.switch(Target::Wild, false).expect("cancelled");
                assert_eq!(status.state, ArbiterState::WildActive);
                assert!(status.accepting_turns);
                let result = drain.join().expect("the drain thread");
                assert_fails(result, "drain_cancelled", "cancelled");
            });
            assert!(!arbiter.cancel_drain(), "the drain is over");
            assert_eq!(world.facts().violations, Vec::<String>::new());
            assert!(world.facts().is_admitting);
            assert_eq!(world.facts().vm, VmState::Running);
        }
    }
}
