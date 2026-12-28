mod admission;
mod controller;
mod engine;
mod guest;
mod journal;
mod server;
#[cfg(test)]
mod testing;
mod turns;

use crate::host::clock::SystemClock;
use crate::host::config::HostConfig;
use crate::host::state::{FileLock, StateDirectory};
use crate::hypervisor::{HypervisorDriver, system_driver};
use admission::AdmissionFence;
use controller::ArbiterController;
use engine::{CommandInferenceEngine, EngineView, InferenceEngine};
use journal::{ArbiterState, JournalStore};
use serde_json::Value as Json;
use server::{ArbiterServer, shutdown_on_signals};
use std::fmt;
use std::io::{self, Write};
use std::sync::Arc;
use turns::ActiveTurnProbe;

pub use controller::Target;
pub use server::Command;

type SystemArbiter = ArbiterController<
    dyn HypervisorDriver,
    dyn InferenceEngine,
    dyn ActiveTurnProbe,
    dyn AdmissionFence,
    SystemClock,
>;

fn system_arbiter(config: &HostConfig) -> SystemArbiter {
    let clock = Arc::new(SystemClock::new());
    ArbiterController::new(
        config,
        system_driver(config),
        Arc::new(CommandInferenceEngine::new(config)),
        turns::probe(config, clock.clone()),
        admission::fence(config),
        clock,
    )
}

pub fn claim(config: &HostConfig) -> Result<Option<FileLock>, String> {
    let state = StateDirectory::new(&config.host.state_dir);
    state.ensure()?;
    FileLock::acquire(&state.arbiter_lock())
}

pub fn require_vm_may_start(config: &HostConfig) -> Result<(), String> {
    let store = JournalStore::new(StateDirectory::new(&config.host.state_dir).journal());
    if let Some(journal) = store.load()? {
        if let Some(interruption) = journal.interruption() {
            return Err(format!("{interruption}; run nue arbiter recover"));
        }
        match journal.state {
            ArbiterState::InferenceActive => {
                return Err("inference owns this host; use `nue arbiter switch`".to_owned());
            }
            ArbiterState::Faulted => {
                return Err(format!(
                    "the arbiter is faulted: {}; run nue arbiter recover",
                    journal.last_error.unwrap_or_default()
                ));
            }
            _ => {}
        }
    }
    let engine = EngineView::probe(&CommandInferenceEngine::new(config));
    if engine.is_released() {
        Ok(())
    } else {
        Err(format!(
            "{}, so no VM may run; use `nue arbiter switch`",
            engine.describe()
        ))
    }
}

pub fn ask(config: &HostConfig, command: &Command) -> Result<(u16, Json), String> {
    let state = StateDirectory::new(&config.host.state_dir);
    if FileLock::is_held(&state.arbiter_lock())? {
        let socket = config.arbiter.socket_path.as_path();
        let response = command
            .send(socket, &config.timeouts)
            .map_err(|problem| format!("another arbiter runs, but {problem}"))?;
        return Ok((response.status, response.json()?));
    }
    let arbiter = system_arbiter(config);
    if matches!(command, Command::Status | Command::Health) {
        arbiter.load();
        return Ok(command.run(&arbiter));
    }
    let _claim = claim(config)?.ok_or("another arbiter just started; try again")?;
    let prepared = match command {
        Command::Switch { target, .. } => arbiter.prepare_switch(target),
        _ => arbiter.reconcile().map(drop),
    };
    match prepared {
        Err(problem) if *command != Command::Recover => Err(problem.to_string()),
        _ => Ok(command.run(&arbiter)),
    }
}

fn log(message: &str) {
    let _ = writeln!(io::stderr(), "nue arbiter: {message}");
}

pub fn serve(config: &HostConfig, max_requests: Option<usize>) -> Result<(), String> {
    let _claim = claim(config)?.ok_or("another arbiter is active on this host")?;
    let stop = shutdown_on_signals();
    let server = ArbiterServer::bind(config, max_requests)?;
    let arbiter = system_arbiter(config);
    match arbiter.reconcile() {
        Ok(status) => log(&format!("the host is {}", status.state)),
        Err(problem) if problem.is_conflict() => return Err(problem.to_string()),
        Err(problem) => log(&problem.to_string()),
    }
    log(&format!(
        "listening on {}",
        server.addresses().join(" and ")
    ));
    server.serve(&arbiter, stop, &log)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArbiterError {
    Busy(String),
    DrainTimeout(String),
    DrainCancelled,
    TurnsUnverified(String),
    AdmissionFenceUnverified(String),
    Hypervisor(String),
    Engine(String),
    Journal(String),
    Faulted(String),
}

impl ArbiterError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Busy(_) => "busy",
            Self::DrainTimeout(_) => "drain_timeout",
            Self::DrainCancelled => "drain_cancelled",
            Self::TurnsUnverified(_) => "turns_unverified",
            Self::AdmissionFenceUnverified(_) => "admission_fence_unverified",
            Self::Hypervisor(_) => "hypervisor",
            Self::Engine(_) => "engine",
            Self::Journal(_) => "journal",
            Self::Faulted(_) => "faulted",
        }
    }

    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Busy(_) | Self::DrainCancelled)
    }
}

impl fmt::Display for ArbiterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy(reason) => write!(formatter, "the arbiter is busy: {reason}"),
            Self::DrainTimeout(reason) => {
                write!(formatter, "the drain timed out, so the VM stays: {reason}")
            }
            Self::DrainCancelled => write!(formatter, "the drain was cancelled, so the VM stays"),
            Self::TurnsUnverified(reason) => {
                write!(formatter, "active turns cannot be verified: {reason}")
            }
            Self::AdmissionFenceUnverified(reason) => {
                write!(formatter, "the admission fence is unverified: {reason}")
            }
            Self::Hypervisor(reason) => write!(formatter, "the VM failed: {reason}"),
            Self::Engine(reason) => write!(formatter, "the inference engine failed: {reason}"),
            Self::Journal(reason) => write!(formatter, "the journal failed: {reason}"),
            Self::Faulted(reason) => write!(
                formatter,
                "the arbiter is faulted: {reason}; fix the host, then run nue arbiter recover"
            ),
        }
    }
}
