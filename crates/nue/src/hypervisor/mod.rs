mod ch_api;
mod cloud_hypervisor;
mod disk;
mod image_verify;
mod linux_host;
mod process_id;
mod supervisor;
#[cfg(test)]
pub mod testing;
mod vz;

use crate::host::config::{HostConfig, HypervisorKind};
use crate::network::verify::SystemBoundaryVerifier;
use cloud_hypervisor::{CloudHypervisor, DirectIo};
use disk::DiskIdentity;
use linux_host::{IoUringStatus, SystemLinuxHostProbe};
use serde::Serialize;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use supervisor::Supervisor;
use vz::VirtualizationFramework;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VmState {
    Stopped,
    Starting,
    Running,
    Paused,
    Stopping,
    Unknown,
}

impl fmt::Display for VmState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Stopping => "stopping",
            Self::Unknown => "unknown",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VmStatus {
    pub state: VmState,
    pub pid: Option<u32>,
    pub detail: String,
}

impl VmStatus {
    pub fn stopped() -> Self {
        Self {
            state: VmState::Stopped,
            pid: None,
            detail: "no VM runs".to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VmHealth {
    pub healthy: bool,
    pub state: VmState,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StopMethod {
    AlreadyStopped,
    PowerButton,
    ApiShutdown,
    Terminated,
    Killed,
}

impl fmt::Display for StopMethod {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::AlreadyStopped => "it did not run",
            Self::PowerButton => "by its power button",
            Self::ApiShutdown => "through the hypervisor API",
            Self::Terminated => "with SIGTERM",
            Self::Killed => "with SIGKILL",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub id: &'static str,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Preflight {
    pub checks: Vec<Check>,
    pub warnings: Vec<String>,
    pub command: Option<Vec<String>>,
    pub direct_io: Option<DirectIo>,
    pub io_uring: Option<IoUringStatus>,
    pub disk: Option<DiskIdentity>,
}

impl Preflight {
    fn record(&mut self, id: &'static str, outcome: Result<String, String>) {
        let (ok, detail) = match outcome {
            Ok(detail) => (true, detail),
            Err(problem) => (false, problem),
        };
        self.checks.push(Check { id, ok, detail });
    }

    pub fn problems(&self) -> Vec<String> {
        self.checks
            .iter()
            .filter(|check| !check.ok)
            .map(|check| format!("{}: {}", check.id, check.detail))
            .collect()
    }

    pub fn require(&self) -> Result<(), String> {
        let problems = self.problems();
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }
}

pub trait HypervisorDriver: Send + Sync {
    fn plan(&self) -> Preflight;
    fn preflight(&self) -> Preflight;
    fn start(&self) -> Result<VmStatus, String>;
    fn stop(&self, timeout: Duration, force: bool) -> Result<StopMethod, String>;
    fn pause(&self) -> Result<VmStatus, String>;
    fn resume(&self) -> Result<VmStatus, String>;
    fn status(&self) -> Result<VmStatus, String>;
    fn health(&self) -> Result<VmHealth, String>;
}

pub fn system_driver(config: &HostConfig) -> Arc<dyn HypervisorDriver> {
    let verifier = SystemBoundaryVerifier::new();
    match config.hypervisor.kind {
        HypervisorKind::CloudHypervisor => {
            let machine = CloudHypervisor::new(config, SystemLinuxHostProbe);
            Arc::new(Supervisor::new(config, machine, verifier))
        }
        HypervisorKind::VirtualizationFramework => {
            let machine = VirtualizationFramework::new(config);
            Arc::new(Supervisor::new(config, machine, verifier))
        }
    }
}
