use super::VmState;
use crate::host::http::{Call, Endpoint, Response};
use crate::host::values::HostPath;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::time::Duration;

const API_ROOT: &str = "/api/v1";

pub struct CloudHypervisorApi {
    endpoint: Endpoint,
    timeout: Duration,
}

#[derive(Debug, Deserialize)]
struct Ping {
    pid: i64,
}

#[derive(Debug, Deserialize)]
struct Info {
    state: MachineState,
}

#[derive(Debug, Clone, Copy, Deserialize)]
enum MachineState {
    Created,
    Running,
    Shutdown,
    Paused,
    BreakPoint,
}

impl From<MachineState> for VmState {
    fn from(state: MachineState) -> Self {
        match state {
            MachineState::Created => Self::Starting,
            MachineState::Running => Self::Running,
            MachineState::Shutdown => Self::Stopping,
            MachineState::Paused | MachineState::BreakPoint => Self::Paused,
        }
    }
}

impl CloudHypervisorApi {
    pub fn new(socket: &HostPath, timeout: Duration) -> Self {
        Self {
            endpoint: Endpoint::Unix(socket.as_path().to_owned()),
            timeout,
        }
    }

    fn call(&self, method: &str, command: &str) -> Result<Response, String> {
        Call {
            endpoint: &self.endpoint,
            method,
            target: &format!("{API_ROOT}/{command}"),
            token: None,
            body: None,
            timeout: self.timeout,
        }
        .require_success()
        .map_err(String::from)
    }

    fn get<T: DeserializeOwned>(&self, command: &str) -> Result<T, String> {
        let document = self.call("GET", command)?.json()?;
        serde_json::from_value(document)
            .map_err(|error| format!("{command} answered unexpected JSON: {error}"))
    }

    fn put(&self, command: &str) -> Result<(), String> {
        self.call("PUT", command).map(drop)
    }

    pub fn state(&self, pid: u32) -> Result<VmState, String> {
        let ping: Ping = self.get("vmm.ping")?;
        if ping.pid != i64::from(pid) {
            return Err(format!(
                "{} is served by process {}, not the recorded process {pid}",
                self.endpoint, ping.pid
            ));
        }
        self.get::<Info>("vm.info").map(|info| info.state.into())
    }

    pub fn pause(&self) -> Result<(), String> {
        self.put("vm.pause")
    }

    pub fn resume(&self) -> Result<(), String> {
        self.put("vm.resume")
    }

    pub fn press_power_button(&self) -> Result<(), String> {
        self.put("vm.power-button")
    }

    pub fn power_off(&self) -> Result<(), String> {
        let guest = self.put("vm.shutdown");
        self.put("vmm.shutdown").map_err(|problem| match guest {
            Ok(()) => problem,
            Err(guest) => format!("{guest}; {problem}"),
        })
    }
}
