mod boot;
mod desktop_mcp;
mod devtools;
mod direnv;
mod jobs;
mod limits;
mod providers;
mod runtime;
mod sandbox;
mod screen;
mod spaces;
mod storage;

use super::{Check, CheckResult, Probe};

const fn linux(id: &'static str, run: fn(&Probe) -> CheckResult) -> Check {
    Check {
        id,
        linux_only: true,
        mandatory: true,
        run,
    }
}

const fn portable(id: &'static str, run: fn(&Probe) -> CheckResult) -> Check {
    Check {
        id,
        linux_only: false,
        mandatory: true,
        run,
    }
}

pub const CHECKS: [Check; 21] = [
    linux("boot.kernel", boot::kernel),
    portable("boot.clock", boot::clock),
    linux("boot.time-sync", boot::time_sync),
    linux("storage.xfs-reflink", storage::xfs_reflink),
    linux("storage.single-mount", storage::single_mount),
    linux("storage.swap", storage::swap),
    linux("limits.sysctls", limits::sysctls),
    portable("limits.nofile", limits::open_files),
    linux("sandbox.sudo", sandbox::sudo),
    linux("sandbox.userns", sandbox::user_namespaces),
    portable("runtime.docker", runtime::docker),
    portable("runtime.nix", runtime::nix),
    portable("screen.browser", screen::browser),
    portable("screen.playwright", screen::playwright),
    linux("screen.spaces", spaces::spaces),
    linux("screen.gui-tools", screen::gui_tools),
    linux("screen.desktop-mcp", desktop_mcp::desktop_mcp),
    portable("env.direnv", direnv::direnv),
    linux("jobs.user-services", jobs::user_services),
    portable("jobs.orphans", jobs::orphans),
    portable("providers.clis", providers::clis),
];
