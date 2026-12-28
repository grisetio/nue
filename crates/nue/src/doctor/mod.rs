pub mod backend;
mod checks;
#[cfg(test)]
mod mock;
mod process;
pub mod system;

use crate::image::version::MinimumKernel;
use backend::DoctorBackend;
use checks::CHECKS;
use serde::Serialize;
use std::path::PathBuf;

const REPORT_SCHEMA_VERSION: u64 = 1;

#[derive(Debug, Clone)]
pub struct Options {
    pub promote: bool,
    pub skip_network: bool,
    pub minimum_kernel: MinimumKernel,
    pub work_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warn,
    Fail,
    Skip,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skip => "skip",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Healthy(String),
    Suspect(String),
    Skipped(String),
}

pub type CheckResult = Result<Verdict, String>;

pub struct Probe<'a> {
    pub backend: &'a dyn DoctorBackend,
    pub options: &'a Options,
}

pub struct Check {
    pub id: &'static str,
    pub linux_only: bool,
    pub mandatory: bool,
    pub run: fn(&Probe) -> CheckResult,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub id: &'static str,
    pub group: &'static str,
    pub mandatory: bool,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub ok: usize,
    pub warn: usize,
    pub fail: usize,
    pub skip: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema_version: u64,
    pub platform: String,
    pub promotion_eligible: bool,
    pub diagnostic_only: bool,
    pub ok: bool,
    pub summary: Summary,
    pub checks: Vec<Finding>,
}

pub fn examine(backend: &dyn DoctorBackend, options: &Options) -> Report {
    let probe = Probe { backend, options };
    let findings = CHECKS.iter().map(|check| evaluate(&probe, check)).collect();
    Report::new(backend.platform(), backend.is_linux(), options, findings)
}

fn evaluate(probe: &Probe, check: &Check) -> Finding {
    let result = if check.linux_only && !probe.backend.is_linux() {
        Ok(Verdict::Skipped("Linux only".to_owned()))
    } else {
        (check.run)(probe)
    };
    let (status, detail) = match result {
        Ok(Verdict::Healthy(detail)) => (Status::Ok, detail),
        Ok(Verdict::Suspect(detail)) => (Status::Warn, detail),
        Ok(Verdict::Skipped(detail)) => (Status::Skip, detail),
        Err(detail) => (Status::Fail, detail),
    };
    Finding {
        id: check.id,
        group: check
            .id
            .split_once('.')
            .map_or(check.id, |(group, _)| group),
        mandatory: check.mandatory,
        status,
        detail,
    }
}

impl Report {
    fn new(platform: String, is_linux: bool, options: &Options, checks: Vec<Finding>) -> Self {
        let count = |status| {
            checks
                .iter()
                .filter(|finding| finding.status == status)
                .count()
        };
        let summary = Summary {
            ok: count(Status::Ok),
            warn: count(Status::Warn),
            fail: count(Status::Fail),
            skip: count(Status::Skip),
        };
        let mut mandatory = checks.iter().filter(|finding| finding.mandatory).peekable();
        let promotion_eligible = is_linux
            && !options.skip_network
            && mandatory.peek().is_some()
            && mandatory.all(|finding| finding.status == Status::Ok)
            && summary.fail == 0;
        Self {
            schema_version: REPORT_SCHEMA_VERSION,
            platform,
            promotion_eligible,
            diagnostic_only: options.skip_network,
            ok: summary.fail == 0 && (!options.promote || promotion_eligible),
            summary,
            checks,
        }
    }

    pub fn describe(&self) -> String {
        let width = self
            .checks
            .iter()
            .map(|finding| finding.id.len())
            .max()
            .unwrap_or(0);
        let mut lines: Vec<String> = self
            .checks
            .iter()
            .map(|finding| {
                let status = finding.status.as_str();
                format!("{status:<4}  {:<width$}  {}", finding.id, finding.detail)
            })
            .collect();
        let Summary {
            ok,
            warn,
            fail,
            skip,
        } = self.summary;
        lines.push(format!(
            "\n{ok} ok, {warn} warn, {fail} fail, {skip} skip on {}",
            self.platform
        ));
        lines.push(
            if self.promotion_eligible {
                "This image can be promoted."
            } else {
                "This image cannot be promoted."
            }
            .to_owned(),
        );
        lines.join("\n") + "\n"
    }
}

#[cfg(test)]
mod tests {
    use super::mock::{MockBackend, options};
    use super::{Options, Report, Status, examine};
    use std::collections::BTreeSet;

    fn examine_mock(
        adjust_backend: impl FnOnce(&mut MockBackend),
        adjust_options: impl FnOnce(&mut Options),
    ) -> Report {
        let mut backend = MockBackend::healthy();
        adjust_backend(&mut backend);
        let mut options = options();
        adjust_options(&mut options);
        examine(&backend, &options)
    }

    fn leave<T>(_: &mut T) {}

    #[test]
    fn a_healthy_machine_can_be_promoted() {
        let report = examine_mock(leave, |options| options.promote = true);
        let unhealthy: Vec<_> = report
            .checks
            .iter()
            .filter(|finding| finding.status != Status::Ok)
            .collect();
        assert!(unhealthy.is_empty(), "{unhealthy:#?}");
        assert!(report.ok && report.promotion_eligible && !report.diagnostic_only);
        assert_eq!(report.summary.ok, 21);
    }

    #[test]
    fn the_report_lists_every_contract_check_once() {
        let report = examine_mock(leave, leave);
        let ids: Vec<&str> = report.checks.iter().map(|finding| finding.id).collect();
        assert_eq!(
            ids,
            [
                "boot.kernel",
                "boot.clock",
                "boot.time-sync",
                "storage.xfs-reflink",
                "storage.single-mount",
                "storage.swap",
                "limits.sysctls",
                "limits.nofile",
                "sandbox.sudo",
                "sandbox.userns",
                "runtime.docker",
                "runtime.nix",
                "screen.browser",
                "screen.playwright",
                "screen.spaces",
                "screen.gui-tools",
                "screen.desktop-mcp",
                "env.direnv",
                "jobs.user-services",
                "jobs.orphans",
                "providers.clis",
            ]
        );
        assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), ids.len());
        assert!(report.checks.iter().all(|finding| finding.mandatory));
    }

    #[test]
    fn a_warning_passes_a_plain_run_but_blocks_promotion() {
        let leak = |backend: &mut MockBackend| backend.add_orphan("node", "node vite --port 3000");
        let plain = examine_mock(leak, leave);
        assert_eq!((plain.summary.warn, plain.summary.fail), (1, 0));
        assert!(plain.ok && !plain.promotion_eligible);
        let promoted = examine_mock(leak, |options| options.promote = true);
        assert!(!promoted.ok && !promoted.promotion_eligible);
    }

    #[test]
    fn a_failure_fails_every_run() {
        let break_sudo = |backend: &mut MockBackend| backend.fail_command("sudo -n true");
        for promote in [false, true] {
            let report = examine_mock(break_sudo, |options| options.promote = promote);
            assert_eq!(report.summary.fail, 1);
            assert!(!report.ok && !report.promotion_eligible);
        }
    }

    #[test]
    fn skipping_the_network_is_diagnostic_only() {
        let report = examine_mock(leave, |options| options.skip_network = true);
        assert!(report.ok && report.diagnostic_only && !report.promotion_eligible);
        assert_eq!(report.summary.skip, 1);
        let forced = examine_mock(leave, |options| {
            options.skip_network = true;
            options.promote = true;
        });
        assert!(!forced.ok && !forced.promotion_eligible);
    }

    #[test]
    fn other_systems_skip_linux_checks_and_cannot_be_promoted() {
        let report = examine_mock(
            |backend| {
                let browsers = "/home/agent/.cache/ms-playwright".to_owned();
                backend.linux = false;
                backend
                    .variables
                    .insert("PLAYWRIGHT_BROWSERS_PATH", browsers);
            },
            |options| options.promote = true,
        );
        assert!(!report.ok && !report.promotion_eligible);
        let skipped = report
            .checks
            .iter()
            .filter(|finding| finding.detail == "Linux only")
            .count();
        assert_eq!(skipped, 12);
        assert_eq!(report.summary.fail, 0, "{:#?}", report.checks);
    }

    #[test]
    fn the_json_report_has_the_contract_fields() {
        let report = serde_json::json!(examine_mock(leave, leave));
        let keys: BTreeSet<&str> = report
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from([
                "checks",
                "diagnostic_only",
                "ok",
                "platform",
                "promotion_eligible",
                "schema_version",
                "summary",
            ])
        );
        assert_eq!(report["schema_version"], 1);
        assert_eq!(report["checks"][0]["group"], "boot");
        assert_eq!(report["checks"][0]["status"], "ok");
        assert_eq!(report["summary"]["ok"], 21);
    }

    #[test]
    fn the_text_report_states_the_promotion_result() {
        let text = examine_mock(leave, leave).describe();
        assert!(text.contains("21 ok, 0 warn, 0 fail, 0 skip"), "{text}");
        assert!(text.ends_with("This image can be promoted.\n"));
    }
}
