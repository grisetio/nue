use super::devtools::{BrowserKind, exercise_browser};
use crate::doctor::{CheckResult, Probe, Verdict};
use std::path::{Path, PathBuf};

const CHROME_PROGRAMS: [&str; 2] = ["google-chrome-stable", "google-chrome"];
const GUI_TOOLS: [&str; 6] = [
    "xdotool", "import", "xwininfo", "xmodmap", "Xvnc", "openbox",
];
const PLAYWRIGHT_VARIABLE: &str = "PLAYWRIGHT_BROWSERS_PATH";

struct PlaywrightLayout {
    kind: BrowserKind,
    label: &'static str,
    build_prefix: &'static str,
    executables: &'static [(&'static str, &'static str)],
}

const PLAYWRIGHT_LAYOUTS: [PlaywrightLayout; 2] = [
    PlaywrightLayout {
        kind: BrowserKind::Full,
        label: "Chromium",
        build_prefix: "chromium-",
        executables: &[
            ("chrome-linux", "chrome"),
            (
                "chrome-mac",
                "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            ),
            ("chrome-mac", "Chromium.app/Contents/MacOS/Chromium"),
        ],
    },
    PlaywrightLayout {
        kind: BrowserKind::HeadlessShell,
        label: "headless shell",
        build_prefix: "chromium_headless_shell-",
        executables: &[
            ("chrome-headless-shell-", "chrome-headless-shell"),
            ("chrome-linux", "headless_shell"),
            ("chrome-mac", "headless_shell"),
        ],
    },
];

pub fn browser(probe: &Probe) -> CheckResult {
    let program = CHROME_PROGRAMS
        .iter()
        .find_map(|name| probe.backend.find_program(name))
        .ok_or_else(|| format!("{} is not on PATH", CHROME_PROGRAMS.join(" or ")))?;
    exercise_browser(probe, &program, BrowserKind::Full)
        .map_err(|problem| format!("{}: {problem}", program.display()))?;
    Ok(Verdict::Healthy(format!(
        "{} draws frames and takes clicks",
        program.display()
    )))
}

struct PlaywrightBuild {
    label: String,
    program: PathBuf,
    kind: BrowserKind,
}

pub fn playwright(probe: &Probe) -> CheckResult {
    let root = playwright_root(probe)?;
    let builds = newest_builds(probe, &root);
    if builds.is_empty() {
        return Err(format!("no Playwright Chromium in {}", root.display()));
    }
    let mut labels = Vec::new();
    for build in builds {
        exercise_browser(probe, &build.program, build.kind)
            .map_err(|problem| format!("{}: {problem}", build.label))?;
        labels.push(build.label);
    }
    Ok(Verdict::Healthy(format!(
        "{} draws frames and takes clicks",
        labels.join(" and ")
    )))
}

fn playwright_root(probe: &Probe) -> Result<PathBuf, String> {
    let configured = probe
        .backend
        .variable(PLAYWRIGHT_VARIABLE)
        .filter(|root| root != "0");
    if let Some(root) = configured {
        return Ok(root.into());
    }
    let cache = if probe.backend.is_linux() {
        ".cache"
    } else {
        "Library/Caches"
    };
    Ok(probe
        .backend
        .account()?
        .home
        .join(cache)
        .join("ms-playwright"))
}

fn newest_builds(probe: &Probe, root: &Path) -> Vec<PlaywrightBuild> {
    let names = probe.backend.list(root).unwrap_or_default();
    PLAYWRIGHT_LAYOUTS
        .iter()
        .filter_map(|layout| {
            names
                .iter()
                .filter_map(|name| {
                    let revision: u64 = name.strip_prefix(layout.build_prefix)?.parse().ok()?;
                    let program = find_executable(probe, &root.join(name), layout)?;
                    Some((revision, program))
                })
                .max()
                .map(|(revision, program)| PlaywrightBuild {
                    label: format!("Playwright {} {revision}", layout.label),
                    program,
                    kind: layout.kind,
                })
        })
        .collect()
}

fn find_executable(probe: &Probe, build: &Path, layout: &PlaywrightLayout) -> Option<PathBuf> {
    let directories = probe.backend.list(build).ok()?;
    layout.executables.iter().find_map(|(prefix, executable)| {
        directories
            .iter()
            .filter(|directory| directory.starts_with(prefix))
            .map(|directory| build.join(directory).join(executable))
            .find(|program| {
                probe
                    .backend
                    .entry(program)
                    .is_ok_and(|entry| entry.is_some_and(|entry| entry.executable))
            })
    })
}

pub fn gui_tools(probe: &Probe) -> CheckResult {
    let missing: Vec<&str> = GUI_TOOLS
        .into_iter()
        .filter(|name| probe.backend.find_program(name).is_none())
        .collect();
    if missing.is_empty() {
        Ok(Verdict::Healthy(GUI_TOOLS.join(", ")))
    } else {
        Err(format!("not on PATH: {}", missing.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::GUI_TOOLS;
    use crate::doctor::Status;
    use crate::doctor::mock::{BrowserFault, assert_check};

    const PLAYWRIGHT_CHROME: &str =
        "/home/agent/.cache/ms-playwright/chromium-1200/chrome-linux64/chrome";
    const PLAYWRIGHT_SHELL: &str = "/home/agent/.cache/ms-playwright/chromium_headless_shell-1200/chrome-headless-shell-linux64/chrome-headless-shell";

    #[test]
    fn chrome_is_found_under_either_name() {
        assert_check("screen.browser", Status::Ok, "google-chrome-stable", |_| {});
        assert_check(
            "screen.browser",
            Status::Ok,
            "/usr/bin/google-chrome",
            |backend| {
                backend.remove("/usr/bin/google-chrome-stable");
                backend.program("google-chrome");
            },
        );
        assert_check("screen.browser", Status::Fail, "not on PATH", |backend| {
            backend.remove("/usr/bin/google-chrome-stable");
        });
    }

    #[test]
    fn both_browsers_must_pass_the_devtools_probe() {
        for (check, program) in [
            ("screen.browser", "/usr/bin/google-chrome-stable"),
            ("screen.playwright", PLAYWRIGHT_CHROME),
            ("screen.playwright", PLAYWRIGHT_SHELL),
        ] {
            for (fault, detail) in [
                (BrowserFault::DoesNotStart, "cannot start"),
                (
                    BrowserFault::Crashes,
                    "Target.createTarget: the connection closed",
                ),
                (BrowserFault::RejectsCalls, "the browser replied"),
                (
                    BrowserFault::NoAnimationFrames,
                    "fewer than two animation frames",
                ),
                (
                    BrowserFault::NoTrustedClick,
                    "did not receive a trusted click",
                ),
                (BrowserFault::DoesNotExit, "still running"),
            ] {
                assert_check(check, Status::Fail, detail, |backend| {
                    backend.break_browser(program, fault);
                });
            }
        }
    }

    #[test]
    fn a_broken_browser_does_not_affect_the_other_check() {
        assert_check("screen.browser", Status::Ok, "clicks", |backend| {
            backend.break_browser(PLAYWRIGHT_CHROME, BrowserFault::Crashes);
        });
        assert_check("screen.playwright", Status::Ok, "clicks", |backend| {
            backend.break_browser("/usr/bin/google-chrome-stable", BrowserFault::Crashes);
        });
    }

    #[test]
    fn playwright_uses_the_newest_complete_build() {
        assert_check(
            "screen.playwright",
            Status::Ok,
            "Chromium 1200",
            |backend| {
                backend.executable(
                    "/home/agent/.cache/ms-playwright/chromium-900/chrome-linux/chrome",
                );
                backend.directory("/home/agent/.cache/ms-playwright/chromium-1300/chrome-linux");
            },
        );
        assert_check(
            "screen.playwright",
            Status::Ok,
            "Chromium 1201",
            |backend| {
                backend
                    .variables
                    .insert("PLAYWRIGHT_BROWSERS_PATH", "/opt/browsers".into());
                backend.executable("/opt/browsers/chromium-1201/chrome-linux/chrome");
            },
        );
    }

    #[test]
    fn a_missing_playwright_chromium_fails() {
        assert_check(
            "screen.playwright",
            Status::Fail,
            "no Playwright",
            |backend| {
                backend.remove(PLAYWRIGHT_CHROME);
                backend.remove(PLAYWRIGHT_SHELL);
            },
        );
        assert_check("screen.playwright", Status::Fail, "/opt/none", |backend| {
            backend
                .variables
                .insert("PLAYWRIGHT_BROWSERS_PATH", "/opt/none".into());
        });
    }

    #[test]
    fn every_gui_tool_is_required() {
        assert_check("screen.gui-tools", Status::Ok, "xdotool", |_| {});
        for name in GUI_TOOLS {
            assert_check("screen.gui-tools", Status::Fail, name, |backend| {
                backend.remove(&format!("/usr/bin/{name}"));
            });
        }
    }
}
