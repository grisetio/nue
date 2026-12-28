use crate::doctor::backend::{Endpoint, EntryKind, Invocation, Session};
use crate::doctor::{CheckResult, Probe, Verdict};
use crate::image::manifest::{SPACES_DIR, SPACES_SOCKET};
use serde_json::{Value as Json, json};
use std::path::Path;
use std::time::Duration;

const FIRST_DISPLAY: u64 = 100;
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
const CREATE_TIMEOUT: Duration = Duration::from_secs(40);
const RELEASE_POLL: Duration = Duration::from_millis(250);
const RELEASE_POLLS: u32 = 60;
const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
const PNG_HEADER_BYTES: usize = 24;
const INPUT_TIMEOUT_SECONDS: u64 = 30;
const TYPED_KEYS: [&str; 3] = ["n", "u", "e"];
const INPUT_SCRIPT: &str = r#"
set -eu
events=$1
shift
xev -geometry 400x300+200+200 -event button -event keyboard >"$events" 2>&1 &
viewer=$!
trap 'kill "$viewer" 2>/dev/null || :' EXIT
window=$(xdotool search --sync --onlyvisible --name '^Event Tester$' | head -n 1)
xdotool windowfocus --sync "$window"
eval "$(xdotool getwindowgeometry --shell "$window")"
xdotool mousemove $((X + WIDTH / 2)) $((Y + HEIGHT / 2)) click 1
xdotool key --delay 50 "$@"
for last; do :; done
tries=0
until grep -q "keysym 0x[0-9a-f]*, $last)" "$events" || [ "$tries" -ge 50 ]; do
  tries=$((tries + 1))
  sleep 0.1
done
cat "$events"
"#;

pub fn spaces(probe: &Probe) -> CheckResult {
    check_ownership(probe)?;
    let live = live_spaces(probe)?;
    for number in &live {
        check_live_display(probe, *number)?;
    }
    exercise_private_screen(probe)?;
    Ok(Verdict::Healthy(format!(
        "{} live screens answer; a private screen drew, took input and closed",
        live.len()
    )))
}

fn check_ownership(probe: &Probe) -> Result<(), String> {
    let uid = probe.backend.account()?.uid;
    for (path, kind) in [
        (SPACES_DIR, EntryKind::Directory),
        (SPACES_SOCKET, EntryKind::Socket),
    ] {
        let entry = probe
            .backend
            .entry(Path::new(path))
            .map_err(|error| format!("cannot inspect {path}: {error}"))?
            .ok_or_else(|| format!("{path} is missing: the screen service is not running"))?;
        if entry.kind != kind {
            return Err(format!("{path} is not a {kind:?}"));
        }
        if entry.owner != uid {
            return Err(format!("{path} belongs to user {}, not {uid}", entry.owner));
        }
    }
    Ok(())
}

fn connect(probe: &Probe) -> Result<Box<dyn Session>, String> {
    probe
        .backend
        .connect(&Endpoint::Socket(SPACES_SOCKET.into()))
}

fn request(session: &mut dyn Session, message: &Json, timeout: Duration) -> Result<Json, String> {
    session.send(message)?;
    let reply = session.receive(timeout)?;
    match reply.get("error") {
        Some(error) => Err(format!("the screen service replied {error}")),
        None => Ok(reply),
    }
}

fn live_spaces(probe: &Probe) -> Result<Vec<u64>, String> {
    let mut session = connect(probe)?;
    let reply = request(session.as_mut(), &json!({"op": "list"}), REPLY_TIMEOUT)?;
    let malformed = || format!("the screen service sent an unknown list: {reply}");
    reply["spaces"]
        .as_object()
        .ok_or_else(malformed)?
        .keys()
        .map(|number| number.parse().map_err(|_| malformed()))
        .collect()
}

fn check_live_display(probe: &Probe, number: u64) -> Result<(), String> {
    let display = format!(":{}", FIRST_DISPLAY + number);
    match check_display(probe, &display) {
        Err(_) if !live_spaces(probe)?.contains(&number) => Ok(()),
        result => result,
    }
}

fn check_display(probe: &Probe, display: &str) -> Result<(), String> {
    probe
        .backend
        .run(&Invocation::new("xdpyinfo", ["-display", display]))
        .required(&format!("display {display}"))
        .map(drop)
}

fn exercise_private_screen(probe: &Probe) -> Result<(), String> {
    let mut session = connect(probe)?;
    let created = request(
        session.as_mut(),
        &json!({"op": "create", "label": "nue doctor"}),
        CREATE_TIMEOUT,
    )?;
    let (Some(number), Some(display)) = (created["n"].as_u64(), created["display"].as_str()) else {
        return Err(format!(
            "the screen service sent an unknown screen: {created}"
        ));
    };
    let used = check_display(probe, display)
        .and_then(|()| check_screenshot(probe, display))
        .and_then(|()| check_input(probe, display));
    drop(session);
    let released = wait_for_release(probe, number);
    used?;
    released
}

fn check_screenshot(probe: &Probe, display: &str) -> Result<(), String> {
    let capture = Invocation::new(
        "import",
        [
            "-window",
            "root",
            "-define",
            "png:compression-level=1",
            "png:-",
        ],
    )
    .set("DISPLAY", display)
    .within_seconds(30);
    let image = probe.backend.run(&capture).required("import")?.stdout;
    match png_size(&image) {
        Some((width, height)) if width > 0 && height > 0 => Ok(()),
        _ => Err(format!("import returned no PNG for {display}")),
    }
}

fn png_size(image: &[u8]) -> Option<(u32, u32)> {
    if !image.starts_with(PNG_SIGNATURE) || image.len() < PNG_HEADER_BYTES {
        return None;
    }
    let size = |start: usize| {
        image[start..]
            .first_chunk()
            .copied()
            .map(u32::from_be_bytes)
    };
    Some((size(16)?, size(20)?))
}

fn check_input(probe: &Probe, display: &str) -> Result<(), String> {
    let scratch = probe
        .backend
        .scratch(None)
        .map_err(|error| format!("cannot create a scratch directory: {error}"))?;
    let events = scratch.path().join("events").to_string_lossy().into_owned();
    let arguments = ["-c", INPUT_SCRIPT, "sh", &events]
        .into_iter()
        .chain(TYPED_KEYS);
    let input = Invocation::new("/bin/sh", arguments)
        .set("DISPLAY", display)
        .within_seconds(INPUT_TIMEOUT_SECONDS);
    let output = probe
        .backend
        .run(&input)
        .required("the input probe")?
        .text();
    if !output.contains("ButtonPress event") {
        return Err(format!("a window on {display} received no click"));
    }
    let typed = |key: &str| {
        output
            .lines()
            .any(|line| line.contains("(keysym ") && line.contains(&format!(", {key})")))
    };
    match TYPED_KEYS.into_iter().find(|key| !typed(key)) {
        Some(key) => Err(format!("a window on {display} did not receive key {key:?}")),
        None => Ok(()),
    }
}

fn wait_for_release(probe: &Probe, number: u64) -> Result<(), String> {
    for _ in 0..RELEASE_POLLS {
        if !live_spaces(probe)?.contains(&number) {
            return Ok(());
        }
        probe.backend.pause(RELEASE_POLL);
    }
    Err(format!(
        "screen {number} stayed open after its session ended"
    ))
}

#[cfg(test)]
mod tests {
    use super::png_size;
    use crate::doctor::Status;
    use crate::doctor::backend::{Entry, EntryKind};
    use crate::doctor::mock::{SpacesFault, assert_check, exited};

    #[test]
    fn the_service_directory_must_belong_to_this_user() {
        assert_check("screen.spaces", Status::Ok, "1 live screens", |_| {});
        for (path, kind) in [
            ("/tmp/nue-spaces", EntryKind::Directory),
            ("/tmp/nue-spaces/ctl.sock", EntryKind::Socket),
        ] {
            assert_check(
                "screen.spaces",
                Status::Fail,
                "belongs to user 0",
                |backend| {
                    backend.entry_at(
                        path,
                        Entry {
                            kind,
                            owner: 0,
                            executable: false,
                        },
                    );
                },
            );
            assert_check("screen.spaces", Status::Fail, "not running", |backend| {
                backend.remove(path);
            });
        }
        assert_check(
            "screen.spaces",
            Status::Fail,
            "is not a Socket",
            |backend| {
                backend.file("/tmp/nue-spaces/ctl.sock", "");
            },
        );
    }

    #[test]
    fn service_faults_are_reported() {
        for (fault, detail) in [
            (SpacesFault::Unreachable, "no answer"),
            (SpacesFault::MalformedList, "unknown list"),
            (SpacesFault::CannotCreate, "all screens are in use"),
            (SpacesFault::NeverReleases, "stayed open"),
        ] {
            assert_check("screen.spaces", Status::Fail, detail, |backend| {
                backend.spaces_fault = Some(fault);
            });
        }
    }

    #[test]
    fn live_and_private_displays_must_answer() {
        for display in [":101", ":107"] {
            assert_check("screen.spaces", Status::Fail, display, |backend| {
                backend.fail_command(&format!("xdpyinfo -display {display}"));
            });
        }
    }

    #[test]
    fn a_screenshot_must_be_a_png() {
        for output in ["", "not a PNG"] {
            assert_check("screen.spaces", Status::Fail, "no PNG", |backend| {
                backend.command("import", exited(0, output));
            });
        }
        assert_check("screen.spaces", Status::Fail, "import failed", |backend| {
            backend.fail_command("import");
        });
        assert_eq!(png_size(b"\x89PNG\r\n\x1a\n"), None);
    }

    #[test]
    fn input_must_reach_a_window() {
        const KEYS: &str = "state 0x0, keycode 57 (keysym 0x6e, n), same_screen YES\n\
                            state 0x0, keycode 30 (keysym 0x75, u), same_screen YES\n";
        for (output, detail) in [
            (KEYS.to_owned(), "received no click"),
            (
                format!("ButtonPress event\n{KEYS}"),
                "did not receive key \"e\"",
            ),
        ] {
            assert_check("screen.spaces", Status::Fail, detail, |backend| {
                backend.command("/bin/sh", exited(0, &output));
            });
        }
        assert_check(
            "screen.spaces",
            Status::Fail,
            "input probe failed",
            |backend| {
                backend.fail_command("/bin/sh");
            },
        );
    }
}
