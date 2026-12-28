use crate::doctor::backend::Invocation;
use crate::doctor::{CheckResult, Probe, Verdict};
use crate::image::version::KernelVersion;
use std::path::Path;

const EXPECTED_PAGE_SIZE: u64 = 4096;
const VERSION_SIGNATURE: &str = "/proc/version_signature";
const KERNEL_RELEASE: &str = "/proc/sys/kernel/osrelease";
const CLOCK_REFERENCES: [&str; 2] = ["https://www.google.com", "https://www.cloudflare.com"];
const MAX_CLOCK_OFFSET_SECONDS: f64 = 2.0;
const DATE_HEADER_ROUNDING_SECONDS: f64 = 0.5;
const TIMING_MARKER: &str = "NUE_TIMING";
const SECONDS_PER_DAY: i64 = 86_400;

pub fn kernel(probe: &Probe) -> CheckResult {
    let page_size = probe
        .backend
        .page_size()
        .map_err(|error| format!("cannot read the page size: {error}"))?;
    if page_size != EXPECTED_PAGE_SIZE {
        return Err(format!(
            "the kernel uses {page_size} byte pages, not {EXPECTED_PAGE_SIZE}"
        ));
    }
    let (version, source) = running_kernel(probe)?;
    version.check_minimum(&probe.options.minimum_kernel)?;
    Ok(Verdict::Healthy(format!(
        "{version} from {source}, {page_size} byte pages"
    )))
}

fn running_kernel(probe: &Probe) -> Result<(KernelVersion, &'static str), String> {
    if let Ok(signature) = probe.backend.read(Path::new(VERSION_SIGNATURE)) {
        return Ok((KernelVersion::parse(&signature)?, VERSION_SIGNATURE));
    }
    let release = probe
        .backend
        .read(Path::new(KERNEL_RELEASE))
        .map_err(|error| format!("cannot read {KERNEL_RELEASE}: {error}"))?;
    let release = release.trim();
    let package = format!("linux-image-{release}");
    let query = probe.backend.run(&Invocation::new(
        "dpkg-query",
        ["-W", "-f=${Version}\\n", &package],
    ));
    if query.succeeded() && !query.text().is_empty() {
        return Ok((KernelVersion::parse(&query.text())?, "dpkg-query"));
    }
    Ok((KernelVersion::parse(release)?, "uname -r"))
}

pub fn clock(probe: &Probe) -> CheckResult {
    if probe.options.skip_network {
        return Ok(Verdict::Skipped("--skip-network is set".to_owned()));
    }
    let mut unreachable = Vec::new();
    for reference in CLOCK_REFERENCES {
        match clock_offset(probe, reference) {
            Ok(offset) if offset.abs() <= MAX_CLOCK_OFFSET_SECONDS => {
                return Ok(Verdict::Healthy(format!(
                    "{offset:+.1}s against {reference}"
                )));
            }
            Ok(offset) => {
                return Err(format!(
                    "the clock is {offset:+.1}s off against {reference}"
                ));
            }
            Err(reason) => unreachable.push(format!("{reference}: {reason}")),
        }
    }
    Err(format!(
        "no time reference answered: {}",
        unreachable.join("; ")
    ))
}

fn clock_offset(probe: &Probe, reference: &str) -> Result<f64, String> {
    let write_out = format!("\n{TIMING_MARKER} %{{time_appconnect}} %{{time_starttransfer}}\n");
    let request = Invocation::new(
        "curl",
        ["-q", "-sS", "-I", "-m", "5", "-w", &write_out, reference],
    )
    .within_seconds(8);
    let started = probe.backend.unix_seconds();
    let output = probe.backend.run(&request).required("curl")?.text();
    let date = output
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("date"))
        .and_then(|(_, value)| parse_http_date(value.trim()))
        .ok_or("the reply has no valid Date header")?;
    let timing: Vec<f64> = output
        .lines()
        .find_map(|line| line.strip_prefix(TIMING_MARKER))
        .into_iter()
        .flat_map(str::split_whitespace)
        .filter_map(|seconds| seconds.parse().ok())
        .collect();
    let [connected, answered] = timing.as_slice() else {
        return Err("curl reported no timing".to_owned());
    };
    let local = started + (connected + answered) / 2.0;
    Ok(local - (date as f64 + DATE_HEADER_ROUNDING_SECONDS))
}

fn parse_http_date(text: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let fields: Vec<&str> = text.split_whitespace().collect();
    let [_weekday, day, month, year, time, "GMT"] = fields.as_slice() else {
        return None;
    };
    let month = MONTHS.iter().position(|name| name == month)?;
    let month = i64::try_from(month).ok()? + 1;
    let clock: Vec<i64> = time
        .split(':')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let [hours, minutes, seconds] = clock.as_slice() else {
        return None;
    };
    let days = days_since_epoch(year.parse().ok()?, month, day.parse().ok()?);
    Some(days * SECONDS_PER_DAY + hours * 3600 + minutes * 60 + seconds)
}

fn days_since_epoch(year: i64, month: i64, day: i64) -> i64 {
    const DAYS_PER_ERA: i64 = 146_097;
    const DAYS_FROM_ERA_START_TO_EPOCH: i64 = 719_468;
    let march_based_year = if month <= 2 { year - 1 } else { year };
    let era = march_based_year.div_euclid(400);
    let year_of_era = march_based_year.rem_euclid(400);
    let march_based_month = (month + 9) % 12;
    let day_of_year = (153 * march_based_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * DAYS_PER_ERA + day_of_era - DAYS_FROM_ERA_START_TO_EPOCH
}

pub fn time_sync(probe: &Probe) -> CheckResult {
    let query = Invocation::new("timedatectl", ["show", "-p", "NTPSynchronized", "--value"]);
    let state = probe.backend.run(&query).required("timedatectl")?.text();
    if state == "yes" {
        Ok(Verdict::Healthy("the clock is synchronized".to_owned()))
    } else {
        Err(format!(
            "the clock is not synchronized (NTPSynchronized={state})"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::parse_http_date;
    use crate::doctor::mock::{MOCK_TIME, assert_check, assert_check_with, exited};
    use crate::doctor::{Status, Verdict};
    use crate::image::version::MinimumKernel;

    const DPKG: &str = "dpkg-query -W -f=${Version}\\n linux-image-7.0.0-31-generic";

    #[test]
    fn the_kernel_signature_is_authoritative() {
        assert_check("boot.kernel", Status::Ok, "/proc/version_signature", |_| {});
        assert_check("boot.kernel", Status::Fail, "older than", |backend| {
            backend.file(
                "/proc/version_signature",
                "Ubuntu 7.0.0-30.30-generic 7.0.0\n",
            );
        });
        assert_check("boot.kernel", Status::Fail, "unsupported", |backend| {
            backend.file(
                "/proc/version_signature",
                "Ubuntu 7.0.0-1019.19-nvidia 7.0.0",
            );
        });
    }

    #[test]
    fn dpkg_resolves_the_running_kernel_without_a_signature() {
        assert_check("boot.kernel", Status::Ok, "dpkg-query", |backend| {
            backend.remove("/proc/version_signature");
            backend.file("/proc/sys/kernel/osrelease", "7.0.0-31-generic\n");
            backend.command(DPKG, exited(0, "7.0.0-31.31\n"));
        });
        assert_check("boot.kernel", Status::Fail, "older than", |backend| {
            backend.remove("/proc/version_signature");
            backend.file("/proc/sys/kernel/osrelease", "7.0.0-31-generic\n");
            backend.command(DPKG, exited(0, "7.0.0-31.30\n"));
        });
    }

    #[test]
    fn an_abi_only_release_passes_only_above_the_floor() {
        for (release, status, detail) in [
            ("7.0.0-31-generic", Status::Fail, "unverified"),
            ("7.0.0-32-generic", Status::Ok, "uname -r"),
            ("7.0.0-30-generic", Status::Fail, "older than"),
            ("7.3.0", Status::Fail, "unsupported"),
        ] {
            assert_check("boot.kernel", status, detail, |backend| {
                backend.remove("/proc/version_signature");
                backend.file("/proc/sys/kernel/osrelease", release);
            });
        }
    }

    #[test]
    fn large_pages_fail() {
        assert_check("boot.kernel", Status::Fail, "65536", |backend| {
            backend.page_size = 65536;
        });
    }

    #[test]
    fn a_raised_minimum_applies() {
        assert_check_with(
            "boot.kernel",
            Status::Fail,
            "older than 7.0.0-60.60",
            |_| {},
            |options| {
                options.minimum_kernel = MinimumKernel::parse("7.0.0-60.60").expect("valid");
            },
        );
    }

    fn curl_reply(date: &str) -> crate::doctor::backend::Execution {
        exited(
            0,
            &format!("HTTP/2 200\r\ndate: {date}\r\n\r\n\nNUE_TIMING 0.1 0.3\n"),
        )
    }

    #[test]
    fn the_clock_must_be_within_two_seconds() {
        assert_eq!(
            parse_http_date("Mon, 28 Dec 2026 03:00:00 GMT"),
            Some(MOCK_TIME)
        );
        for (date, status) in [
            ("Mon, 28 Dec 2026 03:00:00 GMT", Status::Ok),
            ("Mon, 28 Dec 2026 03:00:01 GMT", Status::Ok),
            ("Mon, 28 Dec 2026 03:00:02 GMT", Status::Fail),
            ("Mon, 28 Dec 2026 02:59:57 GMT", Status::Fail),
        ] {
            assert_check("boot.clock", status, "google.com", |backend| {
                backend.command("curl", curl_reply(date));
            });
        }
    }

    #[test]
    fn unreachable_or_malformed_time_references_fail() {
        assert_check("boot.clock", Status::Fail, "no time reference", |backend| {
            backend.command("curl", exited(6, ""));
        });
        for date in ["yesterday", "Mon, 28 Foo 2026 03:00:00 GMT"] {
            assert_check("boot.clock", Status::Fail, "Date header", |backend| {
                backend.command("curl", curl_reply(date));
            });
        }
    }

    #[test]
    fn the_clock_is_skipped_without_network() {
        assert_check_with(
            "boot.clock",
            Status::Skip,
            "--skip-network",
            |backend| backend.fail_command("curl"),
            |options| options.skip_network = true,
        );
        assert_ne!(
            Verdict::Skipped(String::new()),
            Verdict::Healthy(String::new())
        );
    }

    #[test]
    fn http_dates_convert_to_unix_time() {
        for (text, expected) in [
            ("Thu, 01 Jan 1970 00:00:00 GMT", Some(0)),
            ("Sun, 06 Nov 1994 08:49:37 GMT", Some(784_111_777)),
            ("Thu, 29 Feb 2024 12:00:00 GMT", Some(1_709_208_000)),
            ("Fri, 31 Dec 1999 23:59:59 GMT", Some(946_684_799)),
            ("Sun, 06 Nov 1994 08:49:37 PST", None),
            ("Sun, 06 Nov 1994 08:49 GMT", None),
            ("", None),
        ] {
            assert_eq!(parse_http_date(text), expected, "{text}");
        }
    }

    #[test]
    fn ntp_must_be_synchronized() {
        assert_check("boot.time-sync", Status::Ok, "synchronized", |_| {});
        assert_check(
            "boot.time-sync",
            Status::Fail,
            "NTPSynchronized=no",
            |backend| {
                backend.command("timedatectl", exited(0, "no\n"));
            },
        );
        assert_check(
            "boot.time-sync",
            Status::Fail,
            "timedatectl failed",
            |backend| {
                backend.fail_command("timedatectl");
            },
        );
    }
}
