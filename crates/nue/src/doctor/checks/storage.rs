use crate::doctor::backend::{EntryKind, Invocation};
use crate::doctor::{CheckResult, Probe, Verdict};
use crate::image::swap::SwapRule;
use std::path::{Path, PathBuf};

const REQUIRED_FILESYSTEM: &str = "xfs";
const MOUNT_TABLE: &str = "/proc/self/mountinfo";
const DEFAULT_DOCKER_ROOT: &str = "/var/lib/docker";
const CONTAINERD_ROOT: &str = "/var/lib/containerd";
const NIX_STORE: &str = "/nix/store";
const CLONE_BYTES: usize = 1024 * 1024;
const WORKTREE_PACKAGE_FILE: &str = "node_modules/.pnpm/probe/index.js";
const BYTES_PER_GIB: u64 = 1 << 30;
const KIB_PER_GIB: u64 = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    id: u64,
    mount_point: PathBuf,
    filesystem: String,
}

fn parse_mount_table(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            let (mount, source) = line.split_once(" - ")?;
            let fields: Vec<&str> = mount.split(' ').collect();
            Some(Mount {
                id: fields.first()?.parse().ok()?,
                mount_point: unescape(fields.get(4)?).into(),
                filesystem: source.split(' ').next()?.to_owned(),
            })
        })
        .collect()
}

fn unescape(path: &str) -> String {
    [
        ("\\040", " "),
        ("\\011", "\t"),
        ("\\012", "\n"),
        ("\\134", "\\"),
    ]
    .into_iter()
    .fold(path.to_owned(), |path, (escape, character)| {
        path.replace(escape, character)
    })
}

fn mount_table(probe: &Probe) -> Result<Vec<Mount>, String> {
    let text = probe
        .backend
        .read(Path::new(MOUNT_TABLE))
        .map_err(|error| format!("cannot read {MOUNT_TABLE}: {error}"))?;
    let mounts = parse_mount_table(&text);
    if mounts.is_empty() {
        return Err(format!("{MOUNT_TABLE} lists no mounts"));
    }
    Ok(mounts)
}

fn mount_of<'m>(probe: &Probe, mounts: &'m [Mount], path: &Path) -> Result<&'m Mount, String> {
    let id = probe
        .backend
        .mount_id(path)
        .map_err(|error| format!("cannot find the mount of {}: {error}", path.display()))?;
    mounts
        .iter()
        .find(|mount| mount.id == id)
        .ok_or_else(|| format!("mount {id} of {} is not in {MOUNT_TABLE}", path.display()))
}

pub fn xfs_reflink(probe: &Probe) -> CheckResult {
    let work_dir = &probe.options.work_dir;
    let mounts = mount_table(probe)?;
    let mount = mount_of(probe, &mounts, work_dir)?;
    if mount.filesystem != REQUIRED_FILESYSTEM {
        return Err(format!(
            "{} is on {}, not {REQUIRED_FILESYSTEM}",
            work_dir.display(),
            mount.filesystem
        ));
    }
    let scratch = probe
        .backend
        .scratch(Some(work_dir))
        .map_err(|error| format!("cannot write to {}: {error}", work_dir.display()))?;
    let contents: Vec<u8> = (0..CLONE_BYTES).map(|index| (index % 251) as u8).collect();

    let source = scratch.path().join("source");
    verify_clone(probe, &contents, &source, &scratch.path().join("clone"))?;

    let repository = scratch.path().join("repository");
    let worktree = scratch.path().join("worktree");
    add_worktree(probe, &repository, &worktree)?;
    let package = repository.join(WORKTREE_PACKAGE_FILE);
    verify_clone(
        probe,
        &contents,
        &package,
        &worktree.join(WORKTREE_PACKAGE_FILE),
    )
    .map_err(|problem| format!("between git worktrees: {problem}"))?;
    Ok(Verdict::Healthy(format!(
        "{} clones files and git worktrees with FICLONE",
        work_dir.display()
    )))
}

fn verify_clone(probe: &Probe, contents: &[u8], source: &Path, clone: &Path) -> Result<(), String> {
    for path in [source, clone] {
        if let Some(parent) = path.parent() {
            probe
                .backend
                .create_directories(parent)
                .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
        }
    }
    probe
        .backend
        .write(source, contents)
        .map_err(|error| format!("cannot write {}: {error}", source.display()))?;
    let evidence = probe
        .backend
        .clone_and_mutate(source, clone)
        .map_err(|error| format!("FICLONE failed: {error}"))?;
    if !evidence.clone_matches_source {
        Err("the clone differs from its source".to_owned())
    } else if !evidence.clone_accepts_writes {
        Err("the clone does not keep a write".to_owned())
    } else if !evidence.source_survives_writes {
        Err("a write to the clone changed its source".to_owned())
    } else {
        Ok(())
    }
}

fn add_worktree(probe: &Probe, repository: &Path, worktree: &Path) -> Result<(), String> {
    let repository = repository.to_string_lossy();
    let worktree = worktree.to_string_lossy();
    let commands: [&[&str]; 3] = [
        &["init", "--quiet", &repository],
        &[
            "-C",
            &repository,
            "-c",
            "user.name=nue doctor",
            "-c",
            "user.email=doctor@localhost",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "--allow-empty",
            "--no-verify",
            "--message=probe",
        ],
        &[
            "-C",
            &repository,
            "worktree",
            "add",
            "--quiet",
            "--detach",
            &worktree,
        ],
    ];
    for arguments in commands {
        let git = ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CONFIG"]
            .into_iter()
            .fold(
                Invocation::new("git", arguments.iter().copied()),
                Invocation::unset,
            );
        probe.backend.run(&git).required("git")?;
    }
    Ok(())
}

pub fn single_mount(probe: &Probe) -> CheckResult {
    let work_dir = &probe.options.work_dir;
    let mounts = mount_table(probe)?;
    let expected = mount_of(probe, &mounts, work_dir)?;
    let mut compared = Vec::new();
    let mut problems = Vec::new();
    for place in volume_users(probe)? {
        let path = place.path;
        let entry = probe
            .backend
            .entry(&path)
            .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
        if !entry.is_some_and(|entry| entry.kind == EntryKind::Directory) {
            continue;
        }
        let mount = mount_of(probe, &mounts, &path)?;
        if mount.id != expected.id {
            problems.push(format!(
                "{} is on mount {} ({}), not mount {} of {}",
                path.display(),
                mount.id,
                mount.mount_point.display(),
                expected.id,
                work_dir.display()
            ));
        }
        if !place.holds_container_mounts {
            problems.extend(nested_mounts(probe, &mounts, &path)?);
        }
        compared.push(path.display().to_string());
    }
    if problems.is_empty() {
        Ok(Verdict::Healthy(format!(
            "mount {} holds {}",
            expected.id,
            compared.join(", ")
        )))
    } else {
        Err(problems.join("; "))
    }
}

struct VolumeUser {
    path: PathBuf,
    holds_container_mounts: bool,
}

fn volume_users(probe: &Probe) -> Result<Vec<VolumeUser>, String> {
    let home = probe.backend.account()?.home;
    let work_dir = &probe.options.work_dir;
    let t3_home = probe
        .backend
        .variable("T3CODE_HOME")
        .map_or_else(|| home.join(".t3"), PathBuf::from);
    let docker_root = probe
        .backend
        .run(&Invocation::new(
            "docker",
            ["info", "--format", "{{.DockerRootDir}}"],
        ))
        .required("docker info")
        .map(|execution| execution.text())
        .ok()
        .filter(|root| root.starts_with('/'))
        .unwrap_or_else(|| DEFAULT_DOCKER_ROOT.to_owned());
    let plain = [
        work_dir.clone(),
        work_dir.join("worktrees"),
        t3_home.join("worktrees"),
        NIX_STORE.into(),
        home.join(".cache"),
    ];
    let containers = [PathBuf::from(docker_root), CONTAINERD_ROOT.into()];
    let user = |holds_container_mounts| {
        move |path| VolumeUser {
            path,
            holds_container_mounts,
        }
    };
    Ok(plain
        .into_iter()
        .map(user(false))
        .chain(containers.into_iter().map(user(true)))
        .collect())
}

fn nested_mounts(probe: &Probe, mounts: &[Mount], path: &Path) -> Result<Vec<String>, String> {
    let resolved = probe
        .backend
        .resolve(path)
        .map_err(|error| format!("cannot resolve {}: {error}", path.display()))?;
    Ok(mounts
        .iter()
        .filter(|mount| mount.mount_point != resolved && mount.mount_point.starts_with(&resolved))
        .map(|mount| {
            format!(
                "{} is a separate mount inside {}",
                mount.mount_point.display(),
                path.display()
            )
        })
        .collect())
}

pub fn swap(probe: &Probe) -> CheckResult {
    let read = |path: &str| {
        probe
            .backend
            .read(Path::new(path))
            .map_err(|error| format!("cannot read {path}: {error}"))
    };
    let active_kib = disk_backed_swap_kib(&read("/proc/swaps")?)?;
    if active_kib == 0 {
        return Err("no disk-backed swap is active".to_owned());
    }
    let ram_kib = read("/proc/meminfo")?
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
        .ok_or("/proc/meminfo has no MemTotal")?;
    let work_dir = &probe.options.work_dir;
    let disk_bytes = probe
        .backend
        .volume_bytes(work_dir)
        .map_err(|error| format!("cannot size {}: {error}", work_dir.display()))?;

    let rule = SwapRule::WILD_VM;
    let least = rule.size_gib(ram_kib / KIB_PER_GIB, disk_bytes / BYTES_PER_GIB);
    let most = rule.size_gib(
        ram_kib.div_ceil(KIB_PER_GIB),
        disk_bytes.div_ceil(BYTES_PER_GIB),
    );
    if most == 0 {
        return Err("the disk is too small for swap".to_owned());
    }
    let active_tenths = u128::from(active_kib) * 10;
    let threshold = |gib: u64, tenths: u128| u128::from(gib) * u128::from(KIB_PER_GIB) * tenths;
    let detail = format!(
        "{:.1} GiB of disk-backed swap, expected {most} GiB",
        active_kib as f64 / KIB_PER_GIB as f64
    );
    if active_tenths < threshold(least, 9) {
        Err(detail)
    } else if active_tenths > threshold(most, 11) {
        Ok(Verdict::Suspect(detail))
    } else {
        Ok(Verdict::Healthy(detail))
    }
}

fn disk_backed_swap_kib(table: &str) -> Result<u64, String> {
    table
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [device, _kind, size, ..] = fields.as_slice() else {
                return Err(format!("/proc/swaps has an unknown row: {line:?}"));
            };
            let name = device.rsplit('/').next().unwrap_or(device);
            if name.starts_with("zram") {
                return Ok(0);
            }
            size.parse::<u64>()
                .map_err(|_| format!("/proc/swaps has an unknown size: {line:?}"))
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::parse_mount_table;
    use crate::doctor::Status;
    use crate::doctor::backend::CloneEvidence;
    use crate::doctor::mock::{assert_check, exited};

    const SWAPS_HEADER: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
    const GIB_IN_KIB: u64 = 1 << 20;

    #[test]
    fn mount_tables_parse_optional_fields_and_escapes() {
        let mounts = parse_mount_table(
            "29 1 259:2 / / rw,noatime shared:1 master:2 - xfs /dev/vda1 rw\n\
             30 29 0:5 / /mnt/with\\040space rw - tmpfs tmpfs rw\nbroken\n",
        );
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].filesystem, "xfs");
        assert_eq!(mounts[1].mount_point.to_str(), Some("/mnt/with space"));
    }

    #[test]
    fn reflinks_need_xfs() {
        assert_check("storage.xfs-reflink", Status::Ok, "FICLONE", |_| {});
        assert_check("storage.xfs-reflink", Status::Fail, "on ext4", |backend| {
            backend.file(
                "/proc/self/mountinfo",
                "29 1 259:2 / / rw - ext4 /dev/vda1 rw\n",
            );
        });
        assert_check("storage.xfs-reflink", Status::Fail, "not in", |backend| {
            backend.mount("/work", 77);
        });
    }

    #[test]
    fn each_kind_of_clone_evidence_is_required() {
        assert_check(
            "storage.xfs-reflink",
            Status::Fail,
            "FICLONE failed",
            |backend| {
                backend.clone_evidence = None;
            },
        );
        let sound = CloneEvidence {
            clone_matches_source: true,
            clone_accepts_writes: true,
            source_survives_writes: true,
        };
        for (evidence, detail) in [
            (
                CloneEvidence {
                    clone_matches_source: false,
                    ..sound
                },
                "differs from its source",
            ),
            (
                CloneEvidence {
                    clone_accepts_writes: false,
                    ..sound
                },
                "does not keep a write",
            ),
            (
                CloneEvidence {
                    source_survives_writes: false,
                    ..sound
                },
                "changed its source",
            ),
        ] {
            assert_check("storage.xfs-reflink", Status::Fail, detail, |backend| {
                backend.clone_evidence = Some(evidence);
            });
        }
    }

    #[test]
    fn the_worktree_clone_path_is_exercised() {
        assert_check(
            "storage.xfs-reflink",
            Status::Fail,
            "git failed",
            |backend| {
                backend.fail_command("git -C /work/scratch/repository worktree add");
            },
        );
        assert_check(
            "storage.xfs-reflink",
            Status::Fail,
            "between git worktrees: FICLONE failed",
            |backend| backend.reject_clones_into("/work/scratch/worktree"),
        );
    }

    #[test]
    fn a_bind_mount_of_the_same_device_is_a_different_mount() {
        assert_check("storage.single-mount", Status::Ok, "mount 29", |_| {});
        for path in [
            "/nix/store",
            "/var/lib/docker",
            "/var/lib/containerd",
            "/home/agent/.cache",
            "/home/agent/.t3/worktrees",
        ] {
            let table = format!(
                "29 1 259:2 / / rw - xfs /dev/vda1 rw\n40 29 259:2 {path} {path} rw - xfs /dev/vda1 rw\n"
            );
            assert_check(
                "storage.single-mount",
                Status::Fail,
                "is on mount 40",
                |backend| {
                    backend.directory(path);
                    backend.file("/proc/self/mountinfo", &table);
                    backend.mount(path, 40);
                },
            );
        }
    }

    #[test]
    fn a_mount_inside_the_workspace_fails_but_container_mounts_do_not() {
        let table = |path: &str| {
            format!(
                "29 1 259:2 / / rw - xfs /dev/vda1 rw\n40 29 0:50 / {path} rw - overlay overlay rw\n"
            )
        };
        assert_check(
            "storage.single-mount",
            Status::Fail,
            "separate mount inside /work",
            |backend| backend.file("/proc/self/mountinfo", &table("/work/project/cache")),
        );
        assert_check("storage.single-mount", Status::Ok, "mount 29", |backend| {
            backend.file(
                "/proc/self/mountinfo",
                &table("/var/lib/docker/overlay2/abc/merged"),
            );
        });
    }

    #[test]
    fn the_reported_docker_root_is_compared() {
        assert_check(
            "storage.single-mount",
            Status::Fail,
            "/data/docker",
            |backend| {
                backend.command(
                    "docker info --format {{.DockerRootDir}}",
                    exited(0, "/data/docker\n"),
                );
                backend.directory("/data/docker");
                backend.mount("/data/docker", 41);
                backend.file(
                "/proc/self/mountinfo",
                "29 1 259:2 / / rw - xfs /dev/vda1 rw\n41 29 259:3 / /data rw - xfs /dev/vdb rw\n",
            );
            },
        );
    }

    #[test]
    fn zram_does_not_count_as_disk_backed_swap() {
        assert_check("storage.swap", Status::Ok, "32.0 GiB", |_| {});
        let zram = format!(
            "{SWAPS_HEADER}/dev/zram0 partition {} 0 100\n",
            64 * GIB_IN_KIB
        );
        for table in [SWAPS_HEADER.to_owned(), zram] {
            assert_check("storage.swap", Status::Fail, "no disk-backed", |backend| {
                backend.file("/proc/swaps", &table);
            });
        }
    }

    #[test]
    fn swap_must_match_ram_and_disk_within_ten_percent() {
        for (swap_mib, ram_gib, disk_gib, status) in [
            (32 * 1024, 16, 1000, Status::Ok),
            (29 * 1024, 16, 1000, Status::Ok),
            (28 * 1024, 16, 1000, Status::Fail),
            (32 * 1024, 64, 1000, Status::Fail),
            (64 * 1024, 64, 1000, Status::Ok),
            (64 * 1024, 16, 1000, Status::Warn),
            (8 * 1024, 16, 64, Status::Ok),
            (6 * 1024, 16, 64, Status::Fail),
            (0, 16, 4, Status::Fail),
        ] {
            let table = format!(
                "{SWAPS_HEADER}/var/swap/nue.swap file {} 0 -2\n",
                swap_mib * 1024
            );
            assert_check("storage.swap", status, "swap", |backend| {
                backend.file("/proc/swaps", &table);
                backend.file(
                    "/proc/meminfo",
                    &format!("MemTotal: {} kB\n", ram_gib * GIB_IN_KIB),
                );
                backend.volume_bytes = disk_gib << 30;
            });
        }
    }

    #[test]
    fn one_gib_swap_rounding_on_a_small_disk_is_accepted() {
        for swap_gib in [7, 8] {
            let table = format!(
                "{SWAPS_HEADER}/var/swap/nue.swap file {} 0 -2\n",
                swap_gib * GIB_IN_KIB
            );
            assert_check("storage.swap", Status::Ok, "expected 8 GiB", |backend| {
                backend.file("/proc/swaps", &table);
                backend.volume_bytes = (64 << 30) - (100 << 20);
            });
        }
    }

    #[test]
    fn unreadable_swap_tables_fail() {
        for table in ["header\n/dev/vda2 partition many 0 1\n", "header\nshort\n"] {
            assert_check("storage.swap", Status::Fail, "/proc/swaps has", |backend| {
                backend.file("/proc/swaps", table);
            });
        }
    }
}
