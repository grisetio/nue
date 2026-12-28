# nue

Elastic personal compute pool uniting macOS Apple Silicon and Linux GPU hosts for coding agents and local model inference.

`nue` separates every dual-use machine into a minimal declarative host layer (Clean Side) and a full-freedom Ubuntu 26.04 virtual machine (`arm64` and `amd64`, Wild Side), shifting hardware smoothly between 100% coding agents and 100% local inference behind one engine-agnostic resource arbiter.

## Status

Implemented so far:

- the Wild VM `mkosi` image pipeline (`arm64` and `amd64`), the ARM64 kernel unwrapper, and the `nue doctor` verification gate;
- hypervisor drivers for Cloud Hypervisor `>= 55.0` on Linux and for Apple's Virtualization framework through the `nue-vz` helper on macOS;
- a default-deny network boundary for `nftables` and `pf`, which `nue` renders and verifies but never loads;
- the host arbiter, which gives the whole host to the Wild VM or to local inference, never to both.

## Usage

Run `nue` from the Nix package or Cargo workspace:

```sh
nue --help
nue --version
```

### Wild VM Image Pipeline

`image/wild-vm.toml` (TOML 1.0, compatible with Nix `builtins.fromTOML`) and `image/mkosi/` define the Ubuntu 26.04 (`resolute`) Wild VM image for both `arm64` and `amd64`, enforcing guest kernel `>= 7.0.0-31.31`, a single XFS (`reflink=1`) volume, disk swap sizing (`max(RAM, 32 GiB)` capped at `disk / 8`), passwordless `sudo`, Docker, Nix, `direnv` pre-approval for `/work`, headless-first `google-chrome-stable` plus Playwright Chromium, and per-session virtual screens with the `/usr/bin/python3` desktop MCP server.

```sh
nue image validate
nue image validate --config image/wild-vm.toml --mkosi-dir image/mkosi --json
nue image plan --arch arm64 --ram-gib 64 --disk-gib 512
nue image build --arch arm64 --dry-run
nue image build --arch amd64 --output-dir out
nue image unwrap-kernel --input vmlinuz --output Image --json
nue image unwrap-kernel --input vmlinuz --check-only
```

For a promotable image build, stage a static Linux `nue` binary (`nix build .#nue-static` on Linux) in `NUE_GUEST_BIN` and a directory containing executable `claude`, `codex`, and `agy` binaries in `NUE_PROVIDERS_DIR`. For non-promotable base builds, pass `NUE_ALLOW_MISSING_PROVIDERS=1`, and on `amd64` you may also pass `NUE_ALLOW_MISSING_GUEST_BIN=1` (`arm64` always requires `NUE_GUEST_BIN` so `finalize.sh` can unwrap the kernel).

### Guest Verification Gate

`nue doctor` runs the structured, fail-closed verification suite covering kernel version (`>= 7.0.0-31.31`) and 4 KiB page size, clock synchronization, XFS `FICLONE` reflinks, single-mount verification by mount ID, disk-backed swap sizing, sysctls and `nofile` limits, passwordless `sudo`, unprivileged user namespaces, Docker, nested `nix build`, headless Chrome and Playwright Chromium DevTools checks, per-session virtual screens, GUI tools, `/usr/bin/python3` desktop MCP pinning, `direnv`, user services, `tmux`/`screen`-aware orphan dev-server detection, and provider CLIs.

```sh
nue doctor
nue doctor --json
nue doctor --promote
nue doctor --work-dir /work --min-kernel 7.0.0-31.31
nue doctor --skip-network --json
```

`nue doctor --promote` exits `0` only when running on Linux without `--skip-network` and every mandatory check passes with status `ok`.

### Host Configuration

One TOML 1.0 file describes each host. Start from [config/host-linux.toml](config/host-linux.toml) or [config/host-darwin.toml](config/host-darwin.toml). Unknown keys, conflicting paths, and allowlist entries that would open a protected network are errors, and `nue host validate` reports all of them at once.

```sh
nue host validate --config config/host-linux.toml
nue host validate --config config/host-darwin.toml --json
```

`host.state_dir` must belong to the user that runs `nue`, with mode `0700`. It holds the locks, the process record, the journal, and the logs.

### Network Boundary

The VM reaches the public internet, its own gateway for DHCP and DNS, and the allowlisted endpoints. Everything else is dropped: the host, private and link-local networks, other peers, `extra_deny_cidrs`, and all IPv6.

```sh
nue firewall render --config config/host-linux.toml
nue firewall render --config config/host-linux.toml --check --json
nue firewall render --config config/host-darwin.toml --backend pf
```

`--check` asks `nft` or `pfctl` to parse the rules without loading them. Load the rules with the tool that manages the host. On macOS, the main ruleset must also reference the anchor before every other filter anchor and every broad `pass quick` rule. The command prints the lines to add. An allowlist entry may set `egress_interface` only with `nftables`.

Before a networked VM starts or resumes, `nue` reads the loaded rules back and compares them with the configuration. A missing, changed, or detached boundary refuses the start. `firewall.vm_interface` must exist before the VM starts, and with `pf` it must already hold `vm_gateway_ip`. `nue` does not start a VM to create its interface, not even in `vz-nat` mode. Set `network.mode = "none"` to run a VM without a network.

A paused VM only resumes on the network it was started with. If `network.mode` or the interface, subnet, gateway, or table in `[firewall]` has changed, `nue vm resume` is refused.

### Wild VM

```sh
nue vm preflight --config config/host-linux.toml
nue vm plan --config config/host-linux.toml --json
nue vm start --config config/host-linux.toml
nue vm status --config config/host-linux.toml
nue vm health --config config/host-linux.toml --json
nue vm pause --config config/host-linux.toml
nue vm resume --config config/host-linux.toml
nue vm stop --config config/host-linux.toml
nue vm stop --config config/host-linux.toml --force
```

`nue vm preflight` checks the raw disk, the raw 4 KiB ARM64 kernel, the image metadata, the host, and the network boundary. The disk must be a copy of the golden image, not the image itself. With `disk_io = "auto"`, direct I/O is used on ext4, XFS, and Btrfs files marked `NOCOW`. Otherwise the preflight gives the reason for buffered I/O.

`nue vm stop` presses the power button and waits for `vm_shutdown_timeout_secs`. It then escalates to the hypervisor API, `SIGTERM`, and `SIGKILL`. A paused VM is never resumed for this: it skips the power button and is powered off through the API. A process is only signalled when its recorded start time still matches.

`nue vm start` and `nue vm resume` first ask the inference engine for its state and memory. They are refused unless the engine is released, even on a host where the arbiter never ran.

### Host Arbiter

```sh
nue arbiter serve --config config/host-linux.toml
nue arbiter serve --config config/host-linux.toml --once
nue arbiter status --config config/host-linux.toml
nue arbiter health --config config/host-linux.toml --json
nue arbiter switch --config config/host-linux.toml --mode inference --profile default
nue arbiter switch --config config/host-linux.toml --mode wild
nue arbiter switch --config config/host-linux.toml --mode parked --hard-stop
nue arbiter recover --config config/host-linux.toml
```

A switch to inference closes admission, waits until no turn is active, stops the VM, verifies that it is gone, and only then starts the engine. If turns are still active or unverified after `drain_timeout_secs`, the VM stays and admission reopens. The same happens at once when an admission or turn URL gives an answer that asking again cannot change, such as 401 or 403, or when its token becomes unusable. `--hard-stop` skips the wait and needs no guest token. `--mode wild` during a drain cancels it.

After a switch to wild has started or resumed the VM, the arbiter waits up to `guest_ready_timeout_secs` for the guest to open admission. It asks again every `guest_ready_poll_interval_ms` while an admission URL cannot be reached, times out, or answers 502, 503, or 504. No request outlasts that time. Every other answer, a failing `open_cmd`, or the end of that time leaves the arbiter `faulted` with the VM running. Reconciliation, recovery, and the reopening after a drain ask once.

Every step is journaled. After a crash, or when the owner of the host is unclear, the arbiter is `faulted` and changes nothing. Stop the daemon, use `nue vm stop` or the engine's own tools until at most one side runs, then run `nue arbiter recover`. A VM that was already there, such as a paused one, is never stopped because a switch to it failed.

While the daemon runs, it owns every change: `nue arbiter` commands go through its socket, and `nue vm start`, `stop`, `pause`, and `resume` are refused. Under systemd, set `KillMode=process`, so that stopping the daemon leaves the VM and the engine running.

#### HTTP API

The daemon listens on `arbiter.socket_path`. With `arbiter.http_bind`, it also listens on a loopback port, where every `POST` needs `Authorization: Bearer <token>`. The token comes from `arbiter.auth_token_file`, a file with mode `0600` and at least 32 characters.

| Request | Optional JSON body |
| --- | --- |
| `GET /v1/status` | |
| `GET /v1/health` | |
| `POST /v1/mode/inference` | `{"profile": "default", "hard_stop": false}` |
| `POST /v1/mode/wild` | `{"hard_stop": false}` |
| `POST /v1/park` | `{"hard_stop": false}` |
| `POST /v1/recover` | |

A `POST` answers when the transition is over. Errors are `{"error": {"code": "...", "message": "..."}}`.

#### Engine, Turn, and Admission Commands

The arbiter knows no engine by name. It runs the commands from the configuration without a shell and ends them at their timeout. Commands that start or stop an engine must return, and leave the engine running in the background. `start_cmd`, `park_cmd`, `resume_cmd`, and `stop_cmd` get the profile in `NUE_INFERENCE_PROFILE`. The probes print one JSON object and no other keys:

| Setting | Output |
| --- | --- |
| `inference.health_cmd` | `{"state": "running", "profile": "default", "detail": ""}` |
| `inference.memory_cmd` | `{"resident_bytes": 0, "reserved_bytes": 0}` |
| `turns.command`, `turns.url` | `{"active_turns": 0, "observed_at_unix_ms": 0, "generation": 0}` |
| `admission.close_cmd`, `admission.open_cmd` | `{"generation": 0}` |

- An engine state is `stopped`, `running`, `parked_resident`, `unhealthy`, or `unknown`. Only `stopped` with no memory held counts as released.
- `health_cmd` and `memory_cmd` inspect the whole host. They run without `NUE_INFERENCE_PROFILE` and report whichever profile is loaded, even one that the arbiter did not start.
- To release the engine, the arbiter runs `park_cmd` and `stop_cmd` for the reported profile and for every other profile that may be loaded. A failure for a profile that is not loaded is harmless.
- `profile` is optional. Without it, an engine that the arbiter did not start itself has no known profile, so a switch to inference restarts it.
- A turn snapshot must be newer than the closed fence and at most `max_stale_secs` old. `generation` is optional. If present, it must not be older than the closed fence.
- Admission commands get the generation in `NUE_ADMISSION_GENERATION`. Admission URLs get it as a `POST` with `{"generation": 0}`. Both must return the same generation once the change is in effect. The arbiter may repeat a request with the same generation.
- `turns.auth_token_file` and `admission.auth_token_file` are optional and may name the same file. With one, every request to those URLs carries `Authorization: Bearer <token>`, and errors no longer quote the reply. The file needs mode `0600` and one line of printable ASCII without spaces. It is read again for each request, so a new token needs no restart. A switch that needs an unusable token is refused before anything changes. It must not be the file in `arbiter.auth_token_file`, because the guest knows this token.

## Development

Enter the Nix development shell with `direnv allow` or `nix develop`, then run:

- `just format` formats Rust, Nix, Python, shell files, and the `Justfile`.
- `just lint` checks formatting, Rust Clippy lints, unused Nix bindings, GitHub Actions workflows, shell scripts, code comments, and documentation accuracy.
- `just test` runs the test suite with concise output (`just test --verbose` for per-test output).
- `just check` runs all lints and tests.
- `just flake-check` evaluates the flake across all systems and builds local flake checks.
- `just ci` runs all lints, tests, and Nix flake checks.

## Security and License

- Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Released under the [MIT License](LICENSE).
