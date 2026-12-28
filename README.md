# nue

Elastic personal compute pool uniting macOS Apple Silicon and Linux GPU hosts for coding agents and local model inference.

`nue` separates every dual-use machine into a minimal declarative host layer (Clean Side) and a full-freedom Ubuntu 26.04 virtual machine (`arm64` and `amd64`, Wild Side), shifting hardware smoothly between 100% coding agents and 100% local inference behind one engine-agnostic resource arbiter.

## Status

The Wild VM `mkosi` image pipeline (`arm64` and `amd64`), ARM64 kernel unwrapper, guest desktop and workspace ergonomics, and `nue doctor` verification gate are implemented. Hypervisor drivers and the host arbiter follow next.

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
