# nue

Elastic personal compute pool uniting macOS Apple Silicon and Linux GPU hosts for coding agents and local model inference.

`nue` separates every dual-use machine into a minimal declarative host layer (Clean Side) and a full-freedom Ubuntu 26.04 virtual machine (`arm64` and `amd64`, Wild Side), shifting hardware smoothly between 100% coding agents and 100% local inference behind one engine-agnostic resource arbiter.

## Status

Repository bootstrapped. The core CLI, guest image builder, host arbiter, and hypervisor drivers are in progress.

## Usage

Run `nue` from the Nix package or Cargo workspace:

```sh
nue --help
nue --version
```

## Development

Enter the Nix development shell with `direnv allow` or `nix develop`, then run:

- `just format` formats Rust, Nix, Python, shell files, and the `Justfile`.
- `just lint` checks formatting, Rust Clippy lints, unused Nix bindings, GitHub Actions workflows, shell scripts, code comments, and documentation accuracy.
- `just test` runs the test suite with concise output (`just test --verbose` for per-test output).
- `just check` runs all lints and tests.
- `just ci` runs all lints, tests, and Nix flake checks.

## Security and License

- Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Released under the [MIT License](LICENSE).
