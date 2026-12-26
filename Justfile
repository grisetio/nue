set positional-arguments

shell_files := "find . \\( -name '.?*' -o -name target \\) -prune -o -name '*.sh' -type f"

[private]
default:
    @just --list

[doc("Format Rust, Nix, Python and shell files and this Justfile")]
format:
    @cargo fmt --all
    @alejandra --quiet .
    @ruff format --quiet .
    @{{ shell_files }} -exec shfmt -w -i 2 -ci {} +
    @just --fmt

[doc("Fail if a file is not formatted")]
format-check:
    @cargo fmt --all -- --check
    @alejandra --check --quiet .
    @ruff format --check --quiet .
    @{{ shell_files }} -exec shfmt -d -i 2 -ci {} +
    @just --fmt --check

[doc("Fail on unused Nix bindings")]
deadnix:
    @deadnix --fail .

[doc("Run every linter: formatting, Clippy, deadnix, Ruff, actionlint, ShellCheck, comments and docs")]
lint: format-check deadnix
    @cargo clippy --workspace --all-targets -- -D warnings
    @ruff check --quiet .
    @actionlint .github/workflows/*.yml
    @{{ shell_files }} -exec shellcheck {} +
    @python3 scripts/check-comments.py
    @python3 scripts/check-docs.py

[doc("Run the unit tests (--verbose lists each test)")]
test *args:
    @python3 tests/run.py {{ args }}

[doc("Run every linter and the unit tests")]
check *args: lint (test args)

[doc("Evaluate the flake for every system, then build this system's checks and packages")]
flake-check:
    nix flake check --no-build --all-systems --no-allow-import-from-derivation
    nix flake check

[doc("Run everything CI runs on this system")]
ci: check flake-check
