set positional-arguments

shell_files := "find . \\( -name '.?*' -o -name target \\) -prune -o -type f \\( -name '*.sh' -o -path './image/mkosi/mkosi.extra/usr/local/bin/*' \\) -exec sh -c 'for f; do case \"$f\" in *.sh) printf \"%s\\0\" \"$f\" ;; *) head -n 1 \"$f\" | grep -Eq \"^#!.*(sh|bash)$\" && printf \"%s\\0\" \"$f\" ;; esac; done' _ {} +"
swift := "env -u DEVELOPER_DIR -u SDKROOT /usr/bin/swift"
swift_package := "macos/nue-vz"
python_extra := "find image -type f ! -name '*.py' -exec sh -c 'for f; do head -n 1 \"$f\" | grep -Eq \"^#!.*python\" && printf \"%s\\0\" \"$f\"; done' _ {} +"

[private]
default:
    @just --list

[doc("Format Rust, Nix, Python and shell files and this Justfile")]
format:
    @cargo fmt --all
    @alejandra --quiet .
    @ruff format --quiet .
    @{{ python_extra }} | xargs -0 -r ruff format --quiet
    @{{ shell_files }} | xargs -0 -r shfmt -w -i 2 -ci
    @just --fmt

[doc("Fail if a file is not formatted")]
format-check:
    @cargo fmt --all -- --check
    @alejandra --check --quiet .
    @ruff format --check --quiet .
    @{{ python_extra }} | xargs -0 -r ruff format --check --quiet
    @{{ shell_files }} | xargs -0 -r shfmt -d -i 2 -ci
    @just --fmt --check

[doc("Fail on unused Nix bindings")]
deadnix:
    @deadnix --fail .

[doc("Run every linter: formatting, Clippy, deadnix, Ruff, actionlint, ShellCheck, comments and docs")]
lint: format-check deadnix
    @cargo clippy --workspace --all-targets -- -D warnings
    @ruff check --quiet .
    @{{ python_extra }} | xargs -0 -r ruff check --quiet
    @actionlint .github/workflows/*.yml
    @{{ shell_files }} | xargs -0 -r shellcheck
    @python3 scripts/check-comments.py
    @python3 scripts/check-docs.py

[doc("Run the unit tests (--verbose lists each test)")]
test *args:
    @python3 tests/run.py {{ args }}

[doc("Run the nue-vz Swift tests on macOS (--verbose lists each test)")]
[macos]
swift-test *args:
    @case "$*" in \
      --verbose) exec {{ swift }} test --package-path {{ swift_package }} ;; \
      "") ;; \
      *) echo "usage: just swift-test [--verbose]" >&2; exit 2 ;; \
    esac; \
    if log="$({{ swift }} test --package-path {{ swift_package }} 2>&1)"; then \
      echo "PASS swift"; \
    else \
      status=$?; printf 'FAIL swift\n%s\n' "$log" >&2; exit "$status"; \
    fi

[doc("Run the nue-vz Swift tests on macOS (--verbose lists each test)")]
[linux]
swift-test *args:
    @echo "SKIP swift: nue-vz needs macOS"

[doc("Build nue-vz on macOS and ad-hoc sign it with the virtualization entitlement")]
[macos]
swift-build *args:
    @{{ swift }} build --package-path {{ swift_package }} "$@"
    @if command -v codesign >/dev/null; then \
      codesign --force --sign - --entitlements {{ swift_package }}/nue-vz.entitlements \
        "$({{ swift }} build --package-path {{ swift_package }} "$@" --show-bin-path)/nue-vz"; \
    else \
      echo "nue-vz is unsigned and cannot start virtual machines: codesign is missing" >&2; \
    fi

[doc("Build nue-vz on macOS and ad-hoc sign it with the virtualization entitlement")]
[linux]
swift-build *args:
    @echo "SKIP swift: nue-vz needs macOS"

[doc("Run every linter and the unit tests")]
check *args: lint (test args)

[doc("Evaluate the flake for every system, then build this system's checks and packages")]
flake-check:
    nix flake check --no-build --all-systems --no-allow-import-from-derivation
    nix flake check

[doc("Run everything CI runs on this system")]
ci: check flake-check swift-test
