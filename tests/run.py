#!/usr/bin/env python3
from __future__ import annotations

import argparse
import subprocess
import sys


def run_step(name: str, cmd: list[str], verbose: bool) -> int:
    if verbose:
        print(f"==> {name}")
        return subprocess.run(cmd, check=False).returncode
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        print(f"FAIL {name}", file=sys.stderr)
        if proc.stdout:
            print(proc.stdout, file=sys.stderr, end="")
        if proc.stderr:
            print(proc.stderr, file=sys.stderr, end="")
        return proc.returncode
    print(f"PASS {name}")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Run nue test suites")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    cargo_cmd = ["cargo", "test", "--workspace"]
    if not args.verbose:
        cargo_cmd.append("--quiet")

    py_cmd = [sys.executable, "-m", "unittest", "discover", "-s", "tests"]
    if args.verbose:
        py_cmd.append("-v")

    for name, cmd in [("cargo", cargo_cmd), ("scripts", py_cmd)]:
        code = run_step(name, cmd, args.verbose)
        if code != 0:
            return code
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
