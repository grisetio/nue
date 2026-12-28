#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
from typing import Any

SKIP_DIRS = {".build", ".git", ".direnv", ".run", ".work", "__pycache__", "target"}
ALLOWED_MD = {"README.md", "AGENTS.md", "SECURITY.md"}
COMMAND_DOCS = ("README.md", "AGENTS.md", "SECURITY.md")
FIXTURE_PARTS = ("tests", "fixtures")
LINK_RE = re.compile(r'\[[^\]]*\]\(([^)]+)\)|(?:href|src)="([^"]+)"')
FENCE_RE = re.compile(r"^[ \t]*(```+)[^\n]*\n(.*?)^[ \t]*\1", re.MULTILINE | re.DOTALL)
SPAN_RE = re.compile(r"`([^`\n]+)`")
JUST_CMD_RE = re.compile(r"(?:^|[\s;|&])just\s+([a-zA-Z0-9_][\w-]*)([^;|&]*)")
CLI_CMD_RE = re.compile(r"(?:^|[\s;|&])nue\s+([^\s;|&][^;|&]*)")
FLAG_TOKEN_RE = re.compile(r"--[a-z0-9][a-z0-9-]*")
SUBCOMMAND_LINE_RE = re.compile(r"^  ([a-z][a-z0-9-]*)\s{2,}")


def iter_markdown_files(root: pathlib.Path) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base = pathlib.Path(dirpath)
        for name in sorted(filenames):
            if not name.endswith(".md"):
                continue
            path = base / name
            rel = path.relative_to(root)
            if rel.parts[: len(FIXTURE_PARTS)] == FIXTURE_PARTS:
                continue
            found.append(rel)
    return found


def code_snippets(text: str) -> list[str]:
    fenced = [
        line
        for match in FENCE_RE.finditer(text)
        for line in match.group(2).replace("\\\n", " ").splitlines()
    ]
    return fenced + SPAN_RE.findall(FENCE_RE.sub("", text))


def cited_flags(arguments: str) -> list[str]:
    return [
        token.split("=", 1)[0]
        for token in arguments.split()
        if re.match(r"--[a-z0-9]", token)
    ]


def parse_subcommands(help_text: str) -> list[str]:
    subcommands: list[str] = []
    in_commands = False
    for line in help_text.splitlines():
        if line == "Commands:":
            in_commands = True
            continue
        if in_commands:
            if not line.strip():
                in_commands = False
                continue
            match = SUBCOMMAND_LINE_RE.match(line)
            if match:
                subcommands.append(match.group(1))
    return subcommands


def read_just_recipes(root: pathlib.Path) -> dict[str, dict[str, Any]]:
    justfile = root / "Justfile"
    if not justfile.exists():
        return {}
    proc = subprocess.run(
        ["just", "--justfile", str(justfile), "--dump", "--dump-format", "json"],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)["recipes"]


def check_recipes(doc: str, text: str, recipes: dict[str, dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    for snippet in code_snippets(text):
        for match in JUST_CMD_RE.finditer(snippet):
            name, _ = match.groups()
            if name not in recipes:
                errors.append(
                    f"{doc}: cites 'just {name}' which is not defined in Justfile "
                    f"(available: {sorted(recipes)})"
                )
    return errors


def parse_cargo_executable(stdout: str, binary_name: str = "nue") -> str:
    executable: str | None = None
    for line in stdout.splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if (
            event.get("reason") == "compiler-artifact"
            and event.get("target", {}).get("name") == binary_name
            and event.get("executable")
        ):
            executable = event["executable"]
    if executable is None:
        raise RuntimeError(f"cargo build did not report a {binary_name} executable")
    return executable


def read_cli_commands(root: pathlib.Path) -> dict[tuple[str, ...], set[str]] | None:
    if not (root / "crates").is_dir():
        return None
    build = subprocess.run(
        ["cargo", "build", "--quiet", "--bin", "nue", "--message-format=json"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    binary = parse_cargo_executable(build.stdout)
    commands: dict[tuple[str, ...], set[str]] = {}
    queue: list[tuple[str, ...]] = [()]
    while queue:
        path = queue.pop(0)
        proc = subprocess.run(
            [binary, *path, "--help"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        )
        commands[path] = set(FLAG_TOKEN_RE.findall(proc.stdout))
        for subcommand in parse_subcommands(proc.stdout):
            child = (*path, subcommand)
            if child not in commands:
                queue.append(child)
    return commands


def split_cli_tokens(arguments: str) -> list[str]:
    try:
        return shlex.split(arguments)
    except ValueError:
        return arguments.split()


def check_cli_flags(
    doc: str,
    text: str,
    known_commands: dict[tuple[str, ...], set[str]] | None,
) -> list[str]:
    errors: list[str] = []
    for snippet in code_snippets(text):
        for match in CLI_CMD_RE.finditer(snippet):
            tokens = split_cli_tokens(match.group(1))
            if not tokens:
                continue
            if known_commands is None:
                flags = cited_flags(match.group(1))
                if flags:
                    errors.append(
                        f"{doc}: cites 'nue' flags {flags} but no Cargo workspace exists under crates/"
                    )
                continue
            path: tuple[str, ...] = ()
            index = 0
            while index < len(tokens):
                token = tokens[index]
                if token.startswith("-"):
                    break
                candidate = (*path, token)
                if candidate in known_commands:
                    path = candidate
                    index += 1
                    continue
                if any(
                    cmd[: len(path)] == path and len(cmd) > len(path)
                    for cmd in known_commands
                ) and not (token.startswith("<") and token.endswith(">")):
                    command_label = " ".join(("nue", *path))
                    valid = sorted(
                        {
                            cmd[len(path)]
                            for cmd in known_commands
                            if cmd[: len(path)] == path and len(cmd) > len(path)
                        }
                    )
                    errors.append(
                        f"{doc}: cites unknown subcommand '{token}' for '{command_label}' "
                        f"(known: {valid})"
                    )
                break
            flags = cited_flags(" ".join(tokens[index:]))
            allowed = known_commands[path]
            command_label = " ".join(("nue", *path))
            for flag in flags:
                if flag not in allowed:
                    errors.append(
                        f"{doc}: cites unknown CLI flag '{flag}' for '{command_label}' "
                        f"(known: {sorted(allowed)})"
                    )
    return errors


def check_links(root: pathlib.Path, doc: str, text: str) -> list[str]:
    errors: list[str] = []
    for match in LINK_RE.finditer(text):
        target = (match.group(1) or match.group(2)).strip()
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        clean = target.split("#", 1)[0]
        if clean and not (root / clean).exists():
            errors.append(f"{doc}: broken relative link '{target}'")
    return errors


def check_root(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for rel in iter_markdown_files(root):
        if rel.as_posix() not in ALLOWED_MD:
            errors.append(
                f"{rel.as_posix()}: markdown file outside allowlist {sorted(ALLOWED_MD)}; delete it or move transient notes to .work/"
            )

    readme = root / "README.md"
    if not readme.exists():
        errors.append("README.md: missing root README.md")
        return errors

    recipes = read_just_recipes(root)
    known_commands = read_cli_commands(root)
    for doc in sorted(ALLOWED_MD):
        if not (root / doc).is_file():
            continue
        text = (root / doc).read_text(encoding="utf-8")
        errors.extend(check_links(root, doc, text))
        if doc in COMMAND_DOCS:
            errors.extend(check_recipes(doc, text, recipes))
            errors.extend(check_cli_flags(doc, text, known_commands))

    return errors


def main(argv: list[str]) -> int:
    root = pathlib.Path(argv[1]).resolve() if len(argv) > 1 else pathlib.Path.cwd()
    errors = check_root(root)
    for err in errors:
        print(err, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
