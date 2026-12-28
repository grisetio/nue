#!/usr/bin/env python3
from __future__ import annotations

import io
import os
import pathlib
import re
import sys
import tokenize

SKIP_DIRS = {".build", ".git", ".direnv", ".run", ".work", "__pycache__", "target"}
FIXTURE_PARTS = ("tests", "fixtures")
CODE_EXTENSIONS = {".rs", ".swift", ".py", ".sh", ".nix", ".yml", ".yaml"}
CODE_FILENAMES = {"Justfile"}
SWIFT_MANIFEST_FILENAME = "Package.swift"
SWIFT_TOOLS_VERSION_RE = re.compile(
    r"// swift-tools-version: [0-9]+\.[0-9]+(?:\.[0-9]+)?"
)


def is_fixture(rel: pathlib.Path) -> bool:
    return rel.parts[: len(FIXTURE_PARTS)] == FIXTURE_PARTS


def shebang_kind(path: pathlib.Path) -> str | None:
    if path.suffix or not path.is_file():
        return None
    try:
        with path.open("rb") as handle:
            first = handle.readline(256)
    except OSError:
        return None
    if not first.startswith(b"#!"):
        return None
    line = first.decode("utf-8", errors="ignore").strip()
    tokens = line[2:].split()
    if not tokens:
        return None
    program = pathlib.Path(tokens[0]).name
    if program == "env":
        program = next(
            (token for token in tokens[1:] if not token.startswith("-")),
            "",
        )
    if program.startswith("python"):
        return "python"
    if program in {"sh", "bash", "dash", "zsh"}:
        return "shell"
    return None


def is_code_file(path: pathlib.Path) -> bool:
    return (
        path.name in CODE_FILENAMES
        or path.suffix in CODE_EXTENSIONS
        or shebang_kind(path) is not None
    )


def find_python_comments(text: str) -> list[int]:
    lines: list[int] = []
    tokens = tokenize.generate_tokens(io.StringIO(text).readline)
    for tok_type, tok_str, (line_no, col_no), _, _ in tokens:
        if tok_type == tokenize.COMMENT:
            if line_no == 1 and col_no == 0 and tok_str.startswith("#!"):
                continue
            lines.append(line_no)
    return lines


def find_hash_comments(text: str, allow_shebang: bool) -> list[int]:
    lines: list[int] = []
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        if allow_shebang and line_no == 1 and raw_line.startswith("#!"):
            continue
        in_single = False
        in_double = False
        escaped = False
        for idx, ch in enumerate(raw_line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_double:
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                continue
            if ch == '"' and not in_single:
                in_double = not in_double
                continue
            if (
                ch == "#"
                and not in_single
                and not in_double
                and (idx == 0 or raw_line[idx - 1].isspace())
            ):
                lines.append(line_no)
                break
    return lines


def find_c_style_comments(text: str) -> list[int]:
    lines: list[int] = []
    in_double = False
    in_char = False
    escaped = False
    block_depth = 0
    line_no = 1
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "\n":
            line_no += 1
            escaped = False
            in_char = False
            i += 1
            continue
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
                continue
            if ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
                continue
            i += 1
            continue
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if in_char:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "'":
                in_char = False
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "'" and nxt != "'":
            if i + 2 < n and (text[i + 2] == "'" or text[i + 1] == "\\"):
                in_char = True
            i += 1
            continue
        if ch == "/" and nxt == "/":
            lines.append(line_no)
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            lines.append(line_no)
            block_depth = 1
            i += 2
            continue
        i += 1
    return sorted(set(lines))


def has_swift_tools_version(path: pathlib.Path, text: str) -> bool:
    first_line = text.split("\n", 1)[0]
    return (
        path.name == SWIFT_MANIFEST_FILENAME
        and SWIFT_TOOLS_VERSION_RE.fullmatch(first_line) is not None
    )


def find_nix_comments(text: str) -> list[int]:
    lines: list[int] = []
    in_double = False
    in_indented = False
    escaped = False
    in_block = False
    line_no = 1
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "\n":
            line_no += 1
            escaped = False
            i += 1
            continue
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                i += 2
                continue
            i += 1
            continue
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if in_indented:
            if ch == "'" and nxt == "'":
                in_indented = False
                i += 2
                continue
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "'" and nxt == "'":
            in_indented = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            lines.append(line_no)
            in_block = True
            i += 2
            continue
        if ch == "#":
            lines.append(line_no)
            while i < n and text[i] != "\n":
                i += 1
            continue
        i += 1
    return sorted(set(lines))


def check_file(path: pathlib.Path) -> list[int]:
    text = path.read_text(encoding="utf-8")
    kind = shebang_kind(path)
    if path.suffix == ".py" or kind == "python":
        return find_python_comments(text)
    if path.suffix == ".nix":
        return find_nix_comments(text)
    if path.suffix in {".rs", ".swift"}:
        lines = find_c_style_comments(text)
        if has_swift_tools_version(path, text):
            lines.remove(1)
        return lines
    return find_hash_comments(
        text, allow_shebang=path.suffix == ".sh" or kind == "shell"
    )


def iter_repo_files(root: pathlib.Path) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base = pathlib.Path(dirpath)
        for name in sorted(filenames):
            path = base / name
            rel = path.relative_to(root)
            if is_fixture(rel) or not is_code_file(path):
                continue
            found.append(path)
    return found


def check_root(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for path in iter_repo_files(root):
        rel = path.relative_to(root)
        for line_no in check_file(path):
            errors.append(
                f"{rel}:{line_no}: comment found; remove comment and encode invariants in code, names, types, lints, or tests"
            )
    return errors


def main(argv: list[str]) -> int:
    root = pathlib.Path(argv[1]).resolve() if len(argv) > 1 else pathlib.Path.cwd()
    errors = check_root(root)
    for err in errors:
        print(err, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
