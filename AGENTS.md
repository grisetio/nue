# AGENTS.md

- Drive builds, checks, formatting, and tests via `Justfile`.
- Keep test entrypoints concise by default, preserve exit status and full diagnostics on failure, and support `--verbose`.
- Make one atomic commit per task, staging only task-owned hunks; report overlap that blocks isolation.
- Put transient build specs in gitignored `.work/<task>/` and historical architectural rationale in commit messages.
