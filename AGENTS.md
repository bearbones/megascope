# `megascope` Agent & Developer Guide

## Overview

`megascope` is the language-agnostic whole-program graph, snapshot, diff, and query core shared by `pyRx` (Python) and `vycor-cpp` (C++).

## Build & Test

```bash
cargo build --release
cargo test
```

Building produces:
- `target/release/megascope` — standalone CLI binary
- `target/release/libmegascope.rlib` — Rust library crate linked by `pyRx`
- `target/release/libmegascope.a` / `target/release/libmegascope.so` — static and shared C ABI libraries linked by `vycor-cpp` via `include/megascope.h`

## Exit Codes & Query Contract

Every `megascope` query stamps `status` (`ok`, `not_found`, `ambiguous`, `unavailable`, `usage_error`) and `indexScope` (`bake`, `freshness`, `requested`, `indexed`, `partial`, `failed`, `complete`) onto the JSON response:
- `0`: Non-empty query result or successful lifecycle command
- `1`: Empty query result or `not_found` (with `didYouMean` suggestions)
- `2`: CLI or query `usage_error`
- `3`: Index error or `unavailable`
- `4`: `ambiguous` symbol identity (with `candidates` list)

## Ephemeral Work Artifacts Policy (No Plans or Momentary Notes in VCS)

Temporary development artifacts must stay temporary or go into **GitHub Issues**, never into version control:
- **Never commit** momentary design notes (`docs/design-*.md`), task/work-package plans (`docs/plans/**`, `docs/tasks/**`, `docs/handoffs/**`), architecture/CLI reviews (`docs/*-review.md`), investigation/diagnosis logs, or roadmap/TODO scratch files (`ROADMAP.md`, `CHARTER.md`, `docs/issues/**`).
- **Keep `docs/` strictly for durable, user- or contributor-facing reference documentation** that describes the current system as built.
- **Track planned work, follow-ups, design proposals, and open questions in GitHub Issues** (`gh issue create` / `gh issue edit`).
- **Use untracked scratch directories** (`scratch/` or `/tmp/`) for temporary scripts, benchmark logs, and working notes during a session.
