# `megascope` — Language-Agnostic Whole-Program Call Graph, Control-Flow & Change-Impact Engine

`megascope` is the shared Rust core library (`rlib`, `staticlib`, `cdylib`) and standalone CLI backing both:
- **[`pyRx`](https://github.com/bearbones/pyRx)** (`pyrx` — Python static analysis, whole-program intelligence, and CST refactoring)
- **[`vycor-cpp`](https://github.com/bearbones/vycor-cpp)** (C++20 static analysis, call graph, control-flow, and refactoring engine)

Once a language frontend lowers a translation unit or module into a [`ModuleShard`](src/model.rs), `megascope` handles all language-independent whole-program linking, binary snapshot persistence (`.mgsc` / `.pyrx`), map-reduce shard merging, semantic diffing, blast-radius change-impact analysis, and the 20 query tools.

---

## Architecture

```text
   pyRx (Python AST)                  vycor-cpp (Clang C++ AST)
          │                                      │
          ▼                                      ▼
    ModuleShard (Rust)               ModuleShard (JSON / C ABI)
          │                                      │
          └──────────────► megascope ◄───────────┘
                              │
          ┌───────────────────┼───────────────────┐
          ▼                   ▼                   ▼
    ProgramIndex       .mgsc Snapshot       20 Query Tools
   (MRO / Virtual /    (mmap + xxh3_64     (JSON / NDJSON / TSV
    FnPtr Linking)     + Map-Reduce)        + Batch + Diff)
```

### Core Modules
- [`src/model.rs`](src/model.rs): Unified IR (`EntityNode`, `CallEdge`, `CallSiteContext`, `TryScope`, `WithScope`, `GuardScope`, `ImportEdge`, `ClassSchema`, `EnvAccess`, `ChannelSite`, `ModuleShard`, `IndexScope`, `ExitCode`).
- [`src/graph.rs`](src/graph.rs): Deterministic whole-program linker (`ProgramIndex::from_shards`) resolving cross-module aliases, MRO/Protocol/virtual method overrides, constructor edges, and deferred `FunctionPointerReturn` joins.
- [`src/snapshot.rs`](src/snapshot.rs): Sectioned `.mgsc` / `.pyrx` binary format (both use `PYRX\x00\x01\x00\x00`) with `xxh3_64` per-section checksums, bounded deserialization, memory-mapped reads with selective decoding, atomic temp-file + `sync_all` + rename writes, and map-reduce shard merging (`merge_snapshots`).
- [`src/diff.rs`](src/diff.rs): Semantic snapshot diffing (`compute_semantic_diff`), unified diff (`git diff`) line-range parsing, and reverse-BFS change-impact analysis (`analyze_change_impact`).
- [`src/query.rs`](src/query.rs): 20 registered query tools with uniform `status` + `indexScope` envelopes, `didYouMean` fuzzy symbol suggestions, `ambiguous` candidate lists, and `limit`/`offset`/`hasMore` paging.
- [`src/ffi.rs`](src/ffi.rs) & [`include/megascope.h`](include/megascope.h): Panic-safe C ABI (`megascope_bake_shards_json`, `megascope_merge_snapshots`, `megascope_run_verb_json`, `megascope_format_help`, `megascope_string_free`, `megascope_free_string`) for non-Rust frontends such as `vycor-cpp`. Use the `diff` verb for snapshot diffs. Batch execution is available through the CLI.

---

## Install & Building from Source

### Homebrew (macOS arm64 & Linux x86_64)

```bash
brew tap bearbones/megascope
brew install megascope
```

### From Source

```bash
cargo build --release
cargo test
```

Building produces:
- `target/release/megascope` — standalone CLI binary
- `target/release/libmegascope.rlib` — Rust library crate linked by `pyRx`
- `target/release/libmegascope.a` / `target/release/libmegascope.so` (`.dylib` on macOS) — static and shared C ABI libraries linked by `vycor-cpp` via [`include/megascope.h`](include/megascope.h)

---

## CLI Usage

### Lifecycle Commands

```bash
# Ingest JSON ModuleShards emitted by language frontends into a binary snapshot
megascope ingest --shard shards.json --output .megascope/megascope.mgsc

# Merge multiple binary snapshot shards (including polyglot C++ + Python shards)
megascope merge --output .megascope/combined.mgsc cpp.mgsc python.pyrx

# Inspect snapshot header counts, bake ID, and per-module parse outcomes
megascope info --index .megascope/megascope.mgsc --pretty

# Dump one section of the linked index
megascope dump --index .megascope/megascope.mgsc --section entities

# Compute semantic diff and transitive blast-radius impact between two snapshots
megascope diff --before base.mgsc --after head.mgsc --impact --pretty

# Execute newline-delimited JSON (NDJSON) queries from stdin against one memory-mapped snapshot
megascope batch --index .megascope/megascope.mgsc < queries.ndjson

# List query names, descriptions and record keys
megascope tools --pretty
```

### Query Tools (20 Verbs)

Use `--index` to select a snapshot. Tool names accept hyphens or underscores. In batch requests, use a `tool` name and an `args` object with underscored keys, e.g. `{"tool":"get-call-paths","args":{"to":"app.work","max_depth":3}}`.

`megascope --help` lists defaults and traversal bounds. For paged results, pass a positive `--limit` and a nonnegative `--offset`. When `hasMore` is true, use `nextOffset` for the next page. The counts-only mode of `analyze-dead-code` (`--limit 0`) omits `nextOffset`.

| Category | Tool Verb | Description |
| :--- | :--- | :--- |
| **Call Graph** | `get-callers` | Direct callers of a function, method, or class (`--symbol` / `--usr`) |
| | `get-callees` | Direct callees of a function, method, or module |
| | `get-call-paths` | Bounded-BFS interprocedural call paths (`--from`, `--to`, `--max-depth`, `--max-paths`) |
| | `get-call-hierarchy` | Class MRO and overrides or immediate callers and callees (`--name` / `--usr`) |
| **Imports & Includes** | `get-import-graph` | Import/include edges, including type-checking imports (`--module`) |
| | `get-import-chains` | Import chains to `--to`, optionally starting at `--from`. Use `--include-type-checking` to include type-only imports |
| **Exceptions & Control Flow** | `query-throw-propagation` | Interprocedural exception/raise propagation and uncaught escape paths |
| | `query-nearest-catches` | Nearest enclosing `try`/`catch`/`except` handlers on reverse call paths |
| **Concurrency & Resources** | `query-async-hazards` | Blocking calls from async functions and awaits under threading locks |
| | `query-context-managers` | `with` / `async with` / C++ RAII lock and resource scopes (`--limit`, `--offset`) |
| | `query-guards` | Conditional guards (`#ifdef`, `TYPE_CHECKING`, feature flags) enclosing calls (`--limit`, `--offset`) |
| | `list-channels` | Pub/sub channels, queues, and event buses |
| | `query-channel` | Producer and consumer sites whose channel ID contains `--channel` |
| | `query-channels-for-function` | Channel sites in the named function (`--name` / `--usr`) |
| **Reachability & Impact** | `analyze-dead-code` | Whole-program entry-point reachability and dead-subgraph detection |
| | `analyze-change-impact` | Transitive blast radius of changed symbols, files, or a `--patch-file` |
| **Discovery** | `search-functions` | Substring search of non-module entities (`--query`, `--limit`, `--offset`) |
| | `lookup-function` | Metadata for one entity (`--name` / `--usr`) |
| | `list-entry-points` | Discovered and configured entry points |
| | `graph-summary` | Counts of modules, entities, calls, imports, contexts, schemas, channel sites and entry points |

Compatibility aliases take the same arguments and return the same results as their registered tools.

| Alias | Registered tool |
| :--- | :--- |
| `find-call-chain` | `get-call-paths` |
| `get-class-hierarchy` | `get-call-hierarchy` |
| `query-call-site-context`, `query-all-path-contexts` | `query-guards` |
| `query-locks-held`, `query-raii-scopes-at-callsite`, `query-same-lock` | `query-context-managers` |
| `query-exception-safety` | `query-throw-propagation` |
| `explain-ordering` | `query-channel` |
| `impact-of-change` | `analyze-change-impact` |
| `get-function-details` | `lookup-function` |
| `list-callback-sites`, `list-concurrency-entry-points` | `list-entry-points` |

---

## Response Envelope & Exit Codes

JSON query results include `status` (`"ok"`, `"not_found"`, `"ambiguous"`, `"unavailable"`, `"usage_error"`). Queries run against an index include `indexScope` with `freshness`, `requested`, `indexed`, `partial`, `failed` and `complete` (all requested modules indexed). Snapshot queries also include `indexScope.bake`. The `tools` command and errors before query execution omit `indexScope`.

With `--format ndjson`, a query with a records array emits a `_summary` object containing the other fields, then one line per record. Other results use one JSON line. The `batch` command emits one JSON response per nonblank input line and exits 0 after processing requests, even when individual queries fail.

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Successful command or query, including `analyze-dead-code --limit 0` when `deadCount` is positive |
| `1` | Empty records array (even with `status: "ok"`, except as above) or `not_found`. Symbol misses include `didYouMean` suggestions |
| `2` | CLI or query `usage_error` |
| `3` | Index error, checksum mismatch, or `unavailable` |
| `4` | `ambiguous` symbol identity (includes disambiguated `candidates` list with USRs) |

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
