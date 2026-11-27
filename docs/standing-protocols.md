---
repo: megascope
domain: static-analysis
languages: [rust, c]
primary_oracle: "timeout 300s cargo test --all-targets && timeout 180s cargo clippy --all-targets -- -D warnings"
---

# Standing Autonomous Protocols — `megascope`

Durable reference for unsupervised, monotonic-value workflows in `megascope`
(shared Rust core library, C FFI `include/megascope.h`, and CLI backing `pyRx`
and `vycor-cpp`).

## Protocol: Snapshot, Diff, Query & FFI Fuzzing
- **id**: `megascope/fuzz-own`
- **category**: `fuzzing`
- **scope**: `own-code`
- **metric**: `crashes-fixed | corpus-edges`
- **default_stop**: `time=20m/target | crashes>=1 | indefinite`
- **tier**: `pr-ready`
- **oracle**: `timeout 300s cargo test --all-targets`
- **summary**: Fuzz binary snapshot deserialization, unified diff parsing, query identity disambiguation, and the C FFI boundary for panics, OOMs, and determinism breaks.

### Priority Targets
- `src/snapshot.rs`: corrupt/truncated `memmap2` + `bincode` payloads, bogus
  length prefixes, checksum mismatches, `merge_snapshots` shard-order
  commutativity (must be byte-for-byte identical across permutations).
- `src/diff.rs`: malformed unified diffs, non-UTF8 paths, extreme hunk offsets.
- `src/query.rs`: adversarial symbol queries, paging bounds, `status` /
  `indexScope` response envelope invariants.
- `src/ffi.rs` (`include/megascope.h`): null pointers, zero-length buffers,
  invalid UTF-8 C strings, re-entrancy/drop ordering.

Use `cargo fuzz` (if installed) or deterministic property harnesses under
`tests/` / scratch; every crash lands as a standalone regression test in
`tests/core_test.rs`.

## Protocol: Upstream Rust Crate Surface Fuzzing
- **id**: `megascope/fuzz-upstream`
- **category**: `fuzzing`
- **scope**: `upstream-deps`
- **metric**: `minimized-upstream-bugs`
- **default_stop**: `time=20m/dep | bugs>=1 | indefinite`
- **tier**: `issue-only`
- **oracle**: `isolated scratch harness under cargo-miri or ASan`
- **summary**: Fuzz exact API surfaces used in bincode, memmap2, serde_json, globset, regex, and xxhash-rust on adversarial snapshot and path workloads.

### Upstream Targets (`Cargo.toml`)
- `bincode` (`1.3`) & `serde_json` (`1.0`): adversarial length-prefixed/deeply
  nested inputs matching `ModuleShard` and snapshot headers.
- `memmap2` (`0.9`): zero-byte / truncated / concurrent-access safety patterns.
- `globset` (`0.4`) & `regex` (`1.11`): pathological path-collapse & filter
  patterns (ReDoS / memory spikes).

Follow `references/fuzzing-upstream-and-own.md` §2; isolate harnesses under
`~/.cache/standing-tasks/upstream-fuzz/megascope/`.

## Protocol: Mutation Testing (`cargo-mutants` + Adversarial Blind)
- **id**: `megascope/mutation`
- **category**: `mutation`
- **scope**: `own-code`
- **metric**: `killed-mutants`
- **default_stop**: `cycles=5 | killed-mutants>=3 | indefinite`
- **tier**: `pr-ready`
- **oracle**: `timeout 300s cargo test --all-targets`
- **summary**: Run cargo-mutants (native && <-> ||) when installed and/or dual-worktree adversarial blind mutation testing across graph, diff, snapshot, query, and ffi.

### Focus Modules
- `src/graph.rs`: diamond-dependency dedup, C3/BFS MRO, structural Protocol /
  virtual override linking, `super()`, deferred `FunctionPointerReturn` joins,
  `--collapse-paths`.
- `src/diff.rs`: semantic diff and reverse-BFS change impact.
- `src/query.rs`: disambiguation (`not_found` + `didYouMean`, `ambiguous` exit
  code 4) and paging boundary logic.
- `src/snapshot.rs` & `src/ffi.rs`: checksum verification and error-code mapping.

Follow `references/adversarial-mutation.md`.

## Protocol: Miri & Rust Sanitizer Sweeps
- **id**: `megascope/sanitizers`
- **category**: `sanitizers`
- **scope**: `own-code`
- **metric**: `ub-or-race-findings-fixed`
- **default_stop**: `findings>=1 | sweep=complete`
- **tier**: `pr-ready`
- **oracle**: `timeout 600s cargo miri test && timeout 300s cargo test --all-targets`
- **summary**: Run cargo miri over unsafe FFI, pointer, and serialization paths plus nightly ASan/TSan sweeps over parallel rayon graph merges.

### Commands
```bash
# Miri (strict provenance + Stacked/Tree Borrows on unsafe FFI & model code)
timeout 600s env MIRIFLAGS="-Zmiri-strict-provenance" cargo +nightly miri test

# Nightly TSan for rayon parallel shard merges
timeout 600s env RUSTFLAGS="-Z sanitizer=thread" cargo +nightly test --all-targets
```

Note: skip `memmap2` OS-mmap tests under Miri with targeted `#[cfg(not(miri))]`
only when Miri lacks the syscall, while ensuring all `src/ffi.rs` pointer/slice
handling is covered by Miri-runnable unit tests!

## Protocol: Graph Build, Merge & Query Performance Ratchet
- **id**: `megascope/perf`
- **category**: `perf`
- **scope**: `own-code`
- **metric**: `index-merge-ms | query-p95-ms | peak-rss-mb`
- **default_stop**: `speedup>=5% | cycles=5 | indefinite`
- **tier**: `draft-pr`
- **oracle**: `timeout 300s cargo test --all-targets && timeout 180s cargo build --release`
- **summary**: Profile and optimize ProgramIndex::from_shards, snapshot serialization/mmap, and query execution against ~/git/megascope-demos.

### Benchmarks & Invariants
- Benchmark corpus: `~/git/megascope-demos` (10 repos, 158k+ entities, 202k+
  call edges) and synthetic large-shard microbenchmarks.
- **Hard invariant:** byte-for-byte deterministic `.pyrx`/`.vycs` snapshots and
  JSON/NDJSON/TSV responses across thread counts and shard merge orders.
- Keep `include/megascope.h` C ABI compatible with `vycor-cpp`.

## Protocol: Graph & Index Data-Structure Bake-Offs
- **id**: `megascope/bakeoff`
- **category**: `bakeoff`
- **scope**: `own-code`
- **metric**: `from-shards-ms | snapshot-bytes | query-us`
- **default_stop**: `candidates=3 | indefinite`
- **tier**: `scratch-ledger`
- **oracle**: `timeout 300s cargo test --all-targets`
- **summary**: Compare graph storage layouts (CSR vs adjacency maps), StringTable interning, and parallel rayon reduction schemes in isolated worktrees.

### Candidate Topics
- Compressed Sparse Row (CSR) flat edge arrays vs `BTreeMap`/`Vec` adjacency in
  `src/graph.rs` and `src/snapshot.rs`.
- Arena-backed `StringTable` deduplication and prefix/front-coding in snapshots.
- Deterministic parallel shard merge trees vs sequential final merge.

## Protocol: Stricter Clippy & Unsafe-Documentation Ratchet
- **id**: `megascope/warnings`
- **category**: `warnings`
- **scope**: `own-code`
- **metric**: `clippy-lints-enabled`
- **default_stop**: `lints>=2 | warnings=0 | indefinite`
- **tier**: `pr-ready`
- **oracle**: `timeout 180s cargo fmt --all -- --check && timeout 180s cargo clippy --all-targets -- -D warnings && timeout 300s cargo test --all-targets`
- **summary**: Audit and tighten [lints.clippy] in Cargo.toml, removing unnecessary allows and ratcheting safety/pedantic/perf lints.

### Escalation Targets
- Review existing `[lints.clippy]` allows (`collapsible_if`,
  `not_unsafe_ptr_arg_deref`) in `Cargo.toml` — document `// SAFETY:` invariants
  for every FFI raw-pointer deref in `src/ffi.rs`.
- Ratchet in: `undocumented_unsafe_blocks`, `missing_safety_doc`,
  `clippy::perf`, `cast_possible_truncation`, and high-signal
  `clippy::pedantic` lints.
