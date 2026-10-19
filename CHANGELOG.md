# Changelog

All notable changes to `megascope` will be documented in this file.

## [0.1.0] - 2026-10-19

### Added
- **Unified `.mgsc` v1 Binary Snapshot Container**: Memory-mapped snapshot format (`MGSC\0\0\0\x01`, 64-byte header, 24-byte section entries) with per-section `xxh3` 64-bit checksums, atomic write-to-temp + rename, and bounds/overflow validation (`MAX_SECTION_COUNT = 64`, `MAX_SECTION_BYTES = 512 MiB`).
- **Polyglot Graph Data Model (`MegascopeIndex`)**: Language-tagged entities (`LanguageTag::Python`, `LanguageTag::Cpp`, `LanguageTag::Unknown`), call edges (`DispatchKind`), import/include edges, MRO/inheritance hierarchies, exception raise/catch facts, context-manager/RAII lock scopes, and conditional guard scopes.
- **Map-Reduce Shard Merger (`MegascopeIndex::merge`)**: Deterministic multi-shard and cross-language (`.pyrx` + `.mgsc`) index merging with USR deduplication, call-edge remapping, and `LanguageTag::Polyglot` provenance synthesis.
- **Snapshot Structural Diff (`diff_snapshots`)**: Added/removed/modified symbol detection (`skeleton_hash` comparison), added/removed call edges, and optional reverse-BFS blast-radius impact analysis (`--impact`).
- **16 Canonical Query Tools**:
  - Call graph: `get-callers`, `get-callees`, `get-call-paths`, `get-call-hierarchy`
  - Import/include graph: `get-import-graph`, `get-import-chains`
  - Control-flow & concurrency context: `query-throw-propagation`, `query-nearest-catches`, `query-async-hazards`, `query-context-managers`, `query-guards`
  - Reachability & impact: `analyze-dead-code`, `analyze-change-impact`
  - Discovery & metadata: `search-functions`, `lookup-function`, `list-entry-points`, `graph-summary`
- **Hardened C FFI (`include/megascope.h`, `src/ffi.rs`)**: Panic-safe `catch_unwind` boundaries across all `extern "C"` entry points (`megascope_index_load`, `megascope_index_save_json`, `megascope_index_merge_files`, `megascope_index_info`, `megascope_index_diff`, `megascope_execute_tool`, `megascope_format_help`, `megascope_string_free`).
