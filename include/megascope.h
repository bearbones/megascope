#ifndef MEGASCOPE_H
#define MEGASCOPE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Exit codes shared across `megascope`, `pyrx`, and `vycor-cpp`:
 *    0 = Success (non-empty query result or successful index build/merge)
 *    1 = FindingsOrEmpty (empty query result or `not_found`)
 *    2 = UsageError (invalid CLI/query arguments)
 *    3 = IndexError (missing/corrupted snapshot or parse failure)
 *    4 = Ambiguous (symbol query matched multiple candidate entities)
 *  -99 = Internal panic caught at the FFI boundary (panic message written to `*error_out`)
 */

/**
 * Ingests one or more `ModuleShard` JSON records (`shards_json` — either a single JSON object
 * or a JSON array of `ModuleShard` objects), links them into a whole-program `ProgramIndex`
 * using optional `meta_json` (`{"projectRoot": "...", "entryPoints": [...], "collapsePaths": [...]}`),
 * and writes a binary `.pyrx` / `.mgsc` snapshot atomically to `output_path`.
 */
int32_t megascope_bake_shards_json(
    const char *shards_json,
    const char *meta_json,
    const char *output_path,
    char **error_out
);

/**
 * Merges multiple snapshot files (`inputs_json` — JSON array of paths or newline-separated paths)
 * into a single deduplicated whole-program snapshot at `output_path`.
 */
int32_t megascope_merge_snapshots(
    const char *inputs_json,
    const char *output_path,
    const char *meta_json,
    char **error_out
);

/**
 * Runs any `megascope` verb (`info`, `dump`, `diff`, `tools`, or any registered query tool such as
 * `get-callers`, `get-callees`, `get-call-paths`, `get-call-hierarchy`, `query-throw-propagation`,
 * `query-nearest-catches`, `query-async-hazards`, `query-context-managers`, `query-guards`,
 * `list-channels`, `query-channel`, `query-channels-for-function`, `analyze-dead-code`,
 * `analyze-change-impact`, `search-functions`, `lookup-function`, `list-entry-points`, `graph-summary`)
 * against either a snapshot file (`index_path`) or in-memory `ModuleShard` JSON (`shards_json`).
 *
 * Writes the formatted response string (`json`, `ndjson`, or `tsv`) to `*output_out`
 * and returns the `megascope` exit code (`0..=4`, or `-99` if an internal panic was caught).
 */
int32_t megascope_run_verb_json(
    const char *verb,
    const char *args_json,
    const char *index_path,
    const char *shards_json,
    char **output_out,
    char **error_out
);

/**
 * Returns a newly heap-allocated C string describing all registered `megascope` verbs and tools.
 * Caller must free the returned pointer with `megascope_string_free`. Returns NULL on error/panic.
 */
char *megascope_format_help(void);

/**
 * Frees a heap-allocated string returned via `output_out`, `error_out`, or `megascope_format_help`.
 */
void megascope_string_free(char *ptr);
void megascope_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* MEGASCOPE_H */
