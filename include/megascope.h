#ifndef MEGASCOPE_H
#define MEGASCOPE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Exit codes shared across `megascope`, `pyrx`, and `vycor-cpp`:
 *    0 = Success (including a zero-limit dead-code summary with a positive dead count)
 *    1 = FindingsOrEmpty (empty records except as above, or `not_found`)
 *    2 = UsageError (invalid CLI/query arguments)
 *    3 = IndexError (missing/corrupted snapshot or parse failure)
 *    4 = Ambiguous (symbol query matched multiple candidate entities)
 *  -99 = Internal panic caught at the FFI boundary
 *
 * Inputs are borrowed, NUL-terminated UTF-8 strings, valid and unchanged through
 * the call. NULL and empty strings mean absent. Missing required strings return 2.
 *
 * Pass NULL to discard an output. Otherwise provide distinct writable char *
 * slots initialized to NULL. Unused slots are left unchanged. Argument, index
 * and I/O errors and caught panics write diagnostics to `*error_out` if supplied.
 * Free each returned string exactly once with `megascope_string_free` or
 * `megascope_free_string`, passing the original pointer with its terminator unmoved.
 */

/**
 * Ingests one or more `ModuleShard` JSON records (`shards_json` — either a single JSON object
 * or a JSON array of `ModuleShard` objects), links them into a whole-program `ProgramIndex`
 * using optional `meta_json` (`{"projectRoot": "...", "entryPoints": [...], "collapsePaths": [...]}`),
 * and writes a binary `.pyrx` / `.mgsc` snapshot atomically to `output_path`.
 * Both `shards_json` and `output_path` are required.
 */
int32_t megascope_bake_shards_json(
    const char *shards_json,
    const char *meta_json,
    const char *output_path,
    char **error_out
);

/**
 * Merges snapshots or JSON shard files into a deduplicated snapshot. Supply
 * `inputs_json` (a JSON array of paths or newline-separated paths) and `output_path`.
 * Optional `meta_json` can specify `projectRoot` and additional `entryPoints`.
 */
int32_t megascope_merge_snapshots(
    const char *inputs_json,
    const char *output_path,
    const char *meta_json,
    char **error_out
);

/**
 * Supply a `verb` and optional JSON object `args_json` (default {}). Use underscored
 * keys such as `max_depth`. The `format` key selects `json` (default), `ndjson` or `tsv`.
 *
 * - `tools` lists registered queries without an index.
 * - `diff` takes snapshot paths `before` and `after` in `args_json`, with optional
 *   `impact` (default false) and `max_depth` (default 10).
 * - For `info`, pass the snapshot path in `index_path`.
 * - `dump` and queries use `index_path` if supplied, otherwise in-memory
 *   `shards_json` in the bake input format. Missing both returns 3.
 *
 * Query responses, including usage errors, misses and ambiguous results, go
 * to `*output_out` if supplied. Check the return code even when a response is present.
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
 * Returns an owned C string describing the registered query tools, or NULL on error or panic.
 */
char *megascope_format_help(void);

/**
 * Both names free a string from `output_out`, `error_out` or `megascope_format_help`.
 * Passing NULL has no effect.
 */
void megascope_string_free(char *ptr);
void megascope_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* MEGASCOPE_H */
