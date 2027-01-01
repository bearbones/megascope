//! Pointer requirements for the C ABI and its Rust entry points.
//!
//! Each non-null input must point to a NUL-terminated string in a single
//! allocation, readable and unchanged for the duration of the call, with
//! at most `isize::MAX` bytes including the terminator. Each
//! non-null output must point to a distinct, aligned, exclusively writable
//! pointer slot, valid even if the call unwinds into the panic handler.
//! Free each returned string exactly once with [`megascope_string_free`] or
//! its alias, passing the original pointer with the terminator unmoved.
//!
//! The safe Rust signatures do not enforce these requirements.

#![deny(clippy::cast_possible_truncation)]

use crate::diff::compute_semantic_diff;
use crate::graph::ProgramIndex;
use crate::model::{ExitCode, IndexFreshness, IndexScope};
use crate::query::{REGISTERED_TOOLS, execute_tool, format_tool_output, tool_sections};
use crate::snapshot::{
    SectionSelection, load_snapshot_info, load_snapshot_sections, merge_snapshots,
    parse_shards_json_str, save_snapshot,
};
use serde_json::{Map, Value, json};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::{Path, PathBuf};

fn cstr_to_opt_str<'a>(ptr: *const c_char) -> Result<Option<&'a str>, String> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: Relies on the caller keeping the input readable through its NUL
    // and immutable for the whole call. All uses of the borrow end in that call.
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|e| format!("Invalid UTF-8 in C string argument: {e}"))?;
    if s.is_empty() { Ok(None) } else { Ok(Some(s)) }
}

fn set_out_cstr(out_ptr: *mut *mut c_char, val: String) {
    if out_ptr.is_null() {
        return;
    }
    let clean = val.replace('\0', " ");
    if let Ok(cstr) = CString::new(clean) {
        // SAFETY: The FFI caller must supply an aligned, exclusively writable
        // slot for any non-null output. The write transfers CString ownership.
        unsafe {
            *out_ptr = cstr.into_raw();
        }
    }
}

#[derive(Default)]
struct BakeMetaOptions {
    project_root: String,
    entry_points: Vec<String>,
    collapse_paths: Vec<String>,
}

fn parse_meta_json(meta_str: Option<&str>) -> BakeMetaOptions {
    let Some(s) = meta_str else {
        return BakeMetaOptions::default();
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(s) else {
        return BakeMetaOptions::default();
    };
    let project_root = map
        .get("projectRoot")
        .or_else(|| map.get("project_root"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let entry_points = map
        .get("entryPoints")
        .or_else(|| map.get("entry_points"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let collapse_paths = map
        .get("collapsePaths")
        .or_else(|| map.get("collapse_paths"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    BakeMetaOptions {
        project_root,
        entry_points,
        collapse_paths,
    }
}

fn panic_payload_to_string(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

/// Helper that executes `f` inside `std::panic::catch_unwind`, converting any panic into
/// exit code `-99` and writing the panic message to `*error_out` if supplied.
pub fn catch_ffi_panic<F>(error_out: *mut *mut c_char, f: F) -> i32
where
    F: FnOnce() -> i32,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(payload) => {
            let msg = format!(
                "Internal megascope panic: {}",
                panic_payload_to_string(payload.as_ref())
            );
            set_out_cstr(error_out, msg);
            -99
        }
    }
}

/// Frees an owned string returned by the C ABI. A null pointer has no effect.
#[unsafe(no_mangle)]
pub extern "C" fn megascope_string_free(ptr: *mut c_char) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !ptr.is_null() {
            // SAFETY: Relies on the caller returning sole ownership of the
            // original CString::into_raw allocation with its NUL at the same offset.
            unsafe {
                let _ = CString::from_raw(ptr);
            }
        }
    }));
}

/// Alias for `megascope_string_free`.
#[unsafe(no_mangle)]
pub extern "C" fn megascope_free_string(ptr: *mut c_char) {
    megascope_string_free(ptr);
}

/// Returns an owned string describing the registered query tools, or null on error or panic.
/// Free the returned pointer with [`megascope_string_free`] or its alias.
#[unsafe(no_mangle)]
pub extern "C" fn megascope_format_help() -> *mut c_char {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut out = format!(
            "megascope {} — Language-agnostic whole-program call graph, control-flow, and impact engine\n\nTOOLS:\n",
            crate::VERSION
        );
        for t in REGISTERED_TOOLS {
            out.push_str(&format!("  {:28} {}\n", t.cli_name, t.description));
        }
        CString::new(out.replace('\0', " "))
            .map(|c| c.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })) {
        Ok(ptr) => ptr,
        Err(_) => std::ptr::null_mut(),
    }
}

/// Ingests one or more `ModuleShard` JSON records (`shards_json`), links them into a
/// whole-program `ProgramIndex` using optional `meta_json` (`projectRoot`, `entryPoints`, `collapsePaths`),
/// and writes a binary snapshot atomically to `output_path`.
#[unsafe(no_mangle)]
pub extern "C" fn megascope_bake_shards_json(
    shards_json: *const c_char,
    meta_json: *const c_char,
    output_path: *const c_char,
    error_out: *mut *mut c_char,
) -> i32 {
    catch_ffi_panic(error_out, || {
        let res = (|| -> Result<(), (ExitCode, String)> {
            let shards_str = cstr_to_opt_str(shards_json)
                .map_err(|e| (ExitCode::UsageError, e))?
                .ok_or_else(|| {
                    (
                        ExitCode::UsageError,
                        "shards_json must not be null or empty".to_string(),
                    )
                })?;
            let out_str = cstr_to_opt_str(output_path)
                .map_err(|e| (ExitCode::UsageError, e))?
                .ok_or_else(|| {
                    (
                        ExitCode::UsageError,
                        "output_path must not be null or empty".to_string(),
                    )
                })?;
            let meta_str = cstr_to_opt_str(meta_json).map_err(|e| (ExitCode::UsageError, e))?;
            let meta_opts = parse_meta_json(meta_str);
            let shards =
                parse_shards_json_str(shards_str).map_err(|e| (ExitCode::IndexError, e))?;
            let index = ProgramIndex::from_shards(
                shards,
                meta_opts.project_root,
                meta_opts.entry_points,
                meta_opts.collapse_paths,
            );
            save_snapshot(Path::new(out_str), &index).map_err(|e| (ExitCode::IndexError, e))?;
            Ok(())
        })();

        match res {
            Ok(()) => ExitCode::Success.code(),
            Err((code, msg)) => {
                set_out_cstr(error_out, msg);
                code.code()
            }
        }
    })
}

/// Merges multiple snapshot files (`inputs_json`: JSON array of paths or newline-separated paths)
/// into a single deduplicated whole-program snapshot at `output_path`.
#[unsafe(no_mangle)]
pub extern "C" fn megascope_merge_snapshots(
    inputs_json: *const c_char,
    output_path: *const c_char,
    meta_json: *const c_char,
    error_out: *mut *mut c_char,
) -> i32 {
    catch_ffi_panic(error_out, || {
        let res = (|| -> Result<(), (ExitCode, String)> {
            let inputs_str = cstr_to_opt_str(inputs_json)
                .map_err(|e| (ExitCode::UsageError, e))?
                .ok_or_else(|| {
                    (
                        ExitCode::UsageError,
                        "inputs_json must not be null or empty".to_string(),
                    )
                })?;
            let out_str = cstr_to_opt_str(output_path)
                .map_err(|e| (ExitCode::UsageError, e))?
                .ok_or_else(|| {
                    (
                        ExitCode::UsageError,
                        "output_path must not be null or empty".to_string(),
                    )
                })?;
            let meta_str = cstr_to_opt_str(meta_json).map_err(|e| (ExitCode::UsageError, e))?;
            let meta_opts = parse_meta_json(meta_str);

            let paths: Vec<PathBuf> = if inputs_str.trim_start().starts_with('[') {
                serde_json::from_str::<Vec<String>>(inputs_str)
                    .map_err(|e| {
                        (
                            ExitCode::UsageError,
                            format!("Invalid inputs_json array: {e}"),
                        )
                    })?
                    .into_iter()
                    .map(PathBuf::from)
                    .collect()
            } else {
                inputs_str
                    .lines()
                    .map(|l| l.trim())
                    .filter(|l| !l.is_empty())
                    .map(PathBuf::from)
                    .collect()
            };

            let project_root_opt = if meta_opts.project_root.is_empty() {
                None
            } else {
                Some(meta_opts.project_root)
            };
            let index = merge_snapshots(&paths, project_root_opt, &meta_opts.entry_points)
                .map_err(|e| (ExitCode::IndexError, e))?;
            save_snapshot(Path::new(out_str), &index).map_err(|e| (ExitCode::IndexError, e))?;
            Ok(())
        })();

        match res {
            Ok(()) => ExitCode::Success.code(),
            Err((code, msg)) => {
                set_out_cstr(error_out, msg);
                code.code()
            }
        }
    })
}

/// Runs `dump` or a query against `index_path`, falling back to `shards_json` if the path is absent.
/// Pass `index_path` for `info`. The `diff` verb takes `before` and `after` paths in `args_json`.
/// The `tools` verb lists registered queries without an index.
/// Writes responses to `*output_out` and setup errors to `*error_out` when supplied.
/// Returns the [`ExitCode`] value or `-99` on a caught panic.
#[unsafe(no_mangle)]
pub extern "C" fn megascope_run_verb_json(
    verb: *const c_char,
    args_json: *const c_char,
    index_path: *const c_char,
    shards_json: *const c_char,
    output_out: *mut *mut c_char,
    error_out: *mut *mut c_char,
) -> i32 {
    catch_ffi_panic(error_out, || {
        let verb_str = match cstr_to_opt_str(verb) {
            Ok(Some(v)) => v,
            Ok(None) => {
                set_out_cstr(error_out, "verb must not be null or empty".to_string());
                return ExitCode::UsageError.code();
            }
            Err(e) => {
                set_out_cstr(error_out, e);
                return ExitCode::UsageError.code();
            }
        };

        let args_map: Map<String, Value> = match cstr_to_opt_str(args_json) {
            Ok(Some(s)) => match serde_json::from_str::<Value>(s) {
                Ok(Value::Object(m)) => m,
                Ok(_) => {
                    set_out_cstr(error_out, "args_json must be a JSON object".to_string());
                    return ExitCode::UsageError.code();
                }
                Err(e) => {
                    set_out_cstr(error_out, format!("Invalid args_json: {e}"));
                    return ExitCode::UsageError.code();
                }
            },
            Ok(None) => Map::new(),
            Err(e) => {
                set_out_cstr(error_out, e);
                return ExitCode::UsageError.code();
            }
        };

        let format = args_map
            .get("format")
            .and_then(|v| v.as_str())
            .unwrap_or("json");
        let pretty = args_map
            .get("pretty")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if verb_str == "tools" {
            let tools_list: Vec<Value> = REGISTERED_TOOLS
                .iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "cliName": t.cli_name,
                        "description": t.description,
                        "recordsKey": t.records_key,
                    })
                })
                .collect();
            let payload = json!({
                "status": "ok",
                "toolCount": tools_list.len(),
                "tools": tools_list,
            });
            set_out_cstr(
                output_out,
                format_tool_output(&payload, Some("tools"), format, pretty),
            );
            return ExitCode::Success.code();
        }

        if verb_str == "diff" {
            let Some(before_p) = args_map.get("before").and_then(|v| v.as_str()) else {
                set_out_cstr(
                    error_out,
                    "diff requires 'before' snapshot path".to_string(),
                );
                return ExitCode::UsageError.code();
            };
            let Some(after_p) = args_map.get("after").and_then(|v| v.as_str()) else {
                set_out_cstr(error_out, "diff requires 'after' snapshot path".to_string());
                return ExitCode::UsageError.code();
            };
            let before_idx =
                match load_snapshot_sections(Path::new(before_p), SectionSelection::GRAPH) {
                    Ok(i) => i,
                    Err(e) => {
                        set_out_cstr(error_out, e);
                        return ExitCode::IndexError.code();
                    }
                };
            let after_idx =
                match load_snapshot_sections(Path::new(after_p), SectionSelection::GRAPH) {
                    Ok(i) => i,
                    Err(e) => {
                        set_out_cstr(error_out, e);
                        return ExitCode::IndexError.code();
                    }
                };
            let with_impact = args_map
                .get("impact")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            // Impact visits each name once, so no path can exceed the
            // number of nodes addressable on this target.
            let max_depth = args_map
                .get("max_depth")
                .and_then(|v| v.as_u64())
                .map(|depth| usize::try_from(depth).unwrap_or(usize::MAX))
                .unwrap_or(10);
            let report = compute_semantic_diff(&before_idx, &after_idx, with_impact, max_depth);
            let scope = IndexScope::from_meta(&after_idx.meta, IndexFreshness::Unchecked);
            let mut payload = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
            if let Value::Object(ref mut m) = payload {
                m.insert("status".to_string(), json!("ok"));
                m.insert(
                    "indexScope".to_string(),
                    serde_json::to_value(&scope).unwrap_or(Value::Null),
                );
            }
            set_out_cstr(
                output_out,
                format_tool_output(&payload, None, format, pretty),
            );
            return ExitCode::Success.code();
        }

        let idx_path_opt = match cstr_to_opt_str(index_path) {
            Ok(v) => v,
            Err(e) => {
                set_out_cstr(error_out, e);
                return ExitCode::UsageError.code();
            }
        };
        let shards_json_opt = match cstr_to_opt_str(shards_json) {
            Ok(v) => v,
            Err(e) => {
                set_out_cstr(error_out, e);
                return ExitCode::UsageError.code();
            }
        };

        if verb_str == "info" {
            if let Some(idx_p) = idx_path_opt {
                match load_snapshot_info(Path::new(idx_p)) {
                    Ok((summary, meta)) => {
                        let scope = IndexScope::from_meta(&meta, IndexFreshness::Unchecked);
                        let payload = json!({
                            "status": "ok",
                            "indexScope": scope,
                            "summary": summary,
                            "meta": meta,
                        });
                        set_out_cstr(
                            output_out,
                            format_tool_output(&payload, None, format, pretty),
                        );
                        return ExitCode::Success.code();
                    }
                    Err(e) => {
                        set_out_cstr(error_out, e);
                        return ExitCode::IndexError.code();
                    }
                }
            }
        }

        // Load index from `index_path` or build from `shards_json`
        let sections = if verb_str == "dump" {
            SectionSelection::for_dump(
                args_map
                    .get("section")
                    .and_then(|v| v.as_str())
                    .unwrap_or("all"),
            )
        } else {
            tool_sections(verb_str)
        };
        let (index, freshness) = match (idx_path_opt, shards_json_opt) {
            (Some(idx_p), _) => match load_snapshot_sections(Path::new(idx_p), sections) {
                Ok(idx) => (idx, IndexFreshness::Unchecked),
                Err(e) => {
                    set_out_cstr(error_out, e);
                    return ExitCode::IndexError.code();
                }
            },
            (None, Some(s_json)) => match parse_shards_json_str(s_json) {
                Ok(shards) => (
                    ProgramIndex::from_shards(shards, String::new(), Vec::new(), Vec::new()),
                    IndexFreshness::Baked,
                ),
                Err(e) => {
                    set_out_cstr(error_out, e);
                    return ExitCode::IndexError.code();
                }
            },
            (None, None) => {
                set_out_cstr(
                    error_out,
                    "Either index_path or shards_json must be provided".to_string(),
                );
                return ExitCode::IndexError.code();
            }
        };

        if verb_str == "dump" {
            let section = args_map
                .get("section")
                .and_then(|v| v.as_str())
                .unwrap_or("all");
            let scope = IndexScope::from_meta(&index.meta, freshness);
            let payload = match section {
                "meta" => json!({ "status": "ok", "indexScope": scope, "meta": index.meta }),
                "entities" => {
                    json!({ "status": "ok", "indexScope": scope, "entities": index.entities })
                }
                "calls" | "graph" => {
                    json!({ "status": "ok", "indexScope": scope, "calls": index.calls })
                }
                "imports" => {
                    json!({ "status": "ok", "indexScope": scope, "imports": index.imports })
                }
                "control-flow" | "control_flow" => {
                    json!({ "status": "ok", "indexScope": scope, "contexts": index.contexts })
                }
                "channels" => {
                    json!({ "status": "ok", "indexScope": scope, "channels": index.channels })
                }
                _ => json!({
                    "status": "ok",
                    "indexScope": scope,
                    "meta": index.meta,
                    "entities": index.entities,
                    "calls": index.calls,
                    "contexts": index.contexts,
                    "imports": index.imports,
                    "schemas": index.schemas,
                    "channels": index.channels,
                }),
            };
            set_out_cstr(
                output_out,
                format_tool_output(&payload, None, format, pretty),
            );
            return ExitCode::Success.code();
        }

        let desc = crate::query::find_tool_descriptor(verb_str);
        let records_key = desc.and_then(|d| d.records_key);
        let (payload, code) = execute_tool(verb_str, &args_map, &index, freshness);
        set_out_cstr(
            output_out,
            format_tool_output(&payload, records_key, format, pretty),
        );
        code.code()
    })
}
