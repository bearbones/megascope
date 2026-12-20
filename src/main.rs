use megascope::diff::compute_semantic_diff;
use megascope::graph::ProgramIndex;
use megascope::model::{ExitCode, IndexFreshness, IndexScope, ResultStatus};
use megascope::query::{
    REGISTERED_TOOLS, execute_tool, find_tool_descriptor, format_tool_output, tool_sections,
};
use megascope::snapshot::{
    SectionSelection, load_shards_json_file, load_snapshot_info, load_snapshot_sections,
    merge_snapshots, resolve_index_path, save_snapshot,
};
use serde_json::{Map, Value, json};
use std::fs;
use std::io::{self, BufRead};
use std::mem::ManuallyDrop;
use std::path::{Path, PathBuf};
use std::process::Command;

// The process exits as soon as a command returns, so commands hold a loaded `ProgramIndex` in
// `ManuallyDrop` and leave its memory to the operating system instead of freeing it node by node.
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = run_cli(&args);
    std::process::exit(code.code());
}

fn run_cli(args: &[String]) -> ExitCode {
    if args.is_empty() {
        print_help();
        return ExitCode::UsageError;
    }
    match args[0].as_str() {
        "-h" | "--help" | "help" => {
            print_help();
            ExitCode::Success
        }
        "-V" | "--version" | "version" => {
            println!("megascope {}", megascope::VERSION);
            ExitCode::Success
        }
        "tools" => run_tools(&args[1..]),
        "ingest" => run_ingest(&args[1..]),
        "merge" => run_merge(&args[1..]),
        "info" => run_info(&args[1..]),
        "dump" => run_dump(&args[1..]),
        "diff" => run_diff(&args[1..]),
        "batch" => run_batch(&args[1..]),
        verb => run_query_tool(verb, &args[1..]),
    }
}

fn print_help() {
    println!(
        "\
megascope {} — Language-agnostic whole-program call graph, control-flow, and impact engine

USAGE:
    megascope <COMMAND> [OPTIONS]

LIFECYCLE COMMANDS:
    ingest      Link JSON ModuleShards (from pyRx, vycor-cpp, etc.) into a binary snapshot
    merge       Merge multiple binary snapshot shards with diamond-dependency deduplication
    info        Inspect snapshot header counts, bake ID, and per-module parse status
    dump        Dump decoded snapshot sections as JSON
    diff        Compute semantic diff and transitive impact between two snapshots
    batch       Execute newline-delimited JSON (NDJSON) queries from stdin against one mmap
    tools       List all registered megascope query tools

QUERY TOOLS:
    get-callers                  Find direct callers of a function, method, or class
    get-callees                  Find direct callees of a function, method, or module
    get-call-paths               Find interprocedural call paths between functions
    get-call-hierarchy           Inspect class MRO/override hierarchy or caller/callee tree
    get-import-graph             Query cross-module import/dependency edges
    get-import-chains            Find transitive import chains between modules
    query-throw-propagation      Trace interprocedural exception propagation and escape paths
    query-nearest-catches        Find nearest enclosing try/catch handlers along caller chains
    query-async-hazards          Find paths from async coroutines to blocking calls or locks
    query-context-managers       Query active context managers / RAII guards and lock order
    query-guards                 Query conditional guards enclosing call sites
    list-channels                List all indexed producer/consumer channels
    query-channel                Query producers and consumers of a named channel
    query-channels-for-function  Query all channels produced or consumed by a function
    analyze-dead-code            Whole-program entry-point reachability analysis
    analyze-change-impact        Compute transitive blast radius of changed symbols/files/diffs
    search-functions             Search indexed entities by substring or pattern
    lookup-function              Look up detailed metadata for an entity
    list-entry-points            List all discovered and configured entry points
    graph-summary                Return whole-program entity, call, and import statistics",
        megascope::VERSION
    );
}

fn run_tools(args: &[String]) -> ExitCode {
    let mut pretty = false;
    for a in args {
        if a == "--pretty" {
            pretty = true;
        }
    }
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
    print!(
        "{}",
        format_tool_output(&payload, Some("tools"), "json", pretty)
    );
    ExitCode::Success
}

fn run_ingest(args: &[String]) -> ExitCode {
    let mut shard_files: Vec<PathBuf> = Vec::new();
    let mut output_path: Option<PathBuf> = None;
    let mut project_root = String::new();
    let mut entry_points: Vec<String> = Vec::new();
    let mut collapse_paths: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("Error: --output requires a path");
                    return ExitCode::UsageError;
                };
                output_path = Some(PathBuf::from(val));
            }
            "--project-root" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    project_root = val.clone();
                }
            }
            "--entry-point" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    entry_points.push(val.clone());
                }
            }
            "--collapse-paths" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    collapse_paths.extend(val.split(',').map(|s| s.trim().to_string()));
                }
            }
            "--shard" | "--input" => {
                i += 1;
                if let Some(val) = args.get(i) {
                    shard_files.push(PathBuf::from(val));
                }
            }
            other if !other.starts_with('-') => {
                shard_files.push(PathBuf::from(other));
            }
            other => {
                eprintln!("Unknown option for megascope ingest: '{other}'");
                return ExitCode::UsageError;
            }
        }
        i += 1;
    }

    if shard_files.is_empty() {
        eprintln!("Error: megascope ingest requires at least one JSON shard file");
        return ExitCode::UsageError;
    }
    let out = output_path.unwrap_or_else(|| resolve_index_path(None, None));
    let mut all_shards = Vec::new();
    for sf in &shard_files {
        match load_shards_json_file(sf) {
            Ok(s) => all_shards.extend(s),
            Err(e) => {
                eprintln!("Error: {e}");
                return ExitCode::IndexError;
            }
        }
    }
    let index = ManuallyDrop::new(ProgramIndex::from_shards(
        all_shards,
        project_root,
        entry_points,
        collapse_paths,
    ));
    if let Err(e) = save_snapshot(&out, &index) {
        eprintln!("Error saving snapshot: {e}");
        return ExitCode::IndexError;
    }
    ExitCode::Success
}

fn run_merge(args: &[String]) -> ExitCode {
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut output: Option<PathBuf> = None;
    let mut project_root: Option<String> = None;
    let mut extra_eps: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("Error: --output requires a path");
                    return ExitCode::UsageError;
                };
                output = Some(PathBuf::from(v));
            }
            "--project-root" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    project_root = Some(v.clone());
                }
            }
            "--entry-point" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    extra_eps.push(v.clone());
                }
            }
            "--inputs-from" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("Error: --inputs-from requires a path");
                    return ExitCode::UsageError;
                };
                match fs::read_to_string(v) {
                    Ok(content) => {
                        for line in content.lines() {
                            let t = line.trim();
                            if !t.is_empty() && !t.starts_with('#') {
                                inputs.push(PathBuf::from(t));
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Error reading --inputs-from '{v}': {e}");
                        return ExitCode::UsageError;
                    }
                }
            }
            "-i" | "--input" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("Error: --input requires a path");
                    return ExitCode::UsageError;
                };
                inputs.push(PathBuf::from(v));
            }
            other if !other.starts_with('-') => {
                inputs.push(PathBuf::from(other));
            }
            other => {
                eprintln!("Unknown option for megascope merge: '{other}'");
                return ExitCode::UsageError;
            }
        }
        i += 1;
    }

    let Some(out_path) = output else {
        eprintln!("Error: megascope merge requires -o / --output <OUT.pyrx>");
        return ExitCode::UsageError;
    };
    if inputs.is_empty() {
        eprintln!("Error: megascope merge requires at least one input snapshot");
        return ExitCode::UsageError;
    }

    match merge_snapshots(&inputs, project_root, &extra_eps).map(ManuallyDrop::new) {
        Ok(merged) => match save_snapshot(&out_path, &merged) {
            Ok(()) => ExitCode::Success,
            Err(e) => {
                eprintln!("Error writing merged snapshot: {e}");
                ExitCode::IndexError
            }
        },
        Err(e) => {
            eprintln!("Error merging snapshots: {e}");
            ExitCode::IndexError
        }
    }
}

fn run_info(args: &[String]) -> ExitCode {
    let mut index_path: Option<PathBuf> = None;
    let mut pretty = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--index" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    index_path = Some(PathBuf::from(v));
                }
            }
            "--pretty" => pretty = true,
            other if !other.starts_with('-') && index_path.is_none() => {
                index_path = Some(PathBuf::from(other));
            }
            _ => {}
        }
        i += 1;
    }

    let resolved = resolve_index_path(index_path.as_deref(), None);
    match load_snapshot_info(&resolved) {
        Ok((summary, meta)) => {
            let scope = IndexScope::from_meta(&meta, IndexFreshness::Unchecked);
            let payload = json!({
                "status": "ok",
                "indexScope": scope,
                "summary": summary,
                "meta": meta,
            });
            print!("{}", format_tool_output(&payload, None, "json", pretty));
            ExitCode::Success
        }
        Err(e) => {
            let payload = json!({
                "status": ResultStatus::Unavailable.as_str(),
                "error": e,
            });
            print!("{}", format_tool_output(&payload, None, "json", pretty));
            ExitCode::IndexError
        }
    }
}

fn run_dump(args: &[String]) -> ExitCode {
    let mut index_path: Option<PathBuf> = None;
    let mut section = "all".to_string();
    let mut pretty = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--index" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    index_path = Some(PathBuf::from(v));
                }
            }
            "--section" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    section = v.clone();
                }
            }
            "--pretty" => pretty = true,
            other if !other.starts_with('-') && index_path.is_none() => {
                index_path = Some(PathBuf::from(other));
            }
            _ => {}
        }
        i += 1;
    }

    let resolved = resolve_index_path(index_path.as_deref(), None);
    match load_snapshot_sections(&resolved, SectionSelection::for_dump(&section)) {
        Ok(index) => {
            let index = ManuallyDrop::new(index);
            let scope = IndexScope::from_meta(&index.meta, IndexFreshness::Unchecked);
            let payload = match section.as_str() {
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
            print!("{}", format_tool_output(&payload, None, "json", pretty));
            ExitCode::Success
        }
        Err(e) => {
            let payload = json!({
                "status": ResultStatus::Unavailable.as_str(),
                "error": e,
            });
            print!("{}", format_tool_output(&payload, None, "json", pretty));
            ExitCode::IndexError
        }
    }
}

fn run_diff(args: &[String]) -> ExitCode {
    let mut before_path: Option<PathBuf> = None;
    let mut after_path: Option<PathBuf> = None;
    let mut with_impact = false;
    let mut max_depth = 10usize;
    let mut pretty = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--before" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    before_path = Some(PathBuf::from(v));
                }
            }
            "--after" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    after_path = Some(PathBuf::from(v));
                }
            }
            "--impact" => with_impact = true,
            "--max-depth" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    max_depth = v;
                }
            }
            "--pretty" => pretty = true,
            _ => {}
        }
        i += 1;
    }

    let (Some(bp), Some(ap)) = (before_path, after_path) else {
        eprintln!("Error: megascope diff requires --before <A.pyrx> and --after <B.pyrx>");
        return ExitCode::UsageError;
    };
    let before = match load_snapshot_sections(&bp, SectionSelection::GRAPH) {
        Ok(idx) => ManuallyDrop::new(idx),
        Err(e) => {
            eprintln!("Error loading --before snapshot: {e}");
            return ExitCode::IndexError;
        }
    };
    let after = match load_snapshot_sections(&ap, SectionSelection::GRAPH) {
        Ok(idx) => ManuallyDrop::new(idx),
        Err(e) => {
            eprintln!("Error loading --after snapshot: {e}");
            return ExitCode::IndexError;
        }
    };

    let report = compute_semantic_diff(&before, &after, with_impact, max_depth);
    let scope = IndexScope::from_meta(&after.meta, IndexFreshness::Unchecked);
    let mut payload = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
    if let Value::Object(ref mut m) = payload {
        m.insert("status".to_string(), json!("ok"));
        m.insert(
            "indexScope".to_string(),
            serde_json::to_value(&scope).unwrap_or(Value::Null),
        );
    }
    print!("{}", format_tool_output(&payload, None, "json", pretty));
    ExitCode::Success
}

fn run_batch(args: &[String]) -> ExitCode {
    let mut index_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--index" {
            i += 1;
            if let Some(v) = args.get(i) {
                index_path = Some(PathBuf::from(v));
            }
        }
        i += 1;
    }

    let resolved = resolve_index_path(index_path.as_deref(), None);
    let index = match load_snapshot_sections(&resolved, SectionSelection::QUERY) {
        Ok(idx) => ManuallyDrop::new(idx),
        Err(e) => {
            let err_line = json!({
                "status": "unavailable",
                "error": e,
            });
            println!("{}", serde_json::to_string(&err_line).unwrap_or_default());
            return ExitCode::IndexError;
        }
    };

    let stdin = io::stdin();
    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "status": "usage_error",
                    "error": format!("Invalid JSON in batch request: {e}"),
                });
                println!("{}", serde_json::to_string(&err_resp).unwrap_or_default());
                continue;
            }
        };
        let req_id = parsed.get("id").cloned();
        let tool_name = parsed
            .get("tool")
            .or_else(|| parsed.get("command"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mut tool_args = Map::new();
        if let Some(Value::Object(m)) = parsed.get("args") {
            tool_args = m.clone();
        } else if let Value::Object(m) = &parsed {
            for (k, v) in m {
                if k != "id" && k != "tool" && k != "command" {
                    tool_args.insert(k.clone(), v.clone());
                }
            }
        }

        let (mut resp, _) = execute_tool(tool_name, &tool_args, &index, IndexFreshness::Unchecked);
        if let (Some(id_val), Value::Object(map)) = (req_id, &mut resp) {
            map.insert("id".to_string(), id_val);
        }
        println!("{}", serde_json::to_string(&resp).unwrap_or_default());
    }

    ExitCode::Success
}

fn run_query_tool(verb: &str, args: &[String]) -> ExitCode {
    let mut index_path: Option<PathBuf> = None;
    let mut format = "json".to_string();
    let mut pretty = false;
    let mut tool_args = Map::new();
    let mut symbols: Vec<Value> = Vec::new();
    let mut files: Vec<Value> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "--index" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    index_path = Some(PathBuf::from(v));
                }
            }
            "--format" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    format = v.clone();
                }
            }
            "--pretty" => pretty = true,
            "--distinct" => {
                tool_args.insert("distinct".to_string(), Value::Bool(true));
            }
            "--include-type-checking" => {
                tool_args.insert("include_type_checking".to_string(), Value::Bool(true));
            }
            "--patch-file" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    return print_usage_err("--patch-file requires a path");
                };
                match fs::read_to_string(p) {
                    Ok(content) => {
                        tool_args.insert("patch".to_string(), Value::String(content));
                    }
                    Err(e) => {
                        return print_usage_err(&format!("Failed to read --patch-file '{p}': {e}"));
                    }
                }
            }
            "--git-base" => {
                i += 1;
                let Some(rev) = args.get(i) else {
                    return print_usage_err("--git-base requires a revision");
                };
                match run_git_diff(rev, None) {
                    Ok(patch) => {
                        tool_args.insert("patch".to_string(), Value::String(patch));
                    }
                    Err(e) => return print_usage_err(&e),
                }
            }
            "--symbol" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    symbols.push(Value::String(v.clone()));
                }
            }
            "--file" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    files.push(Value::String(v.clone()));
                }
            }
            other if other.starts_with("--") => {
                let key = other.trim_start_matches("--").replace('-', "_");
                if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    i += 1;
                    tool_args.insert(key, Value::String(args[i].clone()));
                } else {
                    tool_args.insert(key, Value::Bool(true));
                }
            }
            other if !other.starts_with('-') => {
                tool_args
                    .entry("name".to_string())
                    .or_insert_with(|| Value::String(other.to_string()));
            }
            _ => {}
        }
        i += 1;
    }

    if !symbols.is_empty() {
        if symbols.len() == 1 && !tool_args.contains_key("name") {
            tool_args.insert("name".to_string(), symbols[0].clone());
        }
        tool_args.insert("symbols".to_string(), Value::Array(symbols));
    }
    if !files.is_empty() {
        tool_args.insert("files".to_string(), Value::Array(files));
    }

    let resolved = resolve_index_path(index_path.as_deref(), None);
    let index = match load_snapshot_sections(&resolved, tool_sections(verb)) {
        Ok(idx) => ManuallyDrop::new(idx),
        Err(e) => {
            let payload = json!({
                "status": "unavailable",
                "error": e,
            });
            print!("{}", format_tool_output(&payload, None, &format, pretty));
            return ExitCode::IndexError;
        }
    };

    let desc = find_tool_descriptor(verb);
    let records_key = desc.and_then(|d| d.records_key);
    let (payload, code) = execute_tool(verb, &tool_args, &index, IndexFreshness::Unchecked);
    print!(
        "{}",
        format_tool_output(&payload, records_key, &format, pretty)
    );
    code
}

fn print_usage_err(msg: &str) -> ExitCode {
    let payload = json!({
        "status": "usage_error",
        "error": msg,
    });
    println!("{}", serde_json::to_string(&payload).unwrap_or_default());
    ExitCode::UsageError
}

fn run_git_diff(rev: &str, cwd: Option<&Path>) -> Result<String, String> {
    let mut cmd = Command::new("git");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = cmd
        .args(["diff", "--unified=0", rev])
        .output()
        .map_err(|e| format!("Failed to invoke git diff: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git diff failed for revision '{rev}': {stderr}"));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}
