#![deny(clippy::cast_possible_truncation)]

use crate::diff::analyze_change_impact;
use crate::graph::{EffectiveEdge, ProgramIndex};
use crate::model::*;
use crate::snapshot::SectionSelection;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// Normalizes tool names so hyphenated (`get-callers`) and underscored (`get_callers`) forms both work.
pub fn normalize_tool_name(name: &str) -> String {
    let underscored = name.trim().replace('-', "_");
    match underscored.as_str() {
        "find_call_chain" => "get_call_paths".to_string(),
        "get_class_hierarchy" => "get_call_hierarchy".to_string(),
        "query_locks_held" | "query_raii_scopes_at_callsite" | "query_same_lock" => {
            "query_context_managers".to_string()
        }
        "query_call_site_context" | "query_all_path_contexts" => "query_guards".to_string(),
        "query_exception_safety" => "query_throw_propagation".to_string(),
        "impact_of_change" => "analyze_change_impact".to_string(),
        "get_function_details" => "lookup_function".to_string(),
        "explain_ordering" => "query_channel".to_string(),
        "list_callback_sites" | "list_concurrency_entry_points" => "list_entry_points".to_string(),
        other => other.to_string(),
    }
}

pub struct ToolDescriptor {
    pub name: &'static str,
    pub cli_name: &'static str,
    pub description: &'static str,
    pub records_key: Option<&'static str>,
    /// Whether the tool reads `ProgramIndex::contexts` (the snapshot's control-flow section).
    pub reads_control_flow: bool,
}

pub const REGISTERED_TOOLS: &[ToolDescriptor] = &[
    ToolDescriptor {
        name: "get_callers",
        cli_name: "get-callers",
        description: "Direct callers of --name or --usr in source order. --distinct groups by caller name. \
            Defaults to --limit 200 and --offset 0.",
        records_key: Some("callers"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "get_callees",
        cli_name: "get-callees",
        description: "Direct callees of --name or --usr in source order. --distinct groups by callee name. \
            Defaults to --limit 200 and --offset 0.",
        records_key: Some("callees"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "get_call_paths",
        cli_name: "get-call-paths",
        description: "Paths to --to, optionally from --from, shortest first. Defaults to --max-depth 10 (1-64) \
            and --max-paths 50 (1-1000). Truncation clears complete and exhaustive, including at \
            4,000 expansions or the two-visit limit for intermediate callers.",
        records_key: Some("paths"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "get_call_hierarchy",
        cli_name: "get-call-hierarchy",
        description: "Show class MRO, derived classes and overrides, or immediate callers and callees \
            for --name or --usr.",
        records_key: None,
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "get_import_graph",
        cli_name: "get-import-graph",
        description: "Import edges in source order, including TYPE_CHECKING by default. --module matches \
            either endpoint. Defaults to --limit 200 and --offset 0.",
        records_key: Some("imports"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "get_import_chains",
        cli_name: "get-import-chains",
        description: "Chains to --to or its submodules, optionally from --from. Use --include-type-checking \
            for type-only edges. Defaults to --max-depth 15 (1-64) and --max-paths 50 (1-500). The \
            path cap applies before sorting by length and start module. Truncation clears complete \
            and exhaustive.",
        records_key: Some("chains"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "query_throw_propagation",
        cli_name: "query-throw-propagation",
        description: "Trace exceptions from --name or --usr up the caller graph. Defaults to --max-depth 10 \
            (1-64) and --max-paths 50 (1-500). For indexed entities, complete means no traversal \
            cutoff. The exhaustive flag also requires full module coverage.",
        records_key: Some("paths"),
        reads_control_flow: true,
    },
    ToolDescriptor {
        name: "query_nearest_catches",
        cli_name: "query-nearest-catches",
        description: "Handlers at the first try scopes reached along caller chains from --name or --usr, \
            nearest first. Defaults to --max-depth 10 (1-64).",
        records_key: Some("catches"),
        reads_control_flow: true,
    },
    ToolDescriptor {
        name: "query_async_hazards",
        cli_name: "query-async-hazards",
        description: "Blocking calls from async roots or --name, then awaits under threading locks. Defaults \
            to --max-depth 8 (1-32) for callers of blocking operations.",
        records_key: Some("hazards"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "query_context_managers",
        cli_name: "query-context-managers",
        description: "Sites with context managers or RAII guards, optionally matching --name at either \
            endpoint, plus all lock acquisitions. Defaults to --limit 200 and --offset 0 for sites.",
        records_key: Some("sites"),
        reads_control_flow: true,
    },
    ToolDescriptor {
        name: "query_guards",
        cli_name: "query-guards",
        description: "Conditional guards at call sites, optionally matching --name at either endpoint. \
            Defaults to --limit 200 and --offset 0.",
        records_key: Some("sites"),
        reads_control_flow: true,
    },
    ToolDescriptor {
        name: "list_channels",
        cli_name: "list-channels",
        description: "Producer and consumer counts sorted by channel ID. Defaults to --limit 200 and --offset 0.",
        records_key: Some("channels"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "query_channel",
        cli_name: "query-channel",
        description: "Producer and consumer sites whose channel ID contains --channel (case-sensitive).",
        records_key: Some("sites"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "query_channels_for_function",
        cli_name: "query-channels-for-function",
        description: "Channel sites in the function identified by --name or --usr.",
        records_key: Some("sites"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "analyze_dead_code",
        cli_name: "analyze-dead-code",
        description: "Unreachable functions, methods and classes in qualified name order. Add a root with \
            --entry-point. Defaults to --limit 500 (0 for counts only) and --offset 0.",
        records_key: Some("dead"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "analyze_change_impact",
        cli_name: "analyze-change-impact",
        description: "Affected entities by distance then qualified name. Use --symbol, --file, --patch-file \
            or --git-base on the CLI, or symbol, file or patch in JSON. Defaults to --max-depth 10 (1-64).",
        records_key: Some("affectedEntities"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "search_functions",
        cli_name: "search-functions",
        description: "Non-module entities matching --query by ASCII case-insensitive substring, in qualified \
            name order. Omit --query to match all. Defaults to --limit 25 and --offset 0.",
        records_key: Some("matches"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "lookup_function",
        cli_name: "lookup-function",
        description: "Look up metadata for one function, method, class or module by --name or --usr.",
        records_key: None,
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "list_entry_points",
        cli_name: "list-entry-points",
        description: "Discovered and configured entry points in qualified name order. Defaults to --limit 200 \
            and --offset 0.",
        records_key: Some("entryPoints"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "graph_summary",
        cli_name: "graph-summary",
        description: "Counts of modules, entities, callables, classes, calls, imports, contexts, schemas, \
            channel sites and entry points.",
        records_key: None,
        reads_control_flow: true,
    },
];

pub fn find_tool_descriptor(name: &str) -> Option<&'static ToolDescriptor> {
    let norm = normalize_tool_name(name);
    REGISTERED_TOOLS.iter().find(|t| t.name == norm)
}

/// Snapshot sections `tool_name` reads. An index loaded with this selection answers the tool
/// exactly like a fully loaded one.
pub fn tool_sections(tool_name: &str) -> SectionSelection {
    match find_tool_descriptor(tool_name) {
        Some(desc) if !desc.reads_control_flow => SectionSelection::GRAPH,
        _ => SectionSelection::QUERY,
    }
}

/// Executes a named `megascope` tool against `index` and stamps `status` and `indexScope`.
pub fn execute_tool(
    tool_name: &str,
    args: &Map<String, Value>,
    index: &ProgramIndex,
    freshness: IndexFreshness,
) -> (Value, ExitCode) {
    let scope = IndexScope::from_meta(&index.meta, freshness);
    let Some(desc) = find_tool_descriptor(tool_name) else {
        let payload = complete_error(
            ResultStatus::UsageError,
            format!("Unknown megascope tool '{tool_name}'"),
            &scope,
        );
        return (payload, ExitCode::UsageError);
    };

    let mut raw_result = match desc.name {
        "get_callers" => tool_get_callers(args, index),
        "get_callees" => tool_get_callees(args, index),
        "get_call_paths" => tool_get_call_paths(args, index),
        "get_call_hierarchy" => tool_get_call_hierarchy(args, index),
        "get_import_graph" => tool_get_import_graph(args, index),
        "get_import_chains" => tool_get_import_chains(args, index),
        "query_throw_propagation" => tool_query_throw_propagation(args, index, scope.complete),
        "query_nearest_catches" => tool_query_nearest_catches(args, index),
        "query_async_hazards" => tool_query_async_hazards(args, index),
        "query_context_managers" => tool_query_context_managers(args, index),
        "query_guards" => tool_query_guards(args, index),
        "list_channels" => tool_list_channels(args, index),
        "query_channel" => tool_query_channel(args, index),
        "query_channels_for_function" => tool_query_channels_for_function(args, index),
        "analyze_dead_code" => tool_analyze_dead_code(args, index),
        "analyze_change_impact" => tool_analyze_change_impact(args, index),
        "search_functions" => tool_search_functions(args, index),
        "lookup_function" => tool_lookup_function(args, index),
        "list_entry_points" => tool_list_entry_points(args, index),
        "graph_summary" => tool_graph_summary(args, index),
        _ => unreachable!(),
    };

    // Stamp `status` and `indexScope` onto the payload object
    if let Value::Object(ref mut map) = raw_result {
        if !map.contains_key("status") {
            let status_str = if map.get("ambiguous").and_then(|v| v.as_bool()) == Some(true) {
                ResultStatus::Ambiguous.as_str()
            } else if map.contains_key("error") {
                ResultStatus::NotFound.as_str()
            } else {
                ResultStatus::Ok.as_str()
            };
            map.insert("status".to_string(), Value::String(status_str.to_string()));
        }
        map.insert(
            "indexScope".to_string(),
            serde_json::to_value(&scope).unwrap_or(Value::Null),
        );
    }

    let exit_code = compute_exit_code(&raw_result, desc.records_key);
    (raw_result, exit_code)
}

pub fn compute_exit_code(payload: &Value, records_key: Option<&str>) -> ExitCode {
    let status = payload
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("ok");
    match status {
        "usage_error" => ExitCode::UsageError,
        "unavailable" => ExitCode::IndexError,
        "ambiguous" => ExitCode::Ambiguous,
        "not_found" => ExitCode::FindingsOrEmpty,
        "ok" => {
            if let Some(rk) = records_key {
                if let Some(arr) = payload.get(rk).and_then(|v| v.as_array()) {
                    if arr.is_empty() {
                        if rk == "dead"
                            && payload.get("limit").and_then(|v| v.as_u64()) == Some(0)
                            && payload
                                .get("deadCount")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0)
                                > 0
                        {
                            return ExitCode::Success;
                        }
                        return ExitCode::FindingsOrEmpty;
                    }
                }
            }
            ExitCode::Success
        }
        _ => ExitCode::FindingsOrEmpty,
    }
}

fn complete_error(status: ResultStatus, msg: String, scope: &IndexScope) -> Value {
    json!({
        "status": status.as_str(),
        "error": msg,
        "indexScope": scope,
    })
}

fn usage_error(msg: impl Into<String>) -> Value {
    json!({
        "status": "usage_error",
        "error": msg.into(),
    })
}

// ---------------------------------------------------------------------------
// Identity Resolution & Disambiguation (`not_found` with `didYouMean`, `ambiguous`)
// ---------------------------------------------------------------------------

enum ResolvedTarget<'a> {
    Entity(&'a EntityNode),
    ExternalEndpoint(&'a str),
    Ambiguous(Value),
    NotFound(Value),
}

fn resolve_identity<'a>(
    args: &'a Map<String, Value>,
    primary_keys: &[&str],
    index: &'a ProgramIndex,
) -> Result<ResolvedTarget<'a>, Value> {
    let mut param_used = primary_keys[0];
    let mut raw_val: Option<&str> = None;
    // Prefer explicit `usr` / `*_usr` parameters over display names
    for &k in primary_keys {
        if k == "usr" || k.ends_with("_usr") {
            if let Some(v) = args.get(k).and_then(|v| v.as_str()) {
                if !v.trim().is_empty() {
                    param_used = k;
                    raw_val = Some(v.trim());
                    break;
                }
            }
        }
    }
    if raw_val.is_none() {
        for &k in primary_keys {
            if let Some(v) = args.get(k).and_then(|v| v.as_str()) {
                if !v.trim().is_empty() {
                    param_used = k;
                    raw_val = Some(v.trim());
                    break;
                }
            }
        }
    }
    if raw_val.is_none() && (primary_keys.contains(&"name") || primary_keys.contains(&"function")) {
        if let Some(v) = args.get("symbol").and_then(|v| v.as_str()) {
            if !v.trim().is_empty() {
                param_used = "symbol";
                raw_val = Some(v.trim());
            }
        }
    }
    let Some(query) = raw_val else {
        return Err(usage_error(format!(
            "Missing required parameter '--{}'",
            primary_keys[0]
        )));
    };

    let res = resolve_symbol_string(query, param_used, index)?;
    if let ResolvedTarget::Ambiguous(ref amb_val) = res {
        let filter_opt = args
            .get(&format!("{param_used}_filter"))
            .or_else(|| args.get("filter"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        if let Some(filter_str) = filter_opt {
            if let Some(cands) = amb_val.get("candidates").and_then(|c| c.as_array()) {
                let kept: Vec<&Value> = cands
                    .iter()
                    .filter(|c| {
                        let u = c.get("usr").and_then(|v| v.as_str()).unwrap_or("");
                        let q = c
                            .get("qualifiedName")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let f = c.get("file").and_then(|v| v.as_str()).unwrap_or("");
                        u.contains(filter_str) || q.contains(filter_str) || f.contains(filter_str)
                    })
                    .collect();
                if kept.len() == 1 {
                    if let Some(usr) = kept[0].get("usr").and_then(|v| v.as_str()) {
                        if let Some(&idx) = index.entity_by_usr.get(usr) {
                            return Ok(ResolvedTarget::Entity(&index.entities[idx]));
                        }
                    }
                }
            }
        }
    }
    Ok(res)
}

fn resolve_symbol_string<'a>(
    query: &'a str,
    param_used: &str,
    index: &'a ProgramIndex,
) -> Result<ResolvedTarget<'a>, Value> {
    // 1. Exact USR match
    if let Some(&idx) = index.entity_by_usr.get(query) {
        return Ok(ResolvedTarget::Entity(&index.entities[idx]));
    }
    // 2. Exact qualified_name match (with overload/duplicate disambiguation)
    if let Some(indices) = index.entities_by_qname.get(query) {
        if indices.len() == 1 {
            return Ok(ResolvedTarget::Entity(&index.entities[indices[0]]));
        } else if indices.len() > 1 {
            let candidates: Vec<Value> = indices
                .iter()
                .map(|&i| {
                    let e = &index.entities[i];
                    json!({
                        "qualifiedName": e.qualified_name,
                        "usr": e.usr,
                        "kind": e.kind,
                        "file": e.file,
                        "line": e.line,
                    })
                })
                .collect();
            return Ok(ResolvedTarget::Ambiguous(json!({
                "status": "ambiguous",
                "ambiguous": true,
                "parameter": param_used,
                "name": query,
                "total_candidates": candidates.len(),
                "error": format!("Ambiguous symbol '{query}': matches {} entities; specify qualifiedName or usr", candidates.len()),
                "candidates": candidates,
            })));
        }
    }
    // 3. If `query` is a module name, check `<module>` entity
    let mod_init = format!("{query}.<module>");
    if let Some(&idx) = index.entity_by_qname.get(&mod_init) {
        return Ok(ResolvedTarget::Entity(&index.entities[idx]));
    }
    // 4. Short name match
    if let Some(indices) = index.entities_by_short_name.get(query) {
        if indices.len() == 1 {
            return Ok(ResolvedTarget::Entity(&index.entities[indices[0]]));
        } else if indices.len() > 1 {
            let candidates: Vec<Value> = indices
                .iter()
                .map(|&i| {
                    let e = &index.entities[i];
                    json!({
                        "qualifiedName": e.qualified_name,
                        "usr": e.usr,
                        "kind": e.kind,
                        "file": e.file,
                        "line": e.line,
                    })
                })
                .collect();
            return Ok(ResolvedTarget::Ambiguous(json!({
                "status": "ambiguous",
                "ambiguous": true,
                "parameter": param_used,
                "name": query,
                "total_candidates": candidates.len(),
                "error": format!("Ambiguous symbol '{query}': matches {} entities; specify qualifiedName or usr", candidates.len()),
                "candidates": candidates,
            })));
        }
    }
    // 5. Suffix match (`Class.method` matching `pkg.mod.Class.method` or `ns::Class::method`)
    let dot_suffix = format!(".{query}");
    let colons_suffix = format!("::{query}");
    let suffix_matches: Vec<&EntityNode> = index
        .entities
        .iter()
        .filter(|e| {
            e.qualified_name.ends_with(&dot_suffix) || e.qualified_name.ends_with(&colons_suffix)
        })
        .collect();
    if suffix_matches.len() == 1 {
        return Ok(ResolvedTarget::Entity(suffix_matches[0]));
    } else if suffix_matches.len() > 1 {
        let candidates: Vec<Value> = suffix_matches
            .iter()
            .map(|e| {
                json!({
                    "qualifiedName": e.qualified_name,
                    "usr": e.usr,
                    "kind": e.kind,
                    "file": e.file,
                    "line": e.line,
                })
            })
            .collect();
        return Ok(ResolvedTarget::Ambiguous(json!({
            "status": "ambiguous",
            "ambiguous": true,
            "parameter": param_used,
            "name": query,
            "error": format!("Ambiguous symbol '{query}': matches {} entities; specify full qualifiedName or usr", candidates.len()),
            "candidates": candidates,
        })));
    }

    // 6. Check if it is an external edge endpoint (e.g., `subprocess.run`, `time.sleep`)
    if index.callers_by_callee.contains_key(query) || index.callees_by_caller.contains_key(query) {
        return Ok(ResolvedTarget::ExternalEndpoint(query));
    }

    // 7. Not found -> build `didYouMean` suggestions
    let suggestions = suggest_entities(query, index, 5);
    let hint = if let Some(first) = suggestions.first() {
        let qn = first
            .get("qualifiedName")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        format!(" (did you mean '{qn}'?)")
    } else {
        String::new()
    };
    Ok(ResolvedTarget::NotFound(json!({
        "status": "not_found",
        "parameter": param_used,
        "name": query,
        "error": format!("Symbol not found: '{query}' names no entity and no call-graph edge in this index{hint}"),
        "didYouMean": suggestions,
    })))
}

fn suggest_entities(query: &str, index: &ProgramIndex, max_suggestions: usize) -> Vec<Value> {
    let tail = query
        .rsplit(['.', ':'])
        .find(|s| !s.is_empty())
        .unwrap_or(query);
    let q_lower = query.to_ascii_lowercase();
    let tail_lower = tail.to_ascii_lowercase();
    let threshold = (tail_lower.len() / 3).clamp(1, 3);
    let tail_chars = tail_lower.chars().count();
    let mut distance_to_tail = EditDistance::new(&tail_lower);
    let mut folded = AsciiFold::default();

    let mut scored: Vec<(usize, &EntityNode)> = Vec::new();
    for ent in &index.entities {
        if ent.kind == EntityKind::Module {
            continue;
        }
        if folded.contains(&ent.qualified_name, &q_lower) || folded.contains(&ent.name, &tail_lower)
        {
            let dist = distance_to_tail.distance_ignore_ascii_case(&ent.name);
            scored.push((dist, ent));
        } else if ent.name.chars().count().abs_diff(tail_chars) <= threshold {
            // An edit distance is at least the difference in length, so only names within
            // `threshold` characters of the tail's length can score within `threshold`.
            let dist = distance_to_tail.distance_ignore_ascii_case(&ent.name);
            if dist <= threshold {
                scored.push((dist + 1, ent));
            }
        }
    }
    scored.sort_by(|(da, ea), (db, eb)| {
        da.cmp(db)
            .then_with(|| ea.qualified_name.cmp(&eb.qualified_name))
    });
    scored
        .into_iter()
        .take(max_suggestions)
        .map(|(_, e)| {
            json!({
                "qualifiedName": e.qualified_name,
                "usr": e.usr,
                "file": e.file,
                "line": e.line,
            })
        })
        .collect()
}

/// ASCII-case-insensitive substring search that reuses one buffer for the folded haystacks.
#[derive(Default)]
struct AsciiFold {
    folded: String,
}

impl AsciiFold {
    /// Whether `haystack.to_ascii_lowercase()` contains `needle_lower`, which must already be
    /// ASCII-lowercased.
    fn contains(&mut self, haystack: &str, needle_lower: &str) -> bool {
        if haystack.len() < needle_lower.len() {
            return false;
        }
        self.folded.clear();
        self.folded.push_str(haystack);
        self.folded.make_ascii_lowercase();
        self.folded.contains(needle_lower)
    }
}

/// Optimal-string-alignment edit distance (insert, delete, substitute, adjacent transposition)
/// from many candidate strings to one fixed target, reusing its row buffers across candidates.
struct EditDistance {
    target: Vec<char>,
    candidate: Vec<char>,
    /// DP rows for candidate prefixes of length `i - 2`, `i - 1` and `i`.
    rows: [Vec<usize>; 3],
}

impl EditDistance {
    fn new(target: &str) -> Self {
        let target: Vec<char> = target.chars().collect();
        let width = target.len() + 1;
        Self {
            target,
            candidate: Vec::new(),
            rows: [vec![0; width], vec![0; width], vec![0; width]],
        }
    }

    /// Distance from the ASCII-lowercased `candidate` to the target.
    fn distance_ignore_ascii_case(&mut self, candidate: &str) -> usize {
        self.candidate.clear();
        self.candidate
            .extend(candidate.chars().map(|c| c.to_ascii_lowercase()));
        let ac = &self.candidate;
        let bc = &self.target;
        let n = bc.len();
        let [prev2, prev, cur] = &mut self.rows;
        for (j, val) in prev.iter_mut().enumerate() {
            *val = j;
        }
        for i in 1..=ac.len() {
            cur[0] = i;
            for j in 1..=n {
                let cost = usize::from(ac[i - 1] != bc[j - 1]);
                let mut best = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
                if i > 1 && j > 1 && ac[i - 1] == bc[j - 2] && ac[i - 2] == bc[j - 1] {
                    best = best.min(prev2[j - 2] + 1);
                }
                cur[j] = best;
            }
            std::mem::swap(prev2, prev);
            std::mem::swap(prev, cur);
        }
        prev[n]
    }
}

// ---------------------------------------------------------------------------
// Paging Contract (`limit`, `offset`, `total`, `returned`, `truncated`, `nextOffset`)
// ---------------------------------------------------------------------------

struct PageWindow {
    // Echo the validated request even when it exceeds the target's address space.
    limit: i64,
    offset: i64,
}

fn parse_page(
    args: &Map<String, Value>,
    default_limit: i64,
    allow_zero_limit: bool,
) -> Result<PageWindow, Value> {
    let limit = match args.get("limit") {
        None => default_limit,
        Some(v) => {
            let Some(n) = v.as_i64().or_else(|| v.as_str()?.parse::<i64>().ok()) else {
                return Err(usage_error("Parameter 'limit' must be an integer"));
            };
            if n < 0 || (n == 0 && !allow_zero_limit) {
                return Err(usage_error("Parameter 'limit' must be >= 1"));
            }
            n
        }
    };
    let offset = match args.get("offset") {
        None => 0,
        Some(v) => {
            let Some(n) = v.as_i64().or_else(|| v.as_str()?.parse::<i64>().ok()) else {
                return Err(usage_error("Parameter 'offset' must be an integer"));
            };
            if n < 0 {
                return Err(usage_error("Parameter 'offset' must be >= 0"));
            }
            n
        }
    };
    Ok(PageWindow { limit, offset })
}

/// Stamps the paging envelope for `total` records onto `out_obj` and returns the index range
/// of the requested page, so callers materialize only the records they return.
fn page_range(
    total: usize,
    page: &PageWindow,
    out_obj: &mut Map<String, Value>,
) -> std::ops::Range<usize> {
    // Only the slice indices need to fit usize. A request beyond the last
    // record starts at the end, and a very large limit takes the entire tail.
    let start = usize::try_from(page.offset).unwrap_or(total).min(total);
    let limit = usize::try_from(page.limit).unwrap_or(total);
    let end = start.saturating_add(limit).min(total);
    let truncated = end < total;

    out_obj.insert("total".to_string(), json!(total));
    out_obj.insert("offset".to_string(), json!(page.offset));
    out_obj.insert("limit".to_string(), json!(page.limit));
    out_obj.insert("returned".to_string(), json!(end - start));
    out_obj.insert("truncated".to_string(), json!(truncated));
    out_obj.insert("hasMore".to_string(), json!(truncated));
    if truncated && page.limit > 0 {
        out_obj.insert("nextOffset".to_string(), json!(end));
    }
    start..end
}

fn get_bool_arg(args: &Map<String, Value>, key: &str, default: bool) -> bool {
    match args.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => matches!(s.as_str(), "true" | "1" | "yes"),
        _ => default,
    }
}

fn get_usize_arg(args: &Map<String, Value>, key: &str, default: usize, max_val: usize) -> usize {
    match args.get(key) {
        Some(Value::Number(n)) => n
            .as_u64()
            .map(|x| usize::try_from(x).unwrap_or(max_val).clamp(1, max_val))
            .unwrap_or(default),
        Some(Value::String(s)) => s
            .parse::<usize>()
            .map(|x| x.clamp(1, max_val))
            .unwrap_or(default),
        _ => default,
    }
}

// ---------------------------------------------------------------------------
// Tool Implementations
// ---------------------------------------------------------------------------

fn tool_get_callers(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let page = match parse_page(args, 200, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let target_qname = match resolve_identity(args, &["name", "function", "usr", "to"], index) {
        Ok(ResolvedTarget::Entity(ent)) => ent.qualified_name.as_str(),
        Ok(ResolvedTarget::ExternalEndpoint(ep)) => ep,
        Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
        Err(e) => return e,
    };
    let distinct = get_bool_arg(args, "distinct", false);

    let usr_of = |qname: &str| {
        index
            .entity_by_qname
            .get(qname)
            .map(|&i| index.entities[i].usr.as_str())
    };
    let edges = index.effective_caller_edges(target_qname);
    let mut out = Map::new();
    out.insert("target".to_string(), json!(target_qname));
    let records: Vec<Value> = if distinct {
        let mut by_caller: BTreeMap<&str, (EffectiveEdge, usize)> = BTreeMap::new();
        for e in &edges {
            by_caller.entry(&e.edge.caller).or_insert((*e, 0)).1 += 1;
        }
        let groups: Vec<(EffectiveEdge, usize)> = by_caller.into_values().collect();
        out.insert("callerCount".to_string(), json!(groups.len()));
        out.insert("distinct".to_string(), json!(true));
        groups[page_range(groups.len(), &page, &mut out)]
            .iter()
            .map(|(e, count)| {
                json!({
                    "caller": e.edge.caller,
                    "callerUsr": usr_of(&e.edge.caller),
                    "callee": e.callee,
                    "file": e.edge.file,
                    "line": e.edge.line,
                    "column": e.edge.column,
                    "kind": e.kind,
                    "confidence": e.confidence,
                    "executionContext": e.edge.execution_context,
                    "isAwaited": e.edge.is_awaited,
                    "siteCount": count,
                })
            })
            .collect()
    } else {
        out.insert("callerCount".to_string(), json!(edges.len()));
        edges[page_range(edges.len(), &page, &mut out)]
            .iter()
            .map(|e| {
                json!({
                    "caller": e.edge.caller,
                    "callerUsr": usr_of(&e.edge.caller),
                    "callee": e.callee,
                    "file": e.edge.file,
                    "line": e.edge.line,
                    "column": e.edge.column,
                    "kind": e.kind,
                    "confidence": e.confidence,
                    "executionContext": e.edge.execution_context,
                    "isAwaited": e.edge.is_awaited,
                })
            })
            .collect()
    };
    out.insert("callers".to_string(), Value::Array(records));
    Value::Object(out)
}

fn tool_get_callees(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let page = match parse_page(args, 200, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let caller_qname = match resolve_identity(args, &["name", "function", "usr", "from"], index) {
        Ok(ResolvedTarget::Entity(ent)) => ent.qualified_name.as_str(),
        Ok(ResolvedTarget::ExternalEndpoint(ep)) => ep,
        Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
        Err(e) => return e,
    };
    let distinct = get_bool_arg(args, "distinct", false);

    let usr_of = |qname: &str| {
        index
            .entity_by_qname
            .get(qname)
            .map(|&i| index.entities[i].usr.as_str())
    };
    let edges = index.effective_callee_edges(caller_qname);
    let mut out = Map::new();
    out.insert("caller".to_string(), json!(caller_qname));
    let records: Vec<Value> = if distinct {
        let mut by_callee: BTreeMap<&str, (EffectiveEdge, usize)> = BTreeMap::new();
        for e in &edges {
            by_callee.entry(e.callee).or_insert((*e, 0)).1 += 1;
        }
        let groups: Vec<(EffectiveEdge, usize)> = by_callee.into_values().collect();
        out.insert("calleeCount".to_string(), json!(groups.len()));
        out.insert("distinct".to_string(), json!(true));
        groups[page_range(groups.len(), &page, &mut out)]
            .iter()
            .map(|(e, count)| {
                json!({
                    "caller": e.edge.caller,
                    "callee": e.callee,
                    "calleeUsr": usr_of(e.callee),
                    "file": e.edge.file,
                    "line": e.edge.line,
                    "column": e.edge.column,
                    "kind": e.kind,
                    "confidence": e.confidence,
                    "executionContext": e.edge.execution_context,
                    "isAwaited": e.edge.is_awaited,
                    "siteCount": count,
                })
            })
            .collect()
    } else {
        out.insert("calleeCount".to_string(), json!(edges.len()));
        edges[page_range(edges.len(), &page, &mut out)]
            .iter()
            .map(|e| {
                json!({
                    "caller": e.edge.caller,
                    "callee": e.callee,
                    "calleeUsr": usr_of(e.callee),
                    "file": e.edge.file,
                    "line": e.edge.line,
                    "column": e.edge.column,
                    "kind": e.kind,
                    "confidence": e.confidence,
                    "executionContext": e.edge.execution_context,
                    "isAwaited": e.edge.is_awaited,
                })
            })
            .collect()
    };
    out.insert("callees".to_string(), Value::Array(records));
    Value::Object(out)
}

fn tool_get_call_paths(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let max_depth = get_usize_arg(args, "max_depth", 10, 64);
    let max_paths = get_usize_arg(args, "max_paths", 50, 1000);

    let to_qname = match resolve_identity(args, &["to", "target", "name", "function", "usr"], index)
    {
        Ok(ResolvedTarget::Entity(ent)) => ent.qualified_name.as_str(),
        Ok(ResolvedTarget::ExternalEndpoint(ep)) => ep,
        Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
        Err(e) => return e,
    };

    let from_qname: Option<&str> = if args.contains_key("from")
        || args.contains_key("source")
        || args.contains_key("from_usr")
    {
        match resolve_identity(args, &["from", "source", "from_usr"], index) {
            Ok(ResolvedTarget::Entity(ent)) => Some(ent.qualified_name.as_str()),
            Ok(ResolvedTarget::ExternalEndpoint(ep)) => Some(ep),
            Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
            Err(e) => return e,
        }
    } else {
        None
    };

    /// One reverse hop of a candidate path; `parent` is the hop made just before it.
    struct Hop<'a> {
        edge: EffectiveEdge<'a>,
        parent: Option<usize>,
    }

    let mut paths: Vec<Value> = Vec::new();
    // Every queued path is a chain of `hops` ending at `tail`; the nodes already on a path are
    // the target plus the callers along its chain.
    let mut hops: Vec<Hop> = Vec::new();
    let mut queue: VecDeque<(&str, Option<usize>, usize)> = VecDeque::new();
    queue.push_back((to_qname, None, 0));
    let mut visit_counts: HashMap<&str, usize> = HashMap::new();
    let mut expansions = 0usize;
    let mut truncated = false;

    while let Some((cur, tail, depth)) = queue.pop_front() {
        if paths.len() >= max_paths || expansions >= 4000 {
            truncated = true;
            break;
        }
        expansions += 1;
        let callers = index.effective_caller_edges(cur);
        if let Some(last_hop) = tail {
            let is_match = match from_qname {
                Some(f) => cur == f,
                None => {
                    callers.is_empty()
                        || index
                            .entity_by_qname
                            .get(cur)
                            .is_some_and(|&i| index.entities[i].is_entry_point)
                }
            };
            if is_match {
                // Walking the chain from its tail yields the hops in forward (caller-first) order.
                let mut nodes = vec![hops[last_hop].edge.edge.caller.clone()];
                let mut hop_records: Vec<Value> = Vec::with_capacity(depth);
                let mut at = tail;
                while let Some(h) = at {
                    let e = &hops[h].edge;
                    nodes.push(e.callee.to_string());
                    hop_records.push(json!({
                        "caller": e.edge.caller,
                        "callee": e.callee,
                        "file": e.edge.file,
                        "line": e.edge.line,
                        "column": e.edge.column,
                        "kind": e.kind,
                        "confidence": e.confidence,
                        "executionContext": e.edge.execution_context,
                    }));
                    at = hops[h].parent;
                }
                paths.push(json!({
                    "from": nodes.first().cloned().unwrap_or_default(),
                    "to": to_qname,
                    "length": hop_records.len(),
                    "nodes": nodes,
                    "hops": hop_records,
                }));
                if from_qname.is_some() {
                    continue;
                }
            }
        }
        if depth >= max_depth {
            if !callers.is_empty() {
                truncated = true;
            }
            continue;
        }
        let on_current_path = |candidate: &str, tail: Option<usize>, hops: &[Hop]| -> bool {
            if candidate == to_qname {
                return true;
            }
            let mut at = tail;
            while let Some(h) = at {
                if hops[h].edge.edge.caller == candidate {
                    return true;
                }
                at = hops[h].parent;
            }
            false
        };
        for edge in callers {
            let caller = edge.edge.caller.as_str();
            if on_current_path(caller, tail, &hops) {
                continue;
            }
            let vc = visit_counts.entry(caller).or_insert(0);
            if *vc >= 2 && from_qname != Some(caller) {
                // Results are incomplete only if this caller could start a path or extend one.
                if !truncated {
                    let next_callers = index.effective_caller_edges(caller);
                    let could_start = from_qname.is_none()
                        && (next_callers.is_empty()
                            || index
                                .entity_by_qname
                                .get(caller)
                                .is_some_and(|&i| index.entities[i].is_entry_point));
                    truncated = could_start
                        || next_callers.iter().any(|next| {
                            let next = next.edge.caller.as_str();
                            next != caller && !on_current_path(next, tail, &hops)
                        });
                }
                continue;
            }
            *vc += 1;
            hops.push(Hop { edge, parent: tail });
            queue.push_back((caller, Some(hops.len() - 1), depth + 1));
        }
    }

    json!({
        "from": from_qname,
        "to": to_qname,
        "pathCount": paths.len(),
        "complete": !truncated,
        "exhaustive": !truncated,
        "paths": paths,
    })
}

fn tool_get_call_hierarchy(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let ent = match resolve_identity(args, &["name", "class", "function", "usr"], index) {
        Ok(ResolvedTarget::Entity(e)) => e,
        Ok(ResolvedTarget::ExternalEndpoint(ep)) => {
            return json!({
                "qualifiedName": ep,
                "kind": "external",
                "incomingCallers": index.effective_caller_edges(ep).iter().map(|e| e.edge.caller.as_str()).collect::<Vec<_>>(),
            });
        }
        Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
        Err(e) => return e,
    };

    if ent.kind == EntityKind::Class {
        let derived = index
            .subclasses
            .get(&ent.qualified_name)
            .cloned()
            .unwrap_or_default();
        let mut class_overrides = Vec::new();
        for e in &index.entities {
            if e.enclosing_class.as_deref() == Some(ent.qualified_name.as_str()) {
                if let Some(ovs) = index.method_overrides.get(&e.qualified_name) {
                    class_overrides.push(json!({
                        "baseMethod": e.qualified_name,
                        "overrides": ovs,
                    }));
                }
            }
        }
        json!({
            "qualifiedName": ent.qualified_name,
            "usr": ent.usr,
            "kind": ent.kind,
            "file": ent.file,
            "line": ent.line,
            "isProtocol": ent.is_protocol,
            "isAbc": ent.is_abc,
            "bases": ent.bases,
            "mro": ent.mro,
            "derivedClassCount": derived.len(),
            "derivedClasses": derived,
            "methodOverrides": class_overrides,
        })
    } else {
        let callers: Vec<&str> = index
            .effective_caller_edges(&ent.qualified_name)
            .iter()
            .map(|e| e.edge.caller.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let callees: Vec<&str> = index
            .effective_callee_edges(&ent.qualified_name)
            .iter()
            .map(|e| e.callee)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let overrides = index
            .method_overrides
            .get(&ent.qualified_name)
            .cloned()
            .unwrap_or_default();
        json!({
            "qualifiedName": ent.qualified_name,
            "usr": ent.usr,
            "kind": ent.kind,
            "executionContext": ent.execution_context,
            "file": ent.file,
            "line": ent.line,
            "incomingCallers": callers,
            "outgoingCallees": callees,
            "overrides": overrides,
        })
    }
}

fn tool_get_import_graph(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let page = match parse_page(args, 200, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let include_tc = get_bool_arg(args, "include_type_checking", true);
    let mod_filter = args
        .get("module")
        .or_else(|| args.get("name"))
        .and_then(|v| v.as_str());

    let filtered: Vec<&ImportEdge> = index
        .imports
        .iter()
        .filter(|imp| {
            if !include_tc && imp.is_type_checking {
                return false;
            }
            if let Some(m) = mod_filter {
                imp.importer_module == m || imp.target_module == m
            } else {
                true
            }
        })
        .collect();

    let mut out = Map::new();
    out.insert("importCount".to_string(), json!(filtered.len()));
    let paged: Vec<Value> = filtered[page_range(filtered.len(), &page, &mut out)]
        .iter()
        .map(|imp| {
            json!({
                "importerModule": imp.importer_module,
                "targetModule": imp.target_module,
                "importedSymbol": imp.imported_symbol,
                "file": imp.file,
                "line": imp.line,
                "isTypeChecking": imp.is_type_checking,
                "isLazy": imp.is_lazy,
            })
        })
        .collect();
    out.insert("imports".to_string(), Value::Array(paged));
    Value::Object(out)
}

fn tool_get_import_chains(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let Some(to_mod) = args
        .get("to")
        .or_else(|| args.get("target"))
        .or_else(|| args.get("name"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        return usage_error("Missing required parameter '--to' for get-import-chains");
    };

    let from_mod = args
        .get("from")
        .or_else(|| args.get("source"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let include_tc = get_bool_arg(args, "include_type_checking", false);
    let max_depth = get_usize_arg(args, "max_depth", 15, 64);
    let max_paths = get_usize_arg(args, "max_paths", 50, 500);

    // Outgoing import edges per importer; the keys double as the sorted list of start modules.
    let mut adj: BTreeMap<&str, Vec<&ImportEdge>> = BTreeMap::new();
    for imp in &index.imports {
        if !include_tc && imp.is_type_checking {
            continue;
        }
        adj.entry(&imp.importer_module).or_default().push(imp);
    }

    let start_modules: Vec<&str> = if let Some(ref fm) = from_mod {
        vec![fm.as_str()]
    } else {
        adj.keys().copied().collect()
    };

    let to_prefix = format!("{to_mod}.");
    let matches_target = |m: &str| -> bool { m == to_mod || m.starts_with(&to_prefix) };

    /// One import edge of a candidate chain; `parent` is the edge followed just before it.
    struct Link<'a> {
        imp: &'a ImportEdge,
        parent: Option<usize>,
    }

    let mut chains: Vec<Value> = Vec::new();
    let mut truncated = false;
    let mut links: Vec<Link> = Vec::new();
    let mut visited: HashSet<&str> = HashSet::new();
    let mut seen_targets: HashSet<&str> = HashSet::new();

    'outer: for start in start_modules {
        if matches_target(start) {
            continue;
        }
        links.clear();
        visited.clear();
        visited.insert(start);
        let mut queue: VecDeque<(&str, Option<usize>, usize)> = VecDeque::new();
        queue.push_back((start, None, 0));

        while let Some((cur, tail, depth)) = queue.pop_front() {
            if chains.len() >= max_paths {
                truncated = true;
                break 'outer;
            }
            let Some(out_edges) = adj.get(cur) else {
                continue;
            };
            if depth >= max_depth {
                if out_edges.iter().any(|imp| {
                    let target = imp.target_module.as_str();
                    matches_target(target) || !visited.contains(target)
                }) {
                    truncated = true;
                }
                continue;
            }
            seen_targets.clear();
            for &imp in out_edges {
                let target = imp.target_module.as_str();
                if !seen_targets.insert(target) {
                    continue;
                }

                if matches_target(target) {
                    // The chain is `imp` preceded by the links from `tail` back to `start`.
                    let mut chain: Vec<&ImportEdge> = Vec::with_capacity(depth + 1);
                    chain.push(imp);
                    let mut at = tail;
                    while let Some(l) = at {
                        chain.push(links[l].imp);
                        at = links[l].parent;
                    }
                    chain.reverse();
                    let mut modules: Vec<&str> = Vec::with_capacity(chain.len() + 1);
                    modules.push(start);
                    modules.extend(chain.iter().map(|hop| hop.target_module.as_str()));
                    let hops: Vec<Value> = chain
                        .iter()
                        .map(|hop| {
                            json!({
                                "from": hop.importer_module,
                                "to": hop.target_module,
                                "symbol": hop.imported_symbol,
                                "file": hop.file,
                                "line": hop.line,
                                "isTypeChecking": hop.is_type_checking,
                                "isLazy": hop.is_lazy,
                            })
                        })
                        .collect();
                    chains.push(json!({
                        "from": start,
                        "to": target,
                        "length": hops.len(),
                        "modules": modules,
                        "hops": hops,
                    }));
                    if chains.len() >= max_paths {
                        truncated = true;
                        break 'outer;
                    }
                    continue;
                }

                if visited.insert(target) {
                    links.push(Link { imp, parent: tail });
                    queue.push_back((target, Some(links.len() - 1), depth + 1));
                }
            }
        }
    }

    chains.sort_by(|a, b| {
        let la = a.get("length").and_then(|v| v.as_u64()).unwrap_or(0);
        let lb = b.get("length").and_then(|v| v.as_u64()).unwrap_or(0);
        la.cmp(&lb).then_with(|| {
            let fa = a.get("from").and_then(|v| v.as_str()).unwrap_or("");
            let fb = b.get("from").and_then(|v| v.as_str()).unwrap_or("");
            fa.cmp(fb)
        })
    });

    json!({
        "from": from_mod,
        "to": to_mod,
        "chainCount": chains.len(),
        "complete": !truncated,
        "exhaustive": !truncated,
        "chains": chains,
    })
}

fn tool_query_throw_propagation(
    args: &Map<String, Value>,
    index: &ProgramIndex,
    index_complete: bool,
) -> Value {
    let max_depth = get_usize_arg(args, "max_depth", 10, 64);
    let max_paths = get_usize_arg(args, "max_paths", 50, 500);

    let ent = match resolve_identity(args, &["name", "function", "usr"], index) {
        Ok(ResolvedTarget::Entity(e)) => e,
        Ok(ResolvedTarget::ExternalEndpoint(ep)) => {
            return json!({
                "function": ep,
                "verdict": "unknown",
                "pathCount": 0,
                "paths": [],
            });
        }
        Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
        Err(e) => return e,
    };

    let direct_uncaught: Vec<RaiseSite> = ent
        .raises
        .iter()
        .filter(|r| !r.is_caught_locally)
        .cloned()
        .collect();

    let raised_types: Vec<String> = if !direct_uncaught.is_empty() {
        direct_uncaught
            .iter()
            .map(|r| r.exception_type.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    } else {
        vec!["Exception".to_string()]
    };

    let mut paths = Vec::new();
    let mut caught_count = 0usize;
    let mut uncaught_count = 0usize;
    let mut truncated = false;

    let mut queue: VecDeque<(&str, Vec<String>)> = VecDeque::new();
    let mut visited: HashSet<&str> = HashSet::new();
    visited.insert(ent.qualified_name.as_str());
    queue.push_back((
        ent.qualified_name.as_str(),
        vec![ent.qualified_name.clone()],
    ));

    while let Some((cur, chain)) = queue.pop_front() {
        if paths.len() >= max_paths {
            truncated = true;
            break;
        }
        let callers = index.effective_caller_edges(cur);
        if callers.is_empty() && chain.len() > 1 {
            uncaught_count += 1;
            paths.push(json!({
                "outcome": "uncaught",
                "exceptions": raised_types,
                "terminalCaller": cur,
                "path": chain,
            }));
            continue;
        }
        if chain.len() > max_depth {
            truncated = true;
            continue;
        }
        for e in &callers {
            let edge = e.edge;
            let ctx = index.contexts.get(edge.context_id as usize);
            let catching_handler = ctx.and_then(|c| find_catching_handler(c, &raised_types));

            if let Some((handler_line, caught_tys)) = catching_handler {
                // One expansion can yield several caught paths before the next queue check.
                if paths.len() >= max_paths {
                    truncated = true;
                    break;
                }
                let mut next_chain = chain.clone();
                next_chain.push(edge.caller.clone());
                caught_count += 1;
                paths.push(json!({
                    "outcome": "caught",
                    "exceptions": raised_types,
                    "caughtBy": edge.caller,
                    "caughtTypes": caught_tys,
                    "handlerLine": handler_line,
                    "file": edge.file,
                    "path": next_chain,
                }));
            } else if visited.insert(edge.caller.as_str()) {
                let mut next_chain = chain.clone();
                next_chain.push(edge.caller.clone());
                queue.push_back((edge.caller.as_str(), next_chain));
            }
        }
    }

    if paths.is_empty() && !direct_uncaught.is_empty() {
        uncaught_count += 1;
        paths.push(json!({
            "outcome": "uncaught",
            "exceptions": raised_types,
            "terminalCaller": ent.qualified_name,
            "path": [ent.qualified_name],
        }));
    }

    let exhaustive = !truncated && index_complete;
    let verdict = if direct_uncaught.is_empty() && paths.is_empty() {
        "no_raises"
    } else if caught_count > 0 && uncaught_count > 0 {
        "sometimes_caught"
    } else if caught_count > 0 && uncaught_count == 0 {
        if exhaustive {
            "always_caught"
        } else {
            "observed_caught"
        }
    } else if uncaught_count > 0 && caught_count == 0 {
        if exhaustive {
            "never_caught"
        } else {
            "observed_uncaught"
        }
    } else {
        "unknown"
    };

    json!({
        "function": ent.qualified_name,
        "usr": ent.usr,
        "verdict": verdict,
        "directRaises": direct_uncaught,
        "caughtPathCount": caught_count,
        "uncaughtPathCount": uncaught_count,
        "pathCount": paths.len(),
        "complete": !truncated,
        "exhaustive": exhaustive,
        "paths": paths,
    })
}

fn find_catching_handler(
    ctx: &CallSiteContext,
    exc_types: &[String],
) -> Option<(u32, Vec<String>)> {
    for ts in ctx.try_scopes.iter().rev() {
        for h in &ts.handlers {
            if h.rethrows {
                continue;
            }
            if h.is_bare_except {
                return Some((h.line, vec!["<bare except>".to_string()]));
            }
            for ct in &h.caught_types {
                let short_ct = ct.rsplit(['.', ':']).next().unwrap_or(ct);
                if short_ct == "Exception"
                    || short_ct == "BaseException"
                    || short_ct == "exception"
                    || ct == "..."
                    || exc_types.iter().any(|et| {
                        let short_et = et.rsplit(['.', ':']).next().unwrap_or(et);
                        et == ct || short_et == short_ct
                    })
                {
                    return Some((h.line, h.caught_types.clone()));
                }
            }
        }
    }
    None
}

fn tool_query_nearest_catches(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let max_depth = get_usize_arg(args, "max_depth", 10, 64);
    let ent = match resolve_identity(args, &["name", "function", "usr"], index) {
        Ok(ResolvedTarget::Entity(e)) => e,
        Ok(ResolvedTarget::ExternalEndpoint(ep)) => {
            return build_nearest_catches(ep, index, max_depth);
        }
        Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
        Err(e) => return e,
    };
    build_nearest_catches(&ent.qualified_name, index, max_depth)
}

fn build_nearest_catches(start_qname: &str, index: &ProgramIndex, max_depth: usize) -> Value {
    let mut catches = Vec::new();
    let mut uncaught_entry_points = Vec::new();
    let mut queue: VecDeque<(&str, usize, Vec<String>)> = VecDeque::new();
    let mut visited: HashSet<&str> = HashSet::new();
    visited.insert(start_qname);
    queue.push_back((start_qname, 0, vec![start_qname.to_string()]));

    while let Some((cur, dist, path)) = queue.pop_front() {
        if dist >= max_depth {
            continue;
        }
        let callers = index.effective_caller_edges(cur);
        if callers.is_empty() && dist > 0 {
            uncaught_entry_points.push(cur);
            continue;
        }
        for e in &callers {
            let edge = e.edge;
            if let Some(ctx) = index.contexts.get(edge.context_id as usize) {
                if !ctx.try_scopes.is_empty() {
                    let mut next_path = path.clone();
                    next_path.push(edge.caller.clone());
                    for ts in &ctx.try_scopes {
                        for h in &ts.handlers {
                            catches.push(json!({
                                "handlerCaller": edge.caller,
                                "caughtTypes": h.caught_types,
                                "isBareExcept": h.is_bare_except,
                                "rethrows": h.rethrows,
                                "swallows": h.swallows,
                                "file": edge.file,
                                "line": h.line,
                                "distance": dist + 1,
                                "path": next_path,
                            }));
                        }
                    }
                    continue;
                }
            }
            if visited.insert(edge.caller.as_str()) {
                let mut next_path = path.clone();
                next_path.push(edge.caller.clone());
                queue.push_back((edge.caller.as_str(), dist + 1, next_path));
            }
        }
    }

    json!({
        "function": start_qname,
        "catchCount": catches.len(),
        "catches": catches,
        "uncaughtEntryPoints": uncaught_entry_points,
    })
}

pub fn is_blocking_callee(callee: &str) -> Option<&'static str> {
    if callee == "time.sleep" || callee == "sleep" || callee == "std::this_thread::sleep_for" {
        return Some("blocking_sleep");
    }
    if matches!(
        callee,
        "subprocess.run"
            | "subprocess.call"
            | "subprocess.check_call"
            | "subprocess.check_output"
            | "subprocess.Popen"
            | "os.system"
    ) {
        return Some("blocking_subprocess");
    }
    if callee.starts_with("requests.")
        || matches!(
            callee,
            "urllib.request.urlopen"
                | "urlopen"
                | "httpx.get"
                | "httpx.post"
                | "httpx.put"
                | "httpx.delete"
                | "httpx.request"
        )
    {
        return Some("blocking_network_io");
    }
    if callee == "open"
        || callee.ends_with(".read_text")
        || callee.ends_with(".write_text")
        || callee.ends_with(".read_bytes")
        || callee.ends_with(".write_bytes")
    {
        return Some("blocking_file_io");
    }
    if callee.starts_with("sqlite3.connect") || callee.starts_with("psycopg2.connect") {
        return Some("blocking_db_io");
    }
    None
}

fn tool_query_async_hazards(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let max_depth = get_usize_arg(args, "max_depth", 8, 32);

    let async_roots: Vec<&EntityNode> = if args.contains_key("name")
        || args.contains_key("function")
        || args.contains_key("symbol")
        || args.contains_key("usr")
    {
        match resolve_identity(args, &["name", "function", "usr"], index) {
            Ok(ResolvedTarget::Entity(e)) => index
                .entity_by_qname
                .get(&e.qualified_name)
                .map(|&i| vec![&index.entities[i]])
                .unwrap_or_default(),
            Ok(ResolvedTarget::ExternalEndpoint(_)) => Vec::new(),
            Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
            Err(e) => return e,
        }
    } else {
        index
            .entities
            .iter()
            .filter(|e| e.kind.is_async() || e.execution_context == ExecutionContext::Async)
            .collect()
    };

    /// A function reached from the async root; `parent` is the function that called it.
    struct Reached<'a> {
        name: &'a str,
        parent: Option<usize>,
    }

    let mut hazards = Vec::new();
    let mut reached: Vec<Reached> = Vec::new();
    let mut visited: HashSet<&str> = HashSet::new();
    let mut reported_callees: HashSet<&str> = HashSet::new();
    for root in async_roots {
        // Queue entries: index into `reached`, call depth, and the root's own call site that
        // leads to this function.
        let mut queue: VecDeque<(usize, usize, Option<&CallEdge>)> = VecDeque::new();
        reached.clear();
        visited.clear();
        reported_callees.clear();
        visited.insert(root.qualified_name.as_str());
        reached.push(Reached {
            name: &root.qualified_name,
            parent: None,
        });
        queue.push_back((0, 0, None));

        while let Some((cur, depth, first_edge)) = queue.pop_front() {
            if depth > max_depth {
                continue;
            }
            for e in index.effective_callee_edges(reached[cur].name) {
                if e.kind == CallEdgeKind::HigherOrderCallback {
                    continue;
                }
                let root_edge = first_edge.unwrap_or(e.edge);

                if let Some(hazard_kind) = is_blocking_callee(e.callee) {
                    if reported_callees.insert(e.callee) {
                        let mut path: Vec<&str> = Vec::with_capacity(depth + 2);
                        path.push(e.callee);
                        let mut at = Some(cur);
                        while let Some(r) = at {
                            path.push(reached[r].name);
                            at = reached[r].parent;
                        }
                        path.reverse();
                        hazards.push(json!({
                            "asyncOrigin": root.qualified_name,
                            "blockingCallee": e.callee,
                            "hazardKind": hazard_kind,
                            "hops": path.len() - 1,
                            "path": path,
                            "file": root_edge.file,
                            "line": root_edge.line,
                            "column": root_edge.column,
                            "blockingSiteFile": e.edge.file,
                            "blockingSiteLine": e.edge.line,
                        }));
                    }
                    continue;
                }

                if index.entity_by_qname.contains_key(e.callee) && visited.insert(e.callee) {
                    reached.push(Reached {
                        name: e.callee,
                        parent: Some(cur),
                    });
                    queue.push_back((reached.len() - 1, depth + 1, Some(root_edge)));
                }
            }
        }
    }

    for (caller, lock_id, line, col) in &index.await_under_threading_lock {
        let file = index
            .entity_by_qname
            .get(caller)
            .map(|&i| index.entities[i].file.clone())
            .unwrap_or_default();
        hazards.push(json!({
            "asyncOrigin": caller,
            "blockingCallee": lock_id,
            "hazardKind": "await_under_threading_lock",
            "hops": 1,
            "path": [caller, lock_id],
            "file": file,
            "line": line,
            "column": col,
        }));
    }

    json!({
        "hazardCount": hazards.len(),
        "hazards": hazards,
    })
}

fn tool_query_context_managers(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let page = match parse_page(args, 200, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let filter_qname: Option<&str> = if args.contains_key("name")
        || args.contains_key("function")
        || args.contains_key("symbol")
        || args.contains_key("usr")
    {
        match resolve_identity(args, &["name", "function", "usr"], index) {
            Ok(ResolvedTarget::Entity(e)) => Some(e.qualified_name.as_str()),
            Ok(ResolvedTarget::ExternalEndpoint(ep)) => Some(ep),
            Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
            Err(e) => return e,
        }
    } else {
        None
    };

    let sites: Vec<&CallSiteContext> = index
        .contexts
        .iter()
        .filter(|ctx| {
            !ctx.with_scopes.is_empty()
                && filter_qname.is_none_or(|fq| ctx.caller == fq || ctx.callee == fq)
        })
        .collect();

    let mut out = Map::new();
    out.insert("siteCount".to_string(), json!(sites.len()));
    let paged: Vec<Value> = sites[page_range(sites.len(), &page, &mut out)]
        .iter()
        .map(|ctx| {
            json!({
                "caller": ctx.caller,
                "callee": ctx.callee,
                "file": ctx.file,
                "line": ctx.line,
                "column": ctx.column,
                "withScopes": ctx.with_scopes,
            })
        })
        .collect();
    out.insert("sites".to_string(), Value::Array(paged));
    out.insert(
        "lockAcquisitions".to_string(),
        json!(index.lock_acquisitions),
    );
    Value::Object(out)
}

fn tool_query_guards(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let page = match parse_page(args, 200, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let filter_qname: Option<&str> = if args.contains_key("name")
        || args.contains_key("function")
        || args.contains_key("symbol")
        || args.contains_key("usr")
    {
        match resolve_identity(args, &["name", "function", "usr"], index) {
            Ok(ResolvedTarget::Entity(e)) => Some(e.qualified_name.as_str()),
            Ok(ResolvedTarget::ExternalEndpoint(ep)) => Some(ep),
            Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
            Err(e) => return e,
        }
    } else {
        None
    };

    let sites: Vec<&CallSiteContext> = index
        .contexts
        .iter()
        .filter(|ctx| {
            !ctx.guards.is_empty()
                && filter_qname.is_none_or(|fq| ctx.caller == fq || ctx.callee == fq)
        })
        .collect();

    let mut out = Map::new();
    out.insert("siteCount".to_string(), json!(sites.len()));
    let paged: Vec<Value> = sites[page_range(sites.len(), &page, &mut out)]
        .iter()
        .map(|ctx| {
            json!({
                "caller": ctx.caller,
                "callee": ctx.callee,
                "file": ctx.file,
                "line": ctx.line,
                "column": ctx.column,
                "guards": ctx.guards,
            })
        })
        .collect();
    out.insert("sites".to_string(), Value::Array(paged));
    Value::Object(out)
}

fn tool_list_channels(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let page = match parse_page(args, 200, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mut grouped: BTreeMap<&str, (&str, &str, usize, usize)> = BTreeMap::new();
    for site in &index.channels {
        let entry = grouped.entry(&site.channel_id).or_insert((
            &site.channel_type_name,
            &site.category,
            0,
            0,
        ));
        match site.op {
            ChannelOperation::Produce => entry.2 += 1,
            ChannelOperation::Consume => entry.3 += 1,
        }
    }
    let groups: Vec<_> = grouped.into_iter().collect();

    let mut out = Map::new();
    out.insert("channelCount".to_string(), json!(groups.len()));
    let paged: Vec<Value> = groups[page_range(groups.len(), &page, &mut out)]
        .iter()
        .map(|(cid, (ty, cat, prod, cons))| {
            json!({
                "channelId": cid,
                "channelTypeName": ty,
                "category": cat,
                "producerCount": prod,
                "consumerCount": cons,
            })
        })
        .collect();
    out.insert("channels".to_string(), Value::Array(paged));
    Value::Object(out)
}

fn tool_query_channel(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let Some(channel_q) = args
        .get("channel")
        .or_else(|| args.get("name"))
        .or_else(|| args.get("id"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        return usage_error("Missing required parameter '--channel' or '--name' for query-channel");
    };

    let sites: Vec<Value> = index
        .channels
        .iter()
        .filter(|s| s.channel_id == channel_q || s.channel_id.contains(&channel_q))
        .map(|s| serde_json::to_value(s).unwrap_or(Value::Null))
        .collect();

    if sites.is_empty() {
        return json!({
            "status": "not_found",
            "channel": channel_q,
            "error": format!("Channel not found: '{channel_q}'"),
            "sites": [],
        });
    }

    json!({
        "channel": channel_q,
        "siteCount": sites.len(),
        "sites": sites,
    })
}

fn tool_query_channels_for_function(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let target = match resolve_identity(args, &["name", "function", "usr"], index) {
        Ok(ResolvedTarget::Entity(e)) => (e.qualified_name.as_str(), Some(e.usr.as_str())),
        Ok(ResolvedTarget::ExternalEndpoint(ep)) => (ep, None),
        Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
        Err(e) => return e,
    };

    let sites: Vec<Value> = index
        .channels
        .iter()
        .filter(|s| {
            s.site_function_display == target.0
                || s.site_function_usr == target.0
                || target.1 == Some(s.site_function_usr.as_str())
        })
        .map(|s| serde_json::to_value(s).unwrap_or(Value::Null))
        .collect();

    json!({
        "function": target.0,
        "siteCount": sites.len(),
        "sites": sites,
    })
}

/// Computes the set of reachable entity qualified names from all entry points in `index`.
pub fn compute_reachable_entities(
    index: &ProgramIndex,
    extra_entry_points: &[String],
) -> BTreeSet<String> {
    reachable_entity_flags(index, extra_entry_points)
        .iter()
        .zip(&index.entities)
        .filter(|(reachable, _)| **reachable)
        .map(|(_, ent)| ent.qualified_name.clone())
        .collect()
}

/// For each entity of `index`, in order, whether its qualified name is reachable from an entry
/// point.
fn reachable_entity_flags(index: &ProgramIndex, extra_entry_points: &[String]) -> Vec<bool> {
    /// Reachability state over entity slots. A qualified name is tracked through the entity
    /// `entity_by_qname` maps it to, so entities sharing a name share one slot.
    struct Reach<'a> {
        /// `entity_by_qname` rehashed for the traversal's per-edge lookups.
        slots: HashMap<&'a str, usize>,
        reached: Vec<bool>,
        queue: VecDeque<usize>,
        /// `module -> slot of "<module>.<module>"`, resolved once per module.
        module_inits: HashMap<&'a str, Option<usize>>,
        module_init_name: String,
    }

    impl<'a> Reach<'a> {
        fn mark(&mut self, slot: usize) {
            if !self.reached[slot] {
                self.reached[slot] = true;
                self.queue.push_back(slot);
            }
        }

        fn mark_name(&mut self, qname: &str) {
            if let Some(&slot) = self.slots.get(qname) {
                self.mark(slot);
            }
        }

        fn mark_module_init(&mut self, module: &'a str) {
            let slot = match self.module_inits.get(module) {
                Some(&slot) => slot,
                None => {
                    self.module_init_name.clear();
                    self.module_init_name.push_str(module);
                    self.module_init_name.push_str(".<module>");
                    let slot = self.slots.get(self.module_init_name.as_str()).copied();
                    self.module_inits.insert(module, slot);
                    slot
                }
            };
            if let Some(slot) = slot {
                self.mark(slot);
            }
        }
    }

    let entity_count = index.entities.len();
    let mut reach = Reach {
        slots: index
            .entity_by_qname
            .iter()
            .map(|(qname, &slot)| (qname.as_str(), slot))
            .collect(),
        reached: vec![false; entity_count],
        queue: VecDeque::new(),
        module_inits: HashMap::new(),
        module_init_name: String::new(),
    };
    // Callee entities whose module initializer and enclosing class are already marked.
    let mut callee_expanded = vec![false; entity_count];

    for ent in &index.entities {
        if ent.is_entry_point
            || extra_entry_points
                .iter()
                .any(|ep| ep == &ent.qualified_name || ep == &ent.usr || ep == &ent.name)
        {
            reach.mark_name(&ent.qualified_name);
            reach.mark_module_init(&ent.module);
            if let Some(cls) = &ent.enclosing_class {
                reach.mark_name(cls);
            }
        }
    }

    while let Some(cur) = reach.queue.pop_front() {
        let ent = &index.entities[cur];
        for edge in index.effective_callee_edges(&ent.qualified_name) {
            let Some(&callee) = reach.slots.get(edge.callee) else {
                continue;
            };
            reach.mark(callee);
            if !callee_expanded[callee] {
                callee_expanded[callee] = true;
                let callee_ent = &index.entities[callee];
                reach.mark_module_init(&callee_ent.module);
                if let Some(cls) = &callee_ent.enclosing_class {
                    reach.mark_name(cls);
                }
            }
        }

        if ent.kind == EntityKind::Class {
            for base in &ent.mro {
                reach.mark_name(base);
            }
        }
        if ent.kind == EntityKind::Module {
            if let Some(imp_indices) = index.imports_by_importer.get(&ent.module) {
                for &i_idx in imp_indices {
                    let imp = &index.imports[i_idx];
                    if !imp.is_type_checking {
                        reach.mark_module_init(&imp.target_module);
                    }
                }
            }
        }
    }

    if reach.slots.len() == entity_count {
        // Every entity is the slot of its own name.
        return reach.reached;
    }
    // Entities sharing a qualified name share the reachability of that name's slot.
    index
        .entities
        .iter()
        .map(|ent| {
            reach
                .slots
                .get(ent.qualified_name.as_str())
                .is_some_and(|&slot| reach.reached[slot])
        })
        .collect()
}

fn tool_analyze_dead_code(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let page = match parse_page(args, 500, true) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let extra_eps: Vec<String> = match args.get("entry_points").or_else(|| args.get("entry_point"))
    {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    };

    let reachable = reachable_entity_flags(index, &extra_eps);
    let mut dead: Vec<&EntityNode> = Vec::new();
    let mut alive_count = 0usize;

    for (ent, &is_reachable) in index.entities.iter().zip(&reachable) {
        if ent.kind == EntityKind::Module
            || ent.kind == EntityKind::Lambda
            || ent.kind == EntityKind::Comprehension
            || ent.kind == EntityKind::Generator
        {
            continue;
        }
        if is_reachable {
            alive_count += 1;
        } else {
            dead.push(ent);
        }
    }

    let dead_count = dead.len();
    let mut out = Map::new();
    out.insert("aliveCount".to_string(), json!(alive_count));
    out.insert("deadCount".to_string(), json!(dead_count));
    out.insert("totalDead".to_string(), json!(dead_count));
    let paged: Vec<Value> = dead[page_range(dead_count, &page, &mut out)]
        .iter()
        .map(|ent| {
            let internal_callers: Vec<&str> = index
                .effective_caller_edges(&ent.qualified_name)
                .iter()
                .map(|e| e.edge.caller.as_str())
                .collect();
            json!({
                "qualifiedName": ent.qualified_name,
                "usr": ent.usr,
                "name": ent.name,
                "kind": ent.kind,
                "module": ent.module,
                "file": ent.file,
                "line": ent.line,
                "column": ent.column,
                "deadSubgraphCallers": internal_callers,
            })
        })
        .collect();
    out.insert("dead".to_string(), Value::Array(paged));
    Value::Object(out)
}

fn tool_analyze_change_impact(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let max_depth = get_usize_arg(args, "max_depth", 10, 64);
    let symbols = extract_string_array_arg(args, &["symbol", "symbols", "name", "function"]);
    let files = extract_string_array_arg(args, &["file", "files", "source"]);
    let patch_text = args.get("patch").and_then(|v| v.as_str());

    if symbols.is_empty() && files.is_empty() && patch_text.is_none() {
        return usage_error(
            "analyze-change-impact requires at least one of --symbol, --file, --patch-file, or --git-base",
        );
    }

    let report = analyze_change_impact(index, &symbols, &files, patch_text, max_depth);
    serde_json::to_value(report).unwrap_or_else(|_| json!({}))
}

fn extract_string_array_arg(args: &Map<String, Value>, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for &k in keys {
        match args.get(k) {
            Some(Value::String(s)) if !s.trim().is_empty() => out.push(s.trim().to_string()),
            Some(Value::Array(arr)) => {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if !s.trim().is_empty() {
                            out.push(s.trim().to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn tool_search_functions(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let page = match parse_page(args, 25, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let query = args
        .get("query")
        .or_else(|| args.get("name"))
        .or_else(|| args.get("pattern"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let mut folded = AsciiFold::default();
    let matches: Vec<&EntityNode> = index
        .entities
        .iter()
        .filter(|e| {
            e.kind != EntityKind::Module
                && (query.is_empty()
                    || folded.contains(&e.qualified_name, &query)
                    || folded.contains(&e.name, &query))
        })
        .collect();

    let mut out = Map::new();
    out.insert("totalMatches".to_string(), json!(matches.len()));
    let paged: Vec<Value> = matches[page_range(matches.len(), &page, &mut out)]
        .iter()
        .map(|e| {
            json!({
                "qualifiedName": e.qualified_name,
                "usr": e.usr,
                "name": e.name,
                "kind": e.kind,
                "executionContext": e.execution_context,
                "file": e.file,
                "line": e.line,
                "column": e.column,
            })
        })
        .collect();
    out.insert("matches".to_string(), Value::Array(paged));
    Value::Object(out)
}

fn tool_lookup_function(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    match resolve_identity(args, &["name", "function", "usr"], index) {
        Ok(ResolvedTarget::Entity(ent)) => json!({
            "qualifiedName": ent.qualified_name,
            "usr": ent.usr,
            "name": ent.name,
            "module": ent.module,
            "enclosingClass": ent.enclosing_class,
            "file": ent.file,
            "line": ent.line,
            "column": ent.column,
            "endLine": ent.end_line,
            "endColumn": ent.end_column,
            "kind": ent.kind,
            "executionContext": ent.execution_context,
            "decorators": ent.decorators,
            "parameters": ent.parameters,
            "returnAnnotation": ent.return_annotation,
            "bases": ent.bases,
            "mro": ent.mro,
            "isEntryPoint": ent.is_entry_point,
            "entryPointKind": ent.entry_point_kind,
            "raises": ent.raises,
        }),
        Ok(ResolvedTarget::ExternalEndpoint(ep)) => json!({
            "status": "not_found",
            "name": ep,
            "error": format!("'{ep}' is an external unresolved symbol with no indexed definition node"),
            "didYouMean": suggest_entities(ep, index, 5),
        }),
        Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => v,
        Err(e) => e,
    }
}

fn tool_list_entry_points(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let page = match parse_page(args, 200, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let eps: Vec<&EntityNode> = index.entities.iter().filter(|e| e.is_entry_point).collect();

    let mut out = Map::new();
    out.insert("count".to_string(), json!(eps.len()));
    let paged: Vec<Value> = eps[page_range(eps.len(), &page, &mut out)]
        .iter()
        .map(|e| {
            json!({
                "qualifiedName": e.qualified_name,
                "usr": e.usr,
                "kind": e.kind,
                "entryPointKind": e.entry_point_kind,
                "file": e.file,
                "line": e.line,
            })
        })
        .collect();
    out.insert("entryPoints".to_string(), Value::Array(paged));
    Value::Object(out)
}

fn tool_graph_summary(_args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let fn_count = index
        .entities
        .iter()
        .filter(|e| e.kind.is_callable())
        .count();
    let cls_count = index
        .entities
        .iter()
        .filter(|e| e.kind == EntityKind::Class)
        .count();
    let ep_count = index.entities.iter().filter(|e| e.is_entry_point).count();
    json!({
        "modules": index.meta.modules.len(),
        "entities": index.entities.len(),
        "functions": fn_count,
        "classes": cls_count,
        "callEdges": index.calls.len(),
        "importEdges": index.imports.len(),
        "contexts": index.contexts.len(),
        "schemas": index.schemas.len(),
        "channels": index.channels.len(),
        "entryPoints": ep_count,
    })
}

// ---------------------------------------------------------------------------
// Output Formatting (`json`, `ndjson`, `tsv`)
// ---------------------------------------------------------------------------

pub fn format_tool_output(
    payload: &Value,
    records_key: Option<&str>,
    format: &str,
    pretty: bool,
) -> String {
    match format {
        "ndjson" => {
            if let (Value::Object(map), Some(rk)) = (payload, records_key) {
                if let Some(Value::Array(records)) = map.get(rk) {
                    let mut summary_map = Map::new();
                    for (k, v) in map {
                        if k != rk {
                            summary_map.insert(k.clone(), v.clone());
                        }
                    }
                    let summary_line = json!({ "_summary": summary_map });
                    let mut lines = vec![serde_json::to_string(&summary_line).unwrap_or_default()];
                    for rec in records {
                        lines.push(serde_json::to_string(rec).unwrap_or_default());
                    }
                    return lines.join("\n") + "\n";
                }
            }
            serde_json::to_string(payload).unwrap_or_default() + "\n"
        }
        "tsv" => {
            if let (Value::Object(map), Some(rk)) = (payload, records_key) {
                if let Some(Value::Array(records)) = map.get(rk) {
                    if records.is_empty() {
                        return String::new();
                    }
                    if let Some(Value::Object(first)) = records.first() {
                        let mut cols: Vec<String> = first.keys().cloned().collect();
                        cols.sort();
                        let mut out = cols.join("\t") + "\n";
                        for rec in records {
                            let row: Vec<String> = cols
                                .iter()
                                .map(|c| match rec.get(c) {
                                    Some(Value::String(s)) => s.clone(),
                                    Some(Value::Null) | None => String::new(),
                                    Some(other) => other.to_string(),
                                })
                                .collect();
                            out.push_str(&row.join("\t"));
                            out.push('\n');
                        }
                        return out;
                    }
                }
            }
            serde_json::to_string(payload).unwrap_or_default() + "\n"
        }
        _ => {
            if pretty {
                serde_json::to_string_pretty(payload).unwrap_or_default() + "\n"
            } else {
                serde_json::to_string(payload).unwrap_or_default() + "\n"
            }
        }
    }
}
