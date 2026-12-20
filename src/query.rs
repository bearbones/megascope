use crate::diff::analyze_change_impact;
use crate::graph::ProgramIndex;
use crate::model::*;
use crate::snapshot::SectionSelection;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
        description: "Find direct callers of a function, method, or class across modules",
        records_key: Some("callers"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "get_callees",
        cli_name: "get-callees",
        description: "Find direct callees of a function, method, or module initializer",
        records_key: Some("callees"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "get_call_paths",
        cli_name: "get-call-paths",
        description: "Find interprocedural call paths between functions or toward a target",
        records_key: Some("paths"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "get_call_hierarchy",
        cli_name: "get-call-hierarchy",
        description: "Inspect class MRO/Protocol hierarchy or multi-hop caller/callee hierarchy",
        records_key: None,
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "get_import_graph",
        cli_name: "get-import-graph",
        description: "Query cross-module import edges (runtime and TYPE_CHECKING)",
        records_key: Some("imports"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "get_import_chains",
        cli_name: "get-import-chains",
        description: "Find transitive import chains explaining why module A imports package B",
        records_key: Some("chains"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "query_throw_propagation",
        cli_name: "query-throw-propagation",
        description: "Trace interprocedural exception propagation and uncaught escape paths",
        records_key: Some("paths"),
        reads_control_flow: true,
    },
    ToolDescriptor {
        name: "query_nearest_catches",
        cli_name: "query-nearest-catches",
        description: "Find nearest enclosing try/except handlers along caller chains",
        records_key: Some("catches"),
        reads_control_flow: true,
    },
    ToolDescriptor {
        name: "query_async_hazards",
        cli_name: "query-async-hazards",
        description: "Find paths from async def coroutines to synchronous blocking calls or threading locks",
        records_key: Some("hazards"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "query_context_managers",
        cli_name: "query-context-managers",
        description: "Query active with/async with context managers, RAII guards, and lock acquisition order",
        records_key: Some("sites"),
        reads_control_flow: true,
    },
    ToolDescriptor {
        name: "query_guards",
        cli_name: "query-guards",
        description: "Query conditional guards enclosing call sites",
        records_key: Some("sites"),
        reads_control_flow: true,
    },
    ToolDescriptor {
        name: "list_channels",
        cli_name: "list-channels",
        description: "List all indexed producer/consumer channels, queues, and buses",
        records_key: Some("channels"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "query_channel",
        cli_name: "query-channel",
        description: "Query producers and consumers of a specific named channel",
        records_key: Some("sites"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "query_channels_for_function",
        cli_name: "query-channels-for-function",
        description: "Query all channels produced or consumed by a function",
        records_key: Some("sites"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "analyze_dead_code",
        cli_name: "analyze-dead-code",
        description: "Whole-program entry-point reachability analysis across modules, classes, and functions",
        records_key: Some("dead"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "analyze_change_impact",
        cli_name: "analyze-change-impact",
        description: "Determine which entry points, tests, and callers are transitively affected by changes",
        records_key: Some("affectedEntities"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "search_functions",
        cli_name: "search-functions",
        description: "Search indexed entities by substring or pattern",
        records_key: Some("matches"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "lookup_function",
        cli_name: "lookup-function",
        description: "Look up detailed metadata for a function, method, class, or module",
        records_key: None,
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "list_entry_points",
        cli_name: "list-entry-points",
        description: "List all discovered and configured program entry points",
        records_key: Some("entryPoints"),
        reads_control_flow: false,
    },
    ToolDescriptor {
        name: "graph_summary",
        cli_name: "graph-summary",
        description: "Return whole-program entity, call, and import graph summary statistics",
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

#[allow(clippy::large_enum_variant)]
enum ResolvedTarget {
    Entity(EntityNode),
    ExternalEndpoint(String),
    Ambiguous(Value),
    NotFound(Value),
}

fn resolve_identity(
    args: &Map<String, Value>,
    primary_keys: &[&str],
    index: &ProgramIndex,
) -> Result<ResolvedTarget, Value> {
    let mut param_used = primary_keys[0];
    let mut raw_val: Option<String> = None;
    // Prefer explicit `usr` / `*_usr` parameters over display names
    for &k in primary_keys {
        if k == "usr" || k.ends_with("_usr") {
            if let Some(v) = args.get(k).and_then(|v| v.as_str()) {
                if !v.trim().is_empty() {
                    param_used = k;
                    raw_val = Some(v.trim().to_string());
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
                    raw_val = Some(v.trim().to_string());
                    break;
                }
            }
        }
    }
    if raw_val.is_none() && (primary_keys.contains(&"name") || primary_keys.contains(&"function")) {
        if let Some(v) = args.get("symbol").and_then(|v| v.as_str()) {
            if !v.trim().is_empty() {
                param_used = "symbol";
                raw_val = Some(v.trim().to_string());
            }
        }
    }
    let Some(query) = raw_val else {
        return Err(usage_error(format!(
            "Missing required parameter '--{}'",
            primary_keys[0]
        )));
    };

    let res = resolve_symbol_string(&query, param_used, index)?;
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
                            return Ok(ResolvedTarget::Entity(index.entities[idx].clone()));
                        }
                    }
                }
            }
        }
    }
    Ok(res)
}

fn resolve_symbol_string(
    query: &str,
    param_used: &str,
    index: &ProgramIndex,
) -> Result<ResolvedTarget, Value> {
    // 1. Exact USR match
    if let Some(&idx) = index.entity_by_usr.get(query) {
        return Ok(ResolvedTarget::Entity(index.entities[idx].clone()));
    }
    // 2. Exact qualified_name match (with overload/duplicate disambiguation)
    if let Some(indices) = index.entities_by_qname.get(query) {
        if indices.len() == 1 {
            return Ok(ResolvedTarget::Entity(index.entities[indices[0]].clone()));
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
        return Ok(ResolvedTarget::Entity(index.entities[idx].clone()));
    }
    // 4. Short name match
    if let Some(indices) = index.entities_by_short_name.get(query) {
        if indices.len() == 1 {
            return Ok(ResolvedTarget::Entity(index.entities[indices[0]].clone()));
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
        return Ok(ResolvedTarget::Entity(suffix_matches[0].clone()));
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
        return Ok(ResolvedTarget::ExternalEndpoint(query.to_string()));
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

    let mut scored: Vec<(usize, &EntityNode)> = Vec::new();
    for ent in &index.entities {
        if ent.kind == EntityKind::Module {
            continue;
        }
        let name_lower = ent.name.to_ascii_lowercase();
        let qn_lower = ent.qualified_name.to_ascii_lowercase();
        if qn_lower.contains(&q_lower) || name_lower.contains(&tail_lower) {
            let dist = edit_distance(&name_lower, &tail_lower);
            scored.push((dist, ent));
            continue;
        }
        let dist = edit_distance(&name_lower, &tail_lower);
        let threshold = (tail_lower.len() / 3).clamp(1, 3);
        if dist <= threshold {
            scored.push((dist + 1, ent));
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

fn edit_distance(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let m = ac.len();
    let n = bc.len();
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for (i, row) in dp.iter_mut().enumerate().take(m + 1) {
        row[0] = i;
    }
    for (j, val) in dp[0].iter_mut().enumerate().take(n + 1) {
        *val = j;
    }
    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(ac[i - 1] != bc[j - 1]);
            let mut best = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && ac[i - 1] == bc[j - 2] && ac[i - 2] == bc[j - 1] {
                best = best.min(dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }
    dp[m][n]
}

// ---------------------------------------------------------------------------
// Paging Contract (`limit`, `offset`, `total`, `returned`, `truncated`, `nextOffset`)
// ---------------------------------------------------------------------------

struct PageWindow {
    limit: usize,
    offset: usize,
}

fn parse_page(
    args: &Map<String, Value>,
    default_limit: usize,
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
            n as usize
        }
    };
    let offset = match args.get("offset") {
        None => 0usize,
        Some(v) => {
            let Some(n) = v.as_i64().or_else(|| v.as_str()?.parse::<i64>().ok()) else {
                return Err(usage_error("Parameter 'offset' must be an integer"));
            };
            if n < 0 {
                return Err(usage_error("Parameter 'offset' must be >= 0"));
            }
            n as usize
        }
    };
    Ok(PageWindow { limit, offset })
}

fn apply_page<T: Clone>(
    items: &[T],
    page: &PageWindow,
    out_obj: &mut Map<String, Value>,
) -> Vec<T> {
    let total = items.len();
    let sliced: Vec<T> = if page.limit == 0 || page.offset >= total {
        Vec::new()
    } else {
        let end = (page.offset + page.limit).min(total);
        items[page.offset..end].to_vec()
    };
    let returned = sliced.len();
    let truncated = page.offset + returned < total;

    out_obj.insert("total".to_string(), json!(total));
    out_obj.insert("offset".to_string(), json!(page.offset));
    out_obj.insert("limit".to_string(), json!(page.limit));
    out_obj.insert("returned".to_string(), json!(returned));
    out_obj.insert("truncated".to_string(), json!(truncated));
    out_obj.insert("hasMore".to_string(), json!(truncated));
    if truncated && page.limit > 0 {
        out_obj.insert("nextOffset".to_string(), json!(page.offset + returned));
    }
    sliced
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
            .map(|x| (x as usize).clamp(1, max_val))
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
        Ok(ResolvedTarget::Entity(ent)) => ent.qualified_name,
        Ok(ResolvedTarget::ExternalEndpoint(ep)) => ep,
        Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
        Err(e) => return e,
    };
    let distinct = get_bool_arg(args, "distinct", false);

    let edges = index.effective_callers(&target_qname);
    let mut records: Vec<Value> = if distinct {
        let mut by_caller: BTreeMap<String, (CallEdge, usize)> = BTreeMap::new();
        for e in edges {
            let entry = by_caller.entry(e.caller.clone()).or_insert((e, 0));
            entry.1 += 1;
        }
        by_caller
            .into_values()
            .map(|(e, count)| {
                let caller_usr = index
                    .entity_by_qname
                    .get(&e.caller)
                    .map(|&i| index.entities[i].usr.clone());
                json!({
                    "caller": e.caller,
                    "callerUsr": caller_usr,
                    "callee": e.callee,
                    "file": e.file,
                    "line": e.line,
                    "column": e.column,
                    "kind": e.kind,
                    "confidence": e.confidence,
                    "executionContext": e.execution_context,
                    "isAwaited": e.is_awaited,
                    "siteCount": count,
                })
            })
            .collect()
    } else {
        edges
            .into_iter()
            .map(|e| {
                let caller_usr = index
                    .entity_by_qname
                    .get(&e.caller)
                    .map(|&i| index.entities[i].usr.clone());
                json!({
                    "caller": e.caller,
                    "callerUsr": caller_usr,
                    "callee": e.callee,
                    "file": e.file,
                    "line": e.line,
                    "column": e.column,
                    "kind": e.kind,
                    "confidence": e.confidence,
                    "executionContext": e.execution_context,
                    "isAwaited": e.is_awaited,
                })
            })
            .collect()
    };

    let caller_count = records.len();
    let mut out = Map::new();
    out.insert("target".to_string(), json!(target_qname));
    out.insert("callerCount".to_string(), json!(caller_count));
    if distinct {
        out.insert("distinct".to_string(), json!(true));
    }
    records = apply_page(&records, &page, &mut out);
    out.insert("callers".to_string(), Value::Array(records));
    Value::Object(out)
}

fn tool_get_callees(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let page = match parse_page(args, 200, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let caller_qname = match resolve_identity(args, &["name", "function", "usr", "from"], index) {
        Ok(ResolvedTarget::Entity(ent)) => ent.qualified_name,
        Ok(ResolvedTarget::ExternalEndpoint(ep)) => ep,
        Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
        Err(e) => return e,
    };
    let distinct = get_bool_arg(args, "distinct", false);

    let edges = index.effective_callees(&caller_qname);
    let mut records: Vec<Value> = if distinct {
        let mut by_callee: BTreeMap<String, (CallEdge, usize)> = BTreeMap::new();
        for e in edges {
            let entry = by_callee.entry(e.callee.clone()).or_insert((e, 0));
            entry.1 += 1;
        }
        by_callee
            .into_values()
            .map(|(e, count)| {
                let callee_usr = index
                    .entity_by_qname
                    .get(&e.callee)
                    .map(|&i| index.entities[i].usr.clone());
                json!({
                    "caller": e.caller,
                    "callee": e.callee,
                    "calleeUsr": callee_usr,
                    "file": e.file,
                    "line": e.line,
                    "column": e.column,
                    "kind": e.kind,
                    "confidence": e.confidence,
                    "executionContext": e.execution_context,
                    "isAwaited": e.is_awaited,
                    "siteCount": count,
                })
            })
            .collect()
    } else {
        edges
            .into_iter()
            .map(|e| {
                let callee_usr = index
                    .entity_by_qname
                    .get(&e.callee)
                    .map(|&i| index.entities[i].usr.clone());
                json!({
                    "caller": e.caller,
                    "callee": e.callee,
                    "calleeUsr": callee_usr,
                    "file": e.file,
                    "line": e.line,
                    "column": e.column,
                    "kind": e.kind,
                    "confidence": e.confidence,
                    "executionContext": e.execution_context,
                    "isAwaited": e.is_awaited,
                })
            })
            .collect()
    };

    let callee_count = records.len();
    let mut out = Map::new();
    out.insert("caller".to_string(), json!(caller_qname));
    out.insert("calleeCount".to_string(), json!(callee_count));
    if distinct {
        out.insert("distinct".to_string(), json!(true));
    }
    records = apply_page(&records, &page, &mut out);
    out.insert("callees".to_string(), Value::Array(records));
    Value::Object(out)
}

fn tool_get_call_paths(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let max_depth = get_usize_arg(args, "max_depth", 10, 64);
    let max_paths = get_usize_arg(args, "max_paths", 50, 1000);

    let to_qname = match resolve_identity(args, &["to", "target", "name", "function", "usr"], index)
    {
        Ok(ResolvedTarget::Entity(ent)) => ent.qualified_name,
        Ok(ResolvedTarget::ExternalEndpoint(ep)) => ep,
        Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
        Err(e) => return e,
    };

    let from_qname: Option<String> = if args.contains_key("from")
        || args.contains_key("source")
        || args.contains_key("from_usr")
    {
        match resolve_identity(args, &["from", "source", "from_usr"], index) {
            Ok(ResolvedTarget::Entity(ent)) => Some(ent.qualified_name),
            Ok(ResolvedTarget::ExternalEndpoint(ep)) => Some(ep),
            Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
            Err(e) => return e,
        }
    } else {
        None
    };

    let mut paths: Vec<Value> = Vec::new();
    let mut queue: VecDeque<(String, Vec<CallEdge>, BTreeSet<String>)> = VecDeque::new();
    let mut init_visited = BTreeSet::new();
    init_visited.insert(to_qname.clone());
    queue.push_back((to_qname.clone(), Vec::new(), init_visited));
    let mut visit_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut expansions = 0usize;
    let mut truncated = false;

    while let Some((cur, rev_edges, visited)) = queue.pop_front() {
        if paths.len() >= max_paths || expansions >= 4000 {
            truncated = true;
            break;
        }
        expansions += 1;
        let callers = index.effective_callers(&cur);
        if !rev_edges.is_empty() {
            let is_match = match &from_qname {
                Some(f) => &cur == f,
                None => {
                    callers.is_empty()
                        || index
                            .entity_by_qname
                            .get(&cur)
                            .is_some_and(|&i| index.entities[i].is_entry_point)
                }
            };
            if is_match {
                let mut forward_edges = rev_edges.clone();
                forward_edges.reverse();
                let mut nodes = vec![forward_edges[0].caller.clone()];
                let hops: Vec<Value> = forward_edges
                    .iter()
                    .map(|e| {
                        nodes.push(e.callee.clone());
                        json!({
                            "caller": e.caller,
                            "callee": e.callee,
                            "file": e.file,
                            "line": e.line,
                            "column": e.column,
                            "kind": e.kind,
                            "confidence": e.confidence,
                            "executionContext": e.execution_context,
                        })
                    })
                    .collect();
                paths.push(json!({
                    "from": nodes.first().cloned().unwrap_or_default(),
                    "to": to_qname,
                    "length": hops.len(),
                    "nodes": nodes,
                    "hops": hops,
                }));
                if from_qname.is_some() {
                    continue;
                }
            }
        }
        if rev_edges.len() >= max_depth {
            if !callers.is_empty() {
                truncated = true;
            }
            continue;
        }
        for edge in callers {
            if visited.contains(&edge.caller) {
                continue;
            }
            let vc = visit_counts.entry(edge.caller.clone()).or_insert(0);
            if *vc >= 2 && from_qname.as_deref() != Some(edge.caller.as_str()) {
                continue;
            }
            *vc += 1;
            let mut next_vis = visited.clone();
            next_vis.insert(edge.caller.clone());
            let mut next_edges = rev_edges.clone();
            next_edges.push(edge.clone());
            queue.push_back((edge.caller, next_edges, next_vis));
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
                "incomingCallers": index.effective_callers(&ep).into_iter().map(|e| e.caller).collect::<Vec<_>>(),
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
        let callers: Vec<String> = index
            .effective_callers(&ent.qualified_name)
            .into_iter()
            .map(|e| e.caller)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let callees: Vec<String> = index
            .effective_callees(&ent.qualified_name)
            .into_iter()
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

    let filtered: Vec<Value> = index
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

    let import_count = filtered.len();
    let mut out = Map::new();
    out.insert("importCount".to_string(), json!(import_count));
    let paged = apply_page(&filtered, &page, &mut out);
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

    let mut adj: BTreeMap<String, Vec<&ImportEdge>> = BTreeMap::new();
    let mut all_importers = BTreeSet::new();
    for imp in &index.imports {
        if !include_tc && imp.is_type_checking {
            continue;
        }
        adj.entry(imp.importer_module.clone())
            .or_default()
            .push(imp);
        all_importers.insert(imp.importer_module.clone());
    }

    let start_modules: Vec<String> = if let Some(ref fm) = from_mod {
        vec![fm.clone()]
    } else {
        all_importers.into_iter().collect()
    };

    let matches_target = |m: &str| -> bool { m == to_mod || m.starts_with(&format!("{to_mod}.")) };

    let mut chains: Vec<Value> = Vec::new();
    let mut truncated = false;

    'outer: for start in start_modules {
        if matches_target(&start) {
            continue;
        }
        let mut queue: VecDeque<(String, Vec<String>, Vec<Value>)> = VecDeque::new();
        let mut visited = BTreeSet::new();
        visited.insert(start.clone());
        queue.push_back((start.clone(), vec![start], Vec::new()));

        while let Some((cur, mod_chain, edge_hops)) = queue.pop_front() {
            if chains.len() >= max_paths {
                truncated = true;
                break 'outer;
            }
            if edge_hops.len() >= max_depth {
                continue;
            }
            let Some(out_edges) = adj.get(&cur) else {
                continue;
            };
            let mut seen_targets = BTreeSet::new();
            for imp in out_edges {
                if !seen_targets.insert(imp.target_module.clone()) {
                    continue;
                }
                let mut next_mods = mod_chain.clone();
                next_mods.push(imp.target_module.clone());
                let mut next_hops = edge_hops.clone();
                next_hops.push(json!({
                    "from": imp.importer_module,
                    "to": imp.target_module,
                    "symbol": imp.imported_symbol,
                    "file": imp.file,
                    "line": imp.line,
                    "isTypeChecking": imp.is_type_checking,
                    "isLazy": imp.is_lazy,
                }));

                if matches_target(&imp.target_module) {
                    chains.push(json!({
                        "from": next_mods.first().cloned().unwrap_or_default(),
                        "to": imp.target_module,
                        "length": next_hops.len(),
                        "modules": next_mods,
                        "hops": next_hops,
                    }));
                    if chains.len() >= max_paths {
                        truncated = true;
                        break 'outer;
                    }
                    continue;
                }

                if visited.insert(imp.target_module.clone()) {
                    queue.push_back((imp.target_module.clone(), next_mods, next_hops));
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

    let mut queue: VecDeque<(String, Vec<String>)> = VecDeque::new();
    let mut visited = BTreeSet::new();
    visited.insert(ent.qualified_name.clone());
    queue.push_back((ent.qualified_name.clone(), vec![ent.qualified_name.clone()]));

    while let Some((cur, chain)) = queue.pop_front() {
        if paths.len() >= max_paths {
            truncated = true;
            break;
        }
        let callers = index.effective_callers(&cur);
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
        for edge in callers {
            let ctx = index.contexts.get(edge.context_id as usize);
            let catching_handler = ctx.and_then(|c| find_catching_handler(c, &raised_types));
            let mut next_chain = chain.clone();
            next_chain.push(edge.caller.clone());

            if let Some((handler_line, caught_tys)) = catching_handler {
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
            } else if visited.insert(edge.caller.clone()) {
                queue.push_back((edge.caller, next_chain));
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
            return build_nearest_catches(&ep, index, max_depth);
        }
        Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
        Err(e) => return e,
    };
    build_nearest_catches(&ent.qualified_name, index, max_depth)
}

fn build_nearest_catches(start_qname: &str, index: &ProgramIndex, max_depth: usize) -> Value {
    let mut catches = Vec::new();
    let mut uncaught_entry_points = Vec::new();
    let mut queue: VecDeque<(String, usize, Vec<String>)> = VecDeque::new();
    let mut visited = BTreeSet::new();
    visited.insert(start_qname.to_string());
    queue.push_back((start_qname.to_string(), 0, vec![start_qname.to_string()]));

    while let Some((cur, dist, path)) = queue.pop_front() {
        if dist >= max_depth {
            continue;
        }
        let callers = index.effective_callers(&cur);
        if callers.is_empty() && dist > 0 {
            uncaught_entry_points.push(cur);
            continue;
        }
        for edge in callers {
            let mut next_path = path.clone();
            next_path.push(edge.caller.clone());
            if let Some(ctx) = index.contexts.get(edge.context_id as usize) {
                if !ctx.try_scopes.is_empty() {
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
            if visited.insert(edge.caller.clone()) {
                queue.push_back((edge.caller, dist + 1, next_path));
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

    let mut hazards = Vec::new();
    for root in async_roots {
        let mut queue: VecDeque<(String, Vec<String>, Option<CallEdge>)> = VecDeque::new();
        let mut visited = BTreeSet::new();
        let mut reported_callees = BTreeSet::new();
        visited.insert(root.qualified_name.clone());
        queue.push_back((
            root.qualified_name.clone(),
            vec![root.qualified_name.clone()],
            None,
        ));

        while let Some((cur, path, first_edge)) = queue.pop_front() {
            if path.len() > max_depth + 1 {
                continue;
            }
            for edge in index.effective_callees(&cur) {
                if edge.kind == CallEdgeKind::HigherOrderCallback {
                    continue;
                }
                let mut next_path = path.clone();
                next_path.push(edge.callee.clone());
                let root_edge = first_edge.clone().unwrap_or_else(|| edge.clone());

                if let Some(hazard_kind) = is_blocking_callee(&edge.callee) {
                    if reported_callees.insert(edge.callee.clone()) {
                        hazards.push(json!({
                            "asyncOrigin": root.qualified_name,
                            "blockingCallee": edge.callee,
                            "hazardKind": hazard_kind,
                            "hops": next_path.len() - 1,
                            "path": next_path,
                            "file": root_edge.file,
                            "line": root_edge.line,
                            "column": root_edge.column,
                            "blockingSiteFile": edge.file,
                            "blockingSiteLine": edge.line,
                        }));
                    }
                    continue;
                }

                if index.entity_by_qname.contains_key(&edge.callee)
                    && visited.insert(edge.callee.clone())
                {
                    queue.push_back((edge.callee, next_path, Some(root_edge)));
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
    let filter_qname: Option<String> = if args.contains_key("name")
        || args.contains_key("function")
        || args.contains_key("symbol")
        || args.contains_key("usr")
    {
        match resolve_identity(args, &["name", "function", "usr"], index) {
            Ok(ResolvedTarget::Entity(e)) => Some(e.qualified_name),
            Ok(ResolvedTarget::ExternalEndpoint(ep)) => Some(ep),
            Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
            Err(e) => return e,
        }
    } else {
        None
    };

    let mut sites = Vec::new();
    for ctx in &index.contexts {
        if ctx.with_scopes.is_empty() {
            continue;
        }
        if let Some(ref fq) = filter_qname {
            if &ctx.caller != fq && &ctx.callee != fq {
                continue;
            }
        }
        sites.push(json!({
            "caller": ctx.caller,
            "callee": ctx.callee,
            "file": ctx.file,
            "line": ctx.line,
            "column": ctx.column,
            "withScopes": ctx.with_scopes,
        }));
    }

    let site_count = sites.len();
    let mut out = Map::new();
    out.insert("siteCount".to_string(), json!(site_count));
    let paged = apply_page(&sites, &page, &mut out);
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
    let filter_qname: Option<String> = if args.contains_key("name")
        || args.contains_key("function")
        || args.contains_key("symbol")
        || args.contains_key("usr")
    {
        match resolve_identity(args, &["name", "function", "usr"], index) {
            Ok(ResolvedTarget::Entity(e)) => Some(e.qualified_name),
            Ok(ResolvedTarget::ExternalEndpoint(ep)) => Some(ep),
            Ok(ResolvedTarget::Ambiguous(v)) | Ok(ResolvedTarget::NotFound(v)) => return v,
            Err(e) => return e,
        }
    } else {
        None
    };

    let mut sites = Vec::new();
    for ctx in &index.contexts {
        if ctx.guards.is_empty() {
            continue;
        }
        if let Some(ref fq) = filter_qname {
            if &ctx.caller != fq && &ctx.callee != fq {
                continue;
            }
        }
        sites.push(json!({
            "caller": ctx.caller,
            "callee": ctx.callee,
            "file": ctx.file,
            "line": ctx.line,
            "column": ctx.column,
            "guards": ctx.guards,
        }));
    }

    let site_count = sites.len();
    let mut out = Map::new();
    out.insert("siteCount".to_string(), json!(site_count));
    let paged = apply_page(&sites, &page, &mut out);
    out.insert("sites".to_string(), Value::Array(paged));
    Value::Object(out)
}

fn tool_list_channels(args: &Map<String, Value>, index: &ProgramIndex) -> Value {
    let page = match parse_page(args, 200, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mut grouped: BTreeMap<String, (String, String, usize, usize)> = BTreeMap::new();
    for site in &index.channels {
        let entry = grouped.entry(site.channel_id.clone()).or_insert_with(|| {
            (
                site.channel_type_name.clone(),
                site.category.clone(),
                0usize,
                0usize,
            )
        });
        match site.op {
            ChannelOperation::Produce => entry.2 += 1,
            ChannelOperation::Consume => entry.3 += 1,
        }
    }

    let items: Vec<Value> = grouped
        .into_iter()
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

    let count = items.len();
    let mut out = Map::new();
    out.insert("channelCount".to_string(), json!(count));
    let paged = apply_page(&items, &page, &mut out);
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
        Ok(ResolvedTarget::Entity(e)) => (e.qualified_name, Some(e.usr)),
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
                || target.1.as_deref() == Some(s.site_function_usr.as_str())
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
    let mut reachable = BTreeSet::new();
    let mut queue = VecDeque::new();

    for ent in &index.entities {
        if ent.is_entry_point
            || extra_entry_points
                .iter()
                .any(|ep| ep == &ent.qualified_name || ep == &ent.usr || ep == &ent.name)
        {
            if reachable.insert(ent.qualified_name.clone()) {
                queue.push_back(ent.qualified_name.clone());
            }
            let mod_init = format!("{}.<module>", ent.module);
            if index.entity_by_qname.contains_key(&mod_init) && reachable.insert(mod_init.clone()) {
                queue.push_back(mod_init);
            }
        }
    }

    while let Some(cur) = queue.pop_front() {
        for edge in index.effective_callees(&cur) {
            if index.entity_by_qname.contains_key(&edge.callee)
                && reachable.insert(edge.callee.clone())
            {
                queue.push_back(edge.callee.clone());
            }
            if let Some(&callee_idx) = index.entity_by_qname.get(&edge.callee) {
                let callee_ent = &index.entities[callee_idx];
                let mod_init = format!("{}.<module>", callee_ent.module);
                if index.entity_by_qname.contains_key(&mod_init)
                    && reachable.insert(mod_init.clone())
                {
                    queue.push_back(mod_init);
                }
                if let Some(cls) = &callee_ent.enclosing_class {
                    if index.entity_by_qname.contains_key(cls) && reachable.insert(cls.clone()) {
                        queue.push_back(cls.clone());
                    }
                }
            }
        }

        if let Some(&ent_idx) = index.entity_by_qname.get(&cur) {
            let ent = &index.entities[ent_idx];
            if ent.kind == EntityKind::Class {
                for base in &ent.mro {
                    if index.entity_by_qname.contains_key(base) && reachable.insert(base.clone()) {
                        queue.push_back(base.clone());
                    }
                }
            }
            if ent.kind == EntityKind::Module {
                if let Some(imp_indices) = index.imports_by_importer.get(&ent.module) {
                    for &i_idx in imp_indices {
                        let imp = &index.imports[i_idx];
                        if !imp.is_type_checking {
                            let target_mod_init = format!("{}.<module>", imp.target_module);
                            if index.entity_by_qname.contains_key(&target_mod_init)
                                && reachable.insert(target_mod_init.clone())
                            {
                                queue.push_back(target_mod_init);
                            }
                        }
                    }
                }
            }
        }
    }

    reachable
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

    let reachable = compute_reachable_entities(index, &extra_eps);
    let mut dead_records = Vec::new();
    let mut alive_count = 0usize;

    for ent in &index.entities {
        if ent.kind == EntityKind::Module
            || ent.kind == EntityKind::Lambda
            || ent.kind == EntityKind::Comprehension
            || ent.kind == EntityKind::Generator
        {
            continue;
        }
        if reachable.contains(&ent.qualified_name) {
            alive_count += 1;
        } else {
            let internal_callers: Vec<String> = index
                .effective_callers(&ent.qualified_name)
                .into_iter()
                .map(|e| e.caller)
                .collect();
            dead_records.push(json!({
                "qualifiedName": ent.qualified_name,
                "usr": ent.usr,
                "name": ent.name,
                "kind": ent.kind,
                "module": ent.module,
                "file": ent.file,
                "line": ent.line,
                "column": ent.column,
                "deadSubgraphCallers": internal_callers,
            }));
        }
    }

    let dead_count = dead_records.len();
    let mut out = Map::new();
    out.insert("aliveCount".to_string(), json!(alive_count));
    out.insert("deadCount".to_string(), json!(dead_count));
    out.insert("totalDead".to_string(), json!(dead_count));
    let paged = apply_page(&dead_records, &page, &mut out);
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

    let matches: Vec<Value> = index
        .entities
        .iter()
        .filter(|e| {
            e.kind != EntityKind::Module
                && (query.is_empty()
                    || e.qualified_name.to_ascii_lowercase().contains(&query)
                    || e.name.to_ascii_lowercase().contains(&query))
        })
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

    let total_matches = matches.len();
    let mut out = Map::new();
    out.insert("totalMatches".to_string(), json!(total_matches));
    let paged = apply_page(&matches, &page, &mut out);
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
            "didYouMean": suggest_entities(&ep, index, 5),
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
    let eps: Vec<Value> = index
        .entities
        .iter()
        .filter(|e| e.is_entry_point)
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

    let count = eps.len();
    let mut out = Map::new();
    out.insert("count".to_string(), json!(count));
    let paged = apply_page(&eps, &page, &mut out);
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
