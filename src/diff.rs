use crate::graph::ProgramIndex;
use crate::model::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactEntry {
    pub qualified_name: String,
    pub usr: String,
    pub file: String,
    pub line: u32,
    pub kind: EntityKind,
    pub distance: usize,
    pub is_entry_point: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_point_kind: Option<String>,
    pub is_test: bool,
    pub path: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImpactReport {
    pub seed_entities: Vec<String>,
    pub affected_count: usize,
    pub affected_entities: Vec<ImpactEntry>,
    pub affected_entry_points: Vec<String>,
    pub affected_tests: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticDiffReport {
    pub added_entities: Vec<String>,
    pub removed_entities: Vec<String>,
    pub modified_entities: Vec<String>,
    pub added_calls: usize,
    pub removed_calls: usize,
    pub added_imports: usize,
    pub removed_imports: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact: Option<ImpactReport>,
}

pub fn is_test_path(rel_path: &str, module_name: &str) -> bool {
    let file_name = std::path::Path::new(rel_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    file_name.starts_with("test_")
        || file_name.ends_with("_test.py")
        || file_name.ends_with("_test.cpp")
        || file_name.ends_with("_test.cc")
        || file_name == "conftest.py"
        || rel_path.starts_with("tests/")
        || rel_path.starts_with("test/")
        || rel_path.contains("/tests/")
        || rel_path.contains("/test/")
        || module_name.starts_with("tests.")
        || module_name.contains(".tests.")
}

/// Computes semantic diff between two `.pyrx` indexes (`--before` and `--after`).
pub fn compute_semantic_diff(
    before: &ProgramIndex,
    after: &ProgramIndex,
    with_impact: bool,
    max_depth: usize,
) -> SemanticDiffReport {
    let before_map: BTreeMap<&str, &EntityNode> = before
        .entities
        .iter()
        .map(|e| (e.qualified_name.as_str(), e))
        .collect();
    let after_map: BTreeMap<&str, &EntityNode> = after
        .entities
        .iter()
        .map(|e| (e.qualified_name.as_str(), e))
        .collect();

    let mut added_entities = Vec::new();
    let mut removed_entities = Vec::new();
    let mut modified_entities = Vec::new();

    for (qname, after_ent) in &after_map {
        match before_map.get(qname) {
            None => added_entities.push((*qname).to_string()),
            Some(before_ent) => {
                if !entities_semantically_equal(before_ent, after_ent) {
                    modified_entities.push((*qname).to_string());
                }
            }
        }
    }
    for qname in before_map.keys() {
        if !after_map.contains_key(qname) {
            removed_entities.push((*qname).to_string());
        }
    }

    let before_calls: BTreeSet<(&str, &str, CallEdgeKind)> = before
        .calls
        .iter()
        .map(|c| (c.caller.as_str(), c.callee.as_str(), c.kind))
        .collect();
    let after_calls: BTreeSet<(&str, &str, CallEdgeKind)> = after
        .calls
        .iter()
        .map(|c| (c.caller.as_str(), c.callee.as_str(), c.kind))
        .collect();

    let added_calls = after_calls.difference(&before_calls).count();
    let removed_calls = before_calls.difference(&after_calls).count();

    let before_imports: BTreeSet<(&str, &str, Option<&str>)> = before
        .imports
        .iter()
        .map(|i| {
            (
                i.importer_module.as_str(),
                i.target_module.as_str(),
                i.imported_symbol.as_deref(),
            )
        })
        .collect();
    let after_imports: BTreeSet<(&str, &str, Option<&str>)> = after
        .imports
        .iter()
        .map(|i| {
            (
                i.importer_module.as_str(),
                i.target_module.as_str(),
                i.imported_symbol.as_deref(),
            )
        })
        .collect();

    let added_imports = after_imports.difference(&before_imports).count();
    let removed_imports = before_imports.difference(&after_imports).count();

    let impact = if with_impact {
        let mut seeds = BTreeSet::new();
        for s in &added_entities {
            seeds.insert(s.clone());
        }
        for s in &modified_entities {
            seeds.insert(s.clone());
        }
        // For removed entities, find callers in `before` or `after` that referenced them
        for rem in &removed_entities {
            for e in before.effective_caller_edges(rem) {
                if after.entity_by_qname.contains_key(&e.edge.caller) {
                    seeds.insert(e.edge.caller.clone());
                }
            }
            for e in after.effective_caller_edges(rem) {
                seeds.insert(e.edge.caller.clone());
            }
        }
        let seed_vec: Vec<String> = seeds.into_iter().collect();
        Some(compute_impact_from_seeds(after, &seed_vec, max_depth))
    } else {
        None
    };

    SemanticDiffReport {
        added_entities,
        removed_entities,
        modified_entities,
        added_calls,
        removed_calls,
        added_imports,
        removed_imports,
        impact,
    }
}

fn entities_semantically_equal(a: &EntityNode, b: &EntityNode) -> bool {
    a.kind == b.kind
        && a.execution_context == b.execution_context
        && a.skeleton_hash == b.skeleton_hash
        && a.normalized_skeleton == b.normalized_skeleton
        && a.decorators == b.decorators
        && a.return_annotation == b.return_annotation
        && a.bases == b.bases
        && a.parameters.len() == b.parameters.len()
        && a.parameters
            .iter()
            .zip(b.parameters.iter())
            .all(|(pa, pb)| {
                pa.name == pb.name
                    && pa.kind == pb.kind
                    && pa.annotation == pb.annotation
                    && pa.default_value == pb.default_value
            })
}

/// Parses a unified diff (`git diff`) into `(file_rel_path, Vec<(start_line, end_line)>)`.
pub fn parse_unified_diff(patch: &str) -> BTreeMap<String, Vec<(u32, u32)>> {
    let mut result: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
    let mut current_file: Option<String> = None;

    for line in patch.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            let trimmed = rest.trim();
            if trimmed == "/dev/null" {
                current_file = None;
            } else {
                let clean = trimmed
                    .strip_prefix("b/")
                    .or_else(|| trimmed.strip_prefix("a/"))
                    .unwrap_or(trimmed)
                    .trim_start_matches("./")
                    .to_string();
                current_file = Some(clean);
            }
        } else if line.starts_with("@@ ") {
            if let Some(file) = &current_file {
                if let Some((start, count)) = parse_hunk_header(line) {
                    let end = if count == 0 {
                        start
                    } else {
                        start.saturating_add(count.saturating_sub(1))
                    };
                    result.entry(file.clone()).or_default().push((start, end));
                }
            }
        }
    }
    result
}

fn parse_hunk_header(line: &str) -> Option<(u32, u32)> {
    let plus_pos = line.find('+')?;
    let after_plus = &line[plus_pos + 1..];
    let space_or_at = after_plus.find([' ', '@'])?;
    let range_spec = &after_plus[..space_or_at];
    if let Some((s_str, c_str)) = range_spec.split_once(',') {
        let start = s_str.parse::<u32>().ok()?;
        let count = c_str.parse::<u32>().ok()?;
        Some((start.max(1), count))
    } else {
        let start = range_spec.parse::<u32>().ok()?;
        Some((start.max(1), 1))
    }
}

/// Maps changed files, line ranges from a unified diff, and explicit symbol names to seed entities,
/// then performs bounded reverse BFS across the call graph and import graph.
pub fn analyze_change_impact(
    index: &ProgramIndex,
    symbols: &[String],
    files: &[String],
    patch: Option<&str>,
    max_depth: usize,
) -> ImpactReport {
    let mut seeds = BTreeSet::new();

    for sym in symbols {
        if index.entity_by_qname.contains_key(sym) {
            seeds.insert(sym.clone());
        } else if let Some(&idx) = index.entity_by_usr.get(sym) {
            seeds.insert(index.entities[idx].qualified_name.clone());
        } else if let Some(indices) = index.entities_by_short_name.get(sym) {
            for &idx in indices {
                seeds.insert(index.entities[idx].qualified_name.clone());
            }
        }
    }

    for f in files {
        let clean = f.trim_start_matches("./");
        let path_suffix = format!("/{clean}");
        for ent in &index.entities {
            if ent.file == clean || ent.file.ends_with(&path_suffix) || ent.module == clean {
                seeds.insert(ent.qualified_name.clone());
            }
        }
    }

    if let Some(patch_str) = patch {
        let file_ranges = parse_unified_diff(patch_str);
        for (file, ranges) in file_ranges {
            let path_suffix = format!("/{file}");
            let in_file = |ent: &EntityNode| ent.file == file || ent.file.ends_with(&path_suffix);
            let mut matched_in_file = false;
            for ent in &index.entities {
                if ent.kind == EntityKind::Module {
                    continue;
                }
                if in_file(ent) {
                    for &(r_start, r_end) in &ranges {
                        if ent.line <= r_end && ent.end_line >= r_start {
                            seeds.insert(ent.qualified_name.clone());
                            matched_in_file = true;
                        }
                    }
                }
            }
            if !matched_in_file {
                for ent in &index.entities {
                    if ent.kind == EntityKind::Module && in_file(ent) {
                        seeds.insert(ent.qualified_name.clone());
                    }
                }
            }
        }
    }

    let seed_vec: Vec<String> = seeds.into_iter().collect();
    compute_impact_from_seeds(index, &seed_vec, max_depth)
}

pub fn compute_impact_from_seeds(
    index: &ProgramIndex,
    seeds: &[String],
    max_depth: usize,
) -> ImpactReport {
    /// A visited name with its BFS distance and the node it was discovered from.
    struct Visit<'a> {
        name: &'a str,
        distance: usize,
        parent: Option<usize>,
    }

    // `visits` is both the discovery-ordered BFS queue and the record of shortest paths.
    let mut visits: Vec<Visit> = Vec::new();
    let mut visited: HashSet<&str> = HashSet::new();
    for seed in seeds {
        if visited.insert(seed) {
            visits.push(Visit {
                name: seed,
                distance: 0,
                parent: None,
            });
        }
    }

    let mut module_init = String::new();
    let mut next = 0;
    while next < visits.len() {
        let cur = visits[next].name;
        let dist = visits[next].distance;
        let parent = Some(next);
        next += 1;
        if dist >= max_depth {
            continue;
        }
        // 1. Reverse call graph edges
        for e in index.effective_caller_edges(cur) {
            let caller = e.edge.caller.as_str();
            if visited.insert(caller) {
                visits.push(Visit {
                    name: caller,
                    distance: dist + 1,
                    parent,
                });
            }
        }
        // 2. If `cur` is a module initializer, also propagate to importers' `<module>`
        if let Some(&ent_idx) = index.entity_by_qname.get(cur) {
            let ent = &index.entities[ent_idx];
            if ent.kind == EntityKind::Module {
                if let Some(imp_indices) = index.importers_by_target.get(&ent.module) {
                    for &i_idx in imp_indices {
                        let imp = &index.imports[i_idx];
                        if imp.is_type_checking {
                            continue;
                        }
                        module_init.clear();
                        module_init.push_str(&imp.importer_module);
                        module_init.push_str(".<module>");
                        if let Some(&importer_idx) = index.entity_by_qname.get(&module_init) {
                            let importer = index.entities[importer_idx].qualified_name.as_str();
                            if visited.insert(importer) {
                                visits.push(Visit {
                                    name: importer,
                                    distance: dist + 1,
                                    parent,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    let mut affected_entities = Vec::new();
    let mut affected_entry_points = Vec::new();
    let mut affected_tests = Vec::new();

    for visit in &visits {
        if let Some(&idx) = index.entity_by_qname.get(visit.name) {
            let ent = &index.entities[idx];
            // Shortest discovery path from a seed to this entity, seed first.
            let mut path = Vec::with_capacity(visit.distance + 1);
            path.push(visit.name.to_string());
            let mut at = visit.parent;
            while let Some(p) = at {
                path.push(visits[p].name.to_string());
                at = visits[p].parent;
            }
            path.reverse();
            let is_test = is_test_path(&ent.file, &ent.module)
                || ent.name.starts_with("test_")
                || ent.entry_point_kind.as_deref() == Some("pytest");
            if ent.is_entry_point {
                affected_entry_points.push(ent.qualified_name.clone());
            }
            if is_test {
                affected_tests.push(ent.qualified_name.clone());
            }
            affected_entities.push(ImpactEntry {
                qualified_name: ent.qualified_name.clone(),
                usr: ent.usr.clone(),
                file: ent.file.clone(),
                line: ent.line,
                kind: ent.kind,
                distance: visit.distance,
                is_entry_point: ent.is_entry_point,
                entry_point_kind: ent.entry_point_kind.clone(),
                is_test,
                path,
            });
        }
    }

    affected_entities.sort_by(|a, b| {
        a.distance
            .cmp(&b.distance)
            .then_with(|| a.qualified_name.cmp(&b.qualified_name))
    });
    affected_entry_points.sort();
    affected_entry_points.dedup();
    affected_tests.sort();
    affected_tests.dedup();

    ImpactReport {
        seed_entities: seeds.to_vec(),
        affected_count: affected_entities.len(),
        affected_entities,
        affected_entry_points,
        affected_tests,
    }
}
