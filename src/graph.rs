use crate::model::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use xxhash_rust::xxh3::xxh3_64;

/// Optional hook for language-specific post-linking enrichment on top of `ProgramIndex`.
pub trait LanguageLinker {
    fn link_index(&self, index: &mut ProgramIndex);
}

/// Whole-program cross-module index containing finalized entities, call graph,
/// import/dependency graph, control-flow contexts, class hierarchy, channels, and semantic tables.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramIndex {
    pub meta: SnapshotMeta,
    pub entities: Vec<EntityNode>,
    pub calls: Vec<CallEdge>,
    pub contexts: Vec<CallSiteContext>,
    pub imports: Vec<ImportEdge>,
    pub schemas: Vec<ClassSchema>,
    pub env_accesses: Vec<EnvAccess>,
    /// Retained module/TU shards for map-reduce `megascope merge` and warm refresh.
    pub shards: Vec<ModuleShard>,
    /// `base_class_qname -> Vec<derived_class_qname>`
    pub subclasses: BTreeMap<String, Vec<String>>,
    /// `base_method_qname -> Vec<override_method_qname>`
    pub method_overrides: BTreeMap<String, Vec<String>>,
    /// `module_file -> Vec<InlineSuppression>`
    pub suppressions_by_file: BTreeMap<String, Vec<InlineSuppression>>,
    /// `entity_qname -> Vec<(lock_id, line, is_async)>`
    pub lock_acquisitions: BTreeMap<String, Vec<(String, u32, bool)>>,
    /// `(entity_qname, lock_id, line, column)`
    pub await_under_threading_lock: Vec<(String, String, u32, u32)>,
    /// Producer/consumer channel sites (`ChannelIndex` for `vycor-cpp` & `pyrex`).
    #[serde(default)]
    pub channels: Vec<ChannelSite>,
    /// Factory functions returning function pointers/callables (`factory_qname -> Vec<returned_fn_qname>`).
    #[serde(default)]
    pub function_returns: BTreeMap<String, Vec<String>>,

    #[serde(skip)]
    pub entity_by_qname: BTreeMap<String, usize>,
    #[serde(skip)]
    pub entities_by_qname: BTreeMap<String, Vec<usize>>,
    #[serde(skip)]
    pub entity_by_usr: BTreeMap<String, usize>,
    #[serde(skip)]
    pub entities_by_short_name: BTreeMap<String, Vec<usize>>,
    #[serde(skip)]
    pub callees_by_caller: BTreeMap<String, Vec<usize>>,
    #[serde(skip)]
    pub callers_by_callee: BTreeMap<String, Vec<usize>>,
    #[serde(skip)]
    pub imports_by_importer: BTreeMap<String, Vec<usize>>,
    #[serde(skip)]
    pub importers_by_target: BTreeMap<String, Vec<usize>>,
    /// `override_method_qname -> Vec<base_method_qname>`: the inverse of `method_overrides`,
    /// with each override's bases in `method_overrides` key order. Derived by
    /// `rebuild_lookup_tables`, which must be called again after `method_overrides` is edited:
    /// `effective_callers` reads this table, not the forward map.
    #[serde(skip)]
    pub bases_by_override: BTreeMap<String, Vec<String>>,
    /// `returned_fn_qname -> Vec<factory_qname>`: the inverse of `function_returns`, with each
    /// function's factories in `function_returns` key order. Derived by
    /// `rebuild_lookup_tables` like `bases_by_override`, and stale until it runs again after
    /// `function_returns` is edited.
    #[serde(skip)]
    pub factories_by_returned: BTreeMap<String, Vec<String>>,
}

/// A call edge as reported through dynamic dispatch and function-pointer joins: the stored
/// `edge` together with the callee, kind and confidence it takes in that role.
#[derive(Copy, Clone, Debug)]
pub struct EffectiveEdge<'a> {
    pub edge: &'a CallEdge,
    pub callee: &'a str,
    pub kind: CallEdgeKind,
    pub confidence: EdgeConfidence,
}

impl<'a> EffectiveEdge<'a> {
    fn direct(edge: &'a CallEdge) -> Self {
        Self {
            edge,
            callee: &edge.callee,
            kind: edge.kind,
            confidence: edge.confidence,
        }
    }

    fn plausible(edge: &'a CallEdge, callee: &'a str, kind: CallEdgeKind) -> Self {
        Self {
            edge,
            callee,
            kind,
            confidence: EdgeConfidence::Plausible,
        }
    }

    /// Materializes the edge as an owned `CallEdge` carrying the effective callee, kind and
    /// confidence.
    pub fn to_call_edge(&self) -> CallEdge {
        let mut edge = self.edge.clone();
        if edge.callee != self.callee {
            edge.callee = self.callee.to_string();
        }
        edge.kind = self.kind;
        edge.confidence = self.confidence;
        edge
    }
}

impl ProgramIndex {
    /// Builds a deterministic `ProgramIndex` from a set of `ModuleShard`s.
    /// Identical module shards produce a bit-identical `ProgramIndex` regardless of input order.
    pub fn from_shards(
        mut shards: Vec<ModuleShard>,
        project_root: String,
        mut configured_entry_points: Vec<String>,
        mut collapse_paths: Vec<String>,
    ) -> Self {
        configured_entry_points.sort();
        configured_entry_points.dedup();
        collapse_paths.sort();
        collapse_paths.dedup();

        // Deduplicate shards by (module_name, file) — diamond dependency deduplication
        shards.sort_by(|a, b| {
            a.module_name
                .cmp(&b.module_name)
                .then_with(|| a.file.cmp(&b.file))
        });
        let mut deduped_shards: Vec<ModuleShard> = Vec::with_capacity(shards.len());
        for shard in shards {
            if let Some(last) = deduped_shards.last_mut() {
                if last.module_name == shard.module_name && last.file == shard.file {
                    if last.outcome != ParseOutcome::Indexed
                        && shard.outcome == ParseOutcome::Indexed
                    {
                        *last = shard;
                    }
                    continue;
                }
            }
            deduped_shards.push(shard);
        }

        // Compute deterministic bake_id from module fingerprints and config
        let mut bake_hasher_buf = Vec::new();
        for s in &deduped_shards {
            bake_hasher_buf.extend_from_slice(s.module_name.as_bytes());
            bake_hasher_buf.push(0);
            bake_hasher_buf.extend_from_slice(s.file.as_bytes());
            bake_hasher_buf.push(0);
            bake_hasher_buf.extend_from_slice(&s.fingerprint.to_le_bytes());
        }
        for ep in &configured_entry_points {
            bake_hasher_buf.extend_from_slice(ep.as_bytes());
            bake_hasher_buf.push(1);
        }
        for cp in &collapse_paths {
            bake_hasher_buf.extend_from_slice(cp.as_bytes());
            bake_hasher_buf.push(2);
        }
        let bake_hash = xxh3_64(&bake_hasher_buf);
        let bake_id = format!("{bake_hash:016x}@{}", deduped_shards.len());

        let module_meta: Vec<ModuleMetaEntry> = deduped_shards
            .iter()
            .map(|s| ModuleMetaEntry {
                module_name: s.module_name.clone(),
                file: s.file.clone(),
                fingerprint: s.fingerprint,
                outcome: s.outcome,
                error_detail: s.error_detail.clone(),
            })
            .collect();

        let meta = SnapshotMeta {
            format_version: 1,
            pyrex_version: crate::VERSION.to_string(),
            bake_id,
            project_root,
            configured_entry_points: configured_entry_points.clone(),
            collapse_paths: collapse_paths.clone(),
            modules: module_meta,
        };

        // Build global alias map from module import bindings (`module.alias -> target`)
        let mut global_aliases: HashMap<String, String> = HashMap::new();
        for shard in &deduped_shards {
            for (local_alias, (target_mod, sym_opt)) in &shard.import_bindings {
                let key = format!("{}.{local_alias}", shard.module_name);
                let target = match sym_opt {
                    Some(sym) if !target_mod.is_empty() => format!("{target_mod}.{sym}"),
                    Some(sym) => sym.clone(),
                    None => target_mod.clone(),
                };
                global_aliases.insert(key, target);
            }
        }

        // Collect all entities. The shards are retained, so their entities are ordered and
        // deduplicated by reference and only the survivors are cloned into the linked index.
        let mut shard_entities: Vec<&EntityNode> = deduped_shards
            .iter()
            .flat_map(|shard| &shard.entities)
            .collect();
        shard_entities.sort_by(|a, b| {
            a.qualified_name
                .cmp(&b.qualified_name)
                .then_with(|| a.usr.cmp(&b.usr))
        });
        shard_entities.dedup_by(|a, b| a.qualified_name == b.qualified_name && a.usr == b.usr);

        let mut entities: Vec<EntityNode> = Vec::with_capacity(shard_entities.len());
        let mut colon_form = String::new();
        for &shard_ent in &shard_entities {
            let mut ent = shard_ent.clone();
            if !configured_entry_points.is_empty() && !ent.is_entry_point {
                colon_form.clear();
                colon_form.push_str(&ent.module);
                colon_form.push(':');
                colon_form.push_str(&ent.name);
                if configured_entry_points
                    .iter()
                    .any(|ep| ep == &ent.qualified_name || ep == &colon_form || ep == &ent.usr)
                {
                    ent.is_entry_point = true;
                    ent.entry_point_kind = Some("configured".to_string());
                }
            }
            entities.push(ent);
        }

        // Symbol tables borrow names from the retained shards, which stay untouched while the
        // linked entities are rewritten below.
        let known_entities: HashSet<&str> = shard_entities
            .iter()
            .map(|e| e.qualified_name.as_str())
            .collect();
        let usr_to_qname: HashMap<&str, &str> = shard_entities
            .iter()
            .map(|e| (e.usr.as_str(), e.qualified_name.as_str()))
            .collect();
        let known_modules: HashSet<&str> = deduped_shards
            .iter()
            .map(|s| s.module_name.as_str())
            .collect();

        // Helper to resolve an alias chain or USR across modules
        let resolve_symbol = |sym: &str| -> String {
            if let Some(qn) = usr_to_qname.get(sym) {
                return (*qn).to_string();
            }
            let mut cur = sym.to_string();
            for _ in 0..8 {
                if known_entities.contains(cur.as_str()) {
                    return cur;
                }
                if let Some(qn) = usr_to_qname.get(cur.as_str()) {
                    return (*qn).to_string();
                }
                if let Some(next) = global_aliases.get(&cur) {
                    if next != &cur {
                        cur = next.clone();
                        continue;
                    }
                }
                let mut rewritten = None;
                for (dot_idx, _) in cur.rmatch_indices('.') {
                    let prefix = &cur[..dot_idx];
                    if let Some(mapped_prefix) = global_aliases.get(prefix) {
                        if mapped_prefix != prefix {
                            let tail = &cur[dot_idx + 1..];
                            let mut candidate =
                                String::with_capacity(mapped_prefix.len() + 1 + tail.len());
                            candidate.push_str(mapped_prefix);
                            candidate.push('.');
                            candidate.push_str(tail);
                            rewritten = Some(candidate);
                            break;
                        }
                    }
                }
                if let Some(candidate) = rewritten {
                    cur = candidate;
                    continue;
                }
                break;
            }
            cur
        };

        // Resolve class bases and compute transitive MROs
        let mut class_bases: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut class_is_protocol: BTreeSet<String> = BTreeSet::new();
        for ent in &mut entities {
            if ent.kind == EntityKind::Class {
                let resolved_bases: Vec<String> =
                    ent.bases.iter().map(|b| resolve_symbol(b)).collect();
                ent.bases = resolved_bases.clone();
                if ent.is_protocol {
                    class_is_protocol.insert(ent.qualified_name.clone());
                }
                class_bases.insert(ent.qualified_name.clone(), resolved_bases);
            }
        }

        let mut class_mros: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for cls_name in class_bases.keys() {
            let mro = compute_mro(cls_name, &class_bases);
            class_mros.insert(cls_name.clone(), mro);
        }

        let mut subclasses: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for ent in &mut entities {
            if ent.kind == EntityKind::Class {
                if let Some(mro) = class_mros.get(&ent.qualified_name) {
                    ent.mro = mro.clone();
                    for ancestor in mro.iter().skip(1) {
                        subclasses
                            .entry(ancestor.clone())
                            .or_default()
                            .push(ent.qualified_name.clone());
                    }
                }
            }
        }
        for list in subclasses.values_mut() {
            list.sort();
            list.dedup();
        }

        // Map `(class_qname, method_name) -> method_qname`
        let mut class_methods: HashMap<(&str, &str), &str> = HashMap::new();
        let mut methods_by_class: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for &ent in &shard_entities {
            if matches!(ent.kind, EntityKind::Method | EntityKind::AsyncMethod) {
                if let Some(cls) = &ent.enclosing_class {
                    class_methods.insert((cls, &ent.name), &ent.qualified_name);
                    methods_by_class.entry(cls).or_default().insert(&ent.name);
                }
            }
        }

        // First definition of `mname` on `cls` or along `cls`'s MRO.
        let effective_class_method = |cls: &str, mname: &str| -> Option<&str> {
            if let Some(mro) = class_mros.get(cls) {
                mro.iter()
                    .find_map(|anc| class_methods.get(&(anc.as_str(), mname)).copied())
            } else {
                class_methods.get(&(cls, mname)).copied()
            }
        };

        // Structural Protocol matching: if class P is a Protocol with methods {m1, m2},
        // any class C implementing {m1, m2} (directly or inherited along C's MRO) is a subtype of P.
        if !class_is_protocol.is_empty() {
            let mut candidate_classes: BTreeSet<&str> =
                class_mros.keys().map(String::as_str).collect();
            candidate_classes.extend(methods_by_class.keys().copied());
            for proto_cls in &class_is_protocol {
                if let Some(proto_methods) = methods_by_class.get(proto_cls.as_str()) {
                    let required: Vec<&str> = proto_methods
                        .iter()
                        .copied()
                        .filter(|m| !m.starts_with("__"))
                        .collect();
                    if !required.is_empty() {
                        let mut structural: Vec<&str> = Vec::new();
                        for &cand_cls in &candidate_classes {
                            if cand_cls != proto_cls
                                && required
                                    .iter()
                                    .all(|req| effective_class_method(cand_cls, req).is_some())
                            {
                                structural.push(cand_cls);
                            }
                        }
                        if !structural.is_empty() {
                            let subs = subclasses.entry(proto_cls.clone()).or_default();
                            subs.extend(structural.into_iter().map(str::to_string));
                            subs.sort();
                            subs.dedup();
                        }
                    }
                }
            }
        }

        // Build `method_overrides`: `base_method_qname -> Vec<derived_method_qname>`
        let mut method_overrides: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (base_cls, derived_list) in &subclasses {
            if let Some(base_mnames) = methods_by_class.get(base_cls.as_str()) {
                for &mname in base_mnames {
                    if mname == "__init__" || mname == "__new__" {
                        continue;
                    }
                    let Some(&base_mqname) = class_methods.get(&(base_cls.as_str(), mname)) else {
                        continue;
                    };
                    let mut derived_methods: Vec<&str> = Vec::new();
                    for derived_cls in derived_list {
                        if let Some(derived_mqname) =
                            effective_class_method(derived_cls.as_str(), mname)
                        {
                            if derived_mqname != base_mqname {
                                derived_methods.push(derived_mqname);
                            }
                        }
                    }
                    if !derived_methods.is_empty() {
                        method_overrides
                            .entry(base_mqname.to_string())
                            .or_default()
                            .extend(derived_methods.into_iter().map(str::to_string));
                    }
                }
            }
        }
        // Also honor explicit method `bases` (used by C++ virtual method override USRs/qualified names)
        for ent in &entities {
            if matches!(ent.kind, EntityKind::Method | EntityKind::AsyncMethod) {
                for base_m in &ent.bases {
                    let resolved_base = resolve_symbol(base_m);
                    if resolved_base != ent.qualified_name {
                        method_overrides
                            .entry(resolved_base)
                            .or_default()
                            .push(ent.qualified_name.clone());
                    }
                }
            }
        }
        // Transitively close `method_overrides` across multi-hop explicit virtual override chains.
        let override_keys: Vec<String> = method_overrides.keys().cloned().collect();
        let mut transitive = Vec::new();
        let mut seen_overrides = HashSet::new();
        for base_m in &override_keys {
            if !method_overrides[base_m]
                .iter()
                .any(|ov| method_overrides.contains_key(ov))
            {
                continue;
            }
            transitive.clear();
            seen_overrides.clear();
            seen_overrides.insert(base_m.clone());
            for ov in &method_overrides[base_m] {
                if seen_overrides.insert(ov.clone()) {
                    transitive.push(ov.clone());
                }
            }
            let mut cursor = 0;
            while cursor < transitive.len() {
                let cur = transitive[cursor].clone();
                cursor += 1;
                if let Some(sub_ovs) = method_overrides.get(&cur) {
                    for sov in sub_ovs {
                        if seen_overrides.insert(sov.clone()) {
                            transitive.push(sov.clone());
                        }
                    }
                }
            }
            if let Some(list) = method_overrides.get_mut(base_m) {
                *list = transitive.clone();
            }
        }
        for list in method_overrides.values_mut() {
            list.sort();
            list.dedup();
        }

        // `--collapse-paths` drops edges whose call site and callee definition are both collapsed.
        let entity_file_map: HashMap<&str, &str> = if collapse_paths.is_empty() {
            HashMap::new()
        } else {
            shard_entities
                .iter()
                .map(|e| (e.qualified_name.as_str(), e.file.as_str()))
                .collect()
        };

        // Resolve call edges and control-flow contexts across modules
        let raw_call_count: usize = deduped_shards.iter().map(|s| s.raw_calls.len()).sum();
        let mut combined_calls: Vec<(CallEdge, CallSiteContext)> =
            Vec::with_capacity(raw_call_count);
        for shard in &deduped_shards {
            for edge in &shard.raw_calls {
                // Resolve `super(ClassName).method`
                let target = if let Some(rest) = edge.callee.strip_prefix("super(") {
                    if let Some((cls_name, method_name)) = rest.split_once(").") {
                        let resolved_cls = resolve_symbol(cls_name);
                        resolve_super_method(
                            &resolved_cls,
                            method_name,
                            &class_mros,
                            &class_methods,
                        )
                        .unwrap_or_else(|| format!("{resolved_cls}.{method_name}"))
                    } else {
                        resolve_symbol(&edge.callee)
                    }
                } else {
                    let sym = resolve_symbol(&edge.callee);
                    let inherited = if known_entities.contains(sym.as_str()) {
                        None
                    } else {
                        // An unknown `Class.method` resolves to the first definition along the MRO.
                        sym.rsplit_once('.').and_then(|(cls_part, method_part)| {
                            class_mros.get(cls_part)?.iter().find_map(|anc| {
                                class_methods.get(&(anc.as_str(), method_part)).copied()
                            })
                        })
                    };
                    match inherited {
                        Some(method_qname) => method_qname.to_string(),
                        None => sym,
                    }
                };
                let caller = resolve_symbol(&edge.caller);

                // Check edge collapse (`--collapse-paths`)
                if !collapse_paths.is_empty() {
                    let caller_collapsed = matches_collapse_path(&edge.file, &collapse_paths);
                    let callee_collapsed = entity_file_map
                        .get(target.as_str())
                        .is_some_and(|f| matches_collapse_path(f, &collapse_paths));
                    if caller_collapsed && callee_collapsed {
                        continue;
                    }
                }

                let ctx = match shard.raw_contexts.get(edge.context_id as usize) {
                    Some(raw) => CallSiteContext {
                        context_id: raw.context_id,
                        caller: caller.clone(),
                        callee: target.clone(),
                        file: raw.file.clone(),
                        line: raw.line,
                        column: raw.column,
                        execution_context: raw.execution_context,
                        is_awaited: raw.is_awaited,
                        try_scopes: raw.try_scopes.clone(),
                        with_scopes: raw.with_scopes.clone(),
                        guards: raw.guards.clone(),
                    },
                    None => CallSiteContext {
                        context_id: 0,
                        caller: caller.clone(),
                        callee: target.clone(),
                        file: edge.file.clone(),
                        line: edge.line,
                        column: edge.column,
                        execution_context: edge.execution_context,
                        is_awaited: edge.is_awaited,
                        try_scopes: Vec::new(),
                        with_scopes: Vec::new(),
                        guards: Vec::new(),
                    },
                };
                let resolved_edge = CallEdge {
                    caller,
                    callee: target,
                    callee_raw: edge.callee_raw.clone(),
                    module: edge.module.clone(),
                    file: edge.file.clone(),
                    line: edge.line,
                    column: edge.column,
                    byte_start: edge.byte_start,
                    byte_end: edge.byte_end,
                    kind: edge.kind,
                    confidence: edge.confidence,
                    execution_context: edge.execution_context,
                    is_awaited: edge.is_awaited,
                    arg_constants: edge.arg_constants.clone(),
                    passed_dict_keys: edge.passed_dict_keys.clone(),
                    context_id: edge.context_id,
                };

                // If the target is a class with an `__init__` method, also add a constructor -> `__init__` call edge
                let target = resolved_edge.callee.as_str();
                let init_call = if class_bases.contains_key(target) {
                    class_methods.get(&(target, "__init__")).map(|&init_qname| {
                        let mut init_edge = resolved_edge.clone();
                        init_edge.caller = target.to_string();
                        init_edge.callee = init_qname.to_string();
                        init_edge.kind = CallEdgeKind::Constructor;
                        let mut init_ctx = ctx.clone();
                        init_ctx.caller = target.to_string();
                        init_ctx.callee = init_qname.to_string();
                        (init_edge, init_ctx)
                    })
                } else {
                    None
                };
                combined_calls.push((resolved_edge, ctx));
                combined_calls.extend(init_call);
            }
        }

        // Also update `dict_accesses` `source_callee` through `resolve_symbol`
        for ent in &mut entities {
            for da in &mut ent.dict_accesses {
                if let Some(sc) = &da.source_callee {
                    da.source_callee = Some(resolve_symbol(sc));
                }
            }
        }

        // Sort and deduplicate call edges deterministically. The records are ordered through an
        // index permutation and then moved once, rather than shuffled during the sort.
        let call_site_order = |a: &CallEdge, b: &CallEdge| {
            a.file
                .cmp(&b.file)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.column.cmp(&b.column))
                .then_with(|| a.caller.cmp(&b.caller))
                .then_with(|| a.callee.cmp(&b.callee))
                .then_with(|| a.kind.cmp(&b.kind))
        };
        let mut order: Vec<u32> = (0..combined_calls.len() as u32).collect();
        order.sort_by(|&a, &b| {
            call_site_order(&combined_calls[a as usize].0, &combined_calls[b as usize].0)
        });
        order.dedup_by(|a, b| {
            call_site_order(
                &combined_calls[*a as usize].0,
                &combined_calls[*b as usize].0,
            ) == std::cmp::Ordering::Equal
        });

        let mut combined_calls: Vec<Option<(CallEdge, CallSiteContext)>> =
            combined_calls.into_iter().map(Some).collect();
        let mut calls = Vec::with_capacity(order.len());
        let mut contexts = Vec::with_capacity(order.len());
        for (idx, &slot) in order.iter().enumerate() {
            if let Some((mut edge, mut ctx)) = combined_calls[slot as usize].take() {
                let cid = idx as u32;
                edge.context_id = cid;
                ctx.context_id = cid;
                calls.push(edge);
                contexts.push(ctx);
            }
        }
        drop(combined_calls);
        for shard in &deduped_shards {
            for ctx in &shard.raw_contexts {
                if ctx.callee == "<with>" {
                    let mut c = ctx.clone();
                    c.caller = resolve_symbol(&c.caller);
                    c.context_id = contexts.len() as u32;
                    contexts.push(c);
                }
            }
        }

        // Collect and normalize imports
        let mut imports = Vec::with_capacity(deduped_shards.iter().map(|s| s.imports.len()).sum());
        let mut candidate_mod = String::new();
        for shard in &deduped_shards {
            for shard_imp in &shard.imports {
                let mut imp = shard_imp.clone();
                if let Some(sym) = &imp.imported_symbol {
                    candidate_mod.clear();
                    if !imp.target_module.is_empty() {
                        candidate_mod.push_str(&imp.target_module);
                        candidate_mod.push('.');
                    }
                    candidate_mod.push_str(sym);
                    if known_modules.contains(candidate_mod.as_str()) {
                        imp.target_module = candidate_mod.clone();
                        imp.imported_symbol = None;
                    }
                }
                imports.push(imp);
            }
        }
        imports.sort_by(|a, b| {
            a.file
                .cmp(&b.file)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.column.cmp(&b.column))
                .then_with(|| a.importer_module.cmp(&b.importer_module))
                .then_with(|| a.target_module.cmp(&b.target_module))
                .then_with(|| a.imported_symbol.cmp(&b.imported_symbol))
        });
        imports.dedup();

        let mut schemas = Vec::new();
        let mut env_accesses = Vec::new();
        let mut suppressions_by_file = BTreeMap::new();
        let mut lock_acquisitions: BTreeMap<String, Vec<(String, u32, bool)>> = BTreeMap::new();
        let mut await_under_threading_lock = Vec::new();
        let mut channels = Vec::new();
        let mut function_returns: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for shard in &deduped_shards {
            schemas.extend(shard.schemas.clone());
            env_accesses.extend(shard.env_accesses.clone());
            if !shard.inline_suppressions.is_empty() {
                suppressions_by_file.insert(shard.file.clone(), shard.inline_suppressions.clone());
            }
            for (k, v) in &shard.lock_acquisitions {
                lock_acquisitions
                    .entry(resolve_symbol(k))
                    .or_default()
                    .extend(v.clone());
            }
            await_under_threading_lock.extend(shard.await_under_threading_lock.clone());
            channels.extend(shard.channels.clone());
            for (fn_key, ret_targets) in &shard.function_returns {
                let resolved_fn = resolve_symbol(fn_key);
                let entry = function_returns.entry(resolved_fn).or_default();
                for t in ret_targets {
                    let rt = resolve_symbol(t);
                    if !entry.contains(&rt) {
                        entry.push(rt);
                    }
                }
            }
        }
        schemas.sort_by(|a, b| a.qualified_name.cmp(&b.qualified_name));
        env_accesses.sort_by(|a, b| {
            a.file
                .cmp(&b.file)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.var_name.cmp(&b.var_name))
        });
        await_under_threading_lock.sort();
        await_under_threading_lock.dedup();
        channels.sort();
        channels.dedup();
        for list in function_returns.values_mut() {
            list.sort();
            list.dedup();
        }

        let mut idx = Self {
            meta,
            entities,
            calls,
            contexts,
            imports,
            schemas,
            env_accesses,
            shards: deduped_shards,
            subclasses,
            method_overrides,
            suppressions_by_file,
            lock_acquisitions,
            await_under_threading_lock,
            channels,
            function_returns,
            entity_by_qname: BTreeMap::new(),
            entities_by_qname: BTreeMap::new(),
            entity_by_usr: BTreeMap::new(),
            entities_by_short_name: BTreeMap::new(),
            callees_by_caller: BTreeMap::new(),
            callers_by_callee: BTreeMap::new(),
            imports_by_importer: BTreeMap::new(),
            importers_by_target: BTreeMap::new(),
            bases_by_override: BTreeMap::new(),
            factories_by_returned: BTreeMap::new(),
        };
        idx.rebuild_lookup_tables();
        idx
    }

    pub fn from_shards_with_linker(
        shards: Vec<ModuleShard>,
        project_root: String,
        configured_entry_points: Vec<String>,
        collapse_paths: Vec<String>,
        linker: &dyn LanguageLinker,
    ) -> Self {
        let mut idx = Self::from_shards(
            shards,
            project_root,
            configured_entry_points,
            collapse_paths,
        );
        linker.link_index(&mut idx);
        idx.rebuild_lookup_tables();
        idx
    }

    pub fn rebuild_lookup_tables(&mut self) {
        let entities = &self.entities;
        // Linking already orders entities by qualified name. A stable sort of the
        // borrowed keys is linear in that case and also handles reordered linker output.
        let mut names: Vec<_> = entities
            .iter()
            .enumerate()
            .map(|(i, e)| (e.qualified_name.as_str(), i))
            .collect();
        names.sort_by_key(|&(name, _)| name);
        self.entities_by_qname = names
            .chunk_by(|a, b| a.0 == b.0)
            .map(|group| {
                let indices = group.iter().map(|&(_, index)| index).collect();
                (group[0].0.to_owned(), indices)
            })
            .collect();
        drop(names);
        self.entity_by_qname = self
            .entities_by_qname
            .iter()
            .map(|(name, slots)| (name.clone(), slots[slots.len() - 1]))
            .collect();
        self.entity_by_usr = last_index_by_key(entities.iter().map(|e| &e.usr));
        self.entities_by_short_name = indices_by_key(entities.iter().map(|e| &e.name));
        self.callees_by_caller = indices_by_key(self.calls.iter().map(|c| &c.caller));
        self.callers_by_callee = indices_by_key(self.calls.iter().map(|c| &c.callee));
        self.imports_by_importer = indices_by_key(self.imports.iter().map(|i| &i.importer_module));
        self.importers_by_target = indices_by_key(self.imports.iter().map(|i| &i.target_module));
        self.bases_by_override = invert_name_lists(&self.method_overrides);
        self.factories_by_returned = invert_name_lists(&self.function_returns);
    }

    /// Returns direct callees of `caller_qname`, expanding dynamic dispatch / MRO overrides
    /// and deferred `FunctionPointerReturn` joins.
    pub fn effective_callees(&self, caller_qname: &str) -> Vec<CallEdge> {
        self.effective_callee_edges(caller_qname)
            .iter()
            .map(EffectiveEdge::to_call_edge)
            .collect()
    }

    /// Borrowed form of `effective_callees`: the same edges in the same order, without cloning
    /// the underlying `CallEdge`s.
    pub fn effective_callee_edges(&self, caller_qname: &str) -> Vec<EffectiveEdge<'_>> {
        let mut out = Vec::new();
        if let Some(edge_indices) = self.callees_by_caller.get(caller_qname) {
            out.reserve(edge_indices.len());
            for &idx in edge_indices {
                let edge = &self.calls[idx];
                if edge.kind == CallEdgeKind::FunctionPointerReturn {
                    if let Some(targets) = self.function_returns.get(&edge.callee) {
                        for t in targets {
                            out.push(EffectiveEdge::plausible(
                                edge,
                                t,
                                CallEdgeKind::FunctionPointer,
                            ));
                        }
                    }
                    continue;
                }
                out.push(EffectiveEdge::direct(edge));
                // Expand polymorphic overrides if any exist
                if let Some(overrides) = self.method_overrides.get(&edge.callee) {
                    for ov in overrides {
                        out.push(EffectiveEdge::plausible(
                            edge,
                            ov,
                            CallEdgeKind::DynamicDispatch,
                        ));
                    }
                }
            }
        }
        out
    }

    /// Returns direct callers of `callee_qname`, including callers of a base method that `callee_qname` overrides
    /// and callers invoking a returned function pointer (`FunctionPointerReturn`).
    pub fn effective_callers(&self, callee_qname: &str) -> Vec<CallEdge> {
        self.effective_caller_edges(callee_qname)
            .iter()
            .map(EffectiveEdge::to_call_edge)
            .collect()
    }

    /// Borrowed form of `effective_callers`: the same edges in the same order, without cloning
    /// the underlying `CallEdge`s. Every returned edge reports `callee_qname` as its callee.
    pub fn effective_caller_edges(&self, callee_qname: &str) -> Vec<EffectiveEdge<'_>> {
        let mut out = Vec::new();
        if let Some(edge_indices) = self.callers_by_callee.get(callee_qname) {
            out.reserve(edge_indices.len());
            for &idx in edge_indices {
                let edge = &self.calls[idx];
                if edge.kind != CallEdgeKind::FunctionPointerReturn {
                    out.push(EffectiveEdge::direct(edge));
                }
            }
        }
        // Callers of a base method that `callee_qname` overrides may dynamically dispatch to it.
        if let Some((callee, bases)) = self.bases_by_override.get_key_value(callee_qname) {
            for base_m in bases {
                if let Some(edge_indices) = self.callers_by_callee.get(base_m) {
                    for &idx in edge_indices {
                        out.push(EffectiveEdge::plausible(
                            &self.calls[idx],
                            callee,
                            CallEdgeKind::DynamicDispatch,
                        ));
                    }
                }
            }
        }
        // Callers invoking a factory through `FunctionPointerReturn` may reach any function it returns.
        if let Some((callee, factories)) = self.factories_by_returned.get_key_value(callee_qname) {
            for factory_fn in factories {
                if let Some(edge_indices) = self.callers_by_callee.get(factory_fn) {
                    for &idx in edge_indices {
                        let edge = &self.calls[idx];
                        if edge.kind == CallEdgeKind::FunctionPointerReturn {
                            out.push(EffectiveEdge::plausible(
                                edge,
                                callee,
                                CallEdgeKind::FunctionPointer,
                            ));
                        }
                    }
                }
            }
        }
        out.sort_by(|a, b| {
            a.edge
                .file
                .cmp(&b.edge.file)
                .then_with(|| a.edge.line.cmp(&b.edge.line))
                .then_with(|| a.edge.column.cmp(&b.edge.column))
                .then_with(|| a.edge.caller.cmp(&b.edge.caller))
        });
        out.dedup_by(|a, b| {
            a.edge.file == b.edge.file
                && a.edge.line == b.edge.line
                && a.edge.column == b.edge.column
                && a.edge.caller == b.edge.caller
        });
        out
    }

    pub fn is_suppressed(&self, file: &str, line: u32, check_name: &str) -> bool {
        if let Some(supps) = self.suppressions_by_file.get(file) {
            for s in supps {
                if s.line == line || s.line.checked_add(1) == Some(line) {
                    if s.checks.is_empty() || s.checks.iter().any(|c| c == check_name || c == "all")
                    {
                        return true;
                    }
                }
            }
        }
        false
    }
}

/// Maps each key to the ascending positions of the items that carry it.
///
/// Positions are grouped by hash first, so the ordered map costs one string clone and one
/// ordered insertion per distinct key rather than per item.
fn indices_by_key<'a>(keys: impl Iterator<Item = &'a String>) -> BTreeMap<String, Vec<usize>> {
    let mut groups: std::collections::HashMap<&str, Vec<usize>> = Default::default();
    for (i, key) in keys.enumerate() {
        groups.entry(key).or_default().push(i);
    }
    let mut sorted: Vec<(&str, Vec<usize>)> = groups.into_iter().collect();
    sorted.sort_unstable_by_key(|&(key, _)| key);
    sorted
        .into_iter()
        .map(|(key, indices)| (key.to_string(), indices))
        .collect()
}

/// Maps each key to the position of the last item that carries it.
fn last_index_by_key<'a>(keys: impl Iterator<Item = &'a String>) -> BTreeMap<String, usize> {
    let mut pairs: Vec<(&String, usize)> = keys.enumerate().map(|(i, key)| (key, i)).collect();
    // Equal keys sort by descending position, so the one `dedup_by` keeps is the last item's.
    pairs.sort_unstable_by(|a, b| a.0.cmp(b.0).then(b.1.cmp(&a.1)));
    pairs.dedup_by(|next, kept| next.0 == kept.0);
    pairs.into_iter().map(|(key, i)| (key.clone(), i)).collect()
}

/// Returns `member -> Vec<key>` for every `key -> Vec<member>` entry of `forward`. Each member
/// lists its keys once, in the key order of `forward`.
fn invert_name_lists(forward: &BTreeMap<String, Vec<String>>) -> BTreeMap<String, Vec<String>> {
    let mut inverse: std::collections::HashMap<&str, Vec<&String>> = Default::default();
    for (key, members) in forward {
        for member in members {
            let keys = inverse.entry(member).or_default();
            if keys.last() != Some(&key) {
                keys.push(key);
            }
        }
    }
    let mut sorted: Vec<(&str, Vec<&String>)> = inverse.into_iter().collect();
    sorted.sort_unstable_by_key(|&(member, _)| member);
    sorted
        .into_iter()
        .map(|(member, keys)| (member.to_string(), keys.into_iter().cloned().collect()))
        .collect()
}

fn compute_mro(cls: &str, class_bases: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut mro = Vec::new();
    let mut visited = BTreeSet::new();
    let mut queue = std::collections::VecDeque::new();
    queue.push_back(cls.to_string());
    while let Some(cur) = queue.pop_front() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        mro.push(cur.clone());
        if let Some(bases) = class_bases.get(&cur) {
            for b in bases {
                if !visited.contains(b) {
                    queue.push_back(b.clone());
                }
            }
        }
    }
    mro
}

fn resolve_super_method(
    cls_name: &str,
    method_name: &str,
    class_mros: &BTreeMap<String, Vec<String>>,
    class_methods: &HashMap<(&str, &str), &str>,
) -> Option<String> {
    let mro = class_mros.get(cls_name)?;
    for ancestor in mro.iter().skip(1) {
        if let Some(mq) = class_methods.get(&(ancestor.as_str(), method_name)) {
            return Some((*mq).to_string());
        }
    }
    None
}

fn matches_collapse_path(file: &str, patterns: &[String]) -> bool {
    for pat in patterns {
        let clean = pat.trim_matches('/');
        if !clean.is_empty()
            && (file == clean
                || file.starts_with(&format!("{clean}/"))
                || file.contains(&format!("/{clean}/")))
        {
            return true;
        }
    }
    false
}
