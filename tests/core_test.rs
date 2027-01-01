use megascope::diff::compute_semantic_diff;
use megascope::ffi::{
    catch_ffi_panic, megascope_bake_shards_json, megascope_format_help, megascope_merge_snapshots,
    megascope_run_verb_json, megascope_string_free,
};
use megascope::graph::ProgramIndex;
use megascope::model::*;
use megascope::query::{REGISTERED_TOOLS, execute_tool, tool_sections};
use megascope::snapshot::{
    SectionSelection, deserialize_snapshot, deserialize_snapshot_sections, load_snapshot,
    load_snapshot_sections, merge_snapshots, save_snapshot, serialize_snapshot,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use xxhash_rust::xxh3::xxh3_64;

fn make_entity(qname: &str, name: &str, module: &str, file: &str, kind: EntityKind) -> EntityNode {
    EntityNode {
        usr: format!("test::{qname}"),
        qualified_name: qname.to_string(),
        name: name.to_string(),
        module: module.to_string(),
        enclosing_class: None,
        file: file.to_string(),
        line: 1,
        column: 1,
        end_line: 10,
        end_column: 1,
        byte_start: 0,
        byte_end: 100,
        kind,
        execution_context: ExecutionContext::Sync,
        decorators: Vec::new(),
        parameters: Vec::new(),
        return_annotation: None,
        bases: Vec::new(),
        mro: Vec::new(),
        is_protocol: false,
        is_abc: false,
        is_abstractmethod: false,
        is_exported: true,
        is_entry_point: false,
        entry_point_kind: None,
        skeleton_hash: 123,
        skeleton_features: vec![1, 2],
        normalized_skeleton: format!("fn {name}()"),
        statement_count: 1,
        raises: Vec::new(),
        broad_catches: Vec::new(),
        returned_resources: Vec::new(),
        dict_returns: Vec::new(),
        dict_accesses: Vec::new(),
        returns_optional_or_status: false,
    }
}

fn make_empty_shard(module_name: &str, file: &str) -> ModuleShard {
    ModuleShard {
        module_name: module_name.to_string(),
        file: file.to_string(),
        fingerprint: 42,
        outcome: ParseOutcome::Indexed,
        error_detail: None,
        entities: Vec::new(),
        raw_calls: Vec::new(),
        raw_contexts: Vec::new(),
        imports: Vec::new(),
        schemas: Vec::new(),
        env_accesses: Vec::new(),
        inline_suppressions: Vec::new(),
        import_bindings: BTreeMap::new(),
        dunder_all: None,
        lock_acquisitions: BTreeMap::new(),
        await_under_threading_lock: Vec::new(),
        channels: Vec::new(),
        function_returns: BTreeMap::new(),
    }
}

#[test]
fn test_diamond_dedup_requires_matching_module_and_file() {
    let shared = make_empty_shard("core", "src/core.cpp");
    let same_module = make_empty_shard("core", "lib/core.cpp");
    let same_file = make_empty_shard("plugin", "src/core.cpp");

    // Only the shared translation unit arrived through both branches of the diamond.
    let index = ProgramIndex::from_shards(
        vec![
            shared.clone(),
            same_module.clone(),
            same_file.clone(),
            shared.clone(),
        ],
        "/repo".into(),
        vec![],
        vec![],
    );
    assert_eq!(index.shards.len(), 3);
    for shard in [shared, same_module, same_file] {
        assert!(
            index.shards.contains(&shard),
            "lost {} in {}",
            shard.module_name,
            shard.file
        );
    }
}

#[test]
fn test_qualified_name_tables_preserve_overload_order_after_relinking() {
    let mut shard = make_empty_shard("pkg", "pkg.cpp");
    let function = |name: &str| make_entity(name, name, "pkg", "pkg.cpp", EntityKind::Function);
    let mut overload = function("run");
    overload.usr.push_str("(int)");
    shard.entities = vec![overload, function("stop"), function("run")];
    let mut index = ProgramIndex::from_shards(vec![shard], String::new(), vec![], vec![]);
    assert_eq!(index.entities_by_qname["run"], [0, 1]);
    assert_eq!(index.entity_by_qname["run"], 1);

    // A language linker may leave overloads in nonadjacent slots.
    index.entities.swap(1, 2);
    index.rebuild_lookup_tables();
    assert_eq!(index.entities_by_qname["run"], [0, 2]);
    assert_eq!(index.entity_by_qname["run"], 2);
    assert_eq!(index.entities_by_qname["stop"], [1]);
    assert_eq!(index.entity_by_qname["stop"], 1);
}

#[test]
fn test_deterministic_linking_and_function_pointer_returns() {
    let mut s1 = make_empty_shard("core", "src/core.cpp");
    let mut main_fn = make_entity(
        "core::main",
        "main",
        "core",
        "src/core.cpp",
        EntityKind::Function,
    );
    main_fn.is_entry_point = true;
    main_fn.entry_point_kind = Some("main".to_string());
    let factory_fn = make_entity(
        "core::get_handler",
        "get_handler",
        "core",
        "src/core.cpp",
        EntityKind::Function,
    );
    let worker_fn = make_entity(
        "core::real_worker",
        "real_worker",
        "core",
        "src/core.cpp",
        EntityKind::Function,
    );
    s1.entities = vec![main_fn, factory_fn, worker_fn];
    s1.function_returns.insert(
        "core::get_handler".to_string(),
        vec!["core::real_worker".to_string()],
    );
    s1.raw_calls.push(CallEdge {
        caller: "core::main".to_string(),
        callee: "core::get_handler".to_string(),
        callee_raw: "get_handler()()".to_string(),
        module: "core".to_string(),
        file: "src/core.cpp".to_string(),
        line: 5,
        column: 5,
        byte_start: 10,
        byte_end: 25,
        kind: CallEdgeKind::FunctionPointerReturn,
        confidence: EdgeConfidence::Plausible,
        execution_context: ExecutionContext::Sync,
        is_awaited: false,
        arg_constants: Vec::new(),
        passed_dict_keys: Vec::new(),
        context_id: 0,
    });
    s1.channels.push(ChannelSite {
        channel_id: "events::OrdersBus".to_string(),
        channel_type_name: "OrdersBus".to_string(),
        category: "event_bus".to_string(),
        op: ChannelOperation::Produce,
        site_function_usr: "test::core::real_worker".to_string(),
        site_function_display: "core::real_worker".to_string(),
        file: "src/core.cpp".to_string(),
        line: 8,
        column: 4,
        guards: Vec::new(),
    });

    let idx1 = ProgramIndex::from_shards(
        vec![s1.clone()],
        "/repo".to_string(),
        Vec::new(),
        Vec::new(),
    );
    let idx2 = ProgramIndex::from_shards(vec![s1], "/repo".to_string(), Vec::new(), Vec::new());
    assert_eq!(
        serialize_snapshot(&idx1).unwrap(),
        serialize_snapshot(&idx2).unwrap()
    );

    // Verify FunctionPointerReturn deferred join resolves `core::main` -> `core::real_worker`
    let callees = idx1.effective_callees("core::main");
    assert_eq!(callees.len(), 1);
    assert_eq!(callees[0].callee, "core::real_worker");
    assert_eq!(callees[0].kind, CallEdgeKind::FunctionPointer);

    let callers = idx1.effective_callers("core::real_worker");
    assert_eq!(callers.len(), 1);
    assert_eq!(callers[0].caller, "core::main");

    // Verify channel queries
    let (ch_list, code) = execute_tool("list-channels", &Map::new(), &idx1, IndexFreshness::Baked);
    assert_eq!(code, ExitCode::Success);
    assert_eq!(ch_list["channelCount"], 1);
}

#[test]
fn test_saved_snapshot_layout_and_bytes() {
    let mut shard = make_empty_shard("mod_a", "mod_a.py");
    shard.entities.push(make_entity(
        "mod_a.worker",
        "worker",
        "mod_a",
        "mod_a.py",
        EntityKind::Function,
    ));
    shard.raw_calls.push(CallEdge {
        caller: "mod_a.worker".to_string(),
        callee: "time.sleep".to_string(),
        callee_raw: "sleep".to_string(),
        module: "mod_a".to_string(),
        file: "mod_a.py".to_string(),
        line: 4,
        column: 4,
        byte_start: 0,
        byte_end: 0,
        kind: CallEdgeKind::Direct,
        confidence: EdgeConfidence::Proven,
        execution_context: ExecutionContext::Sync,
        is_awaited: false,
        arg_constants: Vec::new(),
        passed_dict_keys: Vec::new(),
        context_id: 0,
    });
    shard.imports.push(ImportEdge {
        importer_module: "mod_a".to_string(),
        enclosing_entity: "mod_a.<module>".to_string(),
        target_module: "time".to_string(),
        imported_symbol: None,
        alias: None,
        file: "mod_a.py".to_string(),
        line: 1,
        column: 1,
        byte_start: 0,
        byte_end: 11,
        is_type_checking: false,
        is_lazy: false,
        is_relative: false,
        level: 0,
    });
    let idx = ProgramIndex::from_shards(vec![shard], "/repo".to_string(), Vec::new(), Vec::new());
    let bytes = serialize_snapshot(&idx).unwrap();
    assert_eq!(deserialize_snapshot(&bytes).unwrap(), idx);

    // The directory lists five contiguous sections behind the 188-byte header, each with the
    // checksum of its payload.
    let hdr_len = 8 + 4 + 4 + 24 + (5 * 28) + 8;
    assert_eq!(
        u64::from_le_bytes(bytes[hdr_len - 8..hdr_len].try_into().unwrap()),
        xxh3_64(&bytes[..hdr_len - 8])
    );
    let mut expected_offset = hdr_len as u64;
    let mut payloads: Vec<&[u8]> = Vec::new();
    for i in 0..5 {
        let pos = 40 + i * 28;
        let kind = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
        let offset = u64::from_le_bytes(bytes[pos + 4..pos + 12].try_into().unwrap());
        let length = u64::from_le_bytes(bytes[pos + 12..pos + 20].try_into().unwrap());
        let checksum = u64::from_le_bytes(bytes[pos + 20..pos + 28].try_into().unwrap());
        assert_eq!(kind as usize, i + 1);
        assert_eq!(offset, expected_offset);
        let payload = &bytes[offset as usize..(offset + length) as usize];
        assert_eq!(checksum, xxh3_64(payload));
        payloads.push(payload);
        expected_offset = offset + length;
    }
    assert_eq!(expected_offset, bytes.len() as u64);

    // The strings section holds entity, call and import identity strings in first-seen order.
    let strings: Vec<String> = serde_json::from_slice(payloads[1]).unwrap();
    assert_eq!(
        strings,
        [
            "test::mod_a.worker",
            "mod_a.worker",
            "worker",
            "mod_a",
            "mod_a.py",
            "time.sleep",
            "time"
        ]
    );

    // Saving streams the same bytes to disk, replaces an existing file, and leaves no temp file.
    let dir = std::env::temp_dir().join(format!("megascope_save_{}", std::process::id()));
    let path = dir.join("index.mgsc");
    save_snapshot(&path, &idx).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    std::fs::write(&path, b"stale and longer than nothing").unwrap();
    save_snapshot(&path, &idx).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(load_snapshot(&path).unwrap(), idx);
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["index.mgsc"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_c_abi_bake_merge_and_query() {
    let dir = std::env::temp_dir().join(format!("megascope_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let snap1 = dir.join("s1.pyrx");
    let snap2 = dir.join("s2.pyrx");
    let merged = dir.join("merged.pyrx");

    let mut shard1 = make_empty_shard("mod_a", "mod_a.py");
    let mut fn_a = make_entity(
        "mod_a.entry",
        "entry",
        "mod_a",
        "mod_a.py",
        EntityKind::Function,
    );
    fn_a.is_entry_point = true;
    shard1.entities.push(fn_a);
    shard1.raw_calls.push(CallEdge {
        caller: "mod_a.entry".to_string(),
        callee: "mod_b.helper".to_string(),
        callee_raw: "helper".to_string(),
        module: "mod_a".to_string(),
        file: "mod_a.py".to_string(),
        line: 3,
        column: 4,
        byte_start: 10,
        byte_end: 20,
        kind: CallEdgeKind::Direct,
        confidence: EdgeConfidence::Proven,
        execution_context: ExecutionContext::Sync,
        is_awaited: false,
        arg_constants: Vec::new(),
        passed_dict_keys: Vec::new(),
        context_id: 0,
    });

    let mut shard2 = make_empty_shard("mod_b", "mod_b.py");
    shard2.entities.push(make_entity(
        "mod_b.helper",
        "helper",
        "mod_b",
        "mod_b.py",
        EntityKind::Function,
    ));

    let s1_json = CString::new(serde_json::to_string(&shard1).unwrap()).unwrap();
    let s2_json = CString::new(serde_json::to_string(&shard2).unwrap()).unwrap();
    let p1_c = CString::new(snap1.to_str().unwrap()).unwrap();
    let p2_c = CString::new(snap2.to_str().unwrap()).unwrap();
    let m_c = CString::new(merged.to_str().unwrap()).unwrap();

    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    assert_eq!(
        megascope_bake_shards_json(
            s1_json.as_ptr(),
            std::ptr::null(),
            p1_c.as_ptr(),
            &mut err_ptr
        ),
        0
    );
    assert_eq!(
        megascope_bake_shards_json(
            s2_json.as_ptr(),
            std::ptr::null(),
            p2_c.as_ptr(),
            &mut err_ptr
        ),
        0
    );

    let inputs_json = CString::new(
        serde_json::to_string(&vec![snap1.to_str().unwrap(), snap2.to_str().unwrap()]).unwrap(),
    )
    .unwrap();
    assert_eq!(
        megascope_merge_snapshots(
            inputs_json.as_ptr(),
            m_c.as_ptr(),
            std::ptr::null(),
            &mut err_ptr
        ),
        0
    );

    let verb_c = CString::new("get-callers").unwrap();
    let args_c = CString::new(json!({"name": "mod_b.helper"}).to_string()).unwrap();
    let mut out_ptr: *mut c_char = std::ptr::null_mut();
    let rc = megascope_run_verb_json(
        verb_c.as_ptr(),
        args_c.as_ptr(),
        m_c.as_ptr(),
        std::ptr::null(),
        &mut out_ptr,
        &mut err_ptr,
    );
    assert_eq!(rc, 0);
    assert!(!out_ptr.is_null());
    // SAFETY: The verb returned an owned, NUL-terminated CString. We copy
    // its contents before freeing it, with no intervening mutation.
    let out_str = unsafe { CStr::from_ptr(out_ptr) }
        .to_str()
        .unwrap()
        .to_string();
    megascope_string_free(out_ptr);

    let parsed: Value = serde_json::from_str(&out_str).unwrap();
    assert_eq!(parsed["status"], "ok");
    assert_eq!(parsed["callerCount"], 1);
    assert_eq!(parsed["callers"][0]["caller"], "mod_a.entry");

    // Also test semantic diff between snap1 and merged
    let loaded1 = load_snapshot(&snap1).unwrap();
    let loaded_merged = load_snapshot(&merged).unwrap();
    let diff = compute_semantic_diff(&loaded1, &loaded_merged, true, 5);
    assert_eq!(diff.added_entities, vec!["mod_b.helper".to_string()]);
    assert!(diff.impact.is_some());

    // A depth larger than u32::MAX must still visit mod_b.helper's caller.
    let args = json!({"before": snap1, "after": merged, "impact": true, "max_depth": 1u64 << 32});
    let args_c = CString::new(args.to_string()).unwrap();
    let mut diff_ptr = std::ptr::null_mut();
    let rc = megascope_run_verb_json(
        c"diff".as_ptr(),
        args_c.as_ptr(),
        std::ptr::null(),
        std::ptr::null(),
        &mut diff_ptr,
        &mut err_ptr,
    );
    assert_eq!(rc, 0);
    assert!(!diff_ptr.is_null());
    // SAFETY: The successful verb returned a NUL-terminated CString. Decode
    // it into an owned Value while the allocation is live and unchanged.
    let bytes = unsafe { CStr::from_ptr(diff_ptr) }.to_bytes();
    let response: Value = serde_json::from_slice(bytes).unwrap();
    megascope_string_free(diff_ptr);
    assert_eq!(response["impact"], json!(diff.impact));

    let _ = save_snapshot(&snap1, &loaded1);
    let _ = merge_snapshots(&[snap1, snap2], None, &[]).unwrap();
}

/// A call edge at `line` in `hier.py` with every other field defaulted.
fn hier_call(caller: &str, callee: &str, line: u32, kind: CallEdgeKind) -> CallEdge {
    CallEdge {
        caller: caller.to_string(),
        callee: callee.to_string(),
        callee_raw: callee.to_string(),
        module: "hier".to_string(),
        file: "hier.py".to_string(),
        line,
        column: 4,
        byte_start: 0,
        byte_end: 0,
        kind,
        confidence: EdgeConfidence::Proven,
        execution_context: ExecutionContext::Sync,
        is_awaited: false,
        arg_constants: Vec::new(),
        passed_dict_keys: Vec::new(),
        context_id: u32::MAX,
    }
}

fn hier_class(name: &str) -> EntityNode {
    make_entity(
        &format!("hier.{name}"),
        name,
        "hier",
        "hier.py",
        EntityKind::Class,
    )
}

fn hier_method(class: &str, name: &str) -> EntityNode {
    let mut method = make_entity(
        &format!("hier.{class}.{name}"),
        name,
        "hier",
        "hier.py",
        EntityKind::Method,
    );
    method.enclosing_class = Some(format!("hier.{class}"));
    method
}

/// `main -> Base.run`, `helper -> Mid.run`, `orphan -> helper`, with `Leaf(Mid(Base))` each
/// overriding `run`, and `main` invoking the result of a factory that returns two handlers.
fn make_hierarchy_index() -> ProgramIndex {
    let mut shard = make_empty_shard("hier", "hier.py");
    let function = |qname: &str| {
        let name = qname.rsplit('.').next().unwrap();
        make_entity(qname, name, "hier", "hier.py", EntityKind::Function)
    };
    let mut classes = Vec::new();
    for (cls, base) in [("Base", None), ("Mid", Some("Base")), ("Leaf", Some("Mid"))] {
        let mut class_ent = hier_class(cls);
        class_ent.bases = base.iter().map(|b| format!("hier.{b}")).collect();
        classes.push(class_ent);
        classes.push(hier_method(cls, "run"));
    }
    let mut main_fn = function("hier.main");
    main_fn.is_entry_point = true;
    shard.entities = classes;
    shard.entities.extend([
        main_fn,
        function("hier.helper"),
        function("hier.orphan"),
        function("hier.make_handler"),
        function("hier.handler_a"),
        function("hier.handler_b"),
    ]);
    shard.function_returns.insert(
        "hier.make_handler".to_string(),
        vec!["hier.handler_a".to_string(), "hier.handler_b".to_string()],
    );
    shard.raw_calls = vec![
        hier_call("hier.main", "hier.Base.run", 10, CallEdgeKind::BoundMethod),
        hier_call(
            "hier.main",
            "hier.make_handler",
            11,
            CallEdgeKind::FunctionPointerReturn,
        ),
        hier_call("hier.helper", "hier.Mid.run", 20, CallEdgeKind::BoundMethod),
        hier_call("hier.orphan", "hier.helper", 30, CallEdgeKind::Direct),
        hier_call("hier.handler_a", "time.sleep", 40, CallEdgeKind::Direct),
    ];
    ProgramIndex::from_shards(vec![shard], "/repo".to_string(), Vec::new(), Vec::new())
}

/// `effective_callers` as defined by scanning `method_overrides` and `function_returns`
/// directly, without the inverse lookup tables.
fn reference_effective_callers(index: &ProgramIndex, callee: &str) -> Vec<CallEdge> {
    let mut out = Vec::new();
    fn callers_of<'a>(
        index: &'a ProgramIndex,
        name: &'a str,
    ) -> impl Iterator<Item = &'a CallEdge> {
        index.calls.iter().filter(move |e| e.callee == name)
    }
    for edge in callers_of(index, callee) {
        if edge.kind != CallEdgeKind::FunctionPointerReturn {
            out.push(edge.clone());
        }
    }
    for (base_m, overrides) in &index.method_overrides {
        if overrides.iter().any(|o| o == callee) {
            for edge in callers_of(index, base_m) {
                let mut dyn_edge = edge.clone();
                dyn_edge.callee = callee.to_string();
                dyn_edge.kind = CallEdgeKind::DynamicDispatch;
                dyn_edge.confidence = EdgeConfidence::Plausible;
                out.push(dyn_edge);
            }
        }
    }
    for (factory_fn, returned) in &index.function_returns {
        if returned.iter().any(|t| t == callee) {
            for edge in callers_of(index, factory_fn) {
                if edge.kind == CallEdgeKind::FunctionPointerReturn {
                    let mut fp_edge = edge.clone();
                    fp_edge.callee = callee.to_string();
                    fp_edge.kind = CallEdgeKind::FunctionPointer;
                    fp_edge.confidence = EdgeConfidence::Plausible;
                    out.push(fp_edge);
                }
            }
        }
    }
    out.sort_by(|a, b| {
        (&a.file, a.line, a.column, &a.caller).cmp(&(&b.file, b.line, b.column, &b.caller))
    });
    out.dedup_by(|a, b| {
        (&a.file, a.line, a.column, &a.caller) == (&b.file, b.line, b.column, &b.caller)
    });
    out
}

fn assert_effective_edges_match_reference(index: &ProgramIndex) {
    let mut names: Vec<&str> = index
        .entities
        .iter()
        .map(|e| e.qualified_name.as_str())
        .chain(index.calls.iter().map(|c| c.callee.as_str()))
        .chain(index.calls.iter().map(|c| c.caller.as_str()))
        .collect();
    names.push("not.in.the.index");
    for name in names {
        let callers = index.effective_callers(name);
        assert_eq!(
            callers,
            reference_effective_callers(index, name),
            "callers of {name}"
        );
        let caller_edges = index.effective_caller_edges(name);
        assert!(caller_edges.iter().all(|e| e.callee == name));
        assert_eq!(
            caller_edges
                .iter()
                .map(|e| e.to_call_edge())
                .collect::<Vec<_>>(),
            callers
        );
        assert_eq!(
            index
                .effective_callee_edges(name)
                .iter()
                .map(|e| e.to_call_edge())
                .collect::<Vec<_>>(),
            index.effective_callees(name)
        );
    }
}

#[test]
fn test_structural_protocol_requires_every_method() {
    let mut shard = make_empty_shard("hier", "hier.py");
    let mut stream = hier_class("Stream");
    stream.is_protocol = true;
    shard.entities = vec![
        stream,
        hier_method("Stream", "read"),
        hier_method("Stream", "write"),
        hier_class("Reader"),
        hier_method("Reader", "read"),
        hier_class("Buffer"),
        hier_method("Buffer", "read"),
        hier_method("Buffer", "write"),
    ];

    let index = ProgramIndex::from_shards(vec![shard], "/repo".into(), vec![], vec![]);
    // Reader shares the method being dispatched but lacks Stream.write.
    assert_eq!(index.subclasses["hier.Stream"], ["hier.Buffer"]);
    assert_eq!(
        index.method_overrides["hier.Stream.read"],
        ["hier.Buffer.read"]
    );
}

#[test]
fn test_super_uses_first_definition_in_diamond_mro() {
    let mut shard = make_empty_shard("hier", "hier.py");
    let mut left = hier_class("Left");
    let mut right = hier_class("Right");
    left.bases = vec!["hier.Root".into()];
    right.bases = vec!["hier.Root".into()];
    let mut leaf = hier_class("Leaf");
    // The base declaration order differs from alphabetical order.
    leaf.bases = vec!["hier.Right".into(), "hier.Left".into()];
    shard.entities = vec![
        hier_class("Root"),
        hier_method("Root", "run"),
        left,
        hier_method("Left", "run"),
        right,
        hier_method("Right", "run"),
        leaf,
        hier_method("Leaf", "run"),
    ];
    shard.raw_calls.push(hier_call(
        "hier.Leaf.run",
        "super(hier.Leaf).run",
        5,
        CallEdgeKind::SuperCall,
    ));

    let index = ProgramIndex::from_shards(vec![shard], "/repo".into(), vec![], vec![]);
    let leaf = &index.entities[index.entity_by_qname["hier.Leaf"]];
    assert_eq!(
        leaf.mro,
        ["hier.Leaf", "hier.Right", "hier.Left", "hier.Root"]
    );
    assert_eq!(index.calls.len(), 1);
    assert_eq!(index.calls[0].callee, "hier.Right.run");
}

#[test]
fn test_effective_edges_use_inverse_dispatch_tables() {
    let idx = make_hierarchy_index();
    assert_eq!(
        idx.method_overrides["hier.Base.run"],
        ["hier.Leaf.run", "hier.Mid.run"]
    );
    assert_eq!(idx.method_overrides["hier.Mid.run"], ["hier.Leaf.run"]);
    assert_eq!(
        idx.bases_by_override["hier.Leaf.run"],
        ["hier.Base.run", "hier.Mid.run"]
    );
    assert_eq!(idx.bases_by_override["hier.Mid.run"], ["hier.Base.run"]);
    assert!(!idx.bases_by_override.contains_key("hier.Base.run"));
    assert_eq!(
        idx.factories_by_returned["hier.handler_a"],
        ["hier.make_handler"]
    );

    // A leaf override is reached from the call sites of both of its bases.
    let leaf_callers = idx.effective_callers("hier.Leaf.run");
    assert_eq!(
        leaf_callers
            .iter()
            .map(|e| (e.caller.as_str(), e.line, e.kind, e.confidence))
            .collect::<Vec<_>>(),
        [
            (
                "hier.main",
                10,
                CallEdgeKind::DynamicDispatch,
                EdgeConfidence::Plausible
            ),
            (
                "hier.helper",
                20,
                CallEdgeKind::DynamicDispatch,
                EdgeConfidence::Plausible
            ),
        ]
    );
    assert!(leaf_callers.iter().all(|e| e.callee == "hier.Leaf.run"));
    // A returned handler is reached from the call site of its factory.
    let handler_callers = idx.effective_callers("hier.handler_b");
    assert_eq!(handler_callers.len(), 1);
    assert_eq!(handler_callers[0].caller, "hier.main");
    assert_eq!(handler_callers[0].kind, CallEdgeKind::FunctionPointer);
    // The factory itself has no effective callers: its only call site invokes the result.
    assert!(idx.effective_callers("hier.make_handler").is_empty());
    assert_effective_edges_match_reference(&idx);

    // The inverse tables follow `method_overrides` / `function_returns` through a rebuild,
    // including duplicate members and several keys per member.
    let mut relinked = idx.clone();
    relinked.method_overrides.insert(
        "hier.helper".to_string(),
        vec![
            "hier.Leaf.run".to_string(),
            "hier.Leaf.run".to_string(),
            "hier.helper".to_string(),
        ],
    );
    relinked.function_returns.insert(
        "hier.helper".to_string(),
        vec!["hier.handler_a".to_string()],
    );
    relinked.calls.push(hier_call(
        "hier.main",
        "hier.helper",
        30,
        CallEdgeKind::Direct,
    ));
    relinked.calls.push(hier_call(
        "hier.orphan",
        "hier.helper",
        31,
        CallEdgeKind::FunctionPointerReturn,
    ));
    relinked.rebuild_lookup_tables();
    assert_eq!(
        relinked.bases_by_override["hier.Leaf.run"],
        ["hier.Base.run", "hier.Mid.run", "hier.helper"]
    );
    assert_eq!(
        relinked.factories_by_returned["hier.handler_a"],
        ["hier.helper", "hier.make_handler"]
    );
    assert_effective_edges_match_reference(&relinked);

    // Pseudo-random graph with many sort-key ties between direct, dispatched and
    // function-pointer edges.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |bound: u64| {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) % bound
    };
    let mut dense = idx.clone();
    let node = |i: u64| format!("g.f{i}");
    for i in 0..40 {
        let members: Vec<String> = (0..next(4)).map(|_| node(next(40))).collect();
        if next(2) == 0 {
            dense.method_overrides.insert(node(i), members);
        } else {
            dense.function_returns.insert(node(i), members);
        }
    }
    for _ in 0..600 {
        let kind = match next(4) {
            0 => CallEdgeKind::FunctionPointerReturn,
            1 => CallEdgeKind::BoundMethod,
            _ => CallEdgeKind::Direct,
        };
        dense.calls.push(hier_call(
            &node(next(12)),
            &node(next(40)),
            next(6) as u32,
            kind,
        ));
    }
    dense.rebuild_lookup_tables();
    assert_effective_edges_match_reference(&dense);
}

#[test]
fn test_wide_page_offset_does_not_restart_at_zero() {
    let idx = make_hierarchy_index();
    let args = json!({"offset": "4294967296"});
    let (page, code) = execute_tool(
        "search-functions",
        args.as_object().unwrap(),
        &idx,
        IndexFreshness::Baked,
    );
    assert_eq!(code, ExitCode::FindingsOrEmpty);
    assert_eq!(page["offset"], 1u64 << 32);
    assert_eq!(page["returned"], 0);
    assert_eq!(page["hasMore"], false);
}

#[test]
fn test_wide_page_limit_preserves_the_requested_window() {
    let idx = make_hierarchy_index();
    // On 32-bit targets the page end can overflow even when the limit fits.
    for limit in [u64::from(u32::MAX), 1u64 << 32] {
        let args = json!({"query": "handler", "offset": 1, "limit": limit});
        let (page, code) = execute_tool(
            "search-functions",
            args.as_object().unwrap(),
            &idx,
            IndexFreshness::Baked,
        );
        assert_eq!(code, ExitCode::Success);
        assert_eq!(page["limit"], limit);
        assert_eq!(page["returned"], 2);
        assert_eq!(page["hasMore"], false);
    }
}

#[test]
fn test_wide_traversal_bounds_still_reach_the_second_hop() {
    let idx = make_hierarchy_index();
    for key in ["max_depth", "max_paths"] {
        let args = json!({"to": "hier.Leaf.run", (key): 1u64 << 32});
        let (paths, code) = execute_tool(
            "get-call-paths",
            args.as_object().unwrap(),
            &idx,
            IndexFreshness::Baked,
        );
        assert_eq!(code, ExitCode::Success);
        assert_eq!(paths["pathCount"], 2, "{key}");
        assert_eq!(paths["complete"], true);
    }
}

#[test]
fn test_traversal_tools_report_shortest_paths_and_page_windows() {
    let idx = make_hierarchy_index();
    let run = |tool: &str, args: Value| {
        execute_tool(tool, args.as_object().unwrap(), &idx, IndexFreshness::Baked).0
    };

    // Reverse BFS from the changed symbol: distance and seed-first discovery path.
    let impact = run("analyze-change-impact", json!({"symbol": "hier.Leaf.run"}));
    let affected: Vec<(&str, u64, Vec<&str>)> = impact["affectedEntities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["qualifiedName"].as_str().unwrap(),
                e["distance"].as_u64().unwrap(),
                e["path"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| p.as_str().unwrap())
                    .collect(),
            )
        })
        .collect();
    assert_eq!(
        affected,
        [
            ("hier.Leaf.run", 0, vec!["hier.Leaf.run"]),
            ("hier.helper", 1, vec!["hier.Leaf.run", "hier.helper"]),
            ("hier.main", 1, vec!["hier.Leaf.run", "hier.main"]),
            (
                "hier.orphan",
                2,
                vec!["hier.Leaf.run", "hier.helper", "hier.orphan"]
            ),
        ]
    );
    assert_eq!(impact["affectedEntryPoints"], json!(["hier.main"]));
    let shallow = run(
        "analyze-change-impact",
        json!({"symbol": "hier.Leaf.run", "max_depth": 1}),
    );
    assert_eq!(shallow["affectedCount"], 3);

    // Call paths are reported caller-first with the effective callee and kind of each hop.
    let paths = run("get-call-paths", json!({"to": "hier.Leaf.run"}));
    assert_eq!(paths["pathCount"], 2);
    assert_eq!(paths["complete"], true);
    assert_eq!(
        paths["paths"][0]["nodes"],
        json!(["hier.main", "hier.Leaf.run"])
    );
    assert_eq!(paths["paths"][0]["hops"][0]["kind"], "dynamic_dispatch");
    assert_eq!(
        paths["paths"][1]["nodes"],
        json!(["hier.orphan", "hier.helper", "hier.Leaf.run"])
    );
    assert_eq!(paths["paths"][1]["length"], 2);
    assert_eq!(paths["paths"][1]["hops"][0]["callee"], "hier.helper");
    assert_eq!(paths["paths"][1]["hops"][1]["callee"], "hier.Leaf.run");
    let bounded = run(
        "get-call-paths",
        json!({"to": "hier.Leaf.run", "from": "hier.orphan"}),
    );
    assert_eq!(bounded["pathCount"], 1);
    assert_eq!(bounded["paths"][0]["from"], "hier.orphan");

    // Dead code: only the requested window is materialized, counts cover everything.
    // `make_handler` is dead too: its only call site invokes the handlers it returns.
    let dead = run("analyze-dead-code", json!({"limit": 1, "offset": 1}));
    assert_eq!(dead["deadCount"], 3);
    assert_eq!(dead["total"], 3);
    assert_eq!(dead["returned"], 1);
    assert_eq!(dead["truncated"], true);
    assert_eq!(dead["nextOffset"], 2);
    assert_eq!(dead["dead"][0]["qualifiedName"], "hier.make_handler");
    assert_eq!(dead["dead"][0]["deadSubgraphCallers"], json!([]));
    let dead_all = run("analyze-dead-code", json!({}));
    assert_eq!(dead_all["dead"][0]["qualifiedName"], "hier.helper");
    assert_eq!(
        dead_all["dead"][0]["deadSubgraphCallers"],
        json!(["hier.orphan"])
    );
    assert_eq!(dead_all["dead"][2]["qualifiedName"], "hier.orphan");
    assert_eq!(dead_all["aliveCount"], 9);

    // Distinct callers group call sites per caller before paging.
    let callers = run(
        "get-callers",
        json!({"name": "hier.Leaf.run", "distinct": true, "limit": 1}),
    );
    assert_eq!(callers["callerCount"], 2);
    assert_eq!(callers["returned"], 1);
    assert_eq!(callers["nextOffset"], 1);
    assert_eq!(callers["callers"][0]["caller"], "hier.helper");
    assert_eq!(callers["callers"][0]["siteCount"], 1);
    assert_eq!(callers["callers"][0]["callerUsr"], "test::hier.helper");

    // Search is ASCII-case-insensitive over names and qualified names and pages its matches.
    let search = run(
        "search-functions",
        json!({"query": "HANDLER", "limit": 2, "offset": 1}),
    );
    assert_eq!(search["totalMatches"], 3);
    assert_eq!(
        search["matches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["qualifiedName"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["hier.handler_b", "hier.make_handler"]
    );
    assert_eq!(
        run("search-functions", json!({"query": "HIER.mid"}))["totalMatches"],
        2
    );

    // A misspelled symbol suggests the nearest names, closest edit distance first.
    let typo = run("lookup-function", json!({"name": "hlper"}));
    assert_eq!(typo["status"], "not_found");
    assert_eq!(typo["didYouMean"][0]["qualifiedName"], "hier.helper");
    let swapped = run("lookup-function", json!({"name": "hier.handler_ab"}));
    assert_eq!(
        swapped["didYouMean"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["qualifiedName"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["hier.handler_a", "hier.handler_b"]
    );

    // Entry-point reachability closes over callees, overrides, classes and module inits.
    let reachable = megascope::query::compute_reachable_entities(&idx, &[]);
    assert!(reachable.contains("hier.Leaf.run"));
    assert!(reachable.contains("hier.Leaf"));
    assert!(reachable.contains("hier.handler_b"));
    assert!(!reachable.contains("hier.helper"));
    let with_extra =
        megascope::query::compute_reachable_entities(&idx, &["hier.orphan".to_string()]);
    assert!(with_extra.contains("hier.helper"));
    assert_eq!(with_extra.len(), reachable.len() + 2);
}

#[test]
fn test_corrupted_truncated_and_oversized_snapshots() {
    let shard = make_empty_shard("mod_a", "mod_a.py");
    let idx = ProgramIndex::from_shards(vec![shard], "/repo".to_string(), Vec::new(), Vec::new());
    let valid_bytes = serialize_snapshot(&idx).unwrap();

    // 1. Truncated header (< 48 bytes)
    assert!(deserialize_snapshot(&valid_bytes[..16]).is_err());

    // 2. Bad magic
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0] = b'X';
    assert!(deserialize_snapshot(&bad_magic).is_err());

    // 3. Excessive section count (e.g. u32::MAX)
    let mut huge_sec_count = valid_bytes.clone();
    huge_sec_count[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(
        deserialize_snapshot(&huge_sec_count)
            .unwrap_err()
            .contains("Invalid section count")
    );

    // 4. Corrupted header checksum
    let mut bad_hdr_csum = valid_bytes.clone();
    bad_hdr_csum[20] ^= 0xFF;
    assert!(
        deserialize_snapshot(&bad_hdr_csum)
            .unwrap_err()
            .contains("header checksum mismatch")
    );

    // Helper to recompute header checksum (5 sections -> header len = 40 + 5*28 + 8 = 188)
    let hdr_len = 8 + 4 + 4 + 24 + (5 * 28) + 8;
    let recompute_hdr = |buf: &mut [u8]| {
        let csum = xxh3_64(&buf[..hdr_len - 8]);
        buf[hdr_len - 8..hdr_len].copy_from_slice(&csum.to_le_bytes());
    };

    // 5. Oversized section length (> MAX_SECTION_BYTES)
    let mut oversized_len = valid_bytes.clone();
    let bogus_len: u64 = 1024 * 1024 * 1024; // 1 GiB > 512 MiB
    oversized_len[40 + 12..40 + 20].copy_from_slice(&bogus_len.to_le_bytes());
    recompute_hdr(&mut oversized_len);
    assert!(
        deserialize_snapshot(&oversized_len)
            .unwrap_err()
            .contains("exceeds maximum allowed section size")
    );

    // 6. u64 offset + length overflow
    let mut overflow_offset = valid_bytes.clone();
    overflow_offset[40 + 4..40 + 12].copy_from_slice(&u64::MAX.to_le_bytes());
    overflow_offset[40 + 12..40 + 20].copy_from_slice(&16u64.to_le_bytes());
    recompute_hdr(&mut overflow_offset);
    assert!(
        deserialize_snapshot(&overflow_offset)
            .unwrap_err()
            .contains("overflowed")
    );

    // 7. Corrupted section payload checksum
    let mut bad_payload = valid_bytes.clone();
    let last_idx = bad_payload.len() - 1;
    bad_payload[last_idx] ^= 0xFF;
    assert!(
        deserialize_snapshot(&bad_payload)
            .unwrap_err()
            .contains("Checksum mismatch in section")
    );

    // 8. Empty (0-byte) file on disk
    let empty_path =
        std::env::temp_dir().join(format!("megascope_empty_{}.pyrx", std::process::id()));
    std::fs::write(&empty_path, b"").unwrap();
    assert!(
        load_snapshot(&empty_path)
            .unwrap_err()
            .contains("empty (0 bytes)")
    );
    let _ = std::fs::remove_file(&empty_path);
}

/// A call edge from `caller` to `callee` at `line` of `file`, with context slot `context_id`.
fn link_call(caller: &str, callee: &str, file: &str, line: u32, context_id: u32) -> CallEdge {
    CallEdge {
        caller: caller.to_string(),
        callee: callee.to_string(),
        callee_raw: callee.to_string(),
        module: "app".to_string(),
        file: file.to_string(),
        line,
        column: 1,
        byte_start: 0,
        byte_end: 0,
        kind: CallEdgeKind::Direct,
        confidence: EdgeConfidence::Proven,
        execution_context: ExecutionContext::Sync,
        is_awaited: false,
        arg_constants: Vec::new(),
        passed_dict_keys: Vec::new(),
        context_id,
    }
}

#[test]
fn test_virtual_dispatch_from_explicit_base_method_usr() {
    let mut app = make_empty_shard("app", "app.cpp");
    let base = make_entity("Base::run", "run", "app", "app.cpp", EntityKind::Method);
    let mut derived = make_entity("Derived::run", "run", "app", "app.cpp", EntityKind::Method);
    // The frontend supplied the overridden method's USR without a class hierarchy.
    derived.bases.push(base.usr.clone());
    app.entities = vec![base, derived];
    let mut call = link_call("main", "Base::run", "app.cpp", 5, 0);
    call.kind = CallEdgeKind::DynamicDispatch;
    app.raw_calls.push(call);

    let index = ProgramIndex::from_shards(vec![app], "/repo".into(), vec![], vec![]);
    let callers = index.effective_callers("Derived::run");
    assert_eq!(callers.len(), 1);
    assert_eq!(callers[0].caller, "main");
    assert_eq!(callers[0].kind, CallEdgeKind::DynamicDispatch);
}

#[test]
fn test_deferred_call_resolves_returned_import_alias() {
    let mut lib = make_empty_shard("lib", "lib.py");
    lib.entities.push(make_entity(
        "lib.run",
        "run",
        "lib",
        "lib.py",
        EntityKind::Function,
    ));
    let mut app = make_empty_shard("app", "app.py");
    app.entities = vec![
        make_entity("app.main", "main", "app", "app.py", EntityKind::Function),
        make_entity("app.pick", "pick", "app", "app.py", EntityKind::Function),
    ];
    // from lib import run as handler
    // def pick(): return handler
    // def main(): pick()()
    app.import_bindings
        .insert("handler".into(), ("lib".into(), Some("run".into())));
    app.function_returns
        .insert("app.pick".into(), vec!["app.handler".into()]);
    let mut call = link_call("app.main", "app.pick", "app.py", 3, 0);
    call.kind = CallEdgeKind::FunctionPointerReturn;
    app.raw_calls.push(call);

    let index = ProgramIndex::from_shards(vec![app, lib], "/repo".into(), vec![], vec![]);
    let callees = index.effective_callees("app.main");
    assert_eq!(callees.len(), 1);
    assert_eq!(callees[0].callee, "lib.run");
    assert_eq!(callees[0].kind, CallEdgeKind::FunctionPointer);
    assert_eq!(index.effective_callers("lib.run"), callees);
}

#[test]
fn test_collapse_paths_preserves_calls_to_unindexed_targets() {
    let file = "vendor/app.py";
    let mut app = make_empty_shard("app", file);
    app.entities = vec![
        make_entity("app.poll", "poll", "app", file, EntityKind::Function),
        make_entity("app.check", "check", "app", file, EntityKind::Function),
    ];
    app.raw_calls = vec![
        link_call("app.poll", "app.check", file, 4, 0),
        link_call("app.poll", "time.sleep", file, 5, 1),
    ];

    // Only app.check has a definition inside the collapsed directory.
    let index = ProgramIndex::from_shards(vec![app], "/repo".into(), vec![], vec!["vendor".into()]);
    let callees = index.effective_callees("app.poll");
    assert_eq!(callees.len(), 1);
    assert_eq!(callees[0].callee, "time.sleep");
}

#[test]
fn test_linking_resolution_rules() {
    let method = |cls: &str, name: &str, module: &str, file: &str| {
        let mut m = make_entity(
            &format!("{cls}.{name}"),
            name,
            module,
            file,
            EntityKind::Method,
        );
        m.enclosing_class = Some(cls.to_string());
        m
    };

    // `lib`: a protocol, a base class with `__init__`/`run`/`stop`, and a vendored helper.
    let mut lib = make_empty_shard("lib", "vendor/lib.py");
    let mut proto = make_entity(
        "lib.Runner",
        "Runner",
        "lib",
        "vendor/lib.py",
        EntityKind::Class,
    );
    proto.is_protocol = true;
    let base = make_entity(
        "lib.Base",
        "Base",
        "lib",
        "vendor/lib.py",
        EntityKind::Class,
    );
    lib.entities = vec![
        proto,
        method("lib.Runner", "run", "lib", "vendor/lib.py"),
        base,
        method("lib.Base", "__init__", "lib", "vendor/lib.py"),
        method("lib.Base", "run", "lib", "vendor/lib.py"),
        method("lib.Base", "stop", "lib", "vendor/lib.py"),
        make_entity(
            "lib.helper",
            "helper",
            "lib",
            "vendor/lib.py",
            EntityKind::Function,
        ),
    ];
    lib.raw_calls = vec![link_call(
        "lib.Base.run",
        "lib.helper",
        "vendor/lib.py",
        5,
        0,
    )];

    // `app`: a subclass reached through an import alias, calling by alias, USR, `super()`,
    // inherited method name and constructor.
    let mut app = make_empty_shard("app", "src/app.py");
    let mut child = make_entity("app.Child", "Child", "app", "src/app.py", EntityKind::Class);
    child.bases = vec!["app.L.Base".to_string()];
    let mut child_run = method("app.Child", "run", "app", "src/app.py");
    child_run.bases = vec!["test::lib.Base.run".to_string()];
    let mut main_fn = make_entity(
        "app.main",
        "main",
        "app",
        "src/app.py",
        EntityKind::Function,
    );
    main_fn.dict_accesses.push(DictAccessSite {
        source_callee: Some("app.L.helper".to_string()),
        param_name: None,
        key: "k".to_string(),
        is_required_subscript: true,
        line: 3,
        column: 1,
    });
    app.entities = vec![child, child_run, main_fn];
    app.import_bindings
        .insert("L".to_string(), ("lib".to_string(), None));
    app.import_bindings.insert(
        "helper".to_string(),
        ("lib".to_string(), Some("helper".to_string())),
    );
    app.imports.push(ImportEdge {
        importer_module: "app".to_string(),
        enclosing_entity: "app.<module>".to_string(),
        target_module: String::new(),
        imported_symbol: Some("lib".to_string()),
        alias: Some("L".to_string()),
        file: "src/app.py".to_string(),
        line: 1,
        column: 1,
        byte_start: 0,
        byte_end: 10,
        is_type_checking: false,
        is_lazy: false,
        is_relative: false,
        level: 0,
    });
    app.raw_calls = vec![
        link_call("app.main", "app.L.helper", "src/app.py", 10, 0),
        link_call("app.main", "test::lib.helper", "src/app.py", 11, 1),
        link_call("app.Child.run", "super(app.Child).run", "src/app.py", 12, 2),
        link_call("app.main", "app.Child.stop", "src/app.py", 13, 3),
        link_call("app.main", "app.L.Base", "src/app.py", 14, 4),
        // Same call site twice: linked once.
        link_call("app.main", "app.helper", "src/app.py", 10, 0),
        link_call("test::app.main", "external.thing", "src/app.py", 15, 9),
    ];
    app.raw_contexts.push(CallSiteContext {
        context_id: 0,
        caller: "app.main".to_string(),
        callee: "app.L.helper".to_string(),
        file: "src/app.py".to_string(),
        line: 10,
        column: 1,
        execution_context: ExecutionContext::Sync,
        is_awaited: false,
        try_scopes: Vec::new(),
        with_scopes: Vec::new(),
        guards: vec![GuardScope {
            kind: GuardKind::Condition,
            expr: "ready".to_string(),
            in_true_branch: true,
            line: 9,
        }],
    });
    app.lock_acquisitions.insert(
        "test::app.main".to_string(),
        vec![("lock".to_string(), 10, false)],
    );

    // A second shard carrying the same `lib.helper` entity (diamond dependency).
    let mut dup = make_empty_shard("lib_dup", "vendor/lib_dup.py");
    let mut dup_helper = make_entity(
        "lib.helper",
        "helper",
        "lib",
        "vendor/lib.py",
        EntityKind::Function,
    );
    dup_helper.statement_count = 99;
    dup.entities = vec![dup_helper];

    let link = |shards: Vec<ModuleShard>, collapse: Vec<String>| {
        ProgramIndex::from_shards(
            shards,
            "/repo".to_string(),
            vec!["app:main".to_string(), "test::lib.helper".to_string()],
            collapse,
        )
    };
    let idx = link(vec![app.clone(), lib.clone(), dup.clone()], Vec::new());
    assert_eq!(
        serialize_snapshot(&idx).unwrap(),
        serialize_snapshot(&link(
            vec![dup.clone(), lib.clone(), app.clone()],
            Vec::new()
        ))
        .unwrap()
    );

    // Entities are ordered by qualified name; the first of two identical entities is kept.
    let qnames: Vec<&str> = idx
        .entities
        .iter()
        .map(|e| e.qualified_name.as_str())
        .collect();
    assert_eq!(
        qnames,
        [
            "app.Child",
            "app.Child.run",
            "app.main",
            "lib.Base",
            "lib.Base.__init__",
            "lib.Base.run",
            "lib.Base.stop",
            "lib.Runner",
            "lib.Runner.run",
            "lib.helper",
        ]
    );
    let entity = |qname: &str| &idx.entities[idx.entity_by_qname[qname]];
    assert_ne!(entity("lib.helper").statement_count, 99);
    // Configured entry points match by `module:name` and by USR.
    assert_eq!(
        entity("app.main").entry_point_kind.as_deref(),
        Some("configured")
    );
    assert!(entity("lib.helper").is_entry_point);
    assert!(!entity("lib.Base.run").is_entry_point);
    // Bases, MRO and dict-access sources are resolved through import aliases.
    assert_eq!(entity("app.Child").bases, ["lib.Base"]);
    assert_eq!(entity("app.Child").mro, ["app.Child", "lib.Base"]);
    assert_eq!(
        entity("app.main").dict_accesses[0].source_callee.as_deref(),
        Some("lib.helper")
    );
    assert_eq!(idx.subclasses["lib.Base"], ["app.Child"]);
    // `Runner` is a protocol with `run`: every other class defining `run` is a structural subtype.
    assert_eq!(idx.subclasses["lib.Runner"], ["app.Child", "lib.Base"]);
    assert_eq!(idx.method_overrides["lib.Base.run"], ["app.Child.run"]);
    assert_eq!(
        idx.method_overrides["lib.Runner.run"],
        ["app.Child.run", "lib.Base.run"]
    );
    assert_eq!(
        idx.lock_acquisitions["app.main"],
        [("lock".to_string(), 10, false)]
    );
    // `from lib` with symbol `lib` normalizes to a module import.
    assert_eq!(idx.imports[0].target_module, "lib");
    assert_eq!(idx.imports[0].imported_symbol, None);

    // Call edges: sorted by call site, deduplicated, with context ids renumbered to match.
    let edges: Vec<(&str, &str, u32, CallEdgeKind)> = idx
        .calls
        .iter()
        .map(|c| (c.caller.as_str(), c.callee.as_str(), c.line, c.kind))
        .collect();
    assert_eq!(
        edges,
        [
            ("app.main", "lib.helper", 10, CallEdgeKind::Direct),
            ("app.main", "lib.helper", 11, CallEdgeKind::Direct),
            ("app.Child.run", "lib.Base.run", 12, CallEdgeKind::Direct),
            ("app.main", "lib.Base.stop", 13, CallEdgeKind::Direct),
            ("app.main", "lib.Base", 14, CallEdgeKind::Direct),
            (
                "lib.Base",
                "lib.Base.__init__",
                14,
                CallEdgeKind::Constructor
            ),
            ("app.main", "external.thing", 15, CallEdgeKind::Direct),
            ("lib.Base.run", "lib.helper", 5, CallEdgeKind::Direct),
        ]
    );
    for (i, (edge, ctx)) in idx.calls.iter().zip(&idx.contexts).enumerate() {
        assert_eq!(edge.context_id as usize, i);
        assert_eq!(ctx.context_id as usize, i);
        assert_eq!((&ctx.caller, &ctx.callee), (&edge.caller, &edge.callee));
    }
    assert_eq!(idx.contexts.len(), idx.calls.len());
    // The raw context of slot 0 follows its edge; edges without one get a bare context.
    assert_eq!(idx.contexts[0].guards.len(), 1);
    assert!(idx.contexts[1].guards.is_empty());
    assert_eq!(idx.contexts[4].line, 14);

    // Collapsing `vendor` drops edges that both start and end inside it, and nothing else.
    let collapsed = link(vec![app, lib, dup], vec!["vendor".to_string()]);
    assert_eq!(collapsed.calls.len(), idx.calls.len() - 1);
    assert!(
        collapsed
            .calls
            .iter()
            .all(|c| !(c.caller == "lib.Base.run" && c.callee == "lib.helper"))
    );
}

#[test]
fn test_ffi_invalid_args_and_panic_safety() {
    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    let rc = catch_ffi_panic(&mut err_ptr, || {
        panic!("simulated internal panic");
    });
    assert_eq!(rc, -99);
    assert!(!err_ptr.is_null());
    // SAFETY: The panic handler transferred a NUL-terminated CString to us.
    // It remains live and unchanged until after the copy.
    let err_msg = unsafe { CStr::from_ptr(err_ptr) }
        .to_str()
        .unwrap()
        .to_string();
    megascope_string_free(err_ptr);
    assert!(err_msg.contains("Internal megascope panic: simulated internal panic"));

    // Help string formatting
    let help_ptr = megascope_format_help();
    assert!(!help_ptr.is_null());
    // SAFETY: A non-null help result owns a NUL-terminated CString, which
    // we read without mutation and free only after copying the text.
    let help_str = unsafe { CStr::from_ptr(help_ptr) }
        .to_str()
        .unwrap()
        .to_string();
    megascope_string_free(help_ptr);
    assert!(help_str.contains("get-callers"));

    // Invalid / null FFI arguments
    let mut err_ptr2: *mut c_char = std::ptr::null_mut();
    assert_eq!(
        megascope_bake_shards_json(
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            &mut err_ptr2
        ),
        ExitCode::UsageError.code()
    );
    if !err_ptr2.is_null() {
        megascope_string_free(err_ptr2);
    }
}

#[test]
fn test_parallel_input_decoding_is_order_and_thread_count_invariant() {
    let dir = std::env::temp_dir().join(format!("megascope_par_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // Four inputs: three snapshots (one sharing a module with another) and one shard JSON file.
    let shard = |i: usize| {
        let module = format!("mod_{i}");
        let file = format!("{module}.py");
        let mut s = make_empty_shard(&module, &file);
        s.entities.push(make_entity(
            &format!("{module}.f"),
            "f",
            &module,
            &file,
            EntityKind::Function,
        ));
        s
    };
    let mut inputs = Vec::new();
    for (name, members) in [("a", vec![0, 1]), ("b", vec![1, 2]), ("c", vec![3])] {
        let idx = ProgramIndex::from_shards(
            members.into_iter().map(shard).collect(),
            "/repo".to_string(),
            vec![format!("mod_0:{name}")],
            Vec::new(),
        );
        let path = dir.join(format!("{name}.mgsc"));
        save_snapshot(&path, &idx).unwrap();
        inputs.push(path);
    }
    let json_path = dir.join("extra.shard.json");
    megascope::snapshot::save_shard_json(&json_path, &shard(4)).unwrap();
    inputs.push(json_path.clone());

    let merge_bytes = |paths: &[std::path::PathBuf], threads: usize| {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        let merged = pool.install(|| merge_snapshots(paths, None, &[])).unwrap();
        serialize_snapshot(&merged).unwrap()
    };
    let expected = merge_bytes(&inputs, 1);
    let merged = deserialize_snapshot(&expected).unwrap();
    assert_eq!(merged.meta.modules.len(), 5);
    assert_eq!(
        merged.meta.configured_entry_points,
        ["mod_0:a", "mod_0:b", "mod_0:c"]
    );
    let mut reversed = inputs.clone();
    reversed.reverse();
    for threads in [1, 2, 8] {
        assert_eq!(merge_bytes(&inputs, threads), expected);
        assert_eq!(merge_bytes(&reversed, threads), expected);
    }

    // Shard files are concatenated in argument order whatever order they finish decoding in.
    let json_b = dir.join("b.shard.json");
    megascope::snapshot::save_shard_json(&json_b, &shard(7)).unwrap();
    let shards =
        megascope::snapshot::load_shards_json_files(&[json_b.clone(), json_path.clone()]).unwrap();
    assert_eq!(
        shards
            .iter()
            .map(|s| s.module_name.as_str())
            .collect::<Vec<_>>(),
        ["mod_7", "mod_4"]
    );

    // The error reported is that of the first failing input in argument order.
    let missing_1 = dir.join("missing_1.mgsc");
    let missing_2 = dir.join("missing_2.shard.json");
    let err = merge_snapshots(
        &[
            inputs[0].clone(),
            missing_1.clone(),
            inputs[1].clone(),
            missing_2.clone(),
        ],
        None,
        &[],
    )
    .unwrap_err();
    assert!(err.contains("missing_1.mgsc"), "{err}");
    let err =
        megascope::snapshot::load_shards_json_files(&[json_b, missing_2, missing_1]).unwrap_err();
    assert!(err.contains("missing_2.shard.json"), "{err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_context_managers_and_guards_pagination() {
    let mut shard = make_empty_shard("mod_a", "mod_a.py");
    let fn_a = make_entity(
        "mod_a.worker",
        "worker",
        "mod_a",
        "mod_a.py",
        EntityKind::Function,
    );
    shard.entities.push(fn_a);

    for i in 0..5u32 {
        shard.raw_calls.push(CallEdge {
            caller: "mod_a.worker".to_string(),
            callee: format!("mod_a.step_{i}"),
            callee_raw: format!("step_{i}"),
            module: "mod_a".to_string(),
            file: "mod_a.py".to_string(),
            line: 10 + i,
            column: 4,
            byte_start: 10 * i,
            byte_end: 10 * i + 5,
            kind: CallEdgeKind::Direct,
            confidence: EdgeConfidence::Proven,
            execution_context: ExecutionContext::Sync,
            is_awaited: false,
            arg_constants: Vec::new(),
            passed_dict_keys: Vec::new(),
            context_id: i,
        });
        shard.raw_contexts.push(CallSiteContext {
            context_id: i,
            caller: "mod_a.worker".to_string(),
            callee: format!("mod_a.step_{i}"),
            file: "mod_a.py".to_string(),
            line: 10 + i,
            column: 4,
            execution_context: ExecutionContext::Sync,
            is_awaited: false,
            try_scopes: Vec::new(),
            with_scopes: vec![WithScope {
                context_expr: "lock".to_string(),
                var_name: None,
                resource_kind: ResourceKind::ThreadingLock,
                lock_identity: Some("lock".to_string()),
                is_async: false,
                line: 9 + i,
            }],
            guards: vec![GuardScope {
                kind: GuardKind::Condition,
                expr: format!("ready_{i}"),
                in_true_branch: true,
                line: 8 + i,
            }],
        });
    }

    let idx = ProgramIndex::from_shards(vec![shard], "/repo".to_string(), Vec::new(), Vec::new());
    let mut args = Map::new();
    args.insert("limit".to_string(), json!(2));
    args.insert("offset".to_string(), json!(1));

    let (cm_res, cm_code) =
        execute_tool("query-context-managers", &args, &idx, IndexFreshness::Baked);
    assert_eq!(cm_code, ExitCode::Success);
    assert_eq!(cm_res["siteCount"], 5);
    assert_eq!(cm_res["total"], 5);
    assert_eq!(cm_res["returned"], 2);
    assert_eq!(cm_res["offset"], 1);
    assert_eq!(cm_res["limit"], 2);
    assert_eq!(cm_res["truncated"], true);
    assert_eq!(cm_res["hasMore"], true);
    assert_eq!(cm_res["nextOffset"], 3);
    assert_eq!(cm_res["sites"].as_array().unwrap().len(), 2);

    let (g_res, g_code) = execute_tool("query-guards", &args, &idx, IndexFreshness::Baked);
    assert_eq!(g_code, ExitCode::Success);
    assert_eq!(g_res["siteCount"], 5);
    assert_eq!(g_res["total"], 5);
    assert_eq!(g_res["returned"], 2);
    assert_eq!(g_res["offset"], 1);
    assert_eq!(g_res["limit"], 2);
    assert_eq!(g_res["truncated"], true);
    assert_eq!(g_res["hasMore"], true);
    assert_eq!(g_res["nextOffset"], 3);
    assert_eq!(g_res["sites"].as_array().unwrap().len(), 2);
}

fn make_call(caller: &str, callee: &str, line: u32, context_id: u32) -> CallEdge {
    CallEdge {
        caller: caller.to_string(),
        callee: callee.to_string(),
        callee_raw: callee.to_string(),
        module: "mod_a".to_string(),
        file: "mod_a.py".to_string(),
        line,
        column: 4,
        byte_start: 0,
        byte_end: 0,
        kind: CallEdgeKind::Direct,
        confidence: EdgeConfidence::Proven,
        execution_context: ExecutionContext::Sync,
        is_awaited: false,
        arg_constants: Vec::new(),
        passed_dict_keys: Vec::new(),
        context_id,
    }
}

/// One module whose only call site sits inside a `try`, a `with` and a guard, so every tool that
/// reads call-site contexts has something to report.
fn make_control_flow_shard() -> ModuleShard {
    let mut shard = make_empty_shard("mod_a", "mod_a.py");
    let mut worker = make_entity(
        "mod_a.worker",
        "worker",
        "mod_a",
        "mod_a.py",
        EntityKind::Function,
    );
    worker.raises.push(RaiseSite {
        exception_type: "ValueError".to_string(),
        message_expr: None,
        is_explicit: true,
        is_caught_locally: false,
        line: 3,
        column: 4,
    });
    let mut entry = make_entity(
        "mod_a.entry",
        "entry",
        "mod_a",
        "mod_a.py",
        EntityKind::AsyncFunction,
    );
    entry.is_entry_point = true;
    shard.entities.push(worker);
    shard.entities.push(entry);
    shard.entities.push(make_entity(
        "mod_a.unused",
        "unused",
        "mod_a",
        "mod_a.py",
        EntityKind::Function,
    ));
    shard
        .raw_calls
        .push(make_call("mod_a.entry", "mod_a.worker", 10, 0));
    shard
        .raw_calls
        .push(make_call("mod_a.worker", "time.sleep", 4, 1));
    shard.raw_contexts.push(CallSiteContext {
        context_id: 0,
        caller: "mod_a.entry".to_string(),
        callee: "mod_a.worker".to_string(),
        file: "mod_a.py".to_string(),
        line: 10,
        column: 4,
        execution_context: ExecutionContext::Sync,
        is_awaited: false,
        try_scopes: vec![TryScope {
            handlers: vec![HandlerScope {
                caught_types: vec!["ValueError".to_string()],
                is_bare_except: false,
                rethrows: false,
                swallows: true,
                line: 12,
            }],
            has_finally: false,
            line: 9,
        }],
        with_scopes: vec![WithScope {
            context_expr: "lock".to_string(),
            var_name: None,
            resource_kind: ResourceKind::ThreadingLock,
            lock_identity: Some("lock".to_string()),
            is_async: false,
            line: 8,
        }],
        guards: vec![GuardScope {
            kind: GuardKind::Condition,
            expr: "ready".to_string(),
            in_true_branch: true,
            line: 7,
        }],
    });
    shard.imports.push(ImportEdge {
        importer_module: "mod_a".to_string(),
        enclosing_entity: "mod_a.<module>".to_string(),
        target_module: "time".to_string(),
        imported_symbol: None,
        alias: None,
        file: "mod_a.py".to_string(),
        line: 1,
        column: 1,
        byte_start: 0,
        byte_end: 11,
        is_type_checking: false,
        is_lazy: false,
        is_relative: false,
        level: 0,
    });
    shard.channels.push(ChannelSite {
        channel_id: "bus.jobs".to_string(),
        channel_type_name: "Queue".to_string(),
        category: "queue".to_string(),
        op: ChannelOperation::Produce,
        site_function_usr: "mod_a.worker".to_string(),
        site_function_display: "mod_a.worker".to_string(),
        file: "mod_a.py".to_string(),
        line: 5,
        column: 4,
        guards: Vec::new(),
    });
    shard
}

#[test]
fn test_readme_query_table_matches_registry() {
    let (_, table) = include_str!("../README.md")
        .split_once("| Tool Verb |")
        .expect("README query table");
    let mut documented: Vec<_> = table
        .lines()
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .map(|line| line.split('|').nth(2).unwrap().trim().trim_matches('`'))
        .collect();
    let mut registered: Vec<_> = REGISTERED_TOOLS.iter().map(|tool| tool.cli_name).collect();
    documented.sort_unstable();
    registered.sort_unstable();
    assert_eq!(documented, registered);
}

#[test]
fn test_throw_propagation_limits_catches_from_one_caller_list() {
    let mut shard = make_control_flow_shard();
    let mut second = shard.raw_contexts[0].clone();
    second.context_id = 1;
    second.line = 20;
    second.try_scopes[0].handlers[0].line = 22;
    shard.raw_contexts.push(second);
    // Keep the worker's call to time.sleep outside both handlers.
    shard.raw_calls[1].context_id = 2;
    shard
        .raw_calls
        .push(make_call("mod_a.entry", "mod_a.worker", 20, 1));
    let index = ProgramIndex::from_shards(vec![shard], String::new(), vec![], vec![]);
    let query = |max_paths: usize| {
        let args = json!({"name": "mod_a.worker", "max_paths": max_paths});
        execute_tool(
            "query-throw-propagation",
            args.as_object().unwrap(),
            &index,
            IndexFreshness::Unchecked,
        )
        .0
    };

    let full = query(2);
    assert_eq!(full["pathCount"], 2);
    assert_eq!(full["paths"][0]["handlerLine"], 12);
    assert_eq!(full["paths"][1]["handlerLine"], 22);
    assert_eq!(full["complete"], true);
    assert_eq!(full["exhaustive"], true);
    assert_eq!(full["verdict"], "always_caught");

    let limited = query(1);
    assert_eq!(limited["pathCount"], 1);
    assert_eq!(limited["caughtPathCount"], 1);
    assert_eq!(limited["uncaughtPathCount"], 0);
    assert_eq!(limited["paths"], json!([full["paths"][0]]));
    assert_eq!(limited["complete"], false);
    assert_eq!(limited["exhaustive"], false);
    assert_eq!(limited["verdict"], "observed_caught");
}

#[test]
fn test_selective_section_loading_matches_full_load() {
    let idx = ProgramIndex::from_shards(
        vec![make_control_flow_shard()],
        "/repo".to_string(),
        Vec::new(),
        Vec::new(),
    );
    let bytes = serialize_snapshot(&idx).unwrap();
    let full = deserialize_snapshot(&bytes).unwrap();
    assert_eq!(full, idx);
    assert_eq!(
        deserialize_snapshot_sections(&bytes, SectionSelection::ALL).unwrap(),
        full
    );

    // Unselected payloads stay empty; selected ones equal the full decode.
    let shards_only = deserialize_snapshot_sections(&bytes, SectionSelection::SHARDS).unwrap();
    assert_eq!(shards_only.meta, full.meta);
    assert_eq!(shards_only.shards, full.shards);
    assert!(shards_only.entities.is_empty());
    assert!(shards_only.calls.is_empty());
    assert!(shards_only.contexts.is_empty());
    assert!(shards_only.entity_by_qname.is_empty());

    let graph_only = deserialize_snapshot_sections(&bytes, SectionSelection::GRAPH).unwrap();
    assert_eq!(graph_only.meta, full.meta);
    assert_eq!(graph_only.entities, full.entities);
    assert_eq!(graph_only.calls, full.calls);
    assert_eq!(graph_only.imports, full.imports);
    assert_eq!(graph_only.channels, full.channels);
    assert_eq!(graph_only.callers_by_callee, full.callers_by_callee);
    assert!(graph_only.contexts.is_empty());
    assert!(graph_only.shards.is_empty());

    let control_flow_only =
        deserialize_snapshot_sections(&bytes, SectionSelection::CONTROL_FLOW).unwrap();
    assert_eq!(control_flow_only.contexts, full.contexts);
    assert!(control_flow_only.entities.is_empty());
    assert!(control_flow_only.shards.is_empty());

    let meta_only = deserialize_snapshot_sections(&bytes, SectionSelection::META).unwrap();
    assert_eq!(meta_only.meta, full.meta);
    assert!(meta_only.entities.is_empty());
    assert!(meta_only.contexts.is_empty());
    assert!(meta_only.shards.is_empty());

    // Every registered tool answers from its declared sections exactly as from a full load.
    let cases: Vec<(&str, Value)> = vec![
        ("get_callers", json!({"name": "mod_a.worker"})),
        ("get_callees", json!({"name": "mod_a.entry"})),
        ("get_call_paths", json!({"to": "time.sleep"})),
        ("get_call_hierarchy", json!({"name": "mod_a.worker"})),
        ("get_import_graph", json!({})),
        ("get_import_chains", json!({"to": "time"})),
        ("query_throw_propagation", json!({"name": "mod_a.worker"})),
        ("query_nearest_catches", json!({"name": "mod_a.worker"})),
        ("query_async_hazards", json!({})),
        ("query_context_managers", json!({})),
        ("query_guards", json!({})),
        ("list_channels", json!({})),
        ("query_channel", json!({"channel": "bus.jobs"})),
        (
            "query_channels_for_function",
            json!({"name": "mod_a.worker"}),
        ),
        ("analyze_dead_code", json!({})),
        ("analyze_change_impact", json!({"symbol": "mod_a.worker"})),
        ("search_functions", json!({"query": "work"})),
        ("lookup_function", json!({"name": "mod_a.worker"})),
        ("list_entry_points", json!({})),
        ("graph_summary", json!({})),
    ];
    for tool in REGISTERED_TOOLS {
        assert!(
            cases.iter().any(|(name, _)| *name == tool.name),
            "no section-selection case for tool '{}'",
            tool.name
        );
    }
    for (tool, args) in &cases {
        let args = args.as_object().unwrap();
        let expected = execute_tool(tool, args, &full, IndexFreshness::Unchecked);
        assert_eq!(expected.1, ExitCode::Success, "tool '{tool}' found nothing");
        let selected = deserialize_snapshot_sections(&bytes, tool_sections(tool)).unwrap();
        assert_eq!(
            execute_tool(tool, args, &selected, IndexFreshness::Unchecked),
            expected,
            "tool '{tool}' answers differently from its declared sections"
        );
        // The fixture makes call-site contexts observable to every tool that declares them.
        if tool_sections(tool).control_flow {
            assert_ne!(
                execute_tool(tool, args, &graph_only, IndexFreshness::Unchecked),
                expected,
                "tool '{tool}' declares control flow but does not depend on it here"
            );
        }
    }
    assert_eq!(tool_sections("get-callers"), SectionSelection::GRAPH);
    assert_eq!(tool_sections("query-guards"), SectionSelection::QUERY);
    assert_eq!(tool_sections("no-such-tool"), SectionSelection::QUERY);

    // A corrupted section fails its checksum even when it is not selected.
    let mut bad_shards = bytes.clone();
    let last_idx = bad_shards.len() - 1;
    bad_shards[last_idx] ^= 0xFF;
    for selection in [
        SectionSelection::META,
        SectionSelection::GRAPH,
        SectionSelection::QUERY,
    ] {
        assert!(
            deserialize_snapshot_sections(&bad_shards, selection)
                .unwrap_err()
                .contains("Checksum mismatch in section")
        );
    }

    // Merging snapshot files links the same index as linking their shards directly.
    let tmp = std::env::temp_dir();
    let pid = std::process::id();
    let snap_a = tmp.join(format!("megascope_sel_a_{pid}.mgsc"));
    let snap_b = tmp.join(format!("megascope_sel_b_{pid}.mgsc"));
    let mut shard_b = make_empty_shard("mod_b", "mod_b.py");
    shard_b.entities.push(make_entity(
        "mod_b.helper",
        "helper",
        "mod_b",
        "mod_b.py",
        EntityKind::Function,
    ));
    let idx_b = ProgramIndex::from_shards(
        vec![shard_b.clone()],
        "/repo".to_string(),
        Vec::new(),
        Vec::new(),
    );
    save_snapshot(&snap_a, &idx).unwrap();
    save_snapshot(&snap_b, &idx_b).unwrap();
    assert_eq!(
        load_snapshot_sections(&snap_a, SectionSelection::ALL).unwrap(),
        load_snapshot(&snap_a).unwrap()
    );
    let merged = merge_snapshots(&[snap_a.clone(), snap_b.clone()], None, &[]).unwrap();
    let linked = ProgramIndex::from_shards(
        vec![make_control_flow_shard(), shard_b],
        "/repo".to_string(),
        Vec::new(),
        Vec::new(),
    );
    assert_eq!(
        serialize_snapshot(&merged).unwrap(),
        serialize_snapshot(&linked).unwrap()
    );
    let _ = std::fs::remove_file(&snap_a);
    let _ = std::fs::remove_file(&snap_b);
}

#[test]
fn test_atomic_write_never_opens_a_claimed_temp_name() {
    let dir = std::env::temp_dir().join(format!("megascope_tmpname_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Another writer already holds the name this write would pick first (same process id, same
    // content tag): its file is left alone and the write still lands.
    let dest = dir.join("out.bin");
    let bytes = b"payload written through write_file_atomically";
    let claimed = dir.join(format!(
        ".out.bin.tmp.{}.{:08x}",
        std::process::id(),
        xxh3_64(bytes)
    ));
    std::fs::write(&claimed, b"another writer's bytes").unwrap();
    megascope::snapshot::write_file_atomically(&dest, bytes).unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), bytes);
    assert_eq!(std::fs::read(&claimed).unwrap(), b"another writer's bytes");
    std::fs::remove_file(&claimed).unwrap();

    // A write that cannot be published (the destination is a non-empty directory) reports the
    // failure and leaves no temporary file behind.
    let blocked = dir.join("blocked");
    std::fs::create_dir_all(blocked.join("child")).unwrap();
    let err = megascope::snapshot::write_file_atomically(&blocked, bytes).unwrap_err();
    assert!(err.contains("rename"), "unexpected error: {err}");
    let leftovers: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp."))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temp files left behind: {leftovers:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_inline_suppression_at_u32_max_does_not_overflow_or_wrap() {
    let mut shard = make_empty_shard("mod_a", "mod_a.py");
    shard.inline_suppressions.push(InlineSuppression {
        line: u32::MAX,
        checks: vec!["dead-code".to_string()],
    });
    let idx = ProgramIndex::from_shards(vec![shard], "/repo".to_string(), Vec::new(), Vec::new());
    let decoded = deserialize_snapshot(&serialize_snapshot(&idx).unwrap()).unwrap();

    assert!(decoded.is_suppressed("mod_a.py", u32::MAX, "dead-code"));
    assert!(!decoded.is_suppressed("mod_a.py", 0, "dead-code"));
    assert!(!decoded.is_suppressed("mod_a.py", 1, "dead-code"));
}

#[test]
fn test_unified_diff_extreme_hunk_offset_saturates_without_overflow() {
    let patch = "\
--- a/mod_a.py
+++ b/mod_a.py
@@ -1,1 +4294967295,2 @@
-old
+new
";
    let ranges = megascope::diff::parse_unified_diff(patch);
    assert_eq!(ranges["mod_a.py"], [(u32::MAX, u32::MAX)]);

    let mut shard = make_empty_shard("mod_a", "mod_a.py");
    let mut fn_tail = make_entity(
        "mod_a.tail",
        "tail",
        "mod_a",
        "mod_a.py",
        EntityKind::Function,
    );
    fn_tail.line = u32::MAX - 1;
    fn_tail.end_line = u32::MAX;
    shard.entities.push(fn_tail);
    let idx = ProgramIndex::from_shards(vec![shard], "/repo".to_string(), Vec::new(), Vec::new());

    let args = json!({"patch": patch});
    let (resp, code) = execute_tool(
        "analyze-change-impact",
        args.as_object().unwrap(),
        &idx,
        IndexFreshness::Baked,
    );
    assert_eq!(code, ExitCode::Success);
    assert_eq!(resp["affectedCount"], 1);
    assert_eq!(resp["affectedEntities"][0]["qualifiedName"], "mod_a.tail");
}

#[test]
fn test_ffi_invalid_utf8_arguments_report_usage_error() {
    let shard = make_empty_shard("mod_a", "mod_a.py");
    let shards_c = CString::new(serde_json::to_string(&shard).unwrap()).unwrap();
    let bad_utf8: &[u8] = b"bad_\xff_utf8\0";
    let bad_ptr = bad_utf8.as_ptr().cast::<c_char>();

    let take_cstr = |ptr: *mut c_char| -> String {
        assert!(!ptr.is_null(), "expected non-null error message");
        // SAFETY: The FFI function wrote an owned, NUL-terminated CString
        // into the output slot; we copy its bytes before freeing it once.
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        megascope_string_free(ptr);
        s
    };

    let unused_out_c = c"/nonexistent_megascope_ffi_utf8_test/out.mgsc";

    // 1. Invalid UTF-8 `meta_json` in `megascope_bake_shards_json`
    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    let rc = megascope_bake_shards_json(
        shards_c.as_ptr(),
        bad_ptr,
        unused_out_c.as_ptr(),
        &mut err_ptr,
    );
    assert_eq!(rc, ExitCode::UsageError.code());
    assert!(take_cstr(err_ptr).contains("Invalid UTF-8"));

    // 2. Invalid UTF-8 `meta_json` in `megascope_merge_snapshots`
    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    let rc = megascope_merge_snapshots(
        c"[\"missing_input.mgsc\"]".as_ptr(),
        unused_out_c.as_ptr(),
        bad_ptr,
        &mut err_ptr,
    );
    assert_eq!(rc, ExitCode::UsageError.code());
    assert!(take_cstr(err_ptr).contains("Invalid UTF-8"));

    // 3. Invalid UTF-8 `verb` in `megascope_run_verb_json`
    let mut out_ptr: *mut c_char = std::ptr::null_mut();
    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    let rc = megascope_run_verb_json(
        bad_ptr,
        std::ptr::null(),
        std::ptr::null(),
        std::ptr::null(),
        &mut out_ptr,
        &mut err_ptr,
    );
    assert_eq!(rc, ExitCode::UsageError.code());
    assert!(out_ptr.is_null());
    assert!(take_cstr(err_ptr).contains("Invalid UTF-8"));

    // 4. Invalid UTF-8 `index_path` must not silently fall back to `shards_json`
    let mut out_ptr: *mut c_char = std::ptr::null_mut();
    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    let rc = megascope_run_verb_json(
        c"graph-summary".as_ptr(),
        c"{}".as_ptr(),
        bad_ptr,
        shards_c.as_ptr(),
        &mut out_ptr,
        &mut err_ptr,
    );
    assert_eq!(rc, ExitCode::UsageError.code());
    assert!(out_ptr.is_null());
    assert!(take_cstr(err_ptr).contains("Invalid UTF-8"));

    // 5. Invalid UTF-8 `index_path` for `info` must report UsageError, not missing input
    let mut out_ptr: *mut c_char = std::ptr::null_mut();
    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    let rc = megascope_run_verb_json(
        c"info".as_ptr(),
        c"{}".as_ptr(),
        bad_ptr,
        std::ptr::null(),
        &mut out_ptr,
        &mut err_ptr,
    );
    assert_eq!(rc, ExitCode::UsageError.code());
    assert!(out_ptr.is_null());
    assert!(take_cstr(err_ptr).contains("Invalid UTF-8"));

    // 6. Invalid UTF-8 `shards_json` must report UsageError, not missing input
    let mut out_ptr: *mut c_char = std::ptr::null_mut();
    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    let rc = megascope_run_verb_json(
        c"graph-summary".as_ptr(),
        c"{}".as_ptr(),
        std::ptr::null(),
        bad_ptr,
        &mut out_ptr,
        &mut err_ptr,
    );
    assert_eq!(rc, ExitCode::UsageError.code());
    assert!(out_ptr.is_null());
    assert!(take_cstr(err_ptr).contains("Invalid UTF-8"));
}

#[test]
fn test_module_alias_receiver_and_super_alias_resolution() {
    let method = |cls: &str, name: &str, module: &str, file: &str| {
        let mut m = make_entity(
            &format!("{cls}.{name}"),
            name,
            module,
            file,
            EntityKind::Method,
        );
        m.enclosing_class = Some(cls.to_string());
        m
    };

    let mut lib = make_empty_shard("pkg.lib", "pkg/lib.py");
    let base = make_entity(
        "pkg.lib.Base",
        "Base",
        "pkg.lib",
        "pkg/lib.py",
        EntityKind::Class,
    );
    let mut sub = make_entity(
        "pkg.lib.Sub",
        "Sub",
        "pkg.lib",
        "pkg/lib.py",
        EntityKind::Class,
    );
    sub.bases = vec!["pkg.lib.Base".to_string()];
    lib.entities = vec![
        base,
        method("pkg.lib.Base", "run", "pkg.lib", "pkg/lib.py"),
        method("pkg.lib.Base", "stop", "pkg.lib", "pkg/lib.py"),
        sub,
        method("pkg.lib.Sub", "run", "pkg.lib", "pkg/lib.py"),
    ];

    let mut app = make_empty_shard("pkg.app", "pkg/app.py");
    app.entities = vec![make_entity(
        "pkg.app.main",
        "main",
        "pkg.app",
        "pkg/app.py",
        EntityKind::Function,
    )];
    // `import pkg.lib as L` and `from pkg.lib import Sub as AliasSub`
    app.import_bindings
        .insert("L".to_string(), ("pkg.lib".to_string(), None));
    app.import_bindings.insert(
        "AliasSub".to_string(),
        ("pkg.lib".to_string(), Some("Sub".to_string())),
    );
    app.raw_calls = vec![
        // Direct method on class reached through module alias (`L.Base.run`)
        link_call("pkg.app.main", "pkg.app.L.Base.run", "pkg/app.py", 10, 0),
        // Inherited method on subclass reached through module alias (`L.Sub.stop` -> `pkg.lib.Base.stop`)
        link_call("pkg.app.main", "pkg.app.L.Sub.stop", "pkg/app.py", 11, 1),
        // `super(AliasSub, self).run()` using an imported class alias
        link_call(
            "pkg.app.main",
            "super(pkg.app.AliasSub).run",
            "pkg/app.py",
            12,
            2,
        ),
    ];

    let idx =
        ProgramIndex::from_shards(vec![lib, app], "/repo".to_string(), Vec::new(), Vec::new());
    let targets: Vec<(&str, u32)> = idx
        .calls
        .iter()
        .map(|c| (c.callee.as_str(), c.line))
        .collect();
    assert_eq!(
        targets,
        [
            ("pkg.lib.Base.run", 10),
            ("pkg.lib.Base.stop", 11),
            ("pkg.lib.Base.run", 12),
        ]
    );
}

#[test]
fn test_inherited_protocol_and_transitive_virtual_method_overrides() {
    // 1. Structural Protocol satisfied via inherited methods (`BaseReader.read` + `Buffered.write`,
    // plus `FastBuffered(Buffered)` overriding `read` while inheriting `write`).
    let mut py = make_empty_shard("hier", "hier.py");
    let mut stream = hier_class("Stream");
    stream.is_protocol = true;
    let base_reader = hier_class("BaseReader");
    let mut buffered = hier_class("Buffered");
    buffered.bases = vec!["hier.BaseReader".to_string()];
    let mut fast = hier_class("FastBuffered");
    fast.bases = vec!["hier.Buffered".to_string()];

    py.entities = vec![
        stream,
        hier_method("Stream", "read"),
        hier_method("Stream", "write"),
        base_reader,
        hier_method("BaseReader", "read"),
        buffered,
        hier_method("Buffered", "write"),
        fast,
        hier_method("FastBuffered", "read"),
        make_entity(
            "hier.consume",
            "consume",
            "hier",
            "hier.py",
            EntityKind::Function,
        ),
    ];
    py.raw_calls = vec![
        hier_call(
            "hier.consume",
            "hier.Stream.read",
            10,
            CallEdgeKind::BoundMethod,
        ),
        hier_call(
            "hier.consume",
            "hier.Stream.write",
            11,
            CallEdgeKind::BoundMethod,
        ),
    ];

    // 2. Three-level C++ virtual method override chain linked solely by direct base method USRs.
    let mut cpp = make_empty_shard("app", "app.cpp");
    let v_base = make_entity("Base::run", "run", "app", "app.cpp", EntityKind::Method);
    let mut v_mid = make_entity("Mid::run", "run", "app", "app.cpp", EntityKind::Method);
    v_mid.bases.push(v_base.usr.clone());
    let mut v_leaf = make_entity("Leaf::run", "run", "app", "app.cpp", EntityKind::Method);
    v_leaf.bases.push(v_mid.usr.clone());
    cpp.entities = vec![
        v_base,
        v_mid,
        v_leaf,
        make_entity(
            "app::entry",
            "entry",
            "app",
            "app.cpp",
            EntityKind::Function,
        ),
    ];
    let mut vcall = link_call("app::entry", "Base::run", "app.cpp", 20, 0);
    vcall.kind = CallEdgeKind::DynamicDispatch;
    cpp.raw_calls.push(vcall);

    let idx = ProgramIndex::from_shards(vec![py, cpp], "/repo".to_string(), Vec::new(), Vec::new());

    // BaseReader alone lacks `write`, while Buffered and FastBuffered provide both `read` and `write`.
    assert_eq!(
        idx.subclasses["hier.Stream"],
        ["hier.Buffered", "hier.FastBuffered"]
    );
    assert_eq!(
        idx.method_overrides["hier.Stream.read"],
        ["hier.BaseReader.read", "hier.FastBuffered.read"]
    );
    assert_eq!(
        idx.method_overrides["hier.Stream.write"],
        ["hier.Buffered.write"]
    );

    // Transitive explicit virtual method USRs reach `Leaf::run` from a call to `Base::run`.
    assert_eq!(idx.method_overrides["Base::run"], ["Leaf::run", "Mid::run"]);
    let leaf_callers = idx.effective_callers("Leaf::run");
    assert_eq!(leaf_callers.len(), 1);
    assert_eq!(leaf_callers[0].caller, "app::entry");
    assert!(
        idx.effective_callees("app::entry")
            .iter()
            .any(|e| e.callee == "Leaf::run" && e.kind == CallEdgeKind::DynamicDispatch)
    );
}

#[test]
fn test_entry_point_method_marks_enclosing_class_and_bases_reachable() {
    let mut shard = make_empty_shard("tests.test_suite", "tests/test_suite.py");
    let base_cls = make_entity(
        "tests.test_suite.BaseCase",
        "BaseCase",
        "tests.test_suite",
        "tests/test_suite.py",
        EntityKind::Class,
    );
    let mut suite_cls = make_entity(
        "tests.test_suite.TestAuth",
        "TestAuth",
        "tests.test_suite",
        "tests/test_suite.py",
        EntityKind::Class,
    );
    suite_cls.bases = vec!["tests.test_suite.BaseCase".to_string()];

    let mut test_method = make_entity(
        "tests.test_suite.TestAuth.test_login",
        "test_login",
        "tests.test_suite",
        "tests/test_suite.py",
        EntityKind::Method,
    );
    test_method.enclosing_class = Some("tests.test_suite.TestAuth".to_string());
    test_method.is_entry_point = true;
    test_method.entry_point_kind = Some("pytest".to_string());

    let unused_cls = make_entity(
        "tests.test_suite.UnusedHelper",
        "UnusedHelper",
        "tests.test_suite",
        "tests/test_suite.py",
        EntityKind::Class,
    );

    shard.entities = vec![base_cls, suite_cls, test_method, unused_cls];
    let idx = ProgramIndex::from_shards(vec![shard], "/repo".to_string(), Vec::new(), Vec::new());

    let reachable = megascope::query::compute_reachable_entities(&idx, &[]);
    assert!(reachable.contains("tests.test_suite.TestAuth.test_login"));
    assert!(reachable.contains("tests.test_suite.TestAuth"));
    assert!(reachable.contains("tests.test_suite.BaseCase"));
    assert!(!reachable.contains("tests.test_suite.UnusedHelper"));

    let (dead_resp, code) = execute_tool(
        "analyze-dead-code",
        &Map::new(),
        &idx,
        IndexFreshness::Baked,
    );
    assert_eq!(code, ExitCode::Success);
    let dead_names: Vec<&str> = dead_resp["dead"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["qualifiedName"].as_str().unwrap())
        .collect();
    assert_eq!(dead_names, ["tests.test_suite.UnusedHelper"]);
}

#[test]
fn test_import_chains_reports_incomplete_only_when_max_depth_drops_unfollowed_imports() {
    let import_edge =
        |from: &str, to: &str, file: &str, line: u32, type_checking: bool| ImportEdge {
            importer_module: from.to_string(),
            enclosing_entity: format!("{from}.<module>"),
            target_module: to.to_string(),
            imported_symbol: None,
            alias: None,
            file: file.to_string(),
            line,
            column: 1,
            byte_start: 0,
            byte_end: 10,
            is_type_checking: type_checking,
            is_lazy: false,
            is_relative: false,
            level: 0,
        };

    let mut sa = make_empty_shard("mod_a", "mod_a.py");
    let mut sb = make_empty_shard("mod_b", "mod_b.py");
    let sc = make_empty_shard("mod_c", "mod_c.py");
    let mut sd = make_empty_shard("mod_d", "mod_d.py");
    let mut se = make_empty_shard("mod_e", "mod_e.py");

    // `mod_a -> mod_b -> mod_c` (plus direct `mod_a -> mod_c`), while `mod_b` also has a
    // TYPE_CHECKING-only edge; separately `mod_d <-> mod_e` forms a closed 2-cycle.
    sa.imports = vec![
        import_edge("mod_a", "mod_b", "mod_a.py", 1, false),
        import_edge("mod_a", "mod_c", "mod_a.py", 2, false),
    ];
    sb.imports = vec![
        import_edge("mod_b", "mod_c", "mod_b.py", 1, false),
        import_edge("mod_b", "typing_only", "mod_b.py", 2, true),
    ];
    sd.imports = vec![import_edge("mod_d", "mod_e", "mod_d.py", 1, false)];
    se.imports = vec![
        import_edge("mod_e", "mod_d", "mod_e.py", 1, false),
        import_edge("mod_e", "typing_only", "mod_e.py", 2, true),
    ];

    let idx = ProgramIndex::from_shards(
        vec![sa, sb, sc, sd, se],
        "/repo".to_string(),
        Vec::new(),
        Vec::new(),
    );
    let run = |args: Value| {
        execute_tool(
            "get-import-chains",
            args.as_object().unwrap(),
            &idx,
            IndexFreshness::Baked,
        )
        .0
    };

    // At max_depth = 1, `mod_a -> mod_c` is found, but `mod_b -> mod_c` is left unfollowed.
    let shallow = run(json!({"from": "mod_a", "to": "mod_c", "max_depth": 1}));
    assert_eq!(shallow["chainCount"], 1);
    assert_eq!(shallow["complete"], false);
    assert_eq!(shallow["exhaustive"], false);

    // At max_depth = 2, `mod_c` has no outgoing imports, so nothing was left unfollowed.
    let full = run(json!({"from": "mod_a", "to": "mod_c", "max_depth": 2}));
    assert_eq!(full["chainCount"], 2);
    assert_eq!(full["complete"], true);
    assert_eq!(full["exhaustive"], true);

    // At max_depth = 1 from `mod_d`, `mod_e`'s only runtime import returns to already-visited
    // `mod_d` (and its TYPE_CHECKING import is excluded), so nothing was dropped.
    let closed_cycle = run(json!({"from": "mod_d", "to": "mod_c", "max_depth": 1}));
    assert_eq!(closed_cycle["chainCount"], 0);
    assert_eq!(closed_cycle["complete"], true);
    assert_eq!(closed_cycle["exhaustive"], true);

    // Enabling `include_type_checking` makes `mod_e -> typing_only` an unfollowed import at depth 1.
    let with_tc = run(json!({
        "from": "mod_d",
        "to": "mod_c",
        "max_depth": 1,
        "include_type_checking": true
    }));
    assert_eq!(with_tc["chainCount"], 0);
    assert_eq!(with_tc["complete"], false);
    assert_eq!(with_tc["exhaustive"], false);
}

#[test]
fn test_call_paths_reports_incomplete_only_when_visit_limit_drops_expandable_caller() {
    let build_index = |edges: &[(&str, &str, u32)], names: &[&str]| {
        let mut shard = make_empty_shard("hier", "hier.py");
        shard.entities = names
            .iter()
            .map(|n| {
                make_entity(
                    &format!("hier.{n}"),
                    n,
                    "hier",
                    "hier.py",
                    EntityKind::Function,
                )
            })
            .collect();
        shard.raw_calls = edges
            .iter()
            .map(|(caller, callee, line)| {
                hier_call(
                    &format!("hier.{caller}"),
                    &format!("hier.{callee}"),
                    *line,
                    CallEdgeKind::Direct,
                )
            })
            .collect();
        ProgramIndex::from_shards(vec![shard], "/repo".to_string(), Vec::new(), Vec::new())
    };

    // 1. 3-branch diamond: `start -> mid -> {c1, c2, c3} -> target`.
    // The 2-visit cap on `mid` keeps 2 paths and must mark `complete`/`exhaustive` false.
    let diamond = build_index(
        &[
            ("start", "mid", 10),
            ("mid", "c1", 20),
            ("mid", "c2", 21),
            ("mid", "c3", 22),
            ("c1", "target", 30),
            ("c2", "target", 31),
            ("c3", "target", 32),
        ],
        &["start", "mid", "c1", "c2", "c3", "target"],
    );
    let (bounded, code) = execute_tool(
        "get-call-paths",
        json!({"from": "hier.start", "to": "hier.target"})
            .as_object()
            .unwrap(),
        &diamond,
        IndexFreshness::Baked,
    );
    assert_eq!(code, ExitCode::Success);
    assert_eq!(bounded["pathCount"], 2);
    assert_eq!(bounded["complete"], false);
    assert_eq!(bounded["exhaustive"], false);

    // Without `--from`, a root caller (`root`) with 3 paths to `target` also loses its 3rd path.
    let root_diamond = build_index(
        &[
            ("root", "c1", 20),
            ("root", "c2", 21),
            ("root", "c3", 22),
            ("c1", "target", 30),
            ("c2", "target", 31),
            ("c3", "target", 32),
        ],
        &["root", "c1", "c2", "c3", "target"],
    );
    let (unanchored, code) = execute_tool(
        "get-call-paths",
        json!({"to": "hier.target"}).as_object().unwrap(),
        &root_diamond,
        IndexFreshness::Baked,
    );
    assert_eq!(code, ExitCode::Success);
    assert_eq!(unanchored["pathCount"], 2);
    assert_eq!(unanchored["complete"], false);
    assert_eq!(unanchored["exhaustive"], false);

    // 2. Nothing dropped: `mid` reaches `*vc == 2` via `c1` and `c2`, and its 3rd encounter is
    // either already on the current path (`mid -> c1 -> mid`) or `dead_hub` (`!= start`) whose
    // only caller `target` is already on the current path.
    let closed = build_index(
        &[
            ("start", "mid", 10),
            ("mid", "c1", 20),
            ("mid", "c2", 21),
            ("c1", "target", 30),
            ("c2", "target", 31),
            ("c1", "mid", 32),
            ("target", "dead_hub", 40),
            ("dead_hub", "c1", 41),
            ("dead_hub", "c2", 42),
            ("dead_hub", "d3", 43),
            ("d3", "target", 44),
        ],
        &["start", "mid", "c1", "c2", "dead_hub", "d3", "target"],
    );
    let (exact, code) = execute_tool(
        "get-call-paths",
        json!({"from": "hier.start", "to": "hier.target"})
            .as_object()
            .unwrap(),
        &closed,
        IndexFreshness::Baked,
    );
    assert_eq!(code, ExitCode::Success);
    assert_eq!(exact["pathCount"], 2);
    assert_eq!(exact["complete"], true);
    assert_eq!(exact["exhaustive"], true);
}
