use megascope::diff::compute_semantic_diff;
use megascope::ffi::{
    catch_ffi_panic, megascope_bake_shards_json, megascope_format_help, megascope_merge_snapshots,
    megascope_run_verb_json, megascope_string_free,
};
use megascope::graph::ProgramIndex;
use megascope::model::*;
use megascope::query::execute_tool;
use megascope::snapshot::{
    deserialize_snapshot, load_snapshot, merge_snapshots, save_snapshot, serialize_snapshot,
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
    let _ = save_snapshot(&snap1, &loaded1);
    let _ = merge_snapshots(&[snap1, snap2], None, &[]).unwrap();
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

#[test]
fn test_ffi_invalid_args_and_panic_safety() {
    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    let rc = catch_ffi_panic(&mut err_ptr, || {
        panic!("simulated internal panic");
    });
    assert_eq!(rc, -99);
    assert!(!err_ptr.is_null());
    let err_msg = unsafe { CStr::from_ptr(err_ptr) }
        .to_str()
        .unwrap()
        .to_string();
    megascope_string_free(err_ptr);
    assert!(err_msg.contains("Internal megascope panic: simulated internal panic"));

    // Help string formatting
    let help_ptr = megascope_format_help();
    assert!(!help_ptr.is_null());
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
