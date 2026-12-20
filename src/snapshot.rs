use crate::graph::ProgramIndex;
use crate::model::*;
use memmap2::Mmap;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use xxhash_rust::xxh3::xxh3_64;

pub const PYRX_MAGIC: &[u8; 8] = b"PYRX\x00\x01\x00\x00";
pub const PYRX_FORMAT_VERSION: u32 = 1;
pub const MAX_SECTION_COUNT: usize = 64;
pub const MAX_SECTION_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SectionKind {
    Meta = 1,
    Strings = 2,
    Graph = 3,
    ControlFlow = 4,
    Shards = 5,
}

impl SectionKind {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::Meta),
            2 => Some(Self::Strings),
            3 => Some(Self::Graph),
            4 => Some(Self::ControlFlow),
            5 => Some(Self::Shards),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Meta => "meta",
            Self::Strings => "strings",
            Self::Graph => "graph",
            Self::ControlFlow => "control_flow",
            Self::Shards => "shards",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderSummary {
    pub module_count: u32,
    pub entity_count: u32,
    pub call_edge_count: u32,
    pub import_edge_count: u32,
    pub context_count: u32,
    pub schema_count: u32,
}

#[derive(Clone, Debug)]
pub struct SectionEntry {
    pub kind: SectionKind,
    pub offset: u64,
    pub length: u64,
    pub checksum: u64,
}

/// Selects which payload sections a snapshot load decodes into the returned `ProgramIndex`.
///
/// Every section's checksum is verified regardless of the selection; a section that is not
/// selected is left empty in the index instead of being parsed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SectionSelection {
    /// Entities, call and import edges, schemas, class hierarchy and the other linked tables.
    pub graph: bool,
    /// Call-site contexts (`ProgramIndex::contexts`).
    pub control_flow: bool,
    /// Retained module shards (`ProgramIndex::shards`), the input of `merge_snapshots`.
    pub shards: bool,
}

impl SectionSelection {
    /// Every section: the complete `ProgramIndex`.
    pub const ALL: Self = Self {
        graph: true,
        control_flow: true,
        shards: true,
    };
    /// Snapshot metadata only.
    pub const META: Self = Self {
        graph: false,
        control_flow: false,
        shards: false,
    };
    /// The linked graph without call-site contexts.
    pub const GRAPH: Self = Self {
        graph: true,
        control_flow: false,
        shards: false,
    };
    /// Call-site contexts without the linked graph.
    pub const CONTROL_FLOW: Self = Self {
        graph: false,
        control_flow: true,
        shards: false,
    };
    /// The linked graph and its call-site contexts: everything a query tool can read.
    pub const QUERY: Self = Self {
        graph: true,
        control_flow: true,
        shards: false,
    };
    /// The retained module shards only.
    pub const SHARDS: Self = Self {
        graph: false,
        control_flow: false,
        shards: true,
    };

    /// Sections read by `dump --section <section>`.
    pub fn for_dump(section: &str) -> Self {
        match section {
            "meta" => Self::META,
            "entities" | "calls" | "graph" | "imports" | "channels" => Self::GRAPH,
            "control-flow" | "control_flow" => Self::CONTROL_FLOW,
            _ => Self::QUERY,
        }
    }
}

/// Accepts a JSON array of strings without materializing it.
struct StringArrayShape;

impl<'de> Deserialize<'de> for StringArrayShape {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ElementShape;
        impl<'de> Deserialize<'de> for ElementShape {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct ElementVisitor;
                impl serde::de::Visitor<'_> for ElementVisitor {
                    type Value = ElementShape;
                    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                        f.write_str("a string")
                    }
                    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<ElementShape, E> {
                        Ok(ElementShape)
                    }
                }
                deserializer.deserialize_str(ElementVisitor)
            }
        }
        struct ArrayVisitor;
        impl<'de> serde::de::Visitor<'de> for ArrayVisitor {
            type Value = StringArrayShape;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a sequence")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<StringArrayShape, A::Error> {
                while seq.next_element::<ElementShape>()?.is_some() {}
                Ok(StringArrayShape)
            }
        }
        deserializer.deserialize_seq(ArrayVisitor)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct GraphSectionPayload {
    entities: Vec<EntityNode>,
    calls: Vec<CallEdge>,
    imports: Vec<ImportEdge>,
    schemas: Vec<ClassSchema>,
    env_accesses: Vec<EnvAccess>,
    subclasses: std::collections::BTreeMap<String, Vec<String>>,
    method_overrides: std::collections::BTreeMap<String, Vec<String>>,
    suppressions_by_file: std::collections::BTreeMap<String, Vec<InlineSuppression>>,
    lock_acquisitions: std::collections::BTreeMap<String, Vec<(String, u32, bool)>>,
    await_under_threading_lock: Vec<(String, String, u32, u32)>,
    #[serde(default)]
    channels: Vec<ChannelSite>,
    #[serde(default)]
    function_returns: std::collections::BTreeMap<String, Vec<String>>,
}

/// Resolves the snapshot index path using `--index` -> `$MEGASCOPE_INDEX` / `$PYRX_INDEX` / `$PYREX_INDEX` -> `<project-root>/.megascope/megascope.mgsc` -> `./.megascope/megascope.mgsc`.
pub fn resolve_index_path(explicit: Option<&Path>, project_root: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_p) = std::env::var("MEGASCOPE_INDEX")
        .or_else(|_| std::env::var("PYRX_INDEX"))
        .or_else(|_| std::env::var("PYREX_INDEX"))
    {
        if !env_p.trim().is_empty() {
            return PathBuf::from(env_p);
        }
    }
    if let Some(root) = project_root {
        for (dir, file) in [
            (".megascope", "megascope.mgsc"),
            (".pyrx", "megascope.pyrx"),
            (".pyrex", "megascope.pyrx"),
        ] {
            let candidate = root.join(dir).join(file);
            if candidate.is_file() {
                return candidate;
            }
        }
        return root.join(".megascope").join("megascope.mgsc");
    }
    for (dir, file) in [
        (".megascope", "megascope.mgsc"),
        (".pyrx", "megascope.pyrx"),
        (".pyrex", "megascope.pyrx"),
    ] {
        let candidate = PathBuf::from(dir).join(file);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(".megascope").join("megascope.mgsc")
}

fn append_section(
    out: &mut Vec<u8>,
    kind: SectionKind,
    payload: &impl Serialize,
) -> Result<SectionEntry, String> {
    let start = out.len();
    serde_json::to_writer(&mut *out, payload)
        .map_err(|e| format!("{kind:?} serialize error: {e}"))?;
    let bytes = &out[start..];
    Ok(SectionEntry {
        kind,
        offset: start as u64,
        length: bytes.len() as u64,
        checksum: xxh3_64(bytes),
    })
}

/// Serializes `ProgramIndex` into deterministic `.pyrx` / `.mgsc` bytes.
pub fn serialize_snapshot(index: &ProgramIndex) -> Result<Vec<u8>, String> {
    let mut string_table = StringTable::new();
    for ent in &index.entities {
        string_table.intern(&ent.usr);
        string_table.intern(&ent.qualified_name);
        string_table.intern(&ent.name);
        string_table.intern(&ent.module);
        string_table.intern(&ent.file);
    }
    for edge in &index.calls {
        string_table.intern(&edge.caller);
        string_table.intern(&edge.callee);
        string_table.intern(&edge.file);
    }
    for imp in &index.imports {
        string_table.intern(&imp.importer_module);
        string_table.intern(&imp.target_module);
        string_table.intern(&imp.file);
    }

    const SECTION_COUNT: usize = 5;
    let header_len = 8 + 4 + 4 + 24 + (SECTION_COUNT * 28) + 8;
    // Write payloads in their final positions, then fill in the checksummed directory.
    let mut out = vec![0; header_len];
    let meta = append_section(&mut out, SectionKind::Meta, &index.meta)?;
    let strings = append_section(&mut out, SectionKind::Strings, &string_table.strings)?;
    drop(string_table);
    let graph_payload = GraphSectionPayload {
        entities: index.entities.clone(),
        calls: index.calls.clone(),
        imports: index.imports.clone(),
        schemas: index.schemas.clone(),
        env_accesses: index.env_accesses.clone(),
        subclasses: index.subclasses.clone(),
        method_overrides: index.method_overrides.clone(),
        suppressions_by_file: index.suppressions_by_file.clone(),
        lock_acquisitions: index.lock_acquisitions.clone(),
        await_under_threading_lock: index.await_under_threading_lock.clone(),
        channels: index.channels.clone(),
        function_returns: index.function_returns.clone(),
    };
    let graph = append_section(&mut out, SectionKind::Graph, &graph_payload)?;
    drop(graph_payload);
    let entries: [_; SECTION_COUNT] = [
        meta,
        strings,
        graph,
        append_section(&mut out, SectionKind::ControlFlow, &index.contexts)?,
        append_section(&mut out, SectionKind::Shards, &index.shards)?,
    ];

    let mut header_buf = Vec::with_capacity(header_len);
    header_buf.extend_from_slice(PYRX_MAGIC);
    header_buf.extend_from_slice(&PYRX_FORMAT_VERSION.to_le_bytes());
    header_buf.extend_from_slice(&(SECTION_COUNT as u32).to_le_bytes());
    header_buf.extend_from_slice(&(index.meta.modules.len() as u32).to_le_bytes());
    header_buf.extend_from_slice(&(index.entities.len() as u32).to_le_bytes());
    header_buf.extend_from_slice(&(index.calls.len() as u32).to_le_bytes());
    header_buf.extend_from_slice(&(index.imports.len() as u32).to_le_bytes());
    header_buf.extend_from_slice(&(index.contexts.len() as u32).to_le_bytes());
    header_buf.extend_from_slice(&(index.schemas.len() as u32).to_le_bytes());

    for entry in &entries {
        header_buf.extend_from_slice(&(entry.kind as u32).to_le_bytes());
        header_buf.extend_from_slice(&entry.offset.to_le_bytes());
        header_buf.extend_from_slice(&entry.length.to_le_bytes());
        header_buf.extend_from_slice(&entry.checksum.to_le_bytes());
    }

    let hdr_checksum = xxh3_64(&header_buf);
    header_buf.extend_from_slice(&hdr_checksum.to_le_bytes());

    out[..header_len].copy_from_slice(&header_buf);
    Ok(out)
}

/// Saves `ProgramIndex` atomically to `path`.
pub fn save_snapshot(path: &Path, index: &ProgramIndex) -> Result<(), String> {
    let bytes = serialize_snapshot(index)?;
    write_file_atomically(path, &bytes)
}

/// Saves a single `ModuleShard` as JSON to `path` atomically.
pub fn save_shard_json(path: &Path, shard: &ModuleShard) -> Result<(), String> {
    let bytes =
        serde_json::to_vec_pretty(shard).map_err(|e| format!("Shard JSON serialize error: {e}"))?;
    write_file_atomically(path, &bytes)
}

/// Loads a `ModuleShard` (or `Vec<ModuleShard>`) from a JSON file.
pub fn load_shards_json_file(path: &Path) -> Result<Vec<ModuleShard>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read shard JSON '{}': {e}", path.display()))?;
    parse_shards_json_str(&raw)
}

/// Parses either a single `ModuleShard` JSON object or a JSON array `[ModuleShard, ...]`.
pub fn parse_shards_json_str(raw: &str) -> Result<Vec<ModuleShard>, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<ModuleShard>>(trimmed)
            .map_err(|e| format!("Failed to parse ModuleShard array JSON: {e}"))
    } else {
        let single: ModuleShard = serde_json::from_str(trimmed)
            .map_err(|e| format!("Failed to parse ModuleShard JSON: {e}"))?;
        Ok(vec![single])
    }
}

/// Writes `bytes` to `path` via a unique temporary file in the same directory, `sync_all`, and atomic rename.
pub fn write_file_atomically(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Failed to create parent directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
    }
    let pid = std::process::id();
    let hash = xxh3_64(bytes);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("index.pyrx");
    let tmp_name = format!(".{file_name}.tmp.{pid}.{hash:08x}");
    let tmp_path = path.with_file_name(tmp_name);

    let write_res = (|| -> Result<(), String> {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("Failed to create temp file '{}': {e}", tmp_path.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("Failed to write temp file '{}': {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("Failed to fsync temp file '{}': {e}", tmp_path.display()))?;
        drop(f);
        fs::rename(&tmp_path, path).map_err(|e| {
            format!(
                "Failed to atomically rename '{}' to '{}': {e}",
                tmp_path.display(),
                path.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn parse_header_and_sections(buf: &[u8]) -> Result<(HeaderSummary, Vec<SectionEntry>), String> {
    if buf.len() < 48 {
        return Err("Snapshot file is truncated (smaller than minimum header)".to_string());
    }
    if &buf[0..8] != PYRX_MAGIC {
        return Err("Invalid snapshot magic bytes (expected PYRX\\x00\\x01\\x00\\x00)".to_string());
    }
    let version = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    if version != PYRX_FORMAT_VERSION {
        return Err(format!(
            "Unsupported .pyrx format version {version} (expected {PYRX_FORMAT_VERSION})"
        ));
    }
    let section_count = u32::from_le_bytes(buf[12..16].try_into().unwrap()) as usize;
    if section_count > MAX_SECTION_COUNT {
        return Err(format!(
            "Invalid section count {section_count} in snapshot header (max {MAX_SECTION_COUNT})"
        ));
    }
    let expected_hdr_len = 8usize
        .checked_add(4 + 4 + 24 + 8)
        .and_then(|base| {
            section_count
                .checked_mul(28)
                .and_then(|s| base.checked_add(s))
        })
        .ok_or_else(|| "Snapshot header length overflow".to_string())?;
    if buf.len() < expected_hdr_len {
        return Err("Snapshot header is truncated".to_string());
    }

    let expected_hdr_csum = u64::from_le_bytes(
        buf[expected_hdr_len - 8..expected_hdr_len]
            .try_into()
            .unwrap(),
    );
    let actual_hdr_csum = xxh3_64(&buf[..expected_hdr_len - 8]);
    if expected_hdr_csum != actual_hdr_csum {
        return Err("Snapshot header checksum mismatch (corrupted header)".to_string());
    }

    let summary = HeaderSummary {
        module_count: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
        entity_count: u32::from_le_bytes(buf[20..24].try_into().unwrap()),
        call_edge_count: u32::from_le_bytes(buf[24..28].try_into().unwrap()),
        import_edge_count: u32::from_le_bytes(buf[28..32].try_into().unwrap()),
        context_count: u32::from_le_bytes(buf[32..36].try_into().unwrap()),
        schema_count: u32::from_le_bytes(buf[36..40].try_into().unwrap()),
    };

    let mut entries = Vec::with_capacity(section_count);
    let mut pos = 40usize;
    for _ in 0..section_count {
        let kind_raw = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
        let kind = SectionKind::from_u32(kind_raw)
            .ok_or_else(|| format!("Unknown section kind {kind_raw} in snapshot"))?;
        let offset = u64::from_le_bytes(buf[pos + 4..pos + 12].try_into().unwrap());
        let length = u64::from_le_bytes(buf[pos + 12..pos + 20].try_into().unwrap());
        let checksum = u64::from_le_bytes(buf[pos + 20..pos + 28].try_into().unwrap());
        if length > MAX_SECTION_BYTES {
            return Err(format!(
                "Section '{}' length ({length} bytes) exceeds maximum allowed section size ({MAX_SECTION_BYTES} bytes)",
                kind.name()
            ));
        }
        let end_u64 = offset.checked_add(length).ok_or_else(|| {
            format!(
                "Section '{}' offset + length overflowed ({offset} + {length})",
                kind.name()
            )
        })?;
        let start_usize = usize::try_from(offset)
            .map_err(|_| format!("Section '{}' offset exceeds address space", kind.name()))?;
        let end_usize = usize::try_from(end_u64)
            .map_err(|_| format!("Section '{}' end offset exceeds address space", kind.name()))?;
        if start_usize < expected_hdr_len || end_usize > buf.len() {
            return Err(format!(
                "Section '{}' extends past end of file or overlaps header",
                kind.name()
            ));
        }
        entries.push(SectionEntry {
            kind,
            offset,
            length,
            checksum,
        });
        pos += 28;
    }

    Ok((summary, entries))
}

fn verify_and_slice<'a>(buf: &'a [u8], entry: &SectionEntry) -> Result<&'a [u8], String> {
    if entry.length > MAX_SECTION_BYTES {
        return Err(format!(
            "Section '{}' length ({} bytes) exceeds maximum allowed section size",
            entry.kind.name(),
            entry.length
        ));
    }
    let end_u64 = entry
        .offset
        .checked_add(entry.length)
        .ok_or_else(|| format!("Section '{}' offset + length overflowed", entry.kind.name()))?;
    let start = usize::try_from(entry.offset)
        .map_err(|_| format!("Section '{}' offset overflow", entry.kind.name()))?;
    let end = usize::try_from(end_u64)
        .map_err(|_| format!("Section '{}' end offset overflow", entry.kind.name()))?;
    let slice = buf
        .get(start..end)
        .ok_or_else(|| format!("Section '{}' extends past end of file", entry.kind.name()))?;
    let actual = xxh3_64(slice);
    if actual != entry.checksum {
        return Err(format!(
            "Checksum mismatch in section '{}' (corrupted snapshot)",
            entry.kind.name()
        ));
    }
    Ok(slice)
}

/// Memory-maps `path` and reads only the `Meta` section and `HeaderSummary` (while verifying all section checksums for `info`).
pub fn load_snapshot_info(path: &Path) -> Result<(HeaderSummary, SnapshotMeta), String> {
    let file = File::open(path)
        .map_err(|e| format!("Failed to open snapshot '{}': {e}", path.display()))?;
    if file.metadata().map(|m| m.len()).unwrap_or(0) == 0 {
        return Err(format!(
            "Snapshot file '{}' is empty (0 bytes)",
            path.display()
        ));
    }
    // SAFETY: Read-only memory map over an immutable snapshot file.
    let mmap = unsafe { Mmap::map(&file) }
        .map_err(|e| format!("Failed to mmap snapshot '{}': {e}", path.display()))?;
    let (summary, entries) = parse_header_and_sections(&mmap)?;

    // Verify all sections for integrity
    let mut meta_opt: Option<SnapshotMeta> = None;
    for entry in &entries {
        let slice = verify_and_slice(&mmap, entry)?;
        if entry.kind == SectionKind::Meta {
            let m: SnapshotMeta = serde_json::from_slice(slice)
                .map_err(|e| format!("Failed to decode meta section: {e}"))?;
            meta_opt = Some(m);
        }
    }

    let meta = meta_opt.ok_or_else(|| "Snapshot is missing meta section".to_string())?;
    Ok((summary, meta))
}

/// Memory-maps `path`, verifies section checksums, and decodes the full `ProgramIndex`.
pub fn load_snapshot(path: &Path) -> Result<ProgramIndex, String> {
    load_snapshot_sections(path, SectionSelection::ALL)
}

/// Memory-maps `path`, verifies every section checksum, and decodes the `sections` selection
/// into a `ProgramIndex` whose remaining payload fields are empty.
pub fn load_snapshot_sections(
    path: &Path,
    sections: SectionSelection,
) -> Result<ProgramIndex, String> {
    let file = File::open(path)
        .map_err(|e| format!("Failed to open snapshot '{}': {e}", path.display()))?;
    if file.metadata().map(|m| m.len()).unwrap_or(0) == 0 {
        return Err(format!(
            "Snapshot file '{}' is empty (0 bytes)",
            path.display()
        ));
    }
    // SAFETY: Read-only memory map over a snapshot file.
    let mmap = unsafe { Mmap::map(&file) }
        .map_err(|e| format!("Failed to mmap snapshot '{}': {e}", path.display()))?;
    deserialize_snapshot_sections(&mmap, sections)
}

/// Decodes a JSON section payload. The payload is validated as UTF-8 in one pass so the parser
/// does not re-validate every string it reads.
fn decode_json_section<'a, T: Deserialize<'a>>(slice: &'a [u8]) -> Result<T, String> {
    let text = std::str::from_utf8(slice).map_err(|e| e.to_string())?;
    serde_json::from_str(text).map_err(|e| e.to_string())
}

pub fn deserialize_snapshot(buf: &[u8]) -> Result<ProgramIndex, String> {
    deserialize_snapshot_sections(buf, SectionSelection::ALL)
}

/// Decodes the `sections` selection of a snapshot held in `buf`.
///
/// The header, the section directory and every section checksum are validated exactly as for a
/// full decode, and the graph and control-flow sections must be present even when they are not
/// selected.
pub fn deserialize_snapshot_sections(
    buf: &[u8],
    sections: SectionSelection,
) -> Result<ProgramIndex, String> {
    let (_summary, entries) = parse_header_and_sections(buf)?;
    let mut meta_opt: Option<SnapshotMeta> = None;
    let mut graph_opt: Option<GraphSectionPayload> = None;
    let mut cf_opt: Option<Vec<CallSiteContext>> = None;
    let mut shards_opt: Option<Vec<ModuleShard>> = None;

    for entry in &entries {
        let slice = verify_and_slice(buf, entry)?;
        match entry.kind {
            SectionKind::Meta => {
                meta_opt = Some(
                    serde_json::from_slice(slice)
                        .map_err(|e| format!("Failed to decode meta section: {e}"))?,
                );
            }
            SectionKind::Strings => {
                let _: StringArrayShape = serde_json::from_slice(slice)
                    .map_err(|e| format!("Failed to decode strings section: {e}"))?;
            }
            SectionKind::Graph => {
                graph_opt = Some(if sections.graph {
                    decode_json_section(slice)
                        .map_err(|e| format!("Failed to decode graph section: {e}"))?
                } else {
                    GraphSectionPayload::default()
                });
            }
            SectionKind::ControlFlow => {
                cf_opt = Some(if sections.control_flow {
                    decode_json_section(slice)
                        .map_err(|e| format!("Failed to decode control_flow section: {e}"))?
                } else {
                    Vec::new()
                });
            }
            SectionKind::Shards => {
                if sections.shards {
                    shards_opt = Some(
                        decode_json_section(slice)
                            .map_err(|e| format!("Failed to decode shards section: {e}"))?,
                    );
                }
            }
        }
    }

    let meta = meta_opt.ok_or_else(|| "Snapshot missing meta section".to_string())?;
    let graph = graph_opt.ok_or_else(|| "Snapshot missing graph section".to_string())?;
    let contexts = cf_opt.ok_or_else(|| "Snapshot missing control_flow section".to_string())?;
    let shards = shards_opt.unwrap_or_default();

    let mut idx = ProgramIndex {
        meta,
        entities: graph.entities,
        calls: graph.calls,
        contexts,
        imports: graph.imports,
        schemas: graph.schemas,
        env_accesses: graph.env_accesses,
        shards,
        subclasses: graph.subclasses,
        method_overrides: graph.method_overrides,
        suppressions_by_file: graph.suppressions_by_file,
        lock_acquisitions: graph.lock_acquisitions,
        await_under_threading_lock: graph.await_under_threading_lock,
        channels: graph.channels,
        function_returns: graph.function_returns,
        entity_by_qname: std::collections::BTreeMap::new(),
        entities_by_qname: std::collections::BTreeMap::new(),
        entity_by_usr: std::collections::BTreeMap::new(),
        entities_by_short_name: std::collections::BTreeMap::new(),
        callees_by_caller: std::collections::BTreeMap::new(),
        callers_by_callee: std::collections::BTreeMap::new(),
        imports_by_importer: std::collections::BTreeMap::new(),
        importers_by_target: std::collections::BTreeMap::new(),
        bases_by_override: std::collections::BTreeMap::new(),
        factories_by_returned: std::collections::BTreeMap::new(),
    };
    idx.rebuild_lookup_tables();
    Ok(idx)
}

/// Merges multiple `.pyrx`/`.mgsc` snapshot shards (or `.shard.json` files) into a single unified `ProgramIndex`
/// with diamond-dependency deduplication and cross-module MRO/call-target linking.
pub fn merge_snapshots(
    input_paths: &[PathBuf],
    project_root_override: Option<String>,
    extra_entry_points: &[String],
) -> Result<ProgramIndex, String> {
    if input_paths.is_empty() {
        return Err("No input snapshots specified for merge".to_string());
    }
    let mut all_shards = Vec::new();
    let mut entry_points = extra_entry_points.to_vec();
    let mut collapse_paths = Vec::new();
    let mut project_root = project_root_override.unwrap_or_default();

    for p in input_paths {
        if p.to_string_lossy().ends_with(".json") {
            let shards = load_shards_json_file(p)?;
            all_shards.extend(shards);
            continue;
        }
        let snap = load_snapshot_sections(p, SectionSelection::SHARDS)?;
        if project_root.is_empty() && !snap.meta.project_root.is_empty() {
            project_root = snap.meta.project_root.clone();
        }
        for ep in snap.meta.configured_entry_points {
            if !entry_points.contains(&ep) {
                entry_points.push(ep);
            }
        }
        for cp in snap.meta.collapse_paths {
            if !collapse_paths.contains(&cp) {
                collapse_paths.push(cp);
            }
        }
        all_shards.extend(snap.shards);
    }

    Ok(ProgramIndex::from_shards(
        all_shards,
        project_root,
        entry_points,
        collapse_paths,
    ))
}
