use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Exit codes shared across `megascope`, `pyrex`, and `vycor-cpp`:
/// - `0`: Clean check run, successful command or non-empty query result
/// - `1`: Check findings, empty records or `not_found`. A zero-limit dead-code
///   summary succeeds when the dead count is positive.
/// - `2`: CLI usage or configuration error
/// - `3`: Index error, parse failure, or `unavailable` facts
/// - `4`: Ambiguous symbol identity
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum ExitCode {
    Success = 0,
    FindingsOrEmpty = 1,
    UsageError = 2,
    IndexError = 3,
    Ambiguous = 4,
}

impl ExitCode {
    pub fn code(self) -> i32 {
        self as i32
    }
}

/// Status of a query result, included in the summary for NDJSON record streams.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultStatus {
    Ok,
    Ambiguous,
    UsageError,
    NotFound,
    Unavailable,
}

impl ResultStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Ambiguous => "ambiguous",
            Self::UsageError => "usage_error",
            Self::NotFound => "not_found",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Freshness of the index answering a query.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexFreshness {
    Unchecked,
    Baked,
    Unknown,
}

/// Provenance and module coverage of a query executed against an index.
/// The `bake` field is omitted for [`IndexFreshness::Baked`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexScope {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bake: Option<String>,
    pub freshness: IndexFreshness,
    pub requested: usize,
    pub indexed: usize,
    pub partial: usize,
    pub failed: usize,
    pub complete: bool,
}

impl IndexScope {
    pub fn from_meta(meta: &SnapshotMeta, freshness: IndexFreshness) -> Self {
        let requested = meta.modules.len();
        let mut indexed = 0;
        let mut partial = 0;
        let mut failed = 0;
        for m in &meta.modules {
            match m.outcome {
                ParseOutcome::Indexed => indexed += 1,
                ParseOutcome::Partial => partial += 1,
                ParseOutcome::Failed => failed += 1,
            }
        }
        Self {
            bake: if freshness == IndexFreshness::Baked {
                None
            } else {
                Some(meta.bake_id.clone())
            },
            freshness,
            requested,
            indexed,
            partial,
            failed,
            complete: requested == indexed,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseOutcome {
    Indexed,
    Partial,
    Failed,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Module,
    Function,
    AsyncFunction,
    Method,
    AsyncMethod,
    Class,
    Lambda,
    Comprehension,
    Generator,
}

impl EntityKind {
    pub fn is_callable(self) -> bool {
        matches!(
            self,
            Self::Function
                | Self::AsyncFunction
                | Self::Method
                | Self::AsyncMethod
                | Self::Lambda
                | Self::Comprehension
                | Self::Generator
        )
    }

    pub fn is_async(self) -> bool {
        matches!(self, Self::AsyncFunction | Self::AsyncMethod)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionContext {
    Sync,
    Async,
    StaticMethod,
    ClassMethod,
    ModuleInit,
    ThreadSpawn,
    PackagedTask,
    Invoke,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallEdgeKind {
    Direct,
    BoundMethod,
    HigherOrderCallback,
    Decorator,
    DynamicDispatch,
    SuperCall,
    Constructor,
    Destructor,
    FunctionPointer,
    OperatorCall,
    TemplateInstantiation,
    LambdaCall,
    ThreadEntry,
    FunctionPointerReturn,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeConfidence {
    Proven,
    Plausible,
    Dynamic,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamKind {
    PosOnly,
    Positional,
    VarArg,
    KwOnly,
    KwArg,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ParamInfo {
    pub name: String,
    pub kind: ParamKind,
    pub annotation: Option<String>,
    pub default_value: Option<String>,
    pub used_in_body: bool,
    pub line: u32,
    pub column: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RaiseSite {
    pub exception_type: String,
    pub message_expr: Option<String>,
    pub is_explicit: bool,
    pub is_caught_locally: bool,
    pub line: u32,
    pub column: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CatchSiteInfo {
    pub caught_types: Vec<String>,
    pub is_bare_except: bool,
    pub is_broad: bool,
    pub rethrows: bool,
    pub swallows: bool,
    pub handles_cancelled_error: bool,
    pub returns_assumed_ok_value: bool,
    pub line: u32,
    pub column: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    ThreadingLock,
    AsyncioLock,
    Transaction,
    Tempfile,
    HttpSession,
    FileHandle,
    Subprocess,
    SmartPtr,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ResourceAllocSite {
    pub callee: String,
    pub resource_kind: ResourceKind,
    pub returned_variable: Option<String>,
    pub line: u32,
    pub column: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DictShapeSite {
    pub keys: Vec<String>,
    pub line: u32,
    pub column: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DictAccessSite {
    pub source_callee: Option<String>,
    pub param_name: Option<String>,
    pub key: String,
    pub is_required_subscript: bool,
    pub line: u32,
    pub column: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EntityNode {
    pub usr: String,
    pub qualified_name: String,
    pub name: String,
    pub module: String,
    pub enclosing_class: Option<String>,
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub end_line: u32,
    pub end_column: u32,
    pub byte_start: u32,
    pub byte_end: u32,
    pub kind: EntityKind,
    pub execution_context: ExecutionContext,
    pub decorators: Vec<String>,
    pub parameters: Vec<ParamInfo>,
    pub return_annotation: Option<String>,
    pub bases: Vec<String>,
    pub mro: Vec<String>,
    pub is_protocol: bool,
    pub is_abc: bool,
    pub is_abstractmethod: bool,
    pub is_exported: bool,
    pub is_entry_point: bool,
    pub entry_point_kind: Option<String>,
    pub skeleton_hash: u64,
    pub skeleton_features: Vec<u64>,
    pub normalized_skeleton: String,
    pub statement_count: u32,
    pub raises: Vec<RaiseSite>,
    pub broad_catches: Vec<CatchSiteInfo>,
    pub returned_resources: Vec<ResourceAllocSite>,
    pub dict_returns: Vec<DictShapeSite>,
    pub dict_accesses: Vec<DictAccessSite>,
    pub returns_optional_or_status: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CallEdge {
    pub caller: String,
    pub callee: String,
    pub callee_raw: String,
    pub module: String,
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub byte_start: u32,
    pub byte_end: u32,
    pub kind: CallEdgeKind,
    pub confidence: EdgeConfidence,
    pub execution_context: ExecutionContext,
    pub is_awaited: bool,
    pub arg_constants: Vec<(String, Option<String>)>,
    pub passed_dict_keys: Vec<(String, Vec<String>)>,
    pub context_id: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HandlerScope {
    pub caught_types: Vec<String>,
    pub is_bare_except: bool,
    pub rethrows: bool,
    pub swallows: bool,
    pub line: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TryScope {
    pub handlers: Vec<HandlerScope>,
    pub has_finally: bool,
    pub line: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WithScope {
    pub context_expr: String,
    pub var_name: Option<String>,
    pub resource_kind: ResourceKind,
    pub lock_identity: Option<String>,
    pub is_async: bool,
    pub line: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardKind {
    TypeChecking,
    MainGuard,
    PlatformGuard,
    VersionGuard,
    AssertGuard,
    Condition,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GuardScope {
    pub kind: GuardKind,
    pub expr: String,
    pub in_true_branch: bool,
    pub line: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CallSiteContext {
    pub context_id: u32,
    pub caller: String,
    pub callee: String,
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub execution_context: ExecutionContext,
    pub is_awaited: bool,
    pub try_scopes: Vec<TryScope>,
    pub with_scopes: Vec<WithScope>,
    pub guards: Vec<GuardScope>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ImportEdge {
    pub importer_module: String,
    pub enclosing_entity: String,
    pub target_module: String,
    pub imported_symbol: Option<String>,
    pub alias: Option<String>,
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub byte_start: u32,
    pub byte_end: u32,
    pub is_type_checking: bool,
    pub is_lazy: bool,
    pub is_relative: bool,
    pub level: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaFlavor {
    Dataclass,
    TypedDict,
    NamedTuple,
    PydanticBaseModel,
    PlainClass,
    CppStructOrClass,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SchemaField {
    pub name: String,
    pub type_annotation: String,
    pub default_value: Option<String>,
    pub line: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ClassSchema {
    pub qualified_name: String,
    pub name: String,
    pub module: String,
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub flavor: SchemaFlavor,
    pub fields: Vec<SchemaField>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EnvAccess {
    pub var_name: String,
    pub module: String,
    pub enclosing_entity: String,
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub default_value: Option<String>,
    pub cast_type: Option<String>,
    pub is_mutation: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InlineSuppression {
    pub line: u32,
    pub checks: Vec<String>,
}

/// Producer/consumer channel operation (shared with `vycor-cpp`'s `ChannelIndex`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelOperation {
    Produce,
    Consume,
}

/// One producer or consumer call site on a named channel/queue/bus (`vycor-cpp` & `pyrex`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ChannelSite {
    pub channel_id: String,
    pub channel_type_name: String,
    pub category: String,
    pub op: ChannelOperation,
    pub site_function_usr: String,
    pub site_function_display: String,
    pub file: String,
    pub line: u32,
    pub column: u32,
    #[serde(default)]
    pub guards: Vec<GuardScope>,
}

/// Per-unit (`ModuleShard` / `TuShard`) extracted facts before whole-program linking.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleShard {
    pub module_name: String,
    pub file: String,
    pub fingerprint: u64,
    pub outcome: ParseOutcome,
    pub error_detail: Option<String>,
    pub entities: Vec<EntityNode>,
    pub raw_calls: Vec<CallEdge>,
    pub raw_contexts: Vec<CallSiteContext>,
    pub imports: Vec<ImportEdge>,
    pub schemas: Vec<ClassSchema>,
    pub env_accesses: Vec<EnvAccess>,
    pub inline_suppressions: Vec<InlineSuppression>,
    pub import_bindings: BTreeMap<String, (String, Option<String>)>,
    pub dunder_all: Option<Vec<String>>,
    pub lock_acquisitions: BTreeMap<String, Vec<(String, u32, bool)>>,
    pub await_under_threading_lock: Vec<(String, String, u32, u32)>,
    #[serde(default)]
    pub channels: Vec<ChannelSite>,
    #[serde(default)]
    pub function_returns: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ModuleMetaEntry {
    pub module_name: String,
    pub file: String,
    pub fingerprint: u64,
    pub outcome: ParseOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub format_version: u32,
    pub pyrex_version: String,
    pub bake_id: String,
    pub project_root: String,
    pub configured_entry_points: Vec<String>,
    pub collapse_paths: Vec<String>,
    pub modules: Vec<ModuleMetaEntry>,
}

/// String interner for compact binary representation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringTable {
    pub strings: Vec<String>,
    #[serde(skip)]
    pub lookup: BTreeMap<String, u32>,
}

impl StringTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn intern(&mut self, s: &str) -> u32 {
        if let Some(&id) = self.lookup.get(s) {
            return id;
        }
        let id = self.strings.len() as u32;
        let owned = s.to_string();
        self.strings.push(owned.clone());
        self.lookup.insert(owned, id);
        id
    }

    pub fn rebuild_lookup(&mut self) {
        self.lookup.clear();
        for (i, s) in self.strings.iter().enumerate() {
            self.lookup.insert(s.clone(), i as u32);
        }
    }

    pub fn get(&self, id: u32) -> Option<&str> {
        self.strings.get(id as usize).map(|s| s.as_str())
    }
}
