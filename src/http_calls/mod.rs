//! Bounded, opt-in static Python outbound HTTP call-site evidence (issue #2).
//!
//! Zero Python execution, zero network calls, zero file reads outside the
//! admitted `readRoots`. Statically extracts provable outbound HTTP calls
//! (`httpx`, `requests`, `aiohttp`), 1-hop simple helper invocations, and
//! explicitly declared user wrappers (`LEKALO_HTTP_WRAPPERS`) matched strictly
//! inside explicitly declared server/API surfaces (`LEKALO_HTTP_SURFACES` or
//! optional `--lekalo-http-calls-config-json`).
//!
//! Never guesses user wrappers by name, never merges identical paths across
//! distinct services, never claims payload behavioral equivalence, and records
//! explicit `native_uncertainty` + `coverage: "partial"` for dynamic methods or
//! paths, reassigned callables/clients, local library shadows, ambiguous or
//! unknown services, invalid declarations, and unmatched endpoints.

use std::collections::{BTreeMap, BTreeSet};

use lekalo_adapter_sdk::ids::sha256_hex;
use lekalo_adapter_sdk::json::{canonical, Value};
use lekalo_adapter_sdk::paths::is_semantic_id;
use ruff_python_ast::{
    Expr, ExprCall, FStringPartRef, InterpolatedStringElement, ModModule, Number, Operator,
    PySourceType, Stmt, StmtFunctionDef,
};
use ruff_python_parser::Parsed;
use ruff_source_file::LineIndex;
use ruff_text_size::Ranged;

const MAX_WORK: usize = 100_000;
const MAX_DEPTH: usize = 32;
const MAX_FACTS: usize = 2048;
const MAX_UNCERTAINTY: usize = 4096;
const MAX_SOURCES_PER_FACT: usize = 64;
const MAX_SURFACES: usize = 128;
const MAX_ENDPOINTS_PER_SURFACE: usize = 512;
const MAX_WRAPPERS: usize = 256;
const MAX_PAYLOAD_KEYS: usize = 64;

const HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const HTTP_METHOD_NAMES: &[&str] = &["get", "post", "put", "patch", "delete", "head", "options"];

pub struct Source<'a> {
    pub path: &'a str,
    pub module: &'a str,
    pub text: &'a str,
    pub digest: &'a str,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct MatchedCallEdge {
    pub caller_native: String,
    pub endpoint_id: String,
    pub confidence: &'static str,
}

pub struct Outcome {
    pub group: Value,
    pub uncertainty: Vec<Value>,
    pub truncated: bool,
    pub matched_edges: Vec<MatchedCallEdge>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum HttpLib {
    Httpx,
    Requests,
    Aiohttp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum BaseUrlState {
    None,
    Known(String),
    Dynamic,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct EndpointDecl {
    id: String,
    method: String,
    path: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SurfaceDecl {
    alias: String,
    base_url: Option<String>,
    endpoints: Vec<EndpointDecl>,
    decl_sources: BTreeSet<usize>,
    ambiguous: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ArgSpec {
    param: Option<String>,
    pos: Option<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct WrapperDecl {
    target_key: String,
    service: String,
    fixed_method: Option<String>,
    method_arg: Option<ArgSpec>,
    fixed_path: Option<String>,
    path_arg: Option<ArgSpec>,
    path_prefix: Option<String>,
    json_arg: Option<ArgSpec>,
    data_arg: Option<ArgSpec>,
    payload_transform: bool,
    decl_sources: BTreeSet<usize>,
    invalid: bool,
}

#[derive(Clone, Debug)]
struct FunctionRef<'a> {
    source: usize,
    qname: String,
    family: &'static str,
    def_line: u64,
    def: &'a StmtFunctionDef,
    is_method: bool,
    class_qname: Option<String>,
}

#[derive(Clone, Debug)]
enum Atom<'a> {
    Unknown,
    Param(String),
    Text(String),
    NoneVal,
    HttpModule(HttpLib),
    HttpModuleMethod {
        lib: HttpLib,
        method: String,
    },
    HttpClientClass {
        lib: HttpLib,
    },
    HttpClientInstance {
        lib: HttpLib,
        base_url: BaseUrlState,
    },
    ShadowedHttpLib,
    Reassigned,
    LocalModule(usize),
    Function(FunctionRef<'a>),
    Class {
        methods: BTreeMap<String, FunctionRef<'a>>,
        init_attrs: BTreeMap<String, Box<Bound<'a>>>,
    },
    ClassInstance {
        methods: BTreeMap<String, FunctionRef<'a>>,
        attrs: BTreeMap<String, Box<Bound<'a>>>,
    },
}

#[derive(Clone, Debug)]
struct Bound<'a> {
    atom: Atom<'a>,
    deps: BTreeSet<usize>,
}

impl<'a> Bound<'a> {
    fn new(atom: Atom<'a>, source: usize) -> Self {
        Self {
            atom,
            deps: BTreeSet::from([source]),
        }
    }

    fn unknown(source: usize) -> Self {
        Self::new(Atom::Unknown, source)
    }

    fn with_deps(atom: Atom<'a>, mut deps: BTreeSet<usize>, source: usize) -> Self {
        deps.insert(source);
        Self { atom, deps }
    }
}

type Env<'a> = BTreeMap<String, Bound<'a>>;

#[derive(Clone, Debug, Eq, PartialEq)]
enum PayloadEvidence {
    None,
    ProvableDict { keys: Vec<String> },
    PartialDict { keys: Vec<String> },
    ModelDump,
    Unprovable,
}

impl PayloadEvidence {
    fn to_json(&self) -> Value {
        let mut fields = vec![("equivalence_claimed".to_owned(), Value::Bool(false))];
        match self {
            Self::None => {
                fields.push(("kind".to_owned(), text("none")));
            }
            Self::ProvableDict { keys } => {
                fields.push((
                    "keys".to_owned(),
                    Value::Array(keys.iter().map(|k| text(k)).collect()),
                ));
                fields.push(("kind".to_owned(), text("provable-dict")));
            }
            Self::PartialDict { keys } => {
                fields.push(("has_unprovable_entries".to_owned(), Value::Bool(true)));
                if !keys.is_empty() {
                    fields.push((
                        "keys".to_owned(),
                        Value::Array(keys.iter().map(|k| text(k)).collect()),
                    ));
                }
                fields.push(("kind".to_owned(), text("partial-dict")));
            }
            Self::ModelDump => {
                fields.push(("kind".to_owned(), text("model-dump")));
            }
            Self::Unprovable => {
                fields.push(("kind".to_owned(), text("unprovable")));
            }
        }
        fields.sort_by(|a, b| a.0.cmp(&b.0));
        Value::Object(fields)
    }
}

#[derive(Clone, Debug)]
struct ResolvedDirectCall {
    service: String,
    base_url: Option<String>,
    method: String,
    path: String,
    endpoint_match: &'static str,
    matched_endpoint_id: Option<String>,
    payload: PayloadEvidence,
    /// If the direct call forwarded one of the enclosing helper's parameters
    /// verbatim as its `json`/`data` argument, remember the param name so
    /// 1-hop callers can inspect their own payload argument conservatively.
    forwarded_payload_param: Option<String>,
    deps: BTreeSet<usize>,
}

#[derive(Clone, Debug)]
struct EmittedCall {
    caller_source: usize,
    caller_qname: String,
    caller_family: &'static str,
    caller_def_line: u64,
    helper_ref: Option<(usize, String, &'static str, u64)>,
    wrapper_name: Option<String>,
    call_path_idx: usize,
    call_line: u64,
    call_kind: &'static str,
    service: String,
    base_url: Option<String>,
    method: String,
    path: String,
    endpoint_match: &'static str,
    matched_endpoint_id: Option<String>,
    payload: PayloadEvidence,
    deps: BTreeSet<usize>,
}

struct Analysis<'a> {
    sources: &'a [Source<'a>],
    parsed: &'a [Option<Parsed<ModModule>>],
    lines: Vec<LineIndex>,
    modules: BTreeMap<String, Vec<usize>>,
    shadows_httpx: bool,
    shadows_requests: bool,
    shadows_aiohttp: bool,
    surfaces: BTreeMap<String, SurfaceDecl>,
    base_url_index: BTreeMap<String, Vec<String>>,
    wrappers: BTreeMap<String, WrapperDecl>,
    exports: Vec<Env<'a>>,
    state: Vec<u8>,
    functions: BTreeMap<(usize, String), FunctionRef<'a>>,
    reassigned_functions: BTreeSet<(usize, String)>,
    direct_calls_by_fn: BTreeMap<(usize, String), Vec<ResolvedDirectCall>>,
    tainted_helpers: BTreeSet<(usize, String)>,
    emitted: Vec<EmittedCall>,
    unknown: BTreeSet<(usize, u64, &'static str)>,
    work: usize,
    bounded: bool,
}

fn text(value: &str) -> Value {
    Value::Str(value.to_owned())
}

fn object<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn is_service_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= 64
        && alias.as_bytes()[0].is_ascii_lowercase()
        && alias.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn is_valid_endpoint_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 192 && !id.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn normalize_method(raw: &str) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    if HTTP_METHODS.contains(&upper.as_str()) {
        Some(upper)
    } else {
        None
    }
}

fn normalize_base_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        // Check case-insensitive scheme
        let lower_prefix = trimmed.get(..8).map(str::to_ascii_lowercase);
        if lower_prefix.as_deref() == Some("https://") {
            ("https", &trimmed[8..])
        } else if trimmed.get(..7).map(str::to_ascii_lowercase).as_deref() == Some("http://") {
            ("http", &trimmed[7..])
        } else {
            return None;
        }
    };
    if rest.is_empty()
        || rest.len() > 500
        || rest
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '?' || c == '#')
    {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let clean_path = path.trim_end_matches('/');
    let out = format!("{scheme}://{}{clean_path}", authority.to_ascii_lowercase());
    if out.len() > 508 {
        return None;
    }
    Some(out)
}

fn normalize_path(raw: &str) -> Option<String> {
    let stripped = raw.split(['?', '#']).next().unwrap_or(raw).trim();
    if stripped.is_empty()
        || stripped
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let mut normalized = if stripped.starts_with('/') {
        stripped.to_owned()
    } else {
        format!("/{stripped}")
    };
    while normalized.contains("//") {
        normalized = normalized.replace("//", "/");
    }
    if normalized.len() > 1 {
        normalized = normalized.trim_end_matches('/').to_owned();
    }
    if normalized.is_empty() {
        normalized = "/".to_owned();
    }
    if normalized.len() > 512 {
        return None;
    }
    Some(normalized)
}

fn split_absolute_url(raw: &str) -> Option<(String, String)> {
    let stripped = raw.split(['?', '#']).next().unwrap_or(raw).trim();
    let lower8 = stripped.get(..8).map(str::to_ascii_lowercase);
    let lower7 = stripped.get(..7).map(str::to_ascii_lowercase);
    let (scheme, rest) = if lower8.as_deref() == Some("https://") {
        ("https", &stripped[8..])
    } else if lower7.as_deref() == Some("http://") {
        ("http", &stripped[7..])
    } else {
        return None;
    };
    if rest.is_empty() || rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return None;
    }
    let norm_path = normalize_path(path)?;
    let full_norm = if norm_path == "/" {
        format!("{scheme}://{}", authority.to_ascii_lowercase())
    } else {
        format!("{scheme}://{}{norm_path}", authority.to_ascii_lowercase())
    };
    Some((full_norm, norm_path))
}

fn join_prefix_and_path(prefix: Option<&str>, path: &str) -> Option<String> {
    let norm_path = normalize_path(path)?;
    let Some(prefix) = prefix else {
        return Some(norm_path);
    };
    let norm_prefix = normalize_path(prefix)?;
    if norm_prefix == "/" {
        return Some(norm_path);
    }
    if norm_path == "/" {
        return Some(norm_prefix);
    }
    normalize_path(&format!("{norm_prefix}{norm_path}"))
}

fn unwrap_await(mut expr: &Expr) -> &Expr {
    while let Expr::Await(aw) = expr {
        expr = &aw.value;
    }
    expr
}

fn is_http_sensitive(atom: &Atom<'_>) -> bool {
    matches!(
        atom,
        Atom::HttpModule(_)
            | Atom::HttpModuleMethod { .. }
            | Atom::HttpClientClass { .. }
            | Atom::HttpClientInstance { .. }
            | Atom::ShadowedHttpLib
            | Atom::Reassigned
    )
}

fn is_method_name(name: &str) -> bool {
    HTTP_METHOD_NAMES.contains(&name)
}

fn parse_literal_string(expr: &Expr) -> Option<String> {
    match expr {
        Expr::StringLiteral(s) => Some(s.value.to_str().to_owned()),
        Expr::BinOp(bin) if bin.op == Operator::Add => {
            let left = parse_literal_string(&bin.left)?;
            let right = parse_literal_string(&bin.right)?;
            if left.len() + right.len() > 2048 {
                return None;
            }
            Some(format!("{left}{right}"))
        }
        _ => None,
    }
}

fn ast_to_json_literal(expr: &Expr, consts: &BTreeMap<String, String>) -> Option<Value> {
    match expr {
        Expr::StringLiteral(s) => Some(Value::Str(s.value.to_str().to_owned())),
        Expr::Name(n) => consts.get(n.id.as_str()).map(|s| Value::Str(s.clone())),
        Expr::BinOp(bin) if bin.op == Operator::Add => {
            let Value::Str(l) = ast_to_json_literal(&bin.left, consts)? else {
                return None;
            };
            let Value::Str(r) = ast_to_json_literal(&bin.right, consts)? else {
                return None;
            };
            if l.len() + r.len() > 2048 {
                return None;
            }
            Some(Value::Str(format!("{l}{r}")))
        }
        Expr::BooleanLiteral(b) => Some(Value::Bool(b.value)),
        Expr::NoneLiteral(_) => Some(Value::Null),
        Expr::NumberLiteral(num) => match &num.value {
            Number::Int(n) => n.as_i64().map(Value::Int),
            _ => None,
        },
        Expr::List(list) => {
            let mut items = Vec::with_capacity(list.elts.len());
            for elt in &list.elts {
                items.push(ast_to_json_literal(elt, consts)?);
            }
            Some(Value::Array(items))
        }
        Expr::Tuple(tuple) => {
            let mut items = Vec::with_capacity(tuple.elts.len());
            for elt in &tuple.elts {
                items.push(ast_to_json_literal(elt, consts)?);
            }
            Some(Value::Array(items))
        }
        Expr::Dict(dict) => {
            let mut pairs = Vec::with_capacity(dict.items.len());
            for item in &dict.items {
                let key_expr = item.key.as_ref()?;
                let Value::Str(k) = ast_to_json_literal(key_expr, consts)? else {
                    return None;
                };
                let val = ast_to_json_literal(&item.value, consts)?;
                pairs.push((k, val));
            }
            Some(Value::Object(pairs))
        }
        _ => None,
    }
}

fn parse_arg_spec_value(value: &Value) -> Option<ArgSpec> {
    match value {
        Value::Str(name) if !name.is_empty() && name.len() <= 128 => Some(ArgSpec {
            param: Some(name.clone()),
            pos: None,
        }),
        Value::Int(n) if *n >= 0 && *n <= 64 => Some(ArgSpec {
            param: None,
            pos: Some(*n as usize),
        }),
        Value::Object(_) => {
            let keys = value.member_names();
            if keys.is_empty() || keys.iter().any(|k| !matches!(*k, "param" | "pos")) {
                return None;
            }
            let param = match value.get("param") {
                None => None,
                Some(Value::Str(s)) if !s.is_empty() && s.len() <= 128 => Some(s.clone()),
                _ => return None,
            };
            let pos = match value.get("pos") {
                None => None,
                Some(Value::Int(n)) if *n >= 0 && *n <= 64 => Some(*n as usize),
                _ => return None,
            };
            if param.is_none() && pos.is_none() {
                return None;
            }
            Some(ArgSpec { param, pos })
        }
        _ => None,
    }
}

fn non_receiver_params(def: &StmtFunctionDef, is_method: bool) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut skip_first = is_method
        && !def
            .decorator_list
            .iter()
            .any(|d| matches!(&d.expression, Expr::Name(n) if n.id.as_str() == "staticmethod"));
    let mut pos = 0usize;
    for param in &def.parameters.posonlyargs {
        if skip_first {
            skip_first = false;
            continue;
        }
        out.push((param.parameter.name.as_str().to_owned(), pos));
        pos += 1;
    }
    for param in &def.parameters.args {
        if skip_first {
            skip_first = false;
            continue;
        }
        out.push((param.parameter.name.as_str().to_owned(), pos));
        pos += 1;
    }
    for param in &def.parameters.kwonlyargs {
        out.push((param.parameter.name.as_str().to_owned(), usize::MAX));
    }
    out
}

impl<'a> Analysis<'a> {
    fn tick(&mut self) -> bool {
        self.work = self.work.saturating_add(1);
        if self.work > MAX_WORK {
            self.bounded = true;
            return false;
        }
        true
    }

    fn line_of(&self, source: usize, range: ruff_text_size::TextRange) -> u64 {
        self.lines[source].line_index(range.start()).get() as u64
    }

    fn note(&mut self, source: usize, line: u64, detail: &'static str) {
        if self.unknown.len() < MAX_UNCERTAINTY {
            self.unknown.insert((source, line.max(1), detail));
        } else {
            self.bounded = true;
        }
    }

    fn resolve_module_name(
        &self,
        source: usize,
        module: Option<&str>,
        level: u32,
    ) -> Option<String> {
        if level == 0 {
            return module.map(str::to_owned);
        }
        let current = self.sources[source].module;
        let is_init = self.sources[source].path.ends_with("/__init__.py")
            || self.sources[source].path.ends_with("/__init__.pyi");
        let mut parts: Vec<&str> = if current.is_empty() {
            Vec::new()
        } else {
            current.split('.').collect()
        };
        let drop_count = if is_init {
            (level as usize).saturating_sub(1)
        } else {
            level as usize
        };
        if drop_count > parts.len() {
            return None;
        }
        parts.truncate(parts.len() - drop_count);
        if let Some(m) = module {
            if !m.is_empty() {
                parts.extend(m.split('.'));
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join("."))
        }
    }

    fn find_local_module(&self, name: &str) -> Option<usize> {
        let list = self.modules.get(name)?;
        if list.len() == 1 {
            Some(list[0])
        } else {
            None
        }
    }

    fn is_shadowed(&self, lib: HttpLib) -> bool {
        match lib {
            HttpLib::Httpx => self.shadows_httpx,
            HttpLib::Requests => self.shadows_requests,
            HttpLib::Aiohttp => self.shadows_aiohttp,
        }
    }

    fn ingest_surfaces_value(&mut self, value: &Value, decl_source: Option<usize>, line: u64) {
        let Value::Object(entries) = value else {
            if let Some(src) = decl_source {
                self.note(src, line, "http-call-invalid-surface");
            } else {
                self.bounded = true;
            }
            return;
        };
        for (alias, spec) in entries {
            if self.surfaces.len() >= MAX_SURFACES {
                self.bounded = true;
                return;
            }
            if !is_service_alias(alias) || !spec.is_object() {
                if let Some(src) = decl_source {
                    self.note(src, line, "http-call-invalid-surface");
                }
                continue;
            }
            let keys = spec.member_names();
            if keys.iter().any(|k| !matches!(*k, "base_url" | "endpoints")) {
                if let Some(src) = decl_source {
                    self.note(src, line, "http-call-invalid-surface");
                }
                continue;
            }
            let base_url = match spec.get("base_url") {
                None | Some(Value::Null) => None,
                Some(Value::Str(s)) => match normalize_base_url(s) {
                    Some(norm) => Some(norm),
                    None => {
                        if let Some(src) = decl_source {
                            self.note(src, line, "http-call-invalid-surface");
                        }
                        continue;
                    }
                },
                _ => {
                    if let Some(src) = decl_source {
                        self.note(src, line, "http-call-invalid-surface");
                    }
                    continue;
                }
            };
            let Some(ep_values) = spec.get("endpoints").and_then(Value::as_array) else {
                if let Some(src) = decl_source {
                    self.note(src, line, "http-call-invalid-surface");
                }
                continue;
            };
            if ep_values.len() > MAX_ENDPOINTS_PER_SURFACE {
                self.bounded = true;
                continue;
            }
            let mut endpoints = Vec::with_capacity(ep_values.len());
            let mut seen_slots: BTreeMap<(String, String), String> = BTreeMap::new();
            let mut valid = true;
            for ep in ep_values {
                if !ep.is_object()
                    || ep
                        .member_names()
                        .iter()
                        .any(|k| !matches!(*k, "id" | "method" | "path"))
                {
                    valid = false;
                    break;
                }
                let Some(id) = ep
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| is_valid_endpoint_id(s))
                else {
                    valid = false;
                    break;
                };
                let Some(method) = ep
                    .get("method")
                    .and_then(Value::as_str)
                    .and_then(normalize_method)
                else {
                    valid = false;
                    break;
                };
                let Some(path) = ep
                    .get("path")
                    .and_then(Value::as_str)
                    .and_then(normalize_path)
                else {
                    valid = false;
                    break;
                };
                if let Some(prev) = seen_slots.insert((method.clone(), path.clone()), id.to_owned())
                {
                    if prev != id {
                        valid = false;
                        break;
                    }
                    continue;
                }
                endpoints.push(EndpointDecl {
                    id: id.to_owned(),
                    method,
                    path,
                });
            }
            if !valid {
                if let Some(src) = decl_source {
                    self.note(src, line, "http-call-invalid-surface");
                }
                continue;
            }
            endpoints.sort_by(|a, b| (&a.method, &a.path, &a.id).cmp(&(&b.method, &b.path, &b.id)));
            let mut decl_sources = BTreeSet::new();
            if let Some(src) = decl_source {
                decl_sources.insert(src);
            }
            if let Some(existing) = self.surfaces.get_mut(alias) {
                existing.decl_sources.extend(decl_sources);
                if existing.base_url != base_url || existing.endpoints != endpoints {
                    existing.ambiguous = true;
                    if let Some(src) = decl_source {
                        self.note(src, line, "http-call-ambiguous-service");
                    }
                }
            } else {
                self.surfaces.insert(
                    alias.clone(),
                    SurfaceDecl {
                        alias: alias.clone(),
                        base_url,
                        endpoints,
                        decl_sources,
                        ambiguous: false,
                    },
                );
            }
        }
    }

    fn ingest_wrappers_value(
        &mut self,
        value: &Value,
        decl_source: Option<usize>,
        decl_module: Option<&str>,
        line: u64,
    ) {
        let Value::Object(entries) = value else {
            if let Some(src) = decl_source {
                self.note(src, line, "http-call-invalid-wrapper");
            } else {
                self.bounded = true;
            }
            return;
        };
        for (raw_name, spec) in entries {
            if self.wrappers.len() >= MAX_WRAPPERS {
                self.bounded = true;
                return;
            }
            if raw_name.is_empty() || raw_name.len() > 256 || !spec.is_object() {
                if let Some(src) = decl_source {
                    self.note(src, line, "http-call-invalid-wrapper");
                }
                continue;
            }
            let target_key = if let Some(module) = decl_module {
                if raw_name.starts_with(&format!("{module}.")) || self.has_module_prefix(raw_name) {
                    raw_name.clone()
                } else {
                    format!("{module}.{raw_name}")
                }
            } else {
                raw_name.clone()
            };
            let keys = spec.member_names();
            let allowed = [
                "service",
                "fixed_method",
                "method_arg",
                "fixed_path",
                "path_arg",
                "path_prefix",
                "json_arg",
                "data_arg",
                "payload_transform",
            ];
            let mut invalid = keys.iter().any(|k| !allowed.contains(k));
            let service = spec
                .get("service")
                .and_then(Value::as_str)
                .filter(|s| is_service_alias(s))
                .map(str::to_owned);
            if service.is_none() {
                invalid = true;
            }
            let fixed_method = match spec.get("fixed_method") {
                None => None,
                Some(Value::Str(s)) => match normalize_method(s) {
                    Some(m) => Some(m),
                    None => {
                        invalid = true;
                        None
                    }
                },
                _ => {
                    invalid = true;
                    None
                }
            };
            let method_arg = match spec.get("method_arg") {
                None => None,
                Some(v) => match parse_arg_spec_value(v) {
                    Some(a) => Some(a),
                    None => {
                        invalid = true;
                        None
                    }
                },
            };
            if fixed_method.is_some() == method_arg.is_some() {
                invalid = true;
            }
            let fixed_path = match spec.get("fixed_path") {
                None => None,
                Some(Value::Str(s)) => match normalize_path(s) {
                    Some(p) => Some(p),
                    None => {
                        invalid = true;
                        None
                    }
                },
                _ => {
                    invalid = true;
                    None
                }
            };
            let path_arg = match spec.get("path_arg") {
                None => None,
                Some(v) => match parse_arg_spec_value(v) {
                    Some(a) => Some(a),
                    None => {
                        invalid = true;
                        None
                    }
                },
            };
            if fixed_path.is_some() == path_arg.is_some() {
                invalid = true;
            }
            let path_prefix = match spec.get("path_prefix") {
                None | Some(Value::Null) => None,
                Some(Value::Str(s)) => match normalize_path(s) {
                    Some(p) => Some(p),
                    None => {
                        invalid = true;
                        None
                    }
                },
                _ => {
                    invalid = true;
                    None
                }
            };
            let json_arg = match spec.get("json_arg") {
                None | Some(Value::Null) => None,
                Some(v) => match parse_arg_spec_value(v) {
                    Some(a) => Some(a),
                    None => {
                        invalid = true;
                        None
                    }
                },
            };
            let data_arg = match spec.get("data_arg") {
                None | Some(Value::Null) => None,
                Some(v) => match parse_arg_spec_value(v) {
                    Some(a) => Some(a),
                    None => {
                        invalid = true;
                        None
                    }
                },
            };
            let payload_transform = match spec.get("payload_transform") {
                None => false,
                Some(Value::Bool(b)) => *b,
                _ => {
                    invalid = true;
                    false
                }
            };
            if invalid {
                if let Some(src) = decl_source {
                    self.note(src, line, "http-call-invalid-wrapper");
                }
            }
            let mut decl_sources = BTreeSet::new();
            if let Some(src) = decl_source {
                decl_sources.insert(src);
            }
            let decl = WrapperDecl {
                target_key: target_key.clone(),
                service: service.unwrap_or_default(),
                fixed_method,
                method_arg,
                fixed_path,
                path_arg,
                path_prefix,
                json_arg,
                data_arg,
                payload_transform,
                decl_sources,
                invalid,
            };
            if let Some(existing) = self.wrappers.get_mut(&target_key) {
                existing.decl_sources.extend(decl.decl_sources);
                if existing.service != decl.service
                    || existing.fixed_method != decl.fixed_method
                    || existing.method_arg != decl.method_arg
                    || existing.fixed_path != decl.fixed_path
                    || existing.path_arg != decl.path_arg
                    || existing.path_prefix != decl.path_prefix
                    || existing.json_arg != decl.json_arg
                    || existing.data_arg != decl.data_arg
                    || existing.payload_transform != decl.payload_transform
                {
                    existing.invalid = true;
                    if let Some(src) = decl_source {
                        self.note(src, line, "http-call-invalid-wrapper");
                    }
                }
            } else {
                self.wrappers.insert(target_key, decl);
            }
        }
    }

    fn has_module_prefix(&self, dotted: &str) -> bool {
        let mut cursor = dotted;
        while let Some((head, _)) = cursor.rsplit_once('.') {
            if self.modules.contains_key(head) {
                return true;
            }
            cursor = head;
        }
        false
    }

    fn collect_declarations(&mut self, extra_config: Option<&Value>) {
        if let Some(cfg) = extra_config {
            if let Some(surfaces) = cfg.get("surfaces") {
                self.ingest_surfaces_value(surfaces, None, 1);
            }
            if let Some(wrappers) = cfg.get("wrappers") {
                self.ingest_wrappers_value(wrappers, None, None, 1);
            }
        }
        for i in 0..self.sources.len() {
            let Some(parsed) = &self.parsed[i] else {
                continue;
            };
            let mut local_consts: BTreeMap<String, String> = BTreeMap::new();
            let mut seen_surfaces = 0usize;
            let mut seen_wrappers = 0usize;
            for stmt in &parsed.syntax().body {
                match stmt {
                    Stmt::Assign(assign) => {
                        for target in &assign.targets {
                            let Expr::Name(name) = target else { continue };
                            let id = name.id.as_str();
                            if id == "LEKALO_HTTP_SURFACES" {
                                seen_surfaces += 1;
                                let line = self.line_of(i, assign.range());
                                if seen_surfaces > 1 {
                                    self.note(i, line, "http-call-invalid-surface");
                                    continue;
                                }
                                match ast_to_json_literal(&assign.value, &local_consts) {
                                    Some(val) => self.ingest_surfaces_value(&val, Some(i), line),
                                    None => self.note(i, line, "http-call-invalid-surface"),
                                }
                            } else if id == "LEKALO_HTTP_WRAPPERS" {
                                seen_wrappers += 1;
                                let line = self.line_of(i, assign.range());
                                if seen_wrappers > 1 {
                                    self.note(i, line, "http-call-invalid-wrapper");
                                    continue;
                                }
                                let module = self.sources[i].module;
                                match ast_to_json_literal(&assign.value, &local_consts) {
                                    Some(val) => self.ingest_wrappers_value(
                                        &val,
                                        Some(i),
                                        Some(module),
                                        line,
                                    ),
                                    None => self.note(i, line, "http-call-invalid-wrapper"),
                                }
                            } else if let Some(s) = parse_literal_string(&assign.value) {
                                local_consts.insert(id.to_owned(), s);
                            }
                        }
                    }
                    Stmt::AnnAssign(assign) => {
                        let Expr::Name(name) = assign.target.as_ref() else {
                            continue;
                        };
                        let Some(val_expr) = assign.value.as_deref() else {
                            continue;
                        };
                        let id = name.id.as_str();
                        if id == "LEKALO_HTTP_SURFACES" {
                            seen_surfaces += 1;
                            let line = self.line_of(i, assign.range());
                            if seen_surfaces > 1 {
                                self.note(i, line, "http-call-invalid-surface");
                                continue;
                            }
                            match ast_to_json_literal(val_expr, &local_consts) {
                                Some(val) => self.ingest_surfaces_value(&val, Some(i), line),
                                None => self.note(i, line, "http-call-invalid-surface"),
                            }
                        } else if id == "LEKALO_HTTP_WRAPPERS" {
                            seen_wrappers += 1;
                            let line = self.line_of(i, assign.range());
                            if seen_wrappers > 1 {
                                self.note(i, line, "http-call-invalid-wrapper");
                                continue;
                            }
                            let module = self.sources[i].module;
                            match ast_to_json_literal(val_expr, &local_consts) {
                                Some(val) => {
                                    self.ingest_wrappers_value(&val, Some(i), Some(module), line)
                                }
                                None => self.note(i, line, "http-call-invalid-wrapper"),
                            }
                        } else if let Some(s) = parse_literal_string(val_expr) {
                            local_consts.insert(id.to_owned(), s);
                        }
                    }
                    _ => {}
                }
            }
        }
        // Build base_url -> [service_alias] index for direct URL / client matching.
        for (alias, surface) in &self.surfaces {
            if let Some(base) = &surface.base_url {
                self.base_url_index
                    .entry(base.clone())
                    .or_default()
                    .push(alias.clone());
            }
        }
    }

    fn is_declared_wrapper(&self, qname: &str) -> bool {
        self.wrappers.contains_key(qname)
    }

    fn build_module(&mut self, i: usize, depth: usize) {
        if self.state[i] != 0 || depth > MAX_DEPTH || !self.tick() {
            return;
        }
        self.state[i] = 1;
        let Some(parsed) = &self.parsed[i] else {
            self.state[i] = 2;
            return;
        };
        let mut env: Env<'a> = Env::new();
        let module = self.sources[i].module.to_owned();
        for stmt in &parsed.syntax().body {
            if !self.tick() {
                break;
            }
            self.exec_module_stmt(i, &module, stmt, &mut env, depth, false);
        }
        self.exports[i] = env;
        self.state[i] = 2;
    }

    fn exec_module_stmt(
        &mut self,
        i: usize,
        module: &str,
        stmt: &'a Stmt,
        env: &mut Env<'a>,
        depth: usize,
        conditional: bool,
    ) {
        match stmt {
            Stmt::Import(imp) => {
                for alias in &imp.names {
                    let target = alias.name.as_str();
                    let local = alias
                        .asname
                        .as_ref()
                        .map(|a| a.as_str())
                        .unwrap_or_else(|| target.split('.').next().unwrap_or(target));
                    let bound = self.bind_import(i, target, depth);
                    self.assign_env(
                        i,
                        self.line_of(i, imp.range()),
                        local,
                        bound,
                        env,
                        conditional,
                    );
                }
            }
            Stmt::ImportFrom(imp) => {
                let resolved_mod = self.resolve_module_name(i, imp.module.as_deref(), imp.level);
                for alias in &imp.names {
                    let imported = alias.name.as_str();
                    if imported == "*" {
                        if let Some(ref m) = resolved_mod {
                            if let Some(target_idx) = self.find_local_module(m) {
                                self.build_module(target_idx, depth + 1);
                                let exported = self.exports[target_idx].clone();
                                for (k, mut v) in exported {
                                    if !k.starts_with('_') {
                                        v.deps.insert(i);
                                        self.assign_env(
                                            i,
                                            self.line_of(i, imp.range()),
                                            &k,
                                            v,
                                            env,
                                            conditional,
                                        );
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    let local = alias.asname.as_deref().unwrap_or(imported);
                    let bound = match resolved_mod.as_deref() {
                        Some(m) => self.bind_from_import(i, m, imported, depth),
                        None => Bound::unknown(i),
                    };
                    self.assign_env(
                        i,
                        self.line_of(i, imp.range()),
                        local,
                        bound,
                        env,
                        conditional,
                    );
                }
            }
            Stmt::FunctionDef(def) => {
                let name = def.name.as_str();
                let qname = format!("{module}.{name}");
                let def_line = self.line_of(i, def.range());
                let fref = FunctionRef {
                    source: i,
                    qname: qname.clone(),
                    family: "function",
                    def_line,
                    def,
                    is_method: false,
                    class_qname: None,
                };
                if !conditional {
                    if self.functions.contains_key(&(i, qname.clone())) {
                        self.reassigned_functions.insert((i, qname.clone()));
                        self.note(i, def_line, "http-call-reassigned-callable");
                    } else {
                        self.functions.insert((i, qname.clone()), fref.clone());
                    }
                } else {
                    self.reassigned_functions.insert((i, qname.clone()));
                    self.functions
                        .entry((i, qname.clone()))
                        .or_insert(fref.clone());
                }
                let bound = if self.reassigned_functions.contains(&(i, qname)) {
                    Bound::new(Atom::Reassigned, i)
                } else {
                    Bound::new(Atom::Function(fref), i)
                };
                self.assign_env(i, def_line, name, bound, env, conditional);
            }
            Stmt::ClassDef(cls) => {
                let name = cls.name.as_str();
                let class_qname = format!("{module}.{name}");
                let mut methods = BTreeMap::new();
                let mut init_attrs = BTreeMap::new();
                for member in &cls.body {
                    if let Stmt::FunctionDef(def) = member {
                        let mname = def.name.as_str();
                        let mqname = format!("{class_qname}.{mname}");
                        let def_line = self.line_of(i, def.range());
                        let is_prop = def.decorator_list.iter().any(|d| {
                            matches!(&d.expression, Expr::Name(n) if n.id.as_str() == "property")
                        });
                        let family = if is_prop { "property" } else { "method" };
                        let fref = FunctionRef {
                            source: i,
                            qname: mqname.clone(),
                            family,
                            def_line,
                            def,
                            is_method: true,
                            class_qname: Some(class_qname.clone()),
                        };
                        self.functions.insert((i, mqname), fref.clone());
                        if mname == "__init__" {
                            init_attrs = self.extract_init_attrs(i, def, env);
                        }
                        methods.insert(mname.to_owned(), fref);
                    }
                }
                let bound = Bound::new(
                    Atom::Class {
                        methods,
                        init_attrs,
                    },
                    i,
                );
                self.assign_env(
                    i,
                    self.line_of(i, cls.range()),
                    name,
                    bound,
                    env,
                    conditional,
                );
            }
            Stmt::Assign(assign) => {
                let val = self.eval_expr(i, &assign.value, env);
                let line = self.line_of(i, assign.range());
                for target in &assign.targets {
                    if let Expr::Name(name) = target {
                        let id = name.id.as_str();
                        if id == "LEKALO_HTTP_SURFACES" || id == "LEKALO_HTTP_WRAPPERS" {
                            continue;
                        }
                        self.assign_env(i, line, id, val.clone(), env, conditional);
                    }
                }
            }
            Stmt::AnnAssign(assign) => {
                let Some(val_expr) = assign.value.as_deref() else {
                    return;
                };
                let val = self.eval_expr(i, val_expr, env);
                let line = self.line_of(i, assign.range());
                if let Expr::Name(name) = assign.target.as_ref() {
                    let id = name.id.as_str();
                    if id == "LEKALO_HTTP_SURFACES" || id == "LEKALO_HTTP_WRAPPERS" {
                        return;
                    }
                    self.assign_env(i, line, id, val, env, conditional);
                }
            }
            Stmt::If(if_stmt) => {
                for s in &if_stmt.body {
                    self.exec_module_stmt(i, module, s, env, depth, true);
                }
                for clause in &if_stmt.elif_else_clauses {
                    for s in &clause.body {
                        self.exec_module_stmt(i, module, s, env, depth, true);
                    }
                }
            }
            Stmt::Try(try_stmt) => {
                for s in &try_stmt.body {
                    self.exec_module_stmt(i, module, s, env, depth, true);
                }
                for handler in &try_stmt.handlers {
                    let ruff_python_ast::ExceptHandler::ExceptHandler(h) = handler;
                    for s in &h.body {
                        self.exec_module_stmt(i, module, s, env, depth, true);
                    }
                }
                for s in &try_stmt.orelse {
                    self.exec_module_stmt(i, module, s, env, depth, true);
                }
                for s in &try_stmt.finalbody {
                    self.exec_module_stmt(i, module, s, env, depth, true);
                }
            }
            Stmt::With(with_stmt) => {
                for s in &with_stmt.body {
                    self.exec_module_stmt(i, module, s, env, depth, true);
                }
            }
            _ => {}
        }
    }

    fn assign_env(
        &mut self,
        i: usize,
        line: u64,
        name: &str,
        value: Bound<'a>,
        env: &mut Env<'a>,
        conditional: bool,
    ) {
        let prev_sensitive = env.get(name).is_some_and(|prev| match &prev.atom {
            Atom::Function(f) => {
                self.is_declared_wrapper(&f.qname)
                    || self
                        .direct_calls_by_fn
                        .contains_key(&(f.source, f.qname.clone()))
                    || !matches!(value.atom, Atom::Function(_))
            }
            other => is_http_sensitive(other),
        });
        let new_sensitive = match &value.atom {
            Atom::Function(f) => self.is_declared_wrapper(&f.qname),
            other => is_http_sensitive(other),
        };
        if prev_sensitive {
            if let Some(prev) = env.get(name) {
                if let Atom::Function(f) = &prev.atom {
                    if f.source == i {
                        self.reassigned_functions
                            .insert((f.source, f.qname.clone()));
                    }
                }
            }
            let mut deps = value.deps;
            if let Some(prev) = env.get(name) {
                deps.extend(prev.deps.iter().copied());
            }
            env.insert(name.to_owned(), Bound::with_deps(Atom::Reassigned, deps, i));
            self.note(i, line, "http-call-reassigned-callable");
            return;
        }
        if conditional && new_sensitive {
            env.insert(
                name.to_owned(),
                Bound::with_deps(Atom::Reassigned, value.deps, i),
            );
            self.note(i, line, "http-call-reassigned-callable");
            return;
        }
        env.insert(name.to_owned(), value);
    }

    fn bind_import(&mut self, i: usize, target: &str, depth: usize) -> Bound<'a> {
        let top = target.split('.').next().unwrap_or(target);
        match top {
            "httpx" => {
                if self.shadows_httpx {
                    return Bound::new(Atom::ShadowedHttpLib, i);
                }
                return Bound::new(Atom::HttpModule(HttpLib::Httpx), i);
            }
            "requests" => {
                if self.shadows_requests {
                    return Bound::new(Atom::ShadowedHttpLib, i);
                }
                return Bound::new(Atom::HttpModule(HttpLib::Requests), i);
            }
            "aiohttp" => {
                if self.shadows_aiohttp {
                    return Bound::new(Atom::ShadowedHttpLib, i);
                }
                return Bound::new(Atom::HttpModule(HttpLib::Aiohttp), i);
            }
            _ => {}
        }
        if let Some(idx) = self.find_local_module(target) {
            self.build_module(idx, depth + 1);
            let mut deps = BTreeSet::from([i, idx]);
            deps.insert(idx);
            return Bound::with_deps(Atom::LocalModule(idx), deps, i);
        }
        Bound::unknown(i)
    }

    fn bind_from_import(
        &mut self,
        i: usize,
        module: &str,
        imported: &str,
        depth: usize,
    ) -> Bound<'a> {
        let top = module.split('.').next().unwrap_or(module);
        match (top, module, imported) {
            ("httpx", _, _) if self.shadows_httpx => return Bound::new(Atom::ShadowedHttpLib, i),
            ("requests", _, _) if self.shadows_requests => {
                return Bound::new(Atom::ShadowedHttpLib, i);
            }
            ("aiohttp", _, _) if self.shadows_aiohttp => {
                return Bound::new(Atom::ShadowedHttpLib, i);
            }
            ("httpx", "httpx", "Client" | "AsyncClient") => {
                return Bound::new(
                    Atom::HttpClientClass {
                        lib: HttpLib::Httpx,
                    },
                    i,
                );
            }
            ("httpx", "httpx", m) if is_method_name(m) || m == "request" => {
                return Bound::new(
                    Atom::HttpModuleMethod {
                        lib: HttpLib::Httpx,
                        method: m.to_owned(),
                    },
                    i,
                );
            }
            ("requests", "requests", "Session") => {
                return Bound::new(
                    Atom::HttpClientClass {
                        lib: HttpLib::Requests,
                    },
                    i,
                );
            }
            ("requests", "requests", m) if is_method_name(m) || m == "request" => {
                return Bound::new(
                    Atom::HttpModuleMethod {
                        lib: HttpLib::Requests,
                        method: m.to_owned(),
                    },
                    i,
                );
            }
            ("aiohttp", "aiohttp", "ClientSession") => {
                return Bound::new(
                    Atom::HttpClientClass {
                        lib: HttpLib::Aiohttp,
                    },
                    i,
                );
            }
            _ => {}
        }
        // Check submodule import `from pkg import submod`
        let combined = format!("{module}.{imported}");
        if let Some(sub_idx) = self.find_local_module(&combined) {
            self.build_module(sub_idx, depth + 1);
            return Bound::with_deps(Atom::LocalModule(sub_idx), BTreeSet::from([i, sub_idx]), i);
        }
        if let Some(target_idx) = self.find_local_module(module) {
            self.build_module(target_idx, depth + 1);
            if let Some(mut exported) = self.exports[target_idx].get(imported).cloned() {
                exported.deps.insert(i);
                exported.deps.insert(target_idx);
                return exported;
            }
        }
        Bound::unknown(i)
    }

    fn extract_init_attrs(
        &mut self,
        i: usize,
        def: &'a StmtFunctionDef,
        module_env: &Env<'a>,
    ) -> BTreeMap<String, Box<Bound<'a>>> {
        let mut local = module_env.clone();
        let mut attrs = BTreeMap::new();
        for stmt in &def.body {
            match stmt {
                Stmt::Assign(assign) => {
                    let val = self.eval_expr(i, &assign.value, &local);
                    for target in &assign.targets {
                        if let Expr::Attribute(attr) = target {
                            if matches!(attr.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self")
                            {
                                attrs.insert(attr.attr.as_str().to_owned(), Box::new(val.clone()));
                            }
                        } else if let Expr::Name(n) = target {
                            local.insert(n.id.as_str().to_owned(), val.clone());
                        }
                    }
                }
                Stmt::AnnAssign(assign) => {
                    let Some(v) = assign.value.as_deref() else {
                        continue;
                    };
                    let val = self.eval_expr(i, v, &local);
                    if let Expr::Attribute(attr) = assign.target.as_ref() {
                        if matches!(attr.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self") {
                            attrs.insert(attr.attr.as_str().to_owned(), Box::new(val));
                        }
                    } else if let Expr::Name(n) = assign.target.as_ref() {
                        local.insert(n.id.as_str().to_owned(), val);
                    }
                }
                _ => {}
            }
        }
        attrs
    }

    fn eval_expr(&mut self, i: usize, expr: &Expr, env: &Env<'a>) -> Bound<'a> {
        let expr = unwrap_await(expr);
        match expr {
            Expr::StringLiteral(s) => Bound::new(Atom::Text(s.value.to_str().to_owned()), i),
            Expr::NoneLiteral(_) => Bound::new(Atom::NoneVal, i),
            Expr::Name(n) => env
                .get(n.id.as_str())
                .cloned()
                .map(|mut b| {
                    b.deps.insert(i);
                    b
                })
                .unwrap_or_else(|| Bound::unknown(i)),
            Expr::BinOp(bin) if bin.op == Operator::Add => {
                let left = self.eval_expr(i, &bin.left, env);
                let right = self.eval_expr(i, &bin.right, env);
                if let (Atom::Text(l), Atom::Text(r)) = (left.atom, right.atom) {
                    if l.len() + r.len() <= 2048 {
                        let mut deps = left.deps;
                        deps.extend(right.deps);
                        return Bound::with_deps(Atom::Text(format!("{l}{r}")), deps, i);
                    }
                }
                Bound::unknown(i)
            }
            Expr::FString(fstr) => {
                let mut out = String::new();
                let mut deps = BTreeSet::from([i]);
                for part in fstr.value.iter() {
                    match part {
                        FStringPartRef::Literal(lit) => out.push_str(&lit.value),
                        FStringPartRef::FString(f) => {
                            for elem in &f.elements {
                                match elem {
                                    InterpolatedStringElement::Literal(lit) => {
                                        out.push_str(&lit.value);
                                    }
                                    InterpolatedStringElement::Interpolation(interp) => {
                                        if interp.format_spec.is_some() {
                                            return Bound::unknown(i);
                                        }
                                        let val = self.eval_expr(i, &interp.expression, env);
                                        match val.atom {
                                            Atom::Text(s) => {
                                                deps.extend(val.deps);
                                                out.push_str(&s);
                                            }
                                            _ => return Bound::unknown(i),
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if out.len() > 2048 {
                        return Bound::unknown(i);
                    }
                }
                Bound::with_deps(Atom::Text(out), deps, i)
            }
            Expr::Attribute(attr) => {
                let base = self.eval_expr(i, &attr.value, env);
                let field = attr.attr.as_str();
                match base.atom {
                    Atom::ShadowedHttpLib => Bound::with_deps(Atom::ShadowedHttpLib, base.deps, i),
                    Atom::Reassigned => Bound::with_deps(Atom::Reassigned, base.deps, i),
                    Atom::HttpModule(lib) => {
                        if self.is_shadowed(lib) {
                            return Bound::with_deps(Atom::ShadowedHttpLib, base.deps, i);
                        }
                        match (lib, field) {
                            (HttpLib::Httpx, "Client" | "AsyncClient")
                            | (HttpLib::Requests, "Session")
                            | (HttpLib::Aiohttp, "ClientSession") => {
                                Bound::with_deps(Atom::HttpClientClass { lib }, base.deps, i)
                            }
                            (HttpLib::Httpx | HttpLib::Requests, m)
                                if is_method_name(m) || m == "request" =>
                            {
                                Bound::with_deps(
                                    Atom::HttpModuleMethod {
                                        lib,
                                        method: m.to_owned(),
                                    },
                                    base.deps,
                                    i,
                                )
                            }
                            _ => Bound::unknown(i),
                        }
                    }
                    Atom::LocalModule(mod_idx) => {
                        if let Some(mut exported) = self.exports[mod_idx].get(field).cloned() {
                            exported.deps.extend(base.deps);
                            exported.deps.insert(mod_idx);
                            exported.deps.insert(i);
                            exported
                        } else {
                            Bound::unknown(i)
                        }
                    }
                    Atom::Class { methods, .. } => {
                        if let Some(fref) = methods.get(field) {
                            Bound::with_deps(Atom::Function(fref.clone()), base.deps, i)
                        } else {
                            Bound::unknown(i)
                        }
                    }
                    Atom::ClassInstance { methods, attrs, .. } => {
                        if let Some(attr_bound) = attrs.get(field) {
                            let mut out = (**attr_bound).clone();
                            out.deps.extend(base.deps);
                            out.deps.insert(i);
                            out
                        } else if let Some(fref) = methods.get(field) {
                            Bound::with_deps(Atom::Function(fref.clone()), base.deps, i)
                        } else {
                            Bound::unknown(i)
                        }
                    }
                    _ => Bound::unknown(i),
                }
            }
            Expr::Call(call) => {
                let callee = self.eval_expr(i, &call.func, env);
                match callee.atom {
                    Atom::HttpClientClass { lib } => {
                        let mut deps = callee.deps;
                        let base_url = self.extract_client_base_url(i, call, env, &mut deps);
                        Bound::with_deps(Atom::HttpClientInstance { lib, base_url }, deps, i)
                    }
                    Atom::Class {
                        methods,
                        init_attrs,
                    } => Bound::with_deps(
                        Atom::ClassInstance {
                            methods,
                            attrs: init_attrs,
                        },
                        callee.deps,
                        i,
                    ),
                    _ => Bound::unknown(i),
                }
            }
            _ => Bound::unknown(i),
        }
    }

    fn extract_client_base_url(
        &mut self,
        i: usize,
        call: &ExprCall,
        env: &Env<'a>,
        deps: &mut BTreeSet<usize>,
    ) -> BaseUrlState {
        if call.arguments.keywords.iter().any(|kw| kw.arg.is_none()) {
            return BaseUrlState::Dynamic;
        }
        // Check `base_url=...` keyword argument (httpx.Client / httpx.AsyncClient / aiohttp.ClientSession)
        if let Some(kw) = call
            .arguments
            .keywords
            .iter()
            .find(|kw| kw.arg.as_deref() == Some("base_url"))
        {
            let val = self.eval_expr(i, &kw.value, env);
            match val.atom {
                Atom::NoneVal => return BaseUrlState::None,
                Atom::Text(s) => {
                    if let Some(norm) = normalize_base_url(&s) {
                        deps.extend(val.deps);
                        return BaseUrlState::Known(norm);
                    }
                    return BaseUrlState::Dynamic;
                }
                _ => return BaseUrlState::Dynamic,
            }
        }
        // Check positional base_url for aiohttp.ClientSession(base_url)
        if let Some(first) = call.arguments.args.first() {
            if matches!(first, Expr::Starred(_)) {
                return BaseUrlState::Dynamic;
            }
            let val = self.eval_expr(i, first, env);
            match val.atom {
                Atom::NoneVal => return BaseUrlState::None,
                Atom::Text(s) => {
                    if let Some(norm) = normalize_base_url(&s) {
                        deps.extend(val.deps);
                        return BaseUrlState::Known(norm);
                    }
                    return BaseUrlState::Dynamic;
                }
                _ => return BaseUrlState::Dynamic,
            }
        }
        BaseUrlState::None
    }

    fn eval_payload(
        &self,
        i: usize,
        expr: &Expr,
        env: &Env<'a>,
    ) -> (PayloadEvidence, Option<String>) {
        let expr = unwrap_await(expr);
        match expr {
            Expr::NoneLiteral(_) => (PayloadEvidence::None, None),
            Expr::Dict(dict) => {
                let mut keys = BTreeSet::new();
                let mut has_unprovable = false;
                for item in &dict.items {
                    match item.key.as_ref() {
                        Some(Expr::StringLiteral(k)) => {
                            let s = k.value.to_str();
                            if !s.is_empty()
                                && s.len() <= 128
                                && !s.chars().any(char::is_control)
                                && keys.len() < MAX_PAYLOAD_KEYS
                            {
                                keys.insert(s.to_owned());
                            } else {
                                has_unprovable = true;
                            }
                        }
                        _ => {
                            has_unprovable = true;
                        }
                    }
                }
                let list: Vec<String> = keys.into_iter().collect();
                if !has_unprovable && !list.is_empty() {
                    (PayloadEvidence::ProvableDict { keys: list }, None)
                } else if has_unprovable {
                    (PayloadEvidence::PartialDict { keys: list }, None)
                } else {
                    (PayloadEvidence::Unprovable, None)
                }
            }
            Expr::Call(call) => {
                if let Expr::Attribute(attr) = call.func.as_ref() {
                    if matches!(attr.attr.as_str(), "model_dump" | "dict") {
                        return (PayloadEvidence::ModelDump, None);
                    }
                }
                (PayloadEvidence::Unprovable, None)
            }
            Expr::Name(name) => {
                if let Some(bound) = env.get(name.id.as_str()) {
                    if let Atom::Param(param_name) = &bound.atom {
                        return (PayloadEvidence::Unprovable, Some(param_name.clone()));
                    }
                }
                let _ = i;
                (PayloadEvidence::Unprovable, None)
            }
            _ => (PayloadEvidence::Unprovable, None),
        }
    }

    fn resolve_service_from_url(
        &mut self,
        i: usize,
        line: u64,
        raw_url: &str,
        client_base_url: &BaseUrlState,
    ) -> Option<(String, Option<String>, String, BTreeSet<usize>)> {
        if matches!(client_base_url, BaseUrlState::Dynamic) {
            self.note(i, line, "http-call-dynamic-path");
            return None;
        }
        let full_url = if raw_url.starts_with("http://")
            || raw_url.starts_with("https://")
            || raw_url.get(..8).map(str::to_ascii_lowercase).as_deref() == Some("https://")
            || raw_url.get(..7).map(str::to_ascii_lowercase).as_deref() == Some("http://")
        {
            raw_url.to_owned()
        } else if let BaseUrlState::Known(base) = client_base_url {
            let suffix = raw_url.trim_start_matches('/');
            if suffix.is_empty() {
                base.clone()
            } else {
                format!("{base}/{suffix}")
            }
        } else {
            // Relative path with no base_url and no explicit wrapper service.
            self.note(i, line, "http-call-ambiguous-service");
            return None;
        };

        let Some((norm_full, _)) = split_absolute_url(&full_url) else {
            self.note(i, line, "http-call-dynamic-path");
            return None;
        };

        // Match longest declared surface base_url prefix.
        let mut best_len = 0usize;
        let mut candidates: Vec<String> = Vec::new();
        for (base, aliases) in &self.base_url_index {
            let matches = norm_full == *base
                || (norm_full.starts_with(base.as_str())
                    && norm_full.as_bytes().get(base.len()) == Some(&b'/'));
            if matches {
                if base.len() > best_len {
                    best_len = base.len();
                    candidates = aliases.clone();
                } else if base.len() == best_len {
                    candidates.extend(aliases.iter().cloned());
                }
            }
        }
        candidates.sort();
        candidates.dedup();
        if candidates.is_empty() {
            self.note(i, line, "http-call-unknown-service");
            return None;
        }
        if candidates.len() > 1 {
            self.note(i, line, "http-call-ambiguous-service");
            return None;
        }
        let alias = &candidates[0];
        let surface = self.surfaces.get(alias)?;
        if surface.ambiguous {
            self.note(i, line, "http-call-ambiguous-service");
            return None;
        }
        let remainder = &norm_full[best_len..];
        let rel_path = if remainder.is_empty() {
            "/".to_owned()
        } else {
            normalize_path(remainder)?
        };
        Some((
            alias.clone(),
            surface.base_url.clone(),
            rel_path,
            surface.decl_sources.clone(),
        ))
    }

    fn match_endpoint(&self, service_alias: &str, method: &str, path: &str) -> Option<String> {
        let surface = self.surfaces.get(service_alias)?;
        if surface.ambiguous {
            return None;
        }
        surface
            .endpoints
            .iter()
            .find(|ep| ep.method == method && ep.path == path)
            .map(|ep| ep.id.clone())
    }

    fn validate_declared_wrappers(&mut self) {
        let keys: Vec<String> = self.wrappers.keys().cloned().collect();
        for key in keys {
            let Some(wrapper) = self.wrappers.get(&key).cloned() else {
                continue;
            };
            if wrapper.invalid {
                continue;
            }
            let found = self.functions.values().find(|f| f.qname == key).cloned();
            let Some(fref) = found else {
                continue;
            };
            let params = non_receiver_params(fref.def, fref.is_method);
            let check_spec = |spec: &Option<ArgSpec>| -> bool {
                let Some(spec) = spec else {
                    return true;
                };
                if let Some(ref name) = spec.param {
                    if let Some((_, actual_pos)) = params.iter().find(|(p, _)| p == name) {
                        if let Some(declared_pos) = spec.pos {
                            if *actual_pos != usize::MAX && *actual_pos != declared_pos {
                                return false;
                            }
                        }
                        true
                    } else {
                        false
                    }
                } else if let Some(declared_pos) = spec.pos {
                    params.iter().any(|(_, pos)| *pos == declared_pos)
                } else {
                    false
                }
            };
            if !check_spec(&wrapper.method_arg)
                || !check_spec(&wrapper.path_arg)
                || !check_spec(&wrapper.json_arg)
                || !check_spec(&wrapper.data_arg)
            {
                if let Some(w) = self.wrappers.get_mut(&key) {
                    w.invalid = true;
                }
                self.note(fref.source, fref.def_line, "http-call-invalid-wrapper");
            }
        }
    }

    fn init_fn_env(&self, fref: &FunctionRef<'a>) -> Env<'a> {
        let mut env = self.exports[fref.source].clone();
        if fref.is_method {
            if let Some(ref class_qname) = fref.class_qname {
                let short = class_qname.rsplit('.').next().unwrap_or(class_qname);
                if let Some(Bound {
                    atom:
                        Atom::Class {
                            methods,
                            init_attrs,
                        },
                    deps,
                }) = self.exports[fref.source].get(short).cloned()
                {
                    env.insert(
                        "self".to_owned(),
                        Bound::with_deps(
                            Atom::ClassInstance {
                                methods,
                                attrs: init_attrs,
                            },
                            deps,
                            fref.source,
                        ),
                    );
                }
            }
        }
        for (pname, _) in non_receiver_params(fref.def, fref.is_method) {
            env.insert(pname.clone(), Bound::new(Atom::Param(pname), fref.source));
        }
        env
    }

    /// Pass 3: scan every non-wrapper function/method for direct HTTP client calls.
    fn collect_direct_calls(&mut self) {
        let fn_list: Vec<FunctionRef<'a>> = self.functions.values().cloned().collect();
        for fref in fn_list {
            if !self.tick() {
                break;
            }
            if self.is_declared_wrapper(&fref.qname) {
                continue;
            }
            let mut env = self.init_fn_env(&fref);
            let mut direct_hits = Vec::new();
            let mut had_taint = false;
            self.walk_stmts_for_calls(
                fref.source,
                &fref,
                &fref.def.body,
                &mut env,
                CallPass::Direct(&mut direct_hits, &mut had_taint),
                false,
                0,
            );
            if had_taint {
                self.tainted_helpers
                    .insert((fref.source, fref.qname.clone()));
            }
            if !direct_hits.is_empty() {
                self.direct_calls_by_fn
                    .insert((fref.source, fref.qname.clone()), direct_hits);
            }
        }
    }

    /// Pass 4: scan every function/method (and declaration-free module top-levels)
    /// for wrapper calls and 1-hop helper calls.
    fn collect_wrapper_and_helper_calls(&mut self) {
        let fn_list: Vec<FunctionRef<'a>> = self.functions.values().cloned().collect();
        for fref in fn_list {
            if !self.tick() {
                break;
            }
            if self.is_declared_wrapper(&fref.qname) {
                continue;
            }
            let mut env = self.init_fn_env(&fref);
            self.walk_stmts_for_calls(
                fref.source,
                &fref,
                &fref.def.body,
                &mut env,
                CallPass::WrapperAndHelper,
                false,
                0,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_stmts_for_calls(
        &mut self,
        i: usize,
        caller: &FunctionRef<'a>,
        stmts: &'a [Stmt],
        env: &mut Env<'a>,
        mut pass: CallPass<'_>,
        conditional: bool,
        depth: usize,
    ) {
        if depth > MAX_DEPTH || !self.tick() {
            return;
        }
        for stmt in stmts {
            match stmt {
                Stmt::Expr(expr_stmt) => {
                    self.inspect_expr_calls(i, caller, &expr_stmt.value, env, &mut pass);
                }
                Stmt::Return(ret) => {
                    if let Some(val) = ret.value.as_deref() {
                        self.inspect_expr_calls(i, caller, val, env, &mut pass);
                    }
                }
                Stmt::Assign(assign) => {
                    self.inspect_expr_calls(i, caller, &assign.value, env, &mut pass);
                    let val = self.eval_expr(i, &assign.value, env);
                    let line = self.line_of(i, assign.range());
                    for target in &assign.targets {
                        if let Expr::Name(n) = target {
                            self.assign_local_env(
                                i,
                                line,
                                n.id.as_str(),
                                val.clone(),
                                env,
                                conditional,
                                &mut pass,
                            );
                        }
                    }
                }
                Stmt::AnnAssign(assign) => {
                    if let Some(val_expr) = assign.value.as_deref() {
                        self.inspect_expr_calls(i, caller, val_expr, env, &mut pass);
                        let val = self.eval_expr(i, val_expr, env);
                        let line = self.line_of(i, assign.range());
                        if let Expr::Name(n) = assign.target.as_ref() {
                            self.assign_local_env(
                                i,
                                line,
                                n.id.as_str(),
                                val,
                                env,
                                conditional,
                                &mut pass,
                            );
                        }
                    }
                }
                Stmt::With(with_stmt) => {
                    let mut inner_env = env.clone();
                    for item in &with_stmt.items {
                        self.inspect_expr_calls(
                            i,
                            caller,
                            &item.context_expr,
                            &inner_env,
                            &mut pass,
                        );
                        if let Some(Expr::Name(var)) = item.optional_vars.as_deref() {
                            let val = self.eval_expr(i, &item.context_expr, &inner_env);
                            inner_env.insert(var.id.as_str().to_owned(), val);
                        }
                    }
                    self.walk_stmts_for_calls(
                        i,
                        caller,
                        &with_stmt.body,
                        &mut inner_env,
                        pass.reborrow(),
                        conditional,
                        depth + 1,
                    );
                }
                Stmt::If(if_stmt) => {
                    self.inspect_expr_calls(i, caller, &if_stmt.test, env, &mut pass);
                    let mut body_env = env.clone();
                    self.walk_stmts_for_calls(
                        i,
                        caller,
                        &if_stmt.body,
                        &mut body_env,
                        pass.reborrow(),
                        true,
                        depth + 1,
                    );
                    for clause in &if_stmt.elif_else_clauses {
                        if let Some(test) = clause.test.as_ref() {
                            self.inspect_expr_calls(i, caller, test, env, &mut pass);
                        }
                        let mut c_env = env.clone();
                        self.walk_stmts_for_calls(
                            i,
                            caller,
                            &clause.body,
                            &mut c_env,
                            pass.reborrow(),
                            true,
                            depth + 1,
                        );
                    }
                }
                Stmt::For(for_stmt) => {
                    self.inspect_expr_calls(i, caller, &for_stmt.iter, env, &mut pass);
                    let mut f_env = env.clone();
                    self.walk_stmts_for_calls(
                        i,
                        caller,
                        &for_stmt.body,
                        &mut f_env,
                        pass.reborrow(),
                        true,
                        depth + 1,
                    );
                    let mut o_env = env.clone();
                    self.walk_stmts_for_calls(
                        i,
                        caller,
                        &for_stmt.orelse,
                        &mut o_env,
                        pass.reborrow(),
                        true,
                        depth + 1,
                    );
                }
                Stmt::While(w_stmt) => {
                    self.inspect_expr_calls(i, caller, &w_stmt.test, env, &mut pass);
                    let mut w_env = env.clone();
                    self.walk_stmts_for_calls(
                        i,
                        caller,
                        &w_stmt.body,
                        &mut w_env,
                        pass.reborrow(),
                        true,
                        depth + 1,
                    );
                }
                Stmt::Try(try_stmt) => {
                    let mut t_env = env.clone();
                    self.walk_stmts_for_calls(
                        i,
                        caller,
                        &try_stmt.body,
                        &mut t_env,
                        pass.reborrow(),
                        true,
                        depth + 1,
                    );
                    for handler in &try_stmt.handlers {
                        let ruff_python_ast::ExceptHandler::ExceptHandler(h) = handler;
                        let mut h_env = env.clone();
                        self.walk_stmts_for_calls(
                            i,
                            caller,
                            &h.body,
                            &mut h_env,
                            pass.reborrow(),
                            true,
                            depth + 1,
                        );
                    }
                    let mut o_env = env.clone();
                    self.walk_stmts_for_calls(
                        i,
                        caller,
                        &try_stmt.orelse,
                        &mut o_env,
                        pass.reborrow(),
                        true,
                        depth + 1,
                    );
                    let mut f_env = env.clone();
                    self.walk_stmts_for_calls(
                        i,
                        caller,
                        &try_stmt.finalbody,
                        &mut f_env,
                        pass.reborrow(),
                        true,
                        depth + 1,
                    );
                }
                Stmt::Match(m_stmt) => {
                    self.inspect_expr_calls(i, caller, &m_stmt.subject, env, &mut pass);
                    for case in &m_stmt.cases {
                        let mut c_env = env.clone();
                        self.walk_stmts_for_calls(
                            i,
                            caller,
                            &case.body,
                            &mut c_env,
                            pass.reborrow(),
                            true,
                            depth + 1,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn assign_local_env(
        &mut self,
        i: usize,
        line: u64,
        name: &str,
        value: Bound<'a>,
        env: &mut Env<'a>,
        conditional: bool,
        pass: &mut CallPass<'_>,
    ) {
        let prev_sensitive = env.get(name).is_some_and(|prev| match &prev.atom {
            Atom::Function(f) => {
                self.is_declared_wrapper(&f.qname)
                    || self
                        .direct_calls_by_fn
                        .contains_key(&(f.source, f.qname.clone()))
            }
            other => is_http_sensitive(other),
        });
        if prev_sensitive {
            env.insert(
                name.to_owned(),
                Bound::with_deps(Atom::Reassigned, value.deps, i),
            );
            self.note(i, line, "http-call-reassigned-callable");
            pass.mark_tainted();
            return;
        }
        if conditional && is_http_sensitive(&value.atom) {
            env.insert(
                name.to_owned(),
                Bound::with_deps(Atom::Reassigned, value.deps, i),
            );
            self.note(i, line, "http-call-reassigned-callable");
            pass.mark_tainted();
            return;
        }
        env.insert(name.to_owned(), value);
    }

    fn inspect_expr_calls(
        &mut self,
        i: usize,
        caller: &FunctionRef<'a>,
        expr: &Expr,
        env: &Env<'a>,
        pass: &mut CallPass<'_>,
    ) {
        if !self.tick() {
            return;
        }
        match expr {
            Expr::Await(aw) => self.inspect_expr_calls(i, caller, &aw.value, env, pass),
            Expr::Call(call) => {
                // Recurse into arguments first so nested calls are inspected too.
                for arg in &call.arguments.args {
                    self.inspect_expr_calls(i, caller, arg, env, pass);
                }
                for kw in &call.arguments.keywords {
                    self.inspect_expr_calls(i, caller, &kw.value, env, pass);
                }
                self.inspect_expr_calls(i, caller, &call.func, env, pass);
                self.handle_call(i, caller, call, env, pass);
            }
            Expr::Attribute(attr) => self.inspect_expr_calls(i, caller, &attr.value, env, pass),
            Expr::Subscript(sub) => {
                self.inspect_expr_calls(i, caller, &sub.value, env, pass);
                self.inspect_expr_calls(i, caller, &sub.slice, env, pass);
            }
            Expr::BinOp(bin) => {
                self.inspect_expr_calls(i, caller, &bin.left, env, pass);
                self.inspect_expr_calls(i, caller, &bin.right, env, pass);
            }
            Expr::UnaryOp(un) => self.inspect_expr_calls(i, caller, &un.operand, env, pass),
            Expr::BoolOp(bop) => {
                for v in &bop.values {
                    self.inspect_expr_calls(i, caller, v, env, pass);
                }
            }
            Expr::Compare(cmp) => {
                for v in &cmp.operands {
                    self.inspect_expr_calls(i, caller, v, env, pass);
                }
            }
            Expr::If(if_e) => {
                self.inspect_expr_calls(i, caller, &if_e.test, env, pass);
                self.inspect_expr_calls(i, caller, &if_e.body, env, pass);
                self.inspect_expr_calls(i, caller, &if_e.orelse, env, pass);
            }
            Expr::List(l) => {
                for e in &l.elts {
                    self.inspect_expr_calls(i, caller, e, env, pass);
                }
            }
            Expr::Tuple(t) => {
                for e in &t.elts {
                    self.inspect_expr_calls(i, caller, e, env, pass);
                }
            }
            Expr::Dict(d) => {
                for item in &d.items {
                    if let Some(k) = &item.key {
                        self.inspect_expr_calls(i, caller, k, env, pass);
                    }
                    self.inspect_expr_calls(i, caller, &item.value, env, pass);
                }
            }
            _ => {}
        }
    }

    fn handle_call(
        &mut self,
        i: usize,
        caller: &FunctionRef<'a>,
        call: &ExprCall,
        env: &Env<'a>,
        pass: &mut CallPass<'_>,
    ) {
        let line = self.line_of(i, call.range());
        // 1. Direct client instance method call: `client.post(...)` / `client.request(...)`
        if let Expr::Attribute(attr) = unwrap_await(&call.func) {
            let method_name = attr.attr.as_str();
            let recv = self.eval_expr(i, &attr.value, env);
            match recv.atom {
                Atom::HttpClientInstance { lib, base_url } => {
                    if !matches!(pass, CallPass::Direct(_, _)) {
                        return;
                    }
                    if self.is_shadowed(lib) {
                        self.note(i, line, "http-call-local-shadow");
                        pass.mark_tainted();
                        return;
                    }
                    if is_method_name(method_name) || method_name == "request" {
                        self.handle_direct_http_call(
                            i,
                            line,
                            caller,
                            method_name,
                            &base_url,
                            recv.deps,
                            call,
                            env,
                            pass,
                        );
                    }
                    return;
                }
                Atom::ShadowedHttpLib => {
                    if matches!(pass, CallPass::Direct(_, _))
                        && (is_method_name(method_name) || method_name == "request")
                    {
                        self.note(i, line, "http-call-local-shadow");
                        pass.mark_tainted();
                    }
                    return;
                }
                Atom::Reassigned => {
                    if matches!(pass, CallPass::Direct(_, _))
                        && (is_method_name(method_name) || method_name == "request")
                    {
                        self.note(i, line, "http-call-reassigned-callable");
                        pass.mark_tainted();
                    }
                    return;
                }
                _ => {}
            }
        }

        // 2. Module-level HTTP method call, declared wrapper call, or 1-hop helper call
        let callee = self.eval_expr(i, &call.func, env);
        match callee.atom {
            Atom::ShadowedHttpLib => {
                if matches!(pass, CallPass::Direct(_, _)) {
                    self.note(i, line, "http-call-local-shadow");
                    pass.mark_tainted();
                }
            }
            Atom::Reassigned => {
                if matches!(pass, CallPass::WrapperAndHelper) {
                    self.note(i, line, "http-call-reassigned-callable");
                }
            }
            Atom::HttpModuleMethod { lib, method } => {
                if !matches!(pass, CallPass::Direct(_, _)) {
                    return;
                }
                if self.is_shadowed(lib) {
                    self.note(i, line, "http-call-local-shadow");
                    pass.mark_tainted();
                    return;
                }
                self.handle_direct_http_call(
                    i,
                    line,
                    caller,
                    &method,
                    &BaseUrlState::None,
                    callee.deps,
                    call,
                    env,
                    pass,
                );
            }
            Atom::Function(target_fn) => {
                if !matches!(pass, CallPass::WrapperAndHelper) {
                    return;
                }
                if self
                    .reassigned_functions
                    .contains(&(target_fn.source, target_fn.qname.clone()))
                {
                    self.note(i, line, "http-call-reassigned-callable");
                    return;
                }
                if let Some(wrapper) = self.wrappers.get(&target_fn.qname).cloned() {
                    self.handle_wrapper_call(
                        i,
                        line,
                        caller,
                        &target_fn,
                        &wrapper,
                        callee.deps,
                        call,
                        env,
                    );
                    return;
                }
                // 1-hop simple helper tracing (no self-recursion)
                if target_fn.source == caller.source && target_fn.qname == caller.qname {
                    return;
                }
                if self
                    .tainted_helpers
                    .contains(&(target_fn.source, target_fn.qname.clone()))
                {
                    self.note(i, line, "http-call-unprovable-helper");
                }
                if let Some(direct_list) = self
                    .direct_calls_by_fn
                    .get(&(target_fn.source, target_fn.qname.clone()))
                    .cloned()
                {
                    let helper_params = non_receiver_params(target_fn.def, target_fn.is_method);
                    for dc in direct_list {
                        let mut deps = callee.deps.clone();
                        deps.insert(i);
                        deps.insert(target_fn.source);
                        deps.extend(dc.deps.iter().copied());
                        let payload = if let Some(ref param_name) = dc.forwarded_payload_param {
                            if let Some(expr) =
                                extract_call_arg_by_param(call, &helper_params, param_name)
                            {
                                self.eval_payload(i, expr, env).0
                            } else {
                                PayloadEvidence::Unprovable
                            }
                        } else {
                            dc.payload.clone()
                        };
                        if dc.endpoint_match == "unmatched" {
                            self.note(i, line, "http-call-unmatched-endpoint");
                        }
                        self.push_emitted(EmittedCall {
                            caller_source: caller.source,
                            caller_qname: caller.qname.clone(),
                            caller_family: caller.family,
                            caller_def_line: caller.def_line,
                            helper_ref: Some((
                                target_fn.source,
                                target_fn.qname.clone(),
                                target_fn.family,
                                target_fn.def_line,
                            )),
                            wrapper_name: None,
                            call_path_idx: i,
                            call_line: line,
                            call_kind: "helper",
                            service: dc.service,
                            base_url: dc.base_url,
                            method: dc.method,
                            path: dc.path,
                            endpoint_match: dc.endpoint_match,
                            matched_endpoint_id: dc.matched_endpoint_id,
                            payload,
                            deps,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_direct_http_call(
        &mut self,
        i: usize,
        line: u64,
        caller: &FunctionRef<'a>,
        method_name: &str,
        base_url: &BaseUrlState,
        mut deps: BTreeSet<usize>,
        call: &ExprCall,
        env: &Env<'a>,
        pass: &mut CallPass<'_>,
    ) {
        let has_star = call
            .arguments
            .args
            .iter()
            .any(|a| matches!(a, Expr::Starred(_)));
        let has_dstar = call.arguments.keywords.iter().any(|kw| kw.arg.is_none());

        let (method_str, url_expr) = if method_name == "request" {
            let m_expr = call
                .arguments
                .keywords
                .iter()
                .find(|kw| kw.arg.as_deref() == Some("method"))
                .map(|kw| &kw.value)
                .or_else(|| {
                    if has_star {
                        None
                    } else {
                        call.arguments.args.first()
                    }
                });
            let Some(m_expr) = m_expr else {
                self.note(i, line, "http-call-dynamic-method");
                pass.mark_tainted();
                return;
            };
            let m_val = self.eval_expr(i, m_expr, env);
            let Atom::Text(m_raw) = m_val.atom else {
                self.note(i, line, "http-call-dynamic-method");
                pass.mark_tainted();
                return;
            };
            let Some(norm_m) = normalize_method(&m_raw) else {
                self.note(i, line, "http-call-dynamic-method");
                pass.mark_tainted();
                return;
            };
            deps.extend(m_val.deps);
            let u_expr = call
                .arguments
                .keywords
                .iter()
                .find(|kw| kw.arg.as_deref() == Some("url"))
                .map(|kw| &kw.value)
                .or_else(|| {
                    if has_star {
                        None
                    } else {
                        call.arguments.args.get(1)
                    }
                });
            (norm_m, u_expr)
        } else {
            let Some(norm_m) = normalize_method(method_name) else {
                self.note(i, line, "http-call-dynamic-method");
                pass.mark_tainted();
                return;
            };
            let u_expr = call
                .arguments
                .keywords
                .iter()
                .find(|kw| kw.arg.as_deref() == Some("url"))
                .map(|kw| &kw.value)
                .or_else(|| {
                    if has_star {
                        None
                    } else {
                        call.arguments.args.first()
                    }
                });
            (norm_m, u_expr)
        };

        let Some(u_expr) = url_expr else {
            self.note(i, line, "http-call-dynamic-path");
            pass.mark_tainted();
            return;
        };
        let u_val = self.eval_expr(i, u_expr, env);
        let Atom::Text(u_raw) = u_val.atom else {
            self.note(i, line, "http-call-dynamic-path");
            pass.mark_tainted();
            return;
        };
        deps.extend(u_val.deps);

        let Some((service, resolved_base, rel_path, surface_deps)) =
            self.resolve_service_from_url(i, line, &u_raw, base_url)
        else {
            pass.mark_tainted();
            return;
        };
        deps.extend(surface_deps);
        deps.insert(i);

        let payload_kw = call
            .arguments
            .keywords
            .iter()
            .find(|kw| matches!(kw.arg.as_deref(), Some("json" | "data")));
        let (payload, forwarded_param) = if has_dstar {
            (PayloadEvidence::Unprovable, None)
        } else if let Some(kw) = payload_kw {
            self.eval_payload(i, &kw.value, env)
        } else {
            (PayloadEvidence::None, None)
        };

        let matched_endpoint_id = self.match_endpoint(&service, &method_str, &rel_path);
        let endpoint_match = if matched_endpoint_id.is_some() {
            "matched"
        } else {
            self.note(i, line, "http-call-unmatched-endpoint");
            "unmatched"
        };

        let resolved = ResolvedDirectCall {
            service: service.clone(),
            base_url: resolved_base.clone(),
            method: method_str.clone(),
            path: rel_path.clone(),
            endpoint_match,
            matched_endpoint_id: matched_endpoint_id.clone(),
            payload: payload.clone(),
            forwarded_payload_param: forwarded_param,
            deps: deps.clone(),
        };
        pass.push_direct(resolved);

        self.push_emitted(EmittedCall {
            caller_source: caller.source,
            caller_qname: caller.qname.clone(),
            caller_family: caller.family,
            caller_def_line: caller.def_line,
            helper_ref: None,
            wrapper_name: None,
            call_path_idx: i,
            call_line: line,
            call_kind: "direct",
            service,
            base_url: resolved_base,
            method: method_str,
            path: rel_path,
            endpoint_match,
            matched_endpoint_id,
            payload,
            deps,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_wrapper_call(
        &mut self,
        i: usize,
        line: u64,
        caller: &FunctionRef<'a>,
        target_fn: &FunctionRef<'a>,
        wrapper: &WrapperDecl,
        mut deps: BTreeSet<usize>,
        call: &ExprCall,
        env: &Env<'a>,
    ) {
        if wrapper.invalid {
            self.note(i, line, "http-call-invalid-wrapper");
            return;
        }
        let Some(surface) = self.surfaces.get(&wrapper.service).cloned() else {
            self.note(i, line, "http-call-unknown-service");
            return;
        };
        if surface.ambiguous {
            self.note(i, line, "http-call-ambiguous-service");
            return;
        }
        deps.insert(i);
        deps.insert(target_fn.source);
        deps.extend(wrapper.decl_sources.iter().copied());
        deps.extend(surface.decl_sources.iter().copied());

        let params = non_receiver_params(target_fn.def, target_fn.is_method);

        let method = if let Some(ref fixed) = wrapper.fixed_method {
            fixed.clone()
        } else if let Some(ref spec) = wrapper.method_arg {
            let Some(expr) = extract_call_arg(call, &params, spec) else {
                self.note(i, line, "http-call-dynamic-method");
                return;
            };
            let val = self.eval_expr(i, expr, env);
            let Atom::Text(raw) = val.atom else {
                self.note(i, line, "http-call-dynamic-method");
                return;
            };
            let Some(norm) = normalize_method(&raw) else {
                self.note(i, line, "http-call-dynamic-method");
                return;
            };
            deps.extend(val.deps);
            norm
        } else {
            self.note(i, line, "http-call-invalid-wrapper");
            return;
        };

        let raw_path = if let Some(ref fixed) = wrapper.fixed_path {
            fixed.clone()
        } else if let Some(ref spec) = wrapper.path_arg {
            let Some(expr) = extract_call_arg(call, &params, spec) else {
                self.note(i, line, "http-call-dynamic-path");
                return;
            };
            let val = self.eval_expr(i, expr, env);
            let Atom::Text(raw) = val.atom else {
                self.note(i, line, "http-call-dynamic-path");
                return;
            };
            deps.extend(val.deps);
            raw
        } else {
            self.note(i, line, "http-call-invalid-wrapper");
            return;
        };

        let Some(full_path) = join_prefix_and_path(wrapper.path_prefix.as_deref(), &raw_path)
        else {
            self.note(i, line, "http-call-dynamic-path");
            return;
        };

        let has_dstar = call.arguments.keywords.iter().any(|kw| kw.arg.is_none());
        let payload = if wrapper.payload_transform || has_dstar {
            PayloadEvidence::Unprovable
        } else if let Some(ref spec) = wrapper.json_arg {
            match extract_call_arg(call, &params, spec) {
                Some(expr) => self.eval_payload(i, expr, env).0,
                None => PayloadEvidence::None,
            }
        } else if let Some(ref spec) = wrapper.data_arg {
            match extract_call_arg(call, &params, spec) {
                Some(expr) => self.eval_payload(i, expr, env).0,
                None => PayloadEvidence::None,
            }
        } else {
            PayloadEvidence::None
        };

        let matched_endpoint_id = self.match_endpoint(&surface.alias, &method, &full_path);
        let endpoint_match = if matched_endpoint_id.is_some() {
            "matched"
        } else {
            self.note(i, line, "http-call-unmatched-endpoint");
            "unmatched"
        };

        self.push_emitted(EmittedCall {
            caller_source: caller.source,
            caller_qname: caller.qname.clone(),
            caller_family: caller.family,
            caller_def_line: caller.def_line,
            helper_ref: Some((
                target_fn.source,
                target_fn.qname.clone(),
                target_fn.family,
                target_fn.def_line,
            )),
            wrapper_name: Some(wrapper.target_key.clone()),
            call_path_idx: i,
            call_line: line,
            call_kind: "wrapper",
            service: surface.alias,
            base_url: surface.base_url,
            method,
            path: full_path,
            endpoint_match,
            matched_endpoint_id,
            payload,
            deps,
        });
    }

    fn push_emitted(&mut self, call: EmittedCall) {
        if self.emitted.len() >= MAX_FACTS {
            self.bounded = true;
            return;
        }
        self.emitted.push(call);
    }
}

enum CallPass<'p> {
    Direct(&'p mut Vec<ResolvedDirectCall>, &'p mut bool),
    WrapperAndHelper,
}

impl<'p> CallPass<'p> {
    fn reborrow(&mut self) -> CallPass<'_> {
        match self {
            Self::Direct(v, t) => CallPass::Direct(v, t),
            Self::WrapperAndHelper => CallPass::WrapperAndHelper,
        }
    }

    fn push_direct(&mut self, call: ResolvedDirectCall) {
        if let Self::Direct(v, _) = self {
            v.push(call);
        }
    }

    fn mark_tainted(&mut self) {
        if let Self::Direct(_, t) = self {
            **t = true;
        }
    }
}

fn extract_call_arg<'e>(
    call: &'e ExprCall,
    params: &[(String, usize)],
    spec: &ArgSpec,
) -> Option<&'e Expr> {
    let has_star = call
        .arguments
        .args
        .iter()
        .any(|a| matches!(a, Expr::Starred(_)));
    let has_dstar = call.arguments.keywords.iter().any(|kw| kw.arg.is_none());
    if let Some(ref name) = spec.param {
        if let Some(kw) = call
            .arguments
            .keywords
            .iter()
            .find(|kw| kw.arg.as_deref() == Some(name.as_str()))
        {
            return Some(&kw.value);
        }
    }
    let pos = spec.pos.or_else(|| {
        spec.param.as_deref().and_then(|name| {
            params
                .iter()
                .find(|(p, pos)| p == name && *pos != usize::MAX)
                .map(|(_, pos)| *pos)
        })
    });
    if let Some(pos) = pos {
        if !has_star {
            if let Some(arg) = call.arguments.args.get(pos) {
                return Some(arg);
            }
        }
    }
    if has_dstar || has_star {
        return None;
    }
    None
}

fn extract_call_arg_by_param<'e>(
    call: &'e ExprCall,
    params: &[(String, usize)],
    param_name: &str,
) -> Option<&'e Expr> {
    extract_call_arg(
        call,
        params,
        &ArgSpec {
            param: Some(param_name.to_owned()),
            pos: None,
        },
    )
}

pub fn evidence_group<F>(
    sources: &[Source<'_>],
    admitted_paths: &BTreeSet<&str>,
    pins: &Value,
    partial: bool,
    extra_config: Option<&Value>,
    lookup: F,
) -> Result<Outcome, &'static str>
where
    F: Fn(&str, &str, &str, u64) -> Option<String>,
{
    let parsed: Vec<Option<Parsed<ModModule>>> = sources
        .iter()
        .map(|s| {
            if !s.path.ends_with(".py") || s.text.is_empty() {
                return None;
            }
            let p = ruff_python_parser::parse_unchecked_source(s.text, PySourceType::Python);
            p.errors().is_empty().then_some(p)
        })
        .collect();
    let lines: Vec<LineIndex> = sources
        .iter()
        .map(|s| LineIndex::from_source_text(s.text))
        .collect();

    let mut modules: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut shadows_httpx = false;
    let mut shadows_requests = false;
    let mut shadows_aiohttp = false;
    for (idx, source) in sources.iter().enumerate() {
        modules
            .entry(source.module.to_owned())
            .or_default()
            .push(idx);
        if source.module == "httpx" || source.module.starts_with("httpx.") {
            shadows_httpx = true;
        }
        if source.module == "requests" || source.module.starts_with("requests.") {
            shadows_requests = true;
        }
        if source.module == "aiohttp" || source.module.starts_with("aiohttp.") {
            shadows_aiohttp = true;
        }
    }

    let mut a = Analysis {
        sources,
        parsed: &parsed,
        lines,
        modules,
        shadows_httpx,
        shadows_requests,
        shadows_aiohttp,
        surfaces: BTreeMap::new(),
        base_url_index: BTreeMap::new(),
        wrappers: BTreeMap::new(),
        exports: vec![Env::new(); sources.len()],
        state: vec![0; sources.len()],
        functions: BTreeMap::new(),
        reassigned_functions: BTreeSet::new(),
        direct_calls_by_fn: BTreeMap::new(),
        tainted_helpers: BTreeSet::new(),
        emitted: Vec::new(),
        unknown: BTreeSet::new(),
        work: 0,
        bounded: false,
    };

    a.collect_declarations(extra_config);
    for i in 0..sources.len() {
        a.build_module(i, 0);
    }
    a.validate_declared_wrappers();
    a.collect_direct_calls();
    a.collect_wrapper_and_helper_calls();

    // Sort emitted calls canonically for deterministic keys and facts.
    a.emitted.sort_by(|x, y| {
        (
            sources[x.caller_source].path,
            &x.caller_qname,
            sources[x.call_path_idx].path,
            x.call_line,
            x.call_kind,
            &x.service,
            &x.method,
            &x.path,
            x.helper_ref.as_ref().map(|h| h.1.as_str()).unwrap_or(""),
        )
            .cmp(&(
                sources[y.caller_source].path,
                &y.caller_qname,
                sources[y.call_path_idx].path,
                y.call_line,
                y.call_kind,
                &y.service,
                &y.method,
                &y.path,
                y.helper_ref.as_ref().map(|h| h.1.as_str()).unwrap_or(""),
            ))
    });

    let mut facts = Vec::new();
    let mut matched_edges: BTreeSet<MatchedCallEdge> = BTreeSet::new();
    let mut seen_slot_counts: BTreeMap<String, u64> = BTreeMap::new();

    let emitted = std::mem::take(&mut a.emitted);
    for call in emitted {
        let caller_path = sources[call.caller_source].path;
        let Some(caller_native) = lookup(
            caller_path,
            &call.caller_qname,
            call.caller_family,
            call.caller_def_line,
        ) else {
            a.note(
                call.call_path_idx,
                call.call_line,
                "http-call-unanchored-caller",
            );
            continue;
        };

        let mut refs: Vec<(String, Value)> = Vec::new();
        let mut helper_meta: Option<(String, &str, u64)> = None;
        if let Some((h_src, h_qname, h_family, h_line)) = call.helper_ref {
            let h_path = sources[h_src].path;
            let Some(h_native) = lookup(h_path, &h_qname, h_family, h_line) else {
                a.note(
                    call.call_path_idx,
                    call.call_line,
                    "http-call-unanchored-helper",
                );
                continue;
            };
            refs.push(("helper".to_owned(), text(&h_native)));
            helper_meta = Some((h_native, h_path, h_line));
        }

        let mut source_indices = call.deps;
        source_indices.insert(call.caller_source);
        source_indices.insert(call.call_path_idx);
        let mut source_entries: Vec<(&str, &str)> = Vec::new();
        let mut custody_ok = true;
        for idx in source_indices {
            let path = sources[idx].path;
            if !admitted_paths.contains(path) {
                custody_ok = false;
                break;
            }
            source_entries.push((path, sources[idx].digest));
        }
        source_entries.sort_by(|a, b| a.0.cmp(b.0));
        source_entries.dedup();
        if !custody_ok || source_entries.is_empty() || source_entries.len() > MAX_SOURCES_PER_FACT {
            a.bounded = true;
            continue;
        }

        let base_slot = canonical(&Value::Array(vec![
            text(&caller_native),
            text(sources[call.call_path_idx].path),
            Value::Int(call.call_line as i64),
            text(call.call_kind),
            text(&call.service),
            text(&call.method),
            text(&call.path),
            text(helper_meta.as_ref().map(|h| h.0.as_str()).unwrap_or("")),
        ]));
        let ordinal = *seen_slot_counts
            .entry(base_slot.clone())
            .and_modify(|c| *c += 1)
            .or_insert(0);
        let key_seed = if ordinal == 0 {
            base_slot
        } else {
            format!("{base_slot}#{ordinal}")
        };
        let key = sha256_hex(&key_seed);

        let mut payload_fields = vec![
            ("call_kind".to_owned(), text(call.call_kind)),
            ("call_line".to_owned(), Value::Int(call.call_line as i64)),
            (
                "call_path".to_owned(),
                text(sources[call.call_path_idx].path),
            ),
            ("caller_native".to_owned(), text(&caller_native)),
            ("endpoint_match".to_owned(), text(call.endpoint_match)),
            (
                "limitations".to_owned(),
                Value::Array(vec![
                    text("no-runtime-http"),
                    text("payload-equivalence-unclaimed"),
                    text("structural-only"),
                ]),
            ),
            ("method".to_owned(), text(&call.method)),
            ("path".to_owned(), text(&call.path)),
            ("payload".to_owned(), call.payload.to_json()),
            ("service".to_owned(), text(&call.service)),
        ];
        if let Some(ref base_url) = call.base_url {
            payload_fields.push(("base_url".to_owned(), text(base_url)));
        }
        if let Some((h_native, h_path, h_line)) = helper_meta {
            payload_fields.push(("helper_line".to_owned(), Value::Int(h_line as i64)));
            payload_fields.push(("helper_native".to_owned(), text(&h_native)));
            payload_fields.push(("helper_path".to_owned(), text(h_path)));
        }
        if let Some(ref wrapper_name) = call.wrapper_name {
            payload_fields.push(("wrapper_name".to_owned(), text(wrapper_name)));
        }
        if let Some(ref endpoint_id) = call.matched_endpoint_id {
            payload_fields.push(("matched_endpoint_id".to_owned(), text(endpoint_id)));
            if is_semantic_id(endpoint_id) {
                matched_edges.insert(MatchedCallEdge {
                    caller_native: caller_native.clone(),
                    endpoint_id: endpoint_id.clone(),
                    confidence: if call.call_kind == "direct" {
                        "exact"
                    } else {
                        "high"
                    },
                });
            }
        }
        payload_fields.sort_by(|a, b| a.0.cmp(&b.0));

        refs.sort_by(|a, b| a.0.cmp(&b.0));
        facts.push(object([
            ("key", text(&key)),
            ("payload", Value::Object(payload_fields)),
            ("references", Value::Object(refs)),
            (
                "sources",
                Value::Array(
                    source_entries
                        .into_iter()
                        .map(|(path, digest)| {
                            object([("path", text(path)), ("source_digest", text(digest))])
                        })
                        .collect(),
                ),
            ),
            ("subject", text(&caller_native)),
        ]));
    }

    let truncated = a.bounded || a.unknown.len() > MAX_UNCERTAINTY;
    let uncertainty: Vec<Value> = a
        .unknown
        .iter()
        .take(MAX_UNCERTAINTY)
        .map(|(idx, line, detail)| {
            object([
                ("detail", text(detail)),
                ("kind", text("any-surface")),
                ("line", Value::Int(*line as i64)),
                ("path", text(sources[*idx].path)),
                ("source_digest", text(sources[*idx].digest)),
            ])
        })
        .collect();
    let is_partial = partial || truncated || !uncertainty.is_empty();

    let group = object([
        (
            "coverage",
            text(if is_partial { "partial" } else { "complete" }),
        ),
        ("facts", Value::Array(facts)),
        ("family", text("http-calls")),
        (
            "package_digest",
            pins.get("package_digest").cloned().ok_or("evidence-pins")?,
        ),
        (
            "schema_digest",
            pins.get("schema_digest").cloned().ok_or("evidence-pins")?,
        ),
    ]);

    Ok(Outcome {
        group,
        uncertainty,
        truncated,
        matched_edges: matched_edges.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests;
