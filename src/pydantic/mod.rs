//! Bounded, opt-in static Pydantic v2 input/output schema evidence. No Python execution.
//!
//! Recognizes explicitly qualified `pydantic.BaseModel` (with aliases, cross-module
//! re-exports, and inheritance), extracts bounded field types, required/default/nullability,
//! literal `Enum`/`Literal`, nested models, `list`/`dict`/`union`, `Field(...)` constraints,
//! and strict-vs-coerced validation (preserving `bool` vs `int`). Binds proven models to
//! handler input parameters, return annotations, and FastAPI `response_model=...` declarations
//! with full cross-file `sources` closures. Computed defaults, `default_factory`, custom
//! validators, lookalikes, local shadows, and unresolvable annotations record explicit
//! `native_uncertainty` and `coverage: "partial"`.

use lekalo_adapter_sdk::ids::sha256_hex;
use lekalo_adapter_sdk::json::{canonical, Value};
use ruff_python_ast::{
    Expr, ExprCall, ModModule, Number, Operator, PySourceType, Stmt, StmtClassDef, StmtFunctionDef,
    UnaryOp,
};
use ruff_python_parser::Parsed;
use ruff_source_file::LineIndex;
use ruff_text_size::Ranged;
use std::collections::{BTreeMap, BTreeSet};

const MAX_WORK: usize = 100_000;
const MAX_DEPTH: usize = 32;
const MAX_MODELS: usize = 1024;
const MAX_FIELDS: usize = 128;
const MAX_FACTS: usize = 2048;
const MAX_UNCERTAINTY: usize = 4096;
const MAX_SOURCES_PER_FACT: usize = 64;
const MAX_REFERENCES_PER_FACT: usize = 16;

const ROUTE_METHODS: &[&str] = &[
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "options",
    "trace",
    "api_route",
    "add_api_route",
];

const VALIDATOR_DECORATORS: &[&str] = &[
    "field_validator",
    "model_validator",
    "validator",
    "root_validator",
];

const ANNOTATED_VALIDATORS: &[&str] = &[
    "BeforeValidator",
    "AfterValidator",
    "WrapValidator",
    "PlainValidator",
];

pub struct Source<'a> {
    pub path: &'a str,
    pub module: &'a str,
    pub text: &'a str,
    pub digest: &'a str,
}

pub struct Outcome {
    pub group: Value,
    pub uncertainty: Vec<Value>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq)]
enum ScalarLiteral {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
    EmptyList,
    EmptyDict,
}

impl ScalarLiteral {
    fn to_json(&self) -> Value {
        match self {
            Self::Str(s) => Value::Str(s.clone()),
            Self::Int(n) => Value::Int(*n),
            Self::Float(n) => Value::Float(*n),
            Self::Bool(b) => Value::Bool(*b),
            Self::Null => Value::Null,
            Self::EmptyList => Value::Array(Vec::new()),
            Self::EmptyDict => Value::Object(Vec::new()),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum TypeExpr {
    Primitive {
        primitive: &'static str,
        strict: bool,
    },
    Literal(Vec<ScalarLiteral>),
    Enum {
        enum_id: usize,
        enum_native: String,
        enum_name: String,
        values: Vec<ScalarLiteral>,
    },
    Model {
        model_id: usize,
        model_native: String,
        model_name: String,
    },
    List(Box<TypeExpr>),
    Dict {
        key: Box<TypeExpr>,
        value: Box<TypeExpr>,
    },
    Union(Vec<TypeExpr>),
    Unknown,
}

impl TypeExpr {
    fn has_strict_type(&self) -> bool {
        match self {
            Self::Primitive { strict, .. } => *strict,
            Self::List(inner) => inner.has_strict_type(),
            Self::Union(items) => !items.is_empty() && items.iter().all(Self::has_strict_type),
            _ => false,
        }
    }

    fn collect_model_ids(&self, out: &mut BTreeSet<usize>) {
        match self {
            Self::Model { model_id, .. } => {
                out.insert(*model_id);
            }
            Self::List(inner) => inner.collect_model_ids(out),
            Self::Dict { key, value } => {
                key.collect_model_ids(out);
                value.collect_model_ids(out);
            }
            Self::Union(items) => {
                for item in items {
                    item.collect_model_ids(out);
                }
            }
            _ => {}
        }
    }

    fn collect_enum_ids(&self, out: &mut BTreeSet<usize>) {
        match self {
            Self::Enum { enum_id, .. } => {
                out.insert(*enum_id);
            }
            Self::List(inner) => inner.collect_enum_ids(out),
            Self::Dict { key, value } => {
                key.collect_enum_ids(out);
                value.collect_enum_ids(out);
            }
            Self::Union(items) => {
                for item in items {
                    item.collect_enum_ids(out);
                }
            }
            _ => {}
        }
    }

    fn to_json(&self) -> Value {
        match self {
            Self::Primitive { primitive, strict } => object([
                ("kind", text("primitive")),
                ("primitive", text(primitive)),
                ("strict", Value::Bool(*strict)),
            ]),
            Self::Literal(values) => object([
                ("kind", text("literal")),
                (
                    "values",
                    Value::Array(values.iter().map(ScalarLiteral::to_json).collect()),
                ),
            ]),
            Self::Enum {
                enum_native,
                enum_name,
                values,
                ..
            } => object([
                ("enum_name", text(enum_name)),
                ("enum_native", text(enum_native)),
                ("kind", text("enum")),
                (
                    "values",
                    Value::Array(values.iter().map(ScalarLiteral::to_json).collect()),
                ),
            ]),
            Self::Model {
                model_native,
                model_name,
                ..
            } => object([
                ("kind", text("model")),
                ("model_name", text(model_name)),
                ("model_native", text(model_native)),
            ]),
            Self::List(item) => object([("item", item.to_json()), ("kind", text("list"))]),
            Self::Dict { key, value } => object([
                ("key", key.to_json()),
                ("kind", text("dict")),
                ("value", value.to_json()),
            ]),
            Self::Union(variants) => object([
                ("kind", text("union")),
                (
                    "variants",
                    Value::Array(variants.iter().map(TypeExpr::to_json).collect()),
                ),
            ]),
            Self::Unknown => object([("kind", text("unknown"))]),
        }
    }
}

#[derive(Clone, Debug, Default)]
struct FieldConstraints {
    min_length: Option<i64>,
    max_length: Option<i64>,
    pattern: Option<String>,
    gt: Option<ScalarLiteral>,
    ge: Option<ScalarLiteral>,
    lt: Option<ScalarLiteral>,
    le: Option<ScalarLiteral>,
    multiple_of: Option<ScalarLiteral>,
}

impl FieldConstraints {
    fn is_empty(&self) -> bool {
        self.min_length.is_none()
            && self.max_length.is_none()
            && self.pattern.is_none()
            && self.gt.is_none()
            && self.ge.is_none()
            && self.lt.is_none()
            && self.le.is_none()
            && self.multiple_of.is_none()
    }

    fn merge(&mut self, other: Self) {
        if let Some(v) = other.min_length {
            self.min_length = Some(v);
        }
        if let Some(v) = other.max_length {
            self.max_length = Some(v);
        }
        if let Some(v) = other.pattern {
            self.pattern = Some(v);
        }
        if let Some(v) = other.gt {
            self.gt = Some(v);
        }
        if let Some(v) = other.ge {
            self.ge = Some(v);
        }
        if let Some(v) = other.lt {
            self.lt = Some(v);
        }
        if let Some(v) = other.le {
            self.le = Some(v);
        }
        if let Some(v) = other.multiple_of {
            self.multiple_of = Some(v);
        }
    }

    fn to_json(&self) -> Value {
        let mut fields = Vec::new();
        if let Some(v) = &self.ge {
            fields.push(("ge".to_owned(), v.to_json()));
        }
        if let Some(v) = &self.gt {
            fields.push(("gt".to_owned(), v.to_json()));
        }
        if let Some(v) = &self.le {
            fields.push(("le".to_owned(), v.to_json()));
        }
        if let Some(v) = &self.lt {
            fields.push(("lt".to_owned(), v.to_json()));
        }
        if let Some(v) = self.max_length {
            fields.push(("max_length".to_owned(), Value::Int(v)));
        }
        if let Some(v) = self.min_length {
            fields.push(("min_length".to_owned(), Value::Int(v)));
        }
        if let Some(v) = &self.multiple_of {
            fields.push(("multiple_of".to_owned(), v.to_json()));
        }
        if let Some(v) = &self.pattern {
            fields.push(("pattern".to_owned(), text(v)));
        }
        fields.sort_by(|a, b| a.0.cmp(&b.0));
        Value::Object(fields)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DefaultKind {
    None,
    Literal,
    LiteralNone,
    DefaultFactory,
    Dynamic,
}

impl DefaultKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Literal => "literal",
            Self::LiteralNone => "literal-none",
            Self::DefaultFactory => "default-factory",
            Self::Dynamic => "dynamic",
        }
    }
}

#[derive(Clone, Debug)]
struct FieldInfo {
    name: String,
    ty: TypeExpr,
    nullable: bool,
    strict: bool,
    default_kind: DefaultKind,
    default_value: Option<ScalarLiteral>,
    alias: Option<String>,
    validation_alias: Option<String>,
    serialization_alias: Option<String>,
    description: Option<String>,
    constraints: FieldConstraints,
}

#[derive(Clone, Debug)]
struct FieldCallSpec {
    default_kind: Option<DefaultKind>,
    default_value: Option<ScalarLiteral>,
    alias: Option<String>,
    validation_alias: Option<String>,
    serialization_alias: Option<String>,
    description: Option<String>,
    strict: Option<bool>,
    constraints: FieldConstraints,
}

#[derive(Clone, Debug)]
struct EnumInfo {
    native: String,
    name: String,
    source: usize,
    values: Vec<ScalarLiteral>,
    members: BTreeMap<String, ScalarLiteral>,
    valid: bool,
}

#[derive(Clone, Debug)]
struct ModelInfo {
    native: String,
    name: String,
    source: usize,
    line: u64,
    base_ids: Vec<usize>,
    strict: bool,
    fields: Vec<FieldInfo>,
    has_validators: bool,
    deps: BTreeSet<usize>,
    evaluated: bool,
}

#[derive(Clone, Debug)]
struct HandlerBinding {
    handler_native: String,
    handler_source: usize,
    direction: &'static str,
    source_kind: &'static str,
    parameter_name: Option<String>,
    schema: TypeExpr,
    model_ids: BTreeSet<usize>,
    binding_source: usize,
    binding_line: u64,
    deps: BTreeSet<usize>,
}

#[derive(Clone, Debug)]
enum Atom<'a> {
    Unknown,
    External(String),
    Module(usize),
    Model(usize),
    LookalikeBaseModel,
    Enum(usize),
    Function {
        source: usize,
        native: String,
        #[allow(dead_code)]
        def: &'a StmtFunctionDef,
    },
    TypeAlias {
        ty: TypeExpr,
        nullable: bool,
        meta: Option<FieldCallSpec>,
    },
    Literal(ScalarLiteral),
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
}

type Env<'a> = BTreeMap<String, Bound<'a>>;

struct PendingModel<'a> {
    model_id: usize,
    source: usize,
    cls: &'a StmtClassDef,
}

struct Analysis<'a, F> {
    sources: &'a [Source<'a>],
    parsed: &'a [Option<Parsed<ModModule>>],
    lines: Vec<LineIndex>,
    modules: BTreeMap<String, Vec<usize>>,
    shadows_pydantic: bool,
    state: Vec<u8>,
    exports: Vec<Env<'a>>,
    models: Vec<ModelInfo>,
    pending_models: Vec<PendingModel<'a>>,
    enums: Vec<EnumInfo>,
    bindings: Vec<HandlerBinding>,
    unknown: BTreeSet<(usize, u64, &'static str)>,
    work: usize,
    bounded: bool,
    native: F,
}

fn text(value: &str) -> Value {
    Value::Str(value.to_owned())
}

fn object<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn is_pydantic_base_model(path: &str) -> bool {
    matches!(path, "pydantic.BaseModel" | "pydantic.main.BaseModel")
}

fn is_pydantic_field(path: &str) -> bool {
    matches!(path, "pydantic.Field" | "pydantic.fields.Field")
}

fn is_pydantic_config_dict(path: &str) -> bool {
    matches!(path, "pydantic.ConfigDict" | "pydantic.config.ConfigDict")
}

fn is_pydantic_private_attr(path: &str) -> bool {
    matches!(path, "pydantic.PrivateAttr" | "pydantic.fields.PrivateAttr")
}

fn is_enum_base(path: &str) -> bool {
    matches!(path, "enum.Enum" | "enum.StrEnum" | "enum.IntEnum")
}

fn strict_primitive_for_external(path: &str) -> Option<&'static str> {
    match path {
        "pydantic.StrictStr" | "pydantic.types.StrictStr" => Some("string"),
        "pydantic.StrictInt" | "pydantic.types.StrictInt" => Some("integer"),
        "pydantic.StrictFloat" | "pydantic.types.StrictFloat" => Some("number"),
        "pydantic.StrictBool" | "pydantic.types.StrictBool" => Some("boolean"),
        "pydantic.StrictBytes" | "pydantic.types.StrictBytes" => Some("bytes"),
        _ => None,
    }
}

fn stdlib_primitive_for_external(path: &str) -> Option<&'static str> {
    match path {
        "datetime.date" => Some("date"),
        "datetime.datetime" => Some("datetime"),
        "datetime.time" => Some("time"),
        "datetime.timedelta" => Some("timedelta"),
        "uuid.UUID" => Some("uuid"),
        "decimal.Decimal" => Some("decimal"),
        _ => None,
    }
}

fn builtin_primitive(name: &str) -> Option<&'static str> {
    match name {
        "str" => Some("string"),
        "int" => Some("integer"),
        "float" => Some("number"),
        "bool" => Some("boolean"),
        "bytes" => Some("bytes"),
        "None" => Some("null"),
        _ => None,
    }
}

fn is_recognized_external_root(name: &str) -> bool {
    matches!(
        name,
        "pydantic" | "typing" | "typing_extensions" | "enum" | "datetime" | "uuid" | "decimal"
    ) || name.starts_with("pydantic.")
        || name.starts_with("typing.")
        || name.starts_with("typing_extensions.")
        || name.starts_with("enum.")
        || name.starts_with("datetime.")
        || name.starts_with("uuid.")
        || name.starts_with("decimal.")
}

fn valid_string_meta(s: &str, max: usize) -> Option<String> {
    if s.is_empty()
        || s.chars().count() > max
        || s.chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        None
    } else {
        Some(s.to_owned())
    }
}

fn parse_scalar_literal(expr: &Expr, _source: &str) -> Option<ScalarLiteral> {
    match expr {
        Expr::StringLiteral(s) => {
            let v = s.value.to_str();
            if v.chars().count() > 1024
                || v.chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            {
                return None;
            }
            Some(ScalarLiteral::Str(v.to_owned()))
        }
        Expr::BooleanLiteral(b) => Some(ScalarLiteral::Bool(b.value)),
        Expr::NoneLiteral(_) => Some(ScalarLiteral::Null),
        Expr::NumberLiteral(n) => match &n.value {
            Number::Int(i) => i.as_i64().map(ScalarLiteral::Int),
            Number::Float(f) if f.is_finite() => {
                let normalized = if *f == 0.0 { 0.0 } else { *f };
                Some(ScalarLiteral::Float(normalized))
            }
            _ => None,
        },
        Expr::UnaryOp(u) if matches!(u.op, UnaryOp::USub | UnaryOp::UAdd) => {
            let neg = u.op == UnaryOp::USub;
            let Expr::NumberLiteral(n) = u.operand.as_ref() else {
                return None;
            };
            match &n.value {
                Number::Int(i) => {
                    let v = i.as_i64()?;
                    let signed = if neg { v.checked_neg()? } else { v };
                    Some(ScalarLiteral::Int(signed))
                }
                Number::Float(f) if f.is_finite() => {
                    let signed = if neg { -*f } else { *f };
                    let normalized = if signed == 0.0 { 0.0 } else { signed };
                    Some(ScalarLiteral::Float(normalized))
                }
                _ => None,
            }
        }
        Expr::List(l) if l.elts.is_empty() => Some(ScalarLiteral::EmptyList),
        Expr::Dict(d) if d.items.is_empty() => Some(ScalarLiteral::EmptyDict),
        _ => None,
    }
}

fn parse_numeric_literal(expr: &Expr, source: &str) -> Option<ScalarLiteral> {
    match parse_scalar_literal(expr, source)? {
        v @ (ScalarLiteral::Int(_) | ScalarLiteral::Float(_)) => Some(v),
        _ => None,
    }
}

fn parse_nonneg_int(expr: &Expr, source: &str) -> Option<i64> {
    match parse_scalar_literal(expr, source)? {
        ScalarLiteral::Int(v) if v >= 0 => Some(v),
        _ => None,
    }
}

fn is_plain_validator_name(expr: &Expr, env: &Env<'_>) -> Option<&'static str> {
    let name = match expr {
        Expr::Name(n) => n.id.as_str(),
        Expr::Attribute(a) => a.attr.as_str(),
        Expr::Call(c) => match c.func.as_ref() {
            Expr::Name(n) => n.id.as_str(),
            Expr::Attribute(a) => a.attr.as_str(),
            _ => return None,
        },
        _ => return None,
    };
    if VALIDATOR_DECORATORS.contains(&name) {
        return Some("pydantic-custom-validator");
    }
    if name == "computed_field" {
        return Some("pydantic-computed-field");
    }
    if let Expr::Name(n) = match expr {
        Expr::Call(c) => c.func.as_ref(),
        other => other,
    } {
        if let Some(Bound {
            atom: Atom::External(path),
            ..
        }) = env.get(n.id.as_str())
        {
            if VALIDATOR_DECORATORS
                .iter()
                .any(|v| path.ends_with(&format!(".{v}")))
            {
                return Some("pydantic-custom-validator");
            }
            if path.ends_with(".computed_field") {
                return Some("pydantic-computed-field");
            }
        }
    }
    None
}

impl<'a, F> Analysis<'a, F>
where
    F: Fn(&str, &str, &str, u64) -> Option<String>,
{
    fn note(&mut self, i: usize, line: u64, detail: &'static str) {
        if self.unknown.len() < MAX_UNCERTAINTY + 1 {
            self.unknown.insert((i, line.max(1), detail));
        } else {
            self.bounded = true;
        }
    }

    fn tick(&mut self, i: usize, depth: usize) -> bool {
        self.work += 1;
        if self.work > MAX_WORK || depth > MAX_DEPTH {
            self.bounded = true;
            self.note(i, 1, "pydantic-analysis-bound");
            false
        } else {
            true
        }
    }

    fn line(&self, i: usize, node: impl Ranged) -> u64 {
        self.lines[i].line_index(node.range().start()).get() as u64
    }

    fn module(&mut self, i: usize, depth: usize) -> Env<'a> {
        if !self.tick(i, depth) {
            return Env::new();
        }
        if self.state[i] == 2 {
            return self.exports[i].clone();
        }
        if self.state[i] == 1 {
            self.note(i, 1, "pydantic-import-cycle");
            return Env::new();
        }
        self.state[i] = 1;
        let Some(parsed) = &self.parsed[i] else {
            self.note(i, 1, "pydantic-parse-error");
            self.state[i] = 2;
            return Env::new();
        };
        let body = &parsed.syntax().body;
        let mut env = Env::new();

        // Pass 1: imports, module-level class shells (BaseModel / Enum), functions, constants, aliases.
        for stmt in body {
            self.register_statement(i, stmt, &mut env, depth + 1);
        }
        // Snapshot exports early so forward references and sibling imports resolve cleanly.
        self.exports[i] = env.clone();

        // Pass 2: evaluate class bodies of all BaseModel classes registered in this module.
        let module_models: Vec<(usize, &'a StmtClassDef)> = self
            .pending_models
            .iter()
            .filter(|p| p.source == i)
            .map(|p| (p.model_id, p.cls))
            .collect();
        for (model_id, cls) in module_models {
            self.evaluate_model_body(i, model_id, cls, &env, depth + 1);
        }

        // Pass 3: extract handler input/output bindings (parameters, return annotations, response_model).
        for stmt in body {
            self.extract_bindings_from_stmt(i, stmt, &env, depth + 1);
        }

        self.state[i] = 2;
        self.exports[i] = env.clone();
        env
    }

    fn import(&mut self, i: usize, line: u64, name: &str, depth: usize) -> Bound<'a> {
        if let Some(indices) = self.modules.get(name).cloned() {
            if indices.len() != 1 {
                self.note(i, line, "pydantic-ambiguous-module");
                return Bound::unknown(i);
            }
            if name == "pydantic" || name.starts_with("pydantic.") {
                self.note(i, line, "pydantic-local-shadow");
            }
            let j = indices[0];
            self.module(j, depth + 1);
            return Bound {
                atom: Atom::Module(j),
                deps: BTreeSet::from([i, j]),
            };
        }
        if name == "pydantic" || name.starts_with("pydantic.") {
            if self.shadows_pydantic {
                self.note(i, line, "pydantic-local-shadow");
                return Bound::unknown(i);
            }
            return Bound::new(Atom::External(name.to_owned()), i);
        }
        if is_recognized_external_root(name) {
            return Bound::new(Atom::External(name.to_owned()), i);
        }
        Bound::unknown(i)
    }

    fn attribute(
        &mut self,
        i: usize,
        line: u64,
        base: Bound<'a>,
        attr: &str,
        depth: usize,
    ) -> Bound<'a> {
        let mut val = match base.atom {
            Atom::External(path) => {
                let full = format!("{path}.{attr}");
                Bound::new(Atom::External(full), i)
            }
            Atom::Module(j) => self.exports[j].get(attr).cloned().unwrap_or_else(|| {
                let sub = format!("{}.{attr}", self.sources[j].module);
                self.import(i, line, &sub, depth + 1)
            }),
            Atom::Enum(eid) => match self.enums[eid].members.get(attr).cloned() {
                Some(lit) => Bound {
                    atom: Atom::Literal(lit),
                    deps: BTreeSet::from([i, self.enums[eid].source]),
                },
                None => Bound::unknown(i),
            },
            Atom::Unknown if attr == "BaseModel" => Bound::new(Atom::LookalikeBaseModel, i),
            _ => Bound::unknown(i),
        };
        val.deps.extend(base.deps);
        val
    }

    fn eval_expr(&mut self, i: usize, expr: &Expr, env: &Env<'a>, depth: usize) -> Bound<'a> {
        if !self.tick(i, depth) {
            return Bound::unknown(i);
        }
        match expr {
            Expr::Name(n) => env
                .get(n.id.as_str())
                .cloned()
                .unwrap_or_else(|| Bound::unknown(i)),
            Expr::Attribute(a) => {
                let base = self.eval_expr(i, &a.value, env, depth + 1);
                self.attribute(i, self.line(i, expr), base, a.attr.as_str(), depth + 1)
            }
            _ => {
                if let Some(lit) = parse_scalar_literal(expr, self.sources[i].text) {
                    Bound::new(Atom::Literal(lit), i)
                } else {
                    Bound::unknown(i)
                }
            }
        }
    }

    fn register_statement(&mut self, i: usize, stmt: &'a Stmt, env: &mut Env<'a>, depth: usize) {
        if !self.tick(i, depth) {
            return;
        }
        match stmt {
            Stmt::Import(row) => {
                let line = self.line(i, stmt);
                for alias in &row.names {
                    let full = alias.name.as_str();
                    let bind = alias
                        .asname
                        .as_ref()
                        .map(|s| s.as_str())
                        .unwrap_or_else(|| full.split('.').next().unwrap_or(full));
                    let imported = if alias.asname.is_some() {
                        full
                    } else {
                        full.split('.').next().unwrap_or(full)
                    };
                    let val = self.import(i, line, imported, depth + 1);
                    env.insert(bind.to_owned(), val);
                }
            }
            Stmt::ImportFrom(row) => {
                let line = self.line(i, stmt);
                let module_name = if row.level == 0 {
                    row.module.as_ref().map(|m| m.to_string())
                } else {
                    let mut parts: Vec<&str> = self.sources[i].module.split('.').collect();
                    let count = if self.sources[i].path.ends_with("/__init__.py") {
                        row.level.saturating_sub(1)
                    } else {
                        row.level
                    };
                    for _ in 0..count {
                        parts.pop();
                    }
                    row.module
                        .as_ref()
                        .map(|m| {
                            parts.extend(m.as_str().split('.'));
                            parts.join(".")
                        })
                        .or_else(|| Some(parts.join(".")))
                };
                if let Some(module) = module_name {
                    let base = self.import(i, line, &module, depth + 1);
                    for alias in &row.names {
                        if alias.name.as_str() == "*" {
                            self.note(i, line, "pydantic-star-import");
                            continue;
                        }
                        let bind = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
                        let mut val =
                            self.attribute(i, line, base.clone(), alias.name.as_str(), depth + 1);
                        if matches!(val.atom, Atom::Unknown)
                            && alias.name.as_str() == "BaseModel"
                            && !module.starts_with("pydantic")
                            && !self.modules.contains_key(&module)
                        {
                            val = Bound::new(Atom::LookalikeBaseModel, i);
                        }
                        env.insert(bind.to_owned(), val);
                    }
                }
            }
            Stmt::ClassDef(cls) => {
                self.register_class_shell(i, cls, env, depth + 1);
            }
            Stmt::FunctionDef(def) => {
                let line = self.line(i, def);
                let qname = format!("{}.{}", self.sources[i].module, def.name.as_str());
                if let Some(native) = (self.native)(self.sources[i].path, &qname, "function", line)
                {
                    env.insert(
                        def.name.to_string(),
                        Bound::new(
                            Atom::Function {
                                source: i,
                                native,
                                def,
                            },
                            i,
                        ),
                    );
                }
            }
            Stmt::TypeAlias(alias) => {
                if let Expr::Name(n) = alias.name.as_ref() {
                    let line = self.line(i, stmt);
                    let (ty, nullable, meta, mut deps) =
                        self.resolve_type_expr(i, line, &alias.value, env, depth + 1, false);
                    if !matches!(ty, TypeExpr::Unknown) {
                        deps.insert(i);
                        env.insert(
                            n.id.to_string(),
                            Bound {
                                atom: Atom::TypeAlias { ty, nullable, meta },
                                deps,
                            },
                        );
                    }
                }
            }
            Stmt::Assign(row) => {
                if row.targets.len() == 1 {
                    if let Expr::Name(n) = &row.targets[0] {
                        let line = self.line(i, stmt);
                        let val = self.eval_expr(i, &row.value, env, depth + 1);
                        if !matches!(val.atom, Atom::Unknown) {
                            env.insert(n.id.to_string(), val);
                        } else {
                            // Try interpreting as a type alias (e.g. `OrderList = list[OrderOut]`).
                            let (ty, nullable, meta, mut deps) =
                                self.resolve_type_expr(i, line, &row.value, env, depth + 1, true);
                            if !matches!(ty, TypeExpr::Unknown) {
                                deps.insert(i);
                                env.insert(
                                    n.id.to_string(),
                                    Bound {
                                        atom: Atom::TypeAlias { ty, nullable, meta },
                                        deps,
                                    },
                                );
                            }
                        }
                    }
                }
            }
            Stmt::AnnAssign(row) => {
                if let Expr::Name(n) = row.target.as_ref() {
                    if let Some(rhs) = row.value.as_deref() {
                        let line = self.line(i, stmt);
                        let ann = self.eval_expr(i, &row.annotation, env, depth + 1);
                        let is_type_alias = matches!(
                            ann.atom,
                            Atom::External(ref p)
                                if p == "typing.TypeAlias" || p == "typing_extensions.TypeAlias"
                        );
                        if is_type_alias {
                            let (ty, nullable, meta, mut deps) =
                                self.resolve_type_expr(i, line, rhs, env, depth + 1, false);
                            if !matches!(ty, TypeExpr::Unknown) {
                                deps.insert(i);
                                env.insert(
                                    n.id.to_string(),
                                    Bound {
                                        atom: Atom::TypeAlias { ty, nullable, meta },
                                        deps,
                                    },
                                );
                            }
                        } else {
                            let val = self.eval_expr(i, rhs, env, depth + 1);
                            if !matches!(val.atom, Atom::Unknown) {
                                env.insert(n.id.to_string(), val);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn register_class_shell(
        &mut self,
        i: usize,
        cls: &'a StmtClassDef,
        env: &mut Env<'a>,
        depth: usize,
    ) {
        let line = self.line(i, cls);
        let bases = cls
            .arguments
            .as_deref()
            .map(|a| a.args.as_slice())
            .unwrap_or(&[]);

        let mut is_pydantic = false;
        let mut is_lookalike = false;
        let mut is_enum = false;
        let mut base_model_ids = Vec::new();
        let mut base_deps = BTreeSet::from([i]);
        let mut has_unsupported_base = false;

        for base in bases {
            let val = self.eval_expr(i, base, env, depth + 1);
            base_deps.extend(val.deps);
            match &val.atom {
                Atom::External(path) if is_pydantic_base_model(path) => {
                    is_pydantic = true;
                }
                Atom::Model(parent_id) => {
                    is_pydantic = true;
                    base_model_ids.push(*parent_id);
                }
                Atom::LookalikeBaseModel => {
                    is_lookalike = true;
                }
                Atom::External(path) if is_enum_base(path) => {
                    is_enum = true;
                }
                _ => {
                    // `class Status(str, Enum)` or `class Status(int, Enum)` is standard Python enum mixin.
                    let is_enum_mixin =
                        matches!(base, Expr::Name(n) if matches!(n.id.as_str(), "str" | "int"));
                    if !is_enum_mixin {
                        has_unsupported_base = true;
                    }
                }
            }
        }

        if is_lookalike && !is_pydantic {
            self.note(i, line, "pydantic-lookalike-model");
            env.insert(
                cls.name.to_string(),
                Bound::new(Atom::LookalikeBaseModel, i),
            );
            return;
        }

        let qname = format!("{}.{}", self.sources[i].module, cls.name.as_str());
        if is_enum && !is_pydantic {
            let Some(native) = (self.native)(self.sources[i].path, &qname, "class", line) else {
                return;
            };
            let mut values = Vec::new();
            let mut members = BTreeMap::new();
            let mut valid = true;
            for stmt in &cls.body {
                match stmt {
                    Stmt::Pass(_) => {}
                    Stmt::Expr(e) if matches!(e.value.as_ref(), Expr::StringLiteral(_)) => {}
                    Stmt::Assign(a) => {
                        if a.targets.len() == 1 {
                            if let Expr::Name(n) = &a.targets[0] {
                                if !n.id.as_str().starts_with('_') {
                                    match parse_scalar_literal(&a.value, self.sources[i].text) {
                                        Some(
                                            v @ (ScalarLiteral::Str(_)
                                            | ScalarLiteral::Int(_)
                                            | ScalarLiteral::Float(_)
                                            | ScalarLiteral::Bool(_)),
                                        ) => {
                                            members.insert(n.id.to_string(), v.clone());
                                            values.push(v);
                                        }
                                        _ => valid = false,
                                    }
                                }
                            }
                        }
                    }
                    Stmt::FunctionDef(_) => {}
                    _ => valid = false,
                }
            }
            if values.is_empty() {
                valid = false;
            }
            let enum_id = self.enums.len();
            self.enums.push(EnumInfo {
                native,
                name: cls.name.to_string(),
                source: i,
                values,
                members,
                valid,
            });
            env.insert(cls.name.to_string(), Bound::new(Atom::Enum(enum_id), i));
            return;
        }

        if !is_pydantic {
            return;
        }

        if has_unsupported_base {
            self.note(i, line, "pydantic-unsupported-base");
        }
        if !cls.decorator_list.is_empty() {
            self.note(i, line, "pydantic-class-decorator-unknown");
        }
        if self.models.len() >= MAX_MODELS {
            self.bounded = true;
            self.note(i, line, "pydantic-inventory-bound");
            return;
        }
        let Some(native) = (self.native)(self.sources[i].path, &qname, "class", line) else {
            self.note(i, line, "pydantic-custody-bound");
            return;
        };
        let model_id = self.models.len();
        self.models.push(ModelInfo {
            native,
            name: cls.name.to_string(),
            source: i,
            line,
            base_ids: base_model_ids,
            strict: false,
            fields: Vec::new(),
            has_validators: false,
            deps: base_deps.clone(),
            evaluated: false,
        });
        self.pending_models.push(PendingModel {
            model_id,
            source: i,
            cls,
        });
        env.insert(
            cls.name.to_string(),
            Bound {
                atom: Atom::Model(model_id),
                deps: base_deps,
            },
        );
    }

    fn evaluate_model_body(
        &mut self,
        i: usize,
        model_id: usize,
        cls: &'a StmtClassDef,
        env: &Env<'a>,
        depth: usize,
    ) {
        if !self.tick(i, depth) || self.models[model_id].evaluated {
            return;
        }
        self.models[model_id].evaluated = true;

        // Ensure all base models are evaluated first (if defined in the same module).
        let base_ids = self.models[model_id].base_ids.clone();
        for base_id in &base_ids {
            if !self.models[*base_id].evaluated {
                if let Some(pending) = self
                    .pending_models
                    .iter()
                    .find(|p| p.model_id == *base_id)
                    .map(|p| (p.source, p.cls))
                {
                    let base_env = self.exports[pending.0].clone();
                    self.evaluate_model_body(pending.0, *base_id, pending.1, &base_env, depth + 1);
                }
            }
        }

        // Inherit strictness, validators flag, deps, and fields from base models in declaration order.
        let mut model_strict = false;
        let mut has_validators = false;
        let mut deps = self.models[model_id].deps.clone();
        deps.insert(i);
        let mut fields_map: Vec<(String, FieldInfo)> = Vec::new();
        for base_id in &base_ids {
            let base = self.models[*base_id].clone();
            model_strict |= base.strict;
            has_validators |= base.has_validators;
            deps.insert(base.source);
            deps.extend(base.deps);
            for field in base.fields {
                if let Some((_, existing)) = fields_map.iter_mut().find(|(n, _)| *n == field.name) {
                    *existing = field;
                } else {
                    fields_map.push((field.name.clone(), field));
                }
            }
        }

        // First scan class body for `model_config` / legacy `Config` so class-level `strict` applies to all fields.
        for stmt in &cls.body {
            match stmt {
                Stmt::Assign(a)
                    if a.targets.len() == 1
                        && matches!(&a.targets[0], Expr::Name(n) if n.id.as_str() == "model_config") =>
                {
                    let line = self.line(i, stmt);
                    if let Some(strict_opt) =
                        self.parse_model_config(i, line, &a.value, env, depth + 1)
                    {
                        if let Some(s) = strict_opt {
                            model_strict = s;
                        }
                    }
                }
                Stmt::AnnAssign(a) if matches!(a.target.as_ref(), Expr::Name(n) if n.id.as_str() == "model_config") => {
                    if let Some(rhs) = a.value.as_deref() {
                        let line = self.line(i, stmt);
                        if let Some(strict_opt) =
                            self.parse_model_config(i, line, rhs, env, depth + 1)
                        {
                            if let Some(s) = strict_opt {
                                model_strict = s;
                            }
                        }
                    }
                }
                Stmt::ClassDef(inner) if inner.name.as_str() == "Config" => {
                    self.note(i, self.line(i, inner), "pydantic-legacy-config");
                }
                _ => {}
            }
        }

        // Now process fields, validators, and methods.
        for stmt in &cls.body {
            match stmt {
                Stmt::Pass(_) => {}
                Stmt::Expr(e) if matches!(e.value.as_ref(), Expr::StringLiteral(_)) => {}
                Stmt::ClassDef(inner) if inner.name.as_str() == "Config" => {}
                Stmt::FunctionDef(method) => {
                    let mline = self.line(i, method);
                    for dec in &method.decorator_list {
                        if let Some(kind) = is_plain_validator_name(&dec.expression, env) {
                            self.note(i, mline, kind);
                            has_validators = true;
                        }
                    }
                    if matches!(
                        method.name.as_str(),
                        "__get_pydantic_core_schema__" | "__init__" | "model_post_init"
                    ) {
                        self.note(i, mline, "pydantic-custom-validator");
                        has_validators = true;
                    }
                }
                Stmt::Assign(a) => {
                    if a.targets.len() == 1 {
                        if let Expr::Name(n) = &a.targets[0] {
                            let name = n.id.as_str();
                            if name == "model_config" || name.starts_with('_') {
                                continue;
                            }
                            self.note(i, self.line(i, stmt), "pydantic-unannotated-field");
                        }
                    }
                }
                Stmt::AnnAssign(a) => {
                    let Expr::Name(n) = a.target.as_ref() else {
                        continue;
                    };
                    let field_name = n.id.as_str();
                    if field_name == "model_config" || field_name.starts_with('_') {
                        continue;
                    }
                    let line = self.line(i, stmt);

                    // Skip `ClassVar[...]` attributes (Pydantic excludes them from model fields).
                    if self.is_class_var_annotation(i, &a.annotation, env, depth + 1) {
                        continue;
                    }
                    // Skip `PrivateAttr(...)` RHS.
                    if let Some(Expr::Call(call)) = a.value.as_deref() {
                        let callee = self.eval_expr(i, &call.func, env, depth + 1);
                        if matches!(callee.atom, Atom::External(ref p) if is_pydantic_private_attr(p))
                        {
                            continue;
                        }
                    }

                    let (ty, nullable, ann_meta, ann_deps) =
                        self.resolve_type_expr(i, line, &a.annotation, env, depth + 1, false);
                    deps.extend(ann_deps);
                    if matches!(ty, TypeExpr::Unknown) {
                        self.note(i, line, "pydantic-unresolvable-annotation");
                    }

                    let mut default_kind = DefaultKind::None;
                    let mut default_value: Option<ScalarLiteral> = None;
                    let mut alias: Option<String> = None;
                    let mut validation_alias: Option<String> = None;
                    let mut serialization_alias: Option<String> = None;
                    let mut description: Option<String> = None;
                    let mut field_strict: Option<bool> = None;
                    let mut constraints = FieldConstraints::default();

                    if let Some(meta) = ann_meta {
                        if let Some(dk) = meta.default_kind {
                            default_kind = dk;
                            default_value = meta.default_value;
                        }
                        if meta.alias.is_some() {
                            alias = meta.alias;
                        }
                        if meta.validation_alias.is_some() {
                            validation_alias = meta.validation_alias;
                        }
                        if meta.serialization_alias.is_some() {
                            serialization_alias = meta.serialization_alias;
                        }
                        if meta.description.is_some() {
                            description = meta.description;
                        }
                        if meta.strict.is_some() {
                            field_strict = meta.strict;
                        }
                        constraints.merge(meta.constraints);
                    }

                    if let Some(rhs) = a.value.as_deref() {
                        match rhs {
                            Expr::EllipsisLiteral(_) => {
                                default_kind = DefaultKind::None;
                                default_value = None;
                            }
                            Expr::NoneLiteral(_) => {
                                default_kind = DefaultKind::LiteralNone;
                                default_value = None;
                            }
                            Expr::Call(call) if self.is_field_call(i, call, env, depth + 1) => {
                                let spec = self.parse_field_call(i, line, call, env, depth + 1);
                                if let Some(dk) = spec.default_kind {
                                    default_kind = dk;
                                    default_value = spec.default_value;
                                }
                                if spec.alias.is_some() {
                                    alias = spec.alias;
                                }
                                if spec.validation_alias.is_some() {
                                    validation_alias = spec.validation_alias;
                                }
                                if spec.serialization_alias.is_some() {
                                    serialization_alias = spec.serialization_alias;
                                }
                                if spec.description.is_some() {
                                    description = spec.description;
                                }
                                if spec.strict.is_some() {
                                    field_strict = spec.strict;
                                }
                                constraints.merge(spec.constraints);
                            }
                            other => {
                                if let Some(lit) = parse_scalar_literal(other, self.sources[i].text)
                                {
                                    if matches!(lit, ScalarLiteral::Null) {
                                        default_kind = DefaultKind::LiteralNone;
                                        default_value = None;
                                    } else {
                                        default_kind = DefaultKind::Literal;
                                        default_value = Some(lit);
                                    }
                                } else {
                                    let ev = self.eval_expr(i, other, env, depth + 1);
                                    if let Atom::Literal(lit) = ev.atom {
                                        deps.extend(ev.deps);
                                        if matches!(lit, ScalarLiteral::Null) {
                                            default_kind = DefaultKind::LiteralNone;
                                            default_value = None;
                                        } else {
                                            default_kind = DefaultKind::Literal;
                                            default_value = Some(lit);
                                        }
                                    } else {
                                        default_kind = DefaultKind::Dynamic;
                                        default_value = None;
                                        self.note(i, line, "pydantic-dynamic-default");
                                    }
                                }
                            }
                        }
                    }

                    let effective_strict =
                        field_strict.unwrap_or_else(|| model_strict || ty.has_strict_type());
                    let info = FieldInfo {
                        name: field_name.to_owned(),
                        ty,
                        nullable,
                        strict: effective_strict,
                        default_kind,
                        default_value,
                        alias,
                        validation_alias,
                        serialization_alias,
                        description,
                        constraints,
                    };
                    if let Some((_, existing)) =
                        fields_map.iter_mut().find(|(n, _)| n == field_name)
                    {
                        *existing = info;
                    } else if fields_map.len() < MAX_FIELDS {
                        fields_map.push((field_name.to_owned(), info));
                    } else {
                        self.bounded = true;
                        self.note(i, line, "pydantic-field-bound");
                    }
                }
                _ => {}
            }
        }

        // Propagate deps from all nested models and enums referenced in fields.
        let fields: Vec<FieldInfo> = fields_map.into_iter().map(|(_, f)| f).collect();
        let mut ref_models = BTreeSet::new();
        let mut ref_enums = BTreeSet::new();
        for f in &fields {
            f.ty.collect_model_ids(&mut ref_models);
            f.ty.collect_enum_ids(&mut ref_enums);
        }
        for mid in ref_models {
            deps.insert(self.models[mid].source);
            deps.extend(self.models[mid].deps.iter().copied());
        }
        for eid in ref_enums {
            deps.insert(self.enums[eid].source);
        }

        let model = &mut self.models[model_id];
        model.strict = model_strict;
        model.has_validators = has_validators;
        model.fields = fields;
        model.deps = deps;
    }

    fn parse_model_config(
        &mut self,
        i: usize,
        line: u64,
        expr: &Expr,
        env: &Env<'a>,
        depth: usize,
    ) -> Option<Option<bool>> {
        match expr {
            Expr::Call(call) => {
                let callee = self.eval_expr(i, &call.func, env, depth + 1);
                if !matches!(callee.atom, Atom::External(ref p) if is_pydantic_config_dict(p)) {
                    self.note(i, line, "pydantic-dynamic-config");
                    return None;
                }
                if !call.arguments.args.is_empty() {
                    self.note(i, line, "pydantic-dynamic-config");
                    return None;
                }
                let mut strict = None;
                for kw in &call.arguments.keywords {
                    let Some(k) = kw.arg.as_ref().map(|a| a.as_str()) else {
                        self.note(i, line, "pydantic-dynamic-config");
                        return None;
                    };
                    match k {
                        "strict" => match parse_scalar_literal(&kw.value, self.sources[i].text) {
                            Some(ScalarLiteral::Bool(b)) => strict = Some(b),
                            _ => self.note(i, line, "pydantic-dynamic-config"),
                        },
                        "populate_by_name"
                        | "frozen"
                        | "from_attributes"
                        | "str_strip_whitespace" => {
                            if !matches!(
                                parse_scalar_literal(&kw.value, self.sources[i].text),
                                Some(ScalarLiteral::Bool(_))
                            ) {
                                self.note(i, line, "pydantic-dynamic-config");
                            }
                        }
                        "extra" => {
                            if !matches!(
                                parse_scalar_literal(&kw.value, self.sources[i].text),
                                Some(ScalarLiteral::Str(ref s)) if matches!(s.as_str(), "forbid" | "ignore" | "allow")
                            ) {
                                self.note(i, line, "pydantic-dynamic-config");
                            }
                        }
                        _ => {
                            self.note(i, line, "pydantic-dynamic-config");
                        }
                    }
                }
                Some(strict)
            }
            Expr::Dict(dict) => {
                let mut strict = None;
                for item in &dict.items {
                    let Some(Expr::StringLiteral(k)) = item.key.as_ref() else {
                        self.note(i, line, "pydantic-dynamic-config");
                        return None;
                    };
                    match k.value.to_str() {
                        "strict" => match parse_scalar_literal(&item.value, self.sources[i].text) {
                            Some(ScalarLiteral::Bool(b)) => strict = Some(b),
                            _ => self.note(i, line, "pydantic-dynamic-config"),
                        },
                        "populate_by_name" | "frozen" | "from_attributes" | "extra" => {}
                        _ => self.note(i, line, "pydantic-dynamic-config"),
                    }
                }
                Some(strict)
            }
            _ => {
                self.note(i, line, "pydantic-dynamic-config");
                None
            }
        }
    }

    fn is_class_var_annotation(
        &mut self,
        i: usize,
        expr: &Expr,
        env: &Env<'a>,
        depth: usize,
    ) -> bool {
        let base = match expr {
            Expr::Subscript(s) => s.value.as_ref(),
            other => other,
        };
        let val = self.eval_expr(i, base, env, depth + 1);
        matches!(
            val.atom,
            Atom::External(ref p) if p == "typing.ClassVar" || p == "typing_extensions.ClassVar"
        )
    }

    fn is_field_call(&mut self, i: usize, call: &ExprCall, env: &Env<'a>, depth: usize) -> bool {
        let val = self.eval_expr(i, &call.func, env, depth + 1);
        matches!(val.atom, Atom::External(ref p) if is_pydantic_field(p))
    }

    fn parse_field_call(
        &mut self,
        i: usize,
        line: u64,
        call: &ExprCall,
        env: &Env<'a>,
        depth: usize,
    ) -> FieldCallSpec {
        let mut spec = FieldCallSpec {
            default_kind: None,
            default_value: None,
            alias: None,
            validation_alias: None,
            serialization_alias: None,
            description: None,
            strict: None,
            constraints: FieldConstraints::default(),
        };

        if call.arguments.args.len() > 1 {
            self.note(i, line, "pydantic-dynamic-constraint");
        } else if let Some(first) = call.arguments.args.first() {
            self.apply_default_expr(i, line, first, env, depth + 1, &mut spec);
        }

        for kw in &call.arguments.keywords {
            let Some(k) = kw.arg.as_ref().map(|a| a.as_str()) else {
                self.note(i, line, "pydantic-dynamic-constraint");
                continue;
            };
            match k {
                "default" => {
                    self.apply_default_expr(i, line, &kw.value, env, depth + 1, &mut spec);
                }
                "default_factory" => {
                    spec.default_kind = Some(DefaultKind::DefaultFactory);
                    spec.default_value = None;
                    self.note(i, line, "pydantic-default-factory");
                }
                "min_length" => match parse_nonneg_int(&kw.value, self.sources[i].text) {
                    Some(v) => spec.constraints.min_length = Some(v),
                    None => self.note(i, line, "pydantic-dynamic-constraint"),
                },
                "max_length" => match parse_nonneg_int(&kw.value, self.sources[i].text) {
                    Some(v) => spec.constraints.max_length = Some(v),
                    None => self.note(i, line, "pydantic-dynamic-constraint"),
                },
                "pattern" => match parse_scalar_literal(&kw.value, self.sources[i].text) {
                    Some(ScalarLiteral::Str(s)) if valid_string_meta(&s, 512).is_some() => {
                        spec.constraints.pattern = Some(s);
                    }
                    _ => self.note(i, line, "pydantic-dynamic-constraint"),
                },
                "gt" => match parse_numeric_literal(&kw.value, self.sources[i].text) {
                    Some(v) => spec.constraints.gt = Some(v),
                    None => self.note(i, line, "pydantic-dynamic-constraint"),
                },
                "ge" => match parse_numeric_literal(&kw.value, self.sources[i].text) {
                    Some(v) => spec.constraints.ge = Some(v),
                    None => self.note(i, line, "pydantic-dynamic-constraint"),
                },
                "lt" => match parse_numeric_literal(&kw.value, self.sources[i].text) {
                    Some(v) => spec.constraints.lt = Some(v),
                    None => self.note(i, line, "pydantic-dynamic-constraint"),
                },
                "le" => match parse_numeric_literal(&kw.value, self.sources[i].text) {
                    Some(v) => spec.constraints.le = Some(v),
                    None => self.note(i, line, "pydantic-dynamic-constraint"),
                },
                "multiple_of" => match parse_numeric_literal(&kw.value, self.sources[i].text) {
                    Some(v) => spec.constraints.multiple_of = Some(v),
                    None => self.note(i, line, "pydantic-dynamic-constraint"),
                },
                "alias" => match parse_scalar_literal(&kw.value, self.sources[i].text) {
                    Some(ScalarLiteral::Str(s)) if valid_string_meta(&s, 128).is_some() => {
                        spec.alias = Some(s);
                    }
                    Some(ScalarLiteral::Null) => {}
                    _ => self.note(i, line, "pydantic-dynamic-constraint"),
                },
                "validation_alias" => match parse_scalar_literal(&kw.value, self.sources[i].text) {
                    Some(ScalarLiteral::Str(s)) if valid_string_meta(&s, 128).is_some() => {
                        spec.validation_alias = Some(s);
                    }
                    Some(ScalarLiteral::Null) => {}
                    _ => self.note(i, line, "pydantic-dynamic-constraint"),
                },
                "serialization_alias" => {
                    match parse_scalar_literal(&kw.value, self.sources[i].text) {
                        Some(ScalarLiteral::Str(s)) if valid_string_meta(&s, 128).is_some() => {
                            spec.serialization_alias = Some(s);
                        }
                        Some(ScalarLiteral::Null) => {}
                        _ => self.note(i, line, "pydantic-dynamic-constraint"),
                    }
                }
                "description" => match parse_scalar_literal(&kw.value, self.sources[i].text) {
                    Some(ScalarLiteral::Str(s)) => {
                        if let Some(clean) = valid_string_meta(s.trim(), 1024) {
                            spec.description = Some(clean);
                        }
                    }
                    Some(ScalarLiteral::Null) => {}
                    _ => self.note(i, line, "pydantic-dynamic-constraint"),
                },
                "strict" => match parse_scalar_literal(&kw.value, self.sources[i].text) {
                    Some(ScalarLiteral::Bool(b)) => spec.strict = Some(b),
                    Some(ScalarLiteral::Null) => {}
                    _ => self.note(i, line, "pydantic-dynamic-constraint"),
                },
                "title" | "deprecated" | "frozen" | "exclude" | "repr" => {}
                _ => {
                    self.note(i, line, "pydantic-dynamic-constraint");
                }
            }
        }
        spec
    }

    fn apply_default_expr(
        &mut self,
        i: usize,
        line: u64,
        expr: &Expr,
        env: &Env<'a>,
        depth: usize,
        spec: &mut FieldCallSpec,
    ) {
        match expr {
            Expr::EllipsisLiteral(_) => {
                spec.default_kind = Some(DefaultKind::None);
                spec.default_value = None;
            }
            Expr::NoneLiteral(_) => {
                spec.default_kind = Some(DefaultKind::LiteralNone);
                spec.default_value = None;
            }
            other => {
                if let Some(lit) = parse_scalar_literal(other, self.sources[i].text) {
                    if matches!(lit, ScalarLiteral::Null) {
                        spec.default_kind = Some(DefaultKind::LiteralNone);
                        spec.default_value = None;
                    } else {
                        spec.default_kind = Some(DefaultKind::Literal);
                        spec.default_value = Some(lit);
                    }
                } else {
                    let ev = self.eval_expr(i, other, env, depth + 1);
                    if let Atom::Literal(lit) = ev.atom {
                        if matches!(lit, ScalarLiteral::Null) {
                            spec.default_kind = Some(DefaultKind::LiteralNone);
                            spec.default_value = None;
                        } else {
                            spec.default_kind = Some(DefaultKind::Literal);
                            spec.default_value = Some(lit);
                        }
                    } else {
                        spec.default_kind = Some(DefaultKind::Dynamic);
                        spec.default_value = None;
                        self.note(i, line, "pydantic-dynamic-default");
                    }
                }
            }
        }
    }

    /// Resolve a Python type annotation into `(TypeExpr, nullable, optional FieldCallSpec, deps)`.
    fn resolve_type_expr(
        &mut self,
        i: usize,
        line: u64,
        expr: &Expr,
        env: &Env<'a>,
        depth: usize,
        silent: bool,
    ) -> (TypeExpr, bool, Option<FieldCallSpec>, BTreeSet<usize>) {
        let mut deps = BTreeSet::from([i]);
        if !self.tick(i, depth) {
            return (TypeExpr::Unknown, false, None, deps);
        }
        match expr {
            Expr::NoneLiteral(_) => (
                TypeExpr::Primitive {
                    primitive: "null",
                    strict: false,
                },
                true,
                None,
                deps,
            ),
            Expr::Name(n) => {
                if let Some(prim) = builtin_primitive(n.id.as_str()) {
                    return (
                        TypeExpr::Primitive {
                            primitive: prim,
                            strict: false,
                        },
                        prim == "null",
                        None,
                        deps,
                    );
                }
                if let Some(bound) = env.get(n.id.as_str()).cloned() {
                    return self.resolve_bound_type(i, line, bound, silent);
                }
                (TypeExpr::Unknown, false, None, deps)
            }
            Expr::Attribute(_) => {
                let bound = self.eval_expr(i, expr, env, depth + 1);
                self.resolve_bound_type(i, line, bound, silent)
            }
            Expr::StringLiteral(lit) => {
                // Forward-reference annotation in the same module (e.g. `"OrderItem"`).
                let raw = lit.value.to_str().trim();
                if let Some(bound) = env.get(raw).cloned() {
                    return self.resolve_bound_type(i, line, bound, silent);
                }
                (TypeExpr::Unknown, false, None, deps)
            }
            Expr::BinOp(bin) if bin.op == Operator::BitOr => {
                let (lt, ln, lm, ld) =
                    self.resolve_type_expr(i, line, &bin.left, env, depth + 1, silent);
                let (rt, rn, rm, rd) =
                    self.resolve_type_expr(i, line, &bin.right, env, depth + 1, silent);
                deps.extend(ld);
                deps.extend(rd);
                let nullable = ln || rn;
                let mut variants = Vec::new();
                for branch in [lt, rt] {
                    match branch {
                        TypeExpr::Primitive {
                            primitive: "null", ..
                        } => {}
                        TypeExpr::Union(inner) => variants.extend(inner),
                        other => variants.push(other),
                    }
                }
                let ty = collapse_union(variants);
                let meta = lm.or(rm);
                (ty, nullable, meta, deps)
            }
            Expr::Subscript(sub) => {
                let base_name = match sub.value.as_ref() {
                    Expr::Name(n) => Some(n.id.as_str()),
                    _ => None,
                };
                let base_bound = self.eval_expr(i, &sub.value, env, depth + 1);
                deps.extend(base_bound.deps.iter().copied());
                let ext_path = match &base_bound.atom {
                    Atom::External(p) => Some(p.as_str()),
                    _ => None,
                };

                // Optional[T]
                if matches!(
                    ext_path,
                    Some("typing.Optional" | "typing_extensions.Optional")
                ) {
                    let (inner, _, meta, inner_deps) =
                        self.resolve_type_expr(i, line, &sub.slice, env, depth + 1, silent);
                    deps.extend(inner_deps);
                    return (inner, true, meta, deps);
                }

                // Union[A, B, ...]
                if matches!(ext_path, Some("typing.Union" | "typing_extensions.Union")) {
                    let elts = slice_elements(&sub.slice);
                    let mut nullable = false;
                    let mut variants = Vec::new();
                    let mut meta = None;
                    for elt in elts {
                        let (t, n, m, d) =
                            self.resolve_type_expr(i, line, elt, env, depth + 1, silent);
                        deps.extend(d);
                        nullable |= n;
                        if meta.is_none() {
                            meta = m;
                        }
                        match t {
                            TypeExpr::Primitive {
                                primitive: "null", ..
                            } => {}
                            TypeExpr::Union(inner) => variants.extend(inner),
                            other => variants.push(other),
                        }
                    }
                    return (collapse_union(variants), nullable, meta, deps);
                }

                // Annotated[T, Field(...), ...]
                if matches!(
                    ext_path,
                    Some("typing.Annotated" | "typing_extensions.Annotated")
                ) {
                    let elts = slice_elements(&sub.slice);
                    let Some((first, rest)) = elts.split_first() else {
                        return (TypeExpr::Unknown, false, None, deps);
                    };
                    let (ty, nullable, mut meta, inner_deps) =
                        self.resolve_type_expr(i, line, first, env, depth + 1, silent);
                    deps.extend(inner_deps);
                    for item in rest {
                        if let Expr::Call(call) = item {
                            if self.is_field_call(i, call, env, depth + 1) {
                                let parsed = self.parse_field_call(i, line, call, env, depth + 1);
                                if let Some(existing) = &mut meta {
                                    existing.constraints.merge(parsed.constraints);
                                    if parsed.strict.is_some() {
                                        existing.strict = parsed.strict;
                                    }
                                    if parsed.alias.is_some() {
                                        existing.alias = parsed.alias;
                                    }
                                    if parsed.validation_alias.is_some() {
                                        existing.validation_alias = parsed.validation_alias;
                                    }
                                    if parsed.serialization_alias.is_some() {
                                        existing.serialization_alias = parsed.serialization_alias;
                                    }
                                    if parsed.description.is_some() {
                                        existing.description = parsed.description;
                                    }
                                } else {
                                    meta = Some(parsed);
                                }
                                continue;
                            }
                            let callee_name = match call.func.as_ref() {
                                Expr::Name(n) => Some(n.id.as_str()),
                                Expr::Attribute(a) => Some(a.attr.as_str()),
                                _ => None,
                            };
                            if !silent
                                && callee_name.is_some_and(|n| ANNOTATED_VALIDATORS.contains(&n))
                            {
                                self.note(i, line, "pydantic-custom-validator");
                            }
                        } else if let Expr::Name(n) = item {
                            if !silent && ANNOTATED_VALIDATORS.contains(&n.id.as_str()) {
                                self.note(i, line, "pydantic-custom-validator");
                            }
                        }
                    }
                    return (ty, nullable, meta, deps);
                }

                // Literal[...]
                if matches!(
                    ext_path,
                    Some("typing.Literal" | "typing_extensions.Literal")
                ) {
                    let elts = slice_elements(&sub.slice);
                    let mut values = Vec::new();
                    let mut nullable = false;
                    for elt in elts {
                        match parse_scalar_literal(elt, self.sources[i].text) {
                            Some(ScalarLiteral::Null) => {
                                nullable = true;
                                values.push(ScalarLiteral::Null);
                            }
                            Some(
                                v @ (ScalarLiteral::Str(_)
                                | ScalarLiteral::Int(_)
                                | ScalarLiteral::Float(_)
                                | ScalarLiteral::Bool(_)),
                            ) => values.push(v),
                            _ => return (TypeExpr::Unknown, false, None, deps),
                        }
                    }
                    if values.is_empty() {
                        return (TypeExpr::Unknown, false, None, deps);
                    }
                    return (TypeExpr::Literal(values), nullable, None, deps);
                }

                // list[T], List[T], set[T], frozenset[T], Sequence[T], tuple[T, ...]
                let is_list_like = matches!(base_name, Some("list" | "set" | "frozenset"))
                    || matches!(
                        ext_path,
                        Some(
                            "typing.List"
                                | "typing.Set"
                                | "typing.FrozenSet"
                                | "typing.Sequence"
                                | "typing_extensions.Sequence"
                        )
                    );
                if is_list_like {
                    let (inner, inner_null, _, inner_deps) =
                        self.resolve_type_expr(i, line, &sub.slice, env, depth + 1, silent);
                    deps.extend(inner_deps);
                    let item = if inner_null {
                        TypeExpr::Union(vec![
                            inner,
                            TypeExpr::Primitive {
                                primitive: "null",
                                strict: false,
                            },
                        ])
                    } else {
                        inner
                    };
                    return (TypeExpr::List(Box::new(item)), false, None, deps);
                }

                // dict[K, V], Dict[K, V]
                let is_dict_like = base_name == Some("dict")
                    || matches!(ext_path, Some("typing.Dict" | "typing.Mapping"));
                if is_dict_like {
                    let elts = slice_elements(&sub.slice);
                    if elts.len() == 2 {
                        let (kt, _, _, kd) =
                            self.resolve_type_expr(i, line, elts[0], env, depth + 1, silent);
                        let (vt, vn, _, vd) =
                            self.resolve_type_expr(i, line, elts[1], env, depth + 1, silent);
                        deps.extend(kd);
                        deps.extend(vd);
                        let val_ty = if vn {
                            TypeExpr::Union(vec![
                                vt,
                                TypeExpr::Primitive {
                                    primitive: "null",
                                    strict: false,
                                },
                            ])
                        } else {
                            vt
                        };
                        return (
                            TypeExpr::Dict {
                                key: Box::new(kt),
                                value: Box::new(val_ty),
                            },
                            false,
                            None,
                            deps,
                        );
                    }
                }

                (TypeExpr::Unknown, false, None, deps)
            }
            _ => (TypeExpr::Unknown, false, None, deps),
        }
    }

    fn resolve_bound_type(
        &mut self,
        i: usize,
        line: u64,
        bound: Bound<'a>,
        silent: bool,
    ) -> (TypeExpr, bool, Option<FieldCallSpec>, BTreeSet<usize>) {
        let mut deps = bound.deps;
        deps.insert(i);
        match bound.atom {
            Atom::External(path) => {
                if let Some(prim) = strict_primitive_for_external(&path) {
                    return (
                        TypeExpr::Primitive {
                            primitive: prim,
                            strict: true,
                        },
                        false,
                        None,
                        deps,
                    );
                }
                if let Some(prim) = stdlib_primitive_for_external(&path) {
                    return (
                        TypeExpr::Primitive {
                            primitive: prim,
                            strict: false,
                        },
                        false,
                        None,
                        deps,
                    );
                }
                (TypeExpr::Unknown, false, None, deps)
            }
            Atom::Model(model_id) => {
                let m = &self.models[model_id];
                deps.insert(m.source);
                deps.extend(m.deps.iter().copied());
                (
                    TypeExpr::Model {
                        model_id,
                        model_native: m.native.clone(),
                        model_name: m.name.clone(),
                    },
                    false,
                    None,
                    deps,
                )
            }
            Atom::Enum(enum_id) => {
                let e = &self.enums[enum_id];
                deps.insert(e.source);
                if !e.valid {
                    if !silent {
                        self.note(i, line, "pydantic-dynamic-enum");
                    }
                    return (TypeExpr::Unknown, false, None, deps);
                }
                (
                    TypeExpr::Enum {
                        enum_id,
                        enum_native: e.native.clone(),
                        enum_name: e.name.clone(),
                        values: e.values.clone(),
                    },
                    false,
                    None,
                    deps,
                )
            }
            Atom::TypeAlias { ty, nullable, meta } => (ty, nullable, meta, deps),
            _ => (TypeExpr::Unknown, false, None, deps),
        }
    }

    fn extract_bindings_from_stmt(
        &mut self,
        i: usize,
        stmt: &'a Stmt,
        env: &Env<'a>,
        depth: usize,
    ) {
        if !self.tick(i, depth) {
            return;
        }
        match stmt {
            Stmt::FunctionDef(def) => {
                let line = self.line(i, def);
                let qname = format!("{}.{}", self.sources[i].module, def.name.as_str());
                let Some(handler_native) =
                    (self.native)(self.sources[i].path, &qname, "function", line)
                else {
                    return;
                };

                // 1. Input parameter bindings referencing BaseModel(s).
                for param in def.parameters.iter_non_variadic_params() {
                    let pname = param.parameter.name.as_str();
                    if matches!(pname, "self" | "cls") {
                        continue;
                    }
                    let Some(ann) = param.parameter.annotation.as_deref() else {
                        continue;
                    };
                    let (ty, nullable, _, mut deps) =
                        self.resolve_type_expr(i, line, ann, env, depth + 1, true);
                    let mut model_ids = BTreeSet::new();
                    ty.collect_model_ids(&mut model_ids);
                    if !model_ids.is_empty() {
                        let schema = wrap_nullable(ty, nullable);
                        for mid in &model_ids {
                            deps.insert(self.models[*mid].source);
                            deps.extend(self.models[*mid].deps.iter().copied());
                        }
                        deps.insert(i);
                        self.bindings.push(HandlerBinding {
                            handler_native: handler_native.clone(),
                            handler_source: i,
                            direction: "input",
                            source_kind: "parameter",
                            parameter_name: Some(pname.to_owned()),
                            schema,
                            model_ids,
                            binding_source: i,
                            binding_line: line,
                            deps,
                        });
                    }
                }

                // 2. Output binding via explicit FastAPI decorator `response_model=...`.
                let mut explicit_response_model = false;
                for dec in &def.decorator_list {
                    if let Expr::Call(call) = &dec.expression {
                        if let Expr::Attribute(attr) = call.func.as_ref() {
                            if ROUTE_METHODS.contains(&attr.attr.as_str()) {
                                if let Some(kw) = call.arguments.keywords.iter().find(|kw| {
                                    kw.arg
                                        .as_ref()
                                        .is_some_and(|a| a.as_str() == "response_model")
                                }) {
                                    explicit_response_model = true;
                                    let dec_line = self.line(i, dec);
                                    self.record_response_model_binding(
                                        i,
                                        dec_line,
                                        i,
                                        handler_native.clone(),
                                        &kw.value,
                                        env,
                                        depth + 1,
                                    );
                                }
                            }
                        }
                    }
                }

                // 3. Output binding via handler return type annotation (if no explicit `response_model=...` overrides it).
                if !explicit_response_model {
                    if let Some(ret) = def.returns.as_deref() {
                        let (ty, nullable, _, mut deps) =
                            self.resolve_type_expr(i, line, ret, env, depth + 1, true);
                        let mut model_ids = BTreeSet::new();
                        ty.collect_model_ids(&mut model_ids);
                        if !model_ids.is_empty() {
                            let schema = wrap_nullable(ty, nullable);
                            for mid in &model_ids {
                                deps.insert(self.models[*mid].source);
                                deps.extend(self.models[*mid].deps.iter().copied());
                            }
                            deps.insert(i);
                            self.bindings.push(HandlerBinding {
                                handler_native,
                                handler_source: i,
                                direction: "output",
                                source_kind: "return-annotation",
                                parameter_name: None,
                                schema,
                                model_ids,
                                binding_source: i,
                                binding_line: line,
                                deps,
                            });
                        }
                    }
                }
            }
            Stmt::Expr(row) => {
                // Handle `router.add_api_route("/path", handler, response_model=Model)` across modules.
                if let Expr::Call(call) = row.value.as_ref() {
                    if let Expr::Attribute(attr) = call.func.as_ref() {
                        if attr.attr.as_str() == "add_api_route" {
                            if let Some(kw) = call.arguments.keywords.iter().find(|kw| {
                                kw.arg
                                    .as_ref()
                                    .is_some_and(|a| a.as_str() == "response_model")
                            }) {
                                let call_line = self.line(i, call);
                                let endpoint_expr = call.arguments.args.get(1).or_else(|| {
                                    call.arguments
                                        .keywords
                                        .iter()
                                        .find(|k| {
                                            k.arg.as_ref().is_some_and(|a| a.as_str() == "endpoint")
                                        })
                                        .map(|k| &k.value)
                                });
                                if let Some(ep) = endpoint_expr {
                                    let resolved = self.eval_expr(i, ep, env, depth + 1);
                                    if let Atom::Function {
                                        source: h_src,
                                        native: h_native,
                                        ..
                                    } = resolved.atom
                                    {
                                        self.record_response_model_binding(
                                            i,
                                            call_line,
                                            h_src,
                                            h_native,
                                            &kw.value,
                                            env,
                                            depth + 1,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_response_model_binding(
        &mut self,
        binding_source: usize,
        binding_line: u64,
        handler_source: usize,
        handler_native: String,
        expr: &Expr,
        env: &Env<'a>,
        depth: usize,
    ) {
        if matches!(expr, Expr::NoneLiteral(_)) {
            return;
        }
        let (ty, nullable, _, mut deps) =
            self.resolve_type_expr(binding_source, binding_line, expr, env, depth + 1, false);
        let mut model_ids = BTreeSet::new();
        ty.collect_model_ids(&mut model_ids);
        if model_ids.is_empty() {
            if matches!(ty, TypeExpr::Unknown) {
                self.note(
                    binding_source,
                    binding_line,
                    "pydantic-unresolvable-annotation",
                );
            }
            return;
        }
        let schema = wrap_nullable(ty, nullable);
        for mid in &model_ids {
            deps.insert(self.models[*mid].source);
            deps.extend(self.models[*mid].deps.iter().copied());
        }
        deps.insert(binding_source);
        deps.insert(handler_source);
        self.bindings.push(HandlerBinding {
            handler_native,
            handler_source,
            direction: "output",
            source_kind: "response-model",
            parameter_name: None,
            schema,
            model_ids,
            binding_source,
            binding_line,
            deps,
        });
    }
}

fn slice_elements(slice: &Expr) -> Vec<&Expr> {
    match slice {
        Expr::Tuple(t) => t.elts.iter().collect(),
        other => vec![other],
    }
}

fn collapse_union(mut variants: Vec<TypeExpr>) -> TypeExpr {
    if variants.is_empty() {
        return TypeExpr::Primitive {
            primitive: "null",
            strict: false,
        };
    }
    if variants.iter().any(|v| matches!(v, TypeExpr::Unknown)) {
        return TypeExpr::Unknown;
    }
    // Deduplicate identical branches while preserving deterministic order.
    let mut deduped: Vec<TypeExpr> = Vec::new();
    for v in variants.drain(..) {
        if !deduped.contains(&v) {
            deduped.push(v);
        }
    }
    if deduped.len() == 1 {
        deduped.pop().unwrap()
    } else {
        TypeExpr::Union(deduped)
    }
}

fn wrap_nullable(ty: TypeExpr, nullable: bool) -> TypeExpr {
    if !nullable {
        return ty;
    }
    match ty {
        TypeExpr::Primitive {
            primitive: "null", ..
        } => ty,
        TypeExpr::Union(mut items) => {
            items.push(TypeExpr::Primitive {
                primitive: "null",
                strict: false,
            });
            TypeExpr::Union(items)
        }
        other => TypeExpr::Union(vec![
            other,
            TypeExpr::Primitive {
                primitive: "null",
                strict: false,
            },
        ]),
    }
}

/// Extract static Pydantic v2 model schemas and handler input/output bindings.
pub fn evidence_group(
    sources: &[Source<'_>],
    admitted_paths: &BTreeSet<&str>,
    pins: &Value,
    partial: bool,
    native: impl Fn(&str, &str, &str, u64) -> Option<String>,
) -> Result<Outcome, &'static str> {
    let parsed: Vec<Option<Parsed<ModModule>>> = sources
        .iter()
        .map(|s| {
            if !s.path.ends_with(".py") {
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
    for (i, s) in sources.iter().enumerate() {
        if s.path.ends_with(".py") {
            modules.entry(s.module.to_owned()).or_default().push(i);
        }
    }
    let shadows_pydantic = modules.keys().any(|m| {
        m == "pydantic"
            || m.strip_prefix("pydantic")
                .is_some_and(|rest| rest.starts_with('.'))
    });

    let mut a = Analysis {
        sources,
        parsed: &parsed,
        lines,
        modules,
        shadows_pydantic,
        state: vec![0; sources.len()],
        exports: vec![Env::new(); sources.len()],
        models: Vec::new(),
        pending_models: Vec::new(),
        enums: Vec::new(),
        bindings: Vec::new(),
        unknown: BTreeSet::new(),
        work: 0,
        bounded: false,
        native,
    };

    for (i, source) in sources.iter().enumerate() {
        if source.path.ends_with(".py") {
            a.module(i, 0);
        }
    }

    let mut facts = Vec::new();

    // 1. Emit one `model` fact per proven BaseModel subclass.
    let models = a.models.clone();
    for model in &models {
        if facts.len() >= MAX_FACTS {
            a.bounded = true;
            a.note(model.source, model.line, "pydantic-inventory-bound");
            break;
        }
        let mut deps = model.deps.clone();
        deps.insert(model.source);
        if deps.len() > MAX_SOURCES_PER_FACT
            || deps
                .iter()
                .any(|idx| !admitted_paths.contains(sources[*idx].path))
        {
            a.bounded = true;
            a.note(model.source, model.line, "pydantic-custody-bound");
            continue;
        }

        // Collect all referenced native IDs (bases, nested models, enums) into bounded `Fact.references`.
        let mut ref_natives: BTreeSet<String> = BTreeSet::new();
        let base_natives: Vec<String> = model
            .base_ids
            .iter()
            .map(|id| models[*id].native.clone())
            .collect();
        for bn in &base_natives {
            if bn != &model.native {
                ref_natives.insert(bn.clone());
            }
        }
        let mut nested_models = BTreeSet::new();
        let mut nested_enums = BTreeSet::new();
        for f in &model.fields {
            f.ty.collect_model_ids(&mut nested_models);
            f.ty.collect_enum_ids(&mut nested_enums);
        }
        for mid in nested_models {
            let n = &models[mid].native;
            if n != &model.native {
                ref_natives.insert(n.clone());
            }
        }
        for eid in nested_enums {
            ref_natives.insert(a.enums[eid].native.clone());
        }
        if ref_natives.len() > MAX_REFERENCES_PER_FACT {
            a.bounded = true;
            a.note(model.source, model.line, "pydantic-reference-bound");
            continue;
        }

        let refs: Vec<(String, Value)> = ref_natives
            .into_iter()
            .enumerate()
            .map(|(idx, native_id)| (format!("ref-{idx}"), text(&native_id)))
            .collect();

        let mut source_entries: Vec<(&str, &str)> = deps
            .iter()
            .map(|idx| (sources[*idx].path, sources[*idx].digest))
            .collect();
        source_entries.sort_by_key(|(path, _)| *path);
        source_entries.dedup_by_key(|(path, _)| *path);

        let field_values: Vec<Value> = model
            .fields
            .iter()
            .map(|f| {
                let mut rows = vec![
                    ("default_kind".to_owned(), text(f.default_kind.as_str())),
                    ("name".to_owned(), text(&f.name)),
                    ("nullable".to_owned(), Value::Bool(f.nullable)),
                    (
                        "required".to_owned(),
                        Value::Bool(f.default_kind == DefaultKind::None),
                    ),
                    ("strict".to_owned(), Value::Bool(f.strict)),
                    ("type".to_owned(), f.ty.to_json()),
                ];
                if let Some(ref alias) = f.alias {
                    rows.push(("alias".to_owned(), text(alias)));
                }
                if !f.constraints.is_empty() {
                    rows.push(("constraints".to_owned(), f.constraints.to_json()));
                }
                if let Some(ref dv) = f.default_value {
                    rows.push(("default_value".to_owned(), dv.to_json()));
                }
                if let Some(ref desc) = f.description {
                    rows.push(("description".to_owned(), text(desc)));
                }
                if let Some(ref sa) = f.serialization_alias {
                    rows.push(("serialization_alias".to_owned(), text(sa)));
                }
                if let Some(ref va) = f.validation_alias {
                    rows.push(("validation_alias".to_owned(), text(va)));
                }
                rows.sort_by(|a, b| a.0.cmp(&b.0));
                Value::Object(rows)
            })
            .collect();

        let mut limitations = vec![
            text("no-runtime-validation"),
            text("pydantic-v2-static-subset"),
        ];
        if model.has_validators {
            limitations.push(text("validators-uninterpreted"));
        }

        let payload = object([
            (
                "bases",
                Value::Array(base_natives.iter().map(|b| text(b)).collect()),
            ),
            ("definition_line", Value::Int(model.line as i64)),
            ("definition_path", text(sources[model.source].path)),
            ("fields", Value::Array(field_values)),
            ("kind", text("model")),
            ("limitations", Value::Array(limitations)),
            ("model_native", text(&model.native)),
            ("name", text(&model.name)),
            ("strict", Value::Bool(model.strict)),
        ]);

        let key = sha256_hex(&canonical(&Value::Array(vec![
            text("model"),
            text(&model.native),
        ])));
        facts.push(object([
            ("key", text(&key)),
            ("payload", payload),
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
            ("subject", text(&model.native)),
        ]));
    }

    // 2. Emit `handler-binding` facts binding handler inputs/outputs to proven BaseModels.
    let bindings = a.bindings.clone();
    let mut seen_keys = BTreeSet::new();
    for binding in bindings {
        if facts.len() >= MAX_FACTS {
            a.bounded = true;
            a.note(
                binding.binding_source,
                binding.binding_line,
                "pydantic-inventory-bound",
            );
            break;
        }
        let mut deps = binding.deps.clone();
        deps.insert(binding.binding_source);
        deps.insert(binding.handler_source);
        if deps.len() > MAX_SOURCES_PER_FACT
            || deps
                .iter()
                .any(|idx| !admitted_paths.contains(sources[*idx].path))
        {
            a.bounded = true;
            a.note(
                binding.binding_source,
                binding.binding_line,
                "pydantic-custody-bound",
            );
            continue;
        }

        let mut model_natives: Vec<String> = binding
            .model_ids
            .iter()
            .map(|id| models[*id].native.clone())
            .collect();
        model_natives.sort();
        model_natives.dedup();
        if model_natives.len() > MAX_REFERENCES_PER_FACT {
            a.bounded = true;
            a.note(
                binding.binding_source,
                binding.binding_line,
                "pydantic-reference-bound",
            );
            continue;
        }

        let key = sha256_hex(&canonical(&Value::Array(vec![
            text("handler-binding"),
            text(&binding.handler_native),
            text(binding.direction),
            text(binding.source_kind),
            text(binding.parameter_name.as_deref().unwrap_or("")),
            text(sources[binding.binding_source].path),
            Value::Int(binding.binding_line as i64),
        ])));
        if !seen_keys.insert(key.clone()) {
            continue;
        }

        let refs: Vec<(String, Value)> = model_natives
            .iter()
            .enumerate()
            .map(|(idx, native_id)| (format!("model-{idx}"), text(native_id)))
            .collect();

        let mut source_entries: Vec<(&str, &str)> = deps
            .iter()
            .map(|idx| (sources[*idx].path, sources[*idx].digest))
            .collect();
        source_entries.sort_by_key(|(path, _)| *path);
        source_entries.dedup_by_key(|(path, _)| *path);

        let mut payload_rows = vec![
            (
                "binding_line".to_owned(),
                Value::Int(binding.binding_line as i64),
            ),
            (
                "binding_path".to_owned(),
                text(sources[binding.binding_source].path),
            ),
            ("direction".to_owned(), text(binding.direction)),
            ("handler_native".to_owned(), text(&binding.handler_native)),
            ("kind".to_owned(), text("handler-binding")),
            (
                "limitations".to_owned(),
                Value::Array(vec![
                    text("no-runtime-validation"),
                    text("pydantic-v2-static-subset"),
                ]),
            ),
            (
                "model_natives".to_owned(),
                Value::Array(model_natives.iter().map(|m| text(m)).collect()),
            ),
            ("schema".to_owned(), binding.schema.to_json()),
            ("source".to_owned(), text(binding.source_kind)),
        ];
        if let Some(ref pname) = binding.parameter_name {
            payload_rows.push(("parameter_name".to_owned(), text(pname)));
        }
        payload_rows.sort_by(|a, b| a.0.cmp(&b.0));

        facts.push(object([
            ("key", text(&key)),
            ("payload", Value::Object(payload_rows)),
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
            ("subject", text(&binding.handler_native)),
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
        ("family", text("pydantic-schemas")),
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
    })
}

#[cfg(test)]
mod tests;
