//! Bounded, opt-in static FastMCP tool registration evidence. No Python execution.
//!
//! Targets explicitly qualified `mcp.server.fastmcp.FastMCP` (and `fastmcp.FastMCP`)
//! servers, supporting import aliases, provable subclasses, literal `@server.tool()`
//! registrations (including explicit names/descriptions), provable parameter/return
//! annotations, and unconditionally invoked nested registration functions. Lookalikes,
//! local shadows, rebinding, wrappers, dynamic names, mutable registries, conditional
//! registrations, and uncalled registrars record explicit uncertainty and partial
//! coverage instead of fabricating a complete runtime catalog.

use lekalo_adapter_sdk::ids::sha256_hex;
use lekalo_adapter_sdk::json::{canonical, Value};
use ruff_python_ast::visitor::source_order::{walk_expr, walk_stmt, SourceOrderVisitor};
use ruff_python_ast::{
    Expr, ExprCall, ModModule, Operator, PySourceType, Stmt, StmtClassDef, StmtFunctionDef,
};
use ruff_python_parser::Parsed;
use ruff_source_file::LineIndex;
use ruff_text_size::Ranged;
use std::collections::{BTreeMap, BTreeSet};

const MAX_WORK: usize = 100_000;
const MAX_DEPTH: usize = 32;
const MAX_SERVERS: usize = 1024;
const MAX_FACTS: usize = 2048;
const MAX_UNCERTAINTY: usize = 4096;
const MAX_SOURCES_PER_FACT: usize = 64;

const RESERVED_SUBCLASS_ATTRS: &[&str] = &[
    "tool",
    "add_tool",
    "remove_tool",
    "list_tools",
    "call_tool",
    "_tool_manager",
    "__init__",
    "__new__",
    "__call__",
    "__getattr__",
    "__getattribute__",
    "__setattr__",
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

#[derive(Clone, Debug)]
enum Atom<'a> {
    Unknown,
    /// Recognized external FastMCP module or class path (e.g. `mcp.server.fastmcp.FastMCP`).
    External(String),
    /// A local source module index.
    Module(usize),
    /// A provable subclass of a recognized `FastMCP` class.
    Subclass,
    /// A subclass of `FastMCP` whose behavior could not be statically proven.
    UnverifiedSubclass,
    /// A lookalike external `FastMCP` class or subclass from an unrecognized package.
    LookalikeClass,
    /// An instance constructed from a lookalike or unverified subclass.
    LookalikeInstance {
        unverified_subclass: bool,
    },
    /// A proven FastMCP server instance.
    Server(usize),
    /// An attribute/method reference on a proven FastMCP server instance.
    ServerMethod(usize, String),
    /// An attribute/method reference on a lookalike/unverified server instance.
    LookalikeMethod {
        unverified_subclass: bool,
        method: String,
    },
    /// A statically known function definition (possibly also usable as a registrar).
    Function {
        source: usize,
        native: String,
        def: &'a StmtFunctionDef,
        registrar: Option<usize>,
    },
    /// A statically known string literal/constant.
    Text(String),
    /// A statically known `None` literal.
    NoneVal,
    /// A statically known primitive literal (bool / number).
    Scalar,
    /// Partial decorator returned by `server.tool(...)` waiting for `(handler)`.
    ToolDecorator {
        server: usize,
        spec: ToolSpec,
        line: u64,
        reg_source: usize,
        registrar_native: Option<String>,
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
struct ToolSpec {
    explicit_name: Option<String>,
    explicit_description: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParamFact {
    name: String,
    annotation: Option<String>,
    has_default: bool,
}

#[derive(Clone, Debug)]
struct ToolReg {
    server_id: usize,
    name: String,
    handler_native: String,
    registrar_native: Option<String>,
    registration_source: usize,
    registration_line: u64,
    description: Option<String>,
    parameters: Option<Vec<ParamFact>>,
    return_annotation: Option<String>,
    deps: BTreeSet<usize>,
}

#[derive(Clone)]
struct ServerObject {
    native: String,
    source: usize,
    deps: BTreeSet<usize>,
    tainted: bool,
}

struct RegistrarDef<'a> {
    source: usize,
    qualified_name: String,
    native: Option<String>,
    def: &'a StmtFunctionDef,
    line: u64,
    has_tool_syntax: bool,
    called_unconditionally: bool,
}

struct ScopeCtx<'a> {
    owner_qname: String,
    local: bool,
    registrar_native: Option<String>,
    extra_deps: BTreeSet<usize>,
    call_stack: Vec<usize>,
    _marker: std::marker::PhantomData<&'a ()>,
}

struct Analysis<'a, F> {
    sources: &'a [Source<'a>],
    parsed: &'a [Option<Parsed<ModModule>>],
    lines: Vec<LineIndex>,
    modules: BTreeMap<String, Vec<usize>>,
    shadows_mcp: bool,
    shadows_fastmcp: bool,
    state: Vec<u8>,
    exports: Vec<Env<'a>>,
    servers: Vec<ServerObject>,
    registrars: Vec<RegistrarDef<'a>>,
    registrations: Vec<ToolReg>,
    tainted_handlers: BTreeSet<String>,
    unknown: BTreeSet<(usize, u64, &'static str)>,
    work: usize,
    bounded: bool,
    tainted_all: bool,
    native: F,
}

fn text(value: &str) -> Value {
    Value::Str(value.to_owned())
}

fn object<const N: usize>(pairs: [(&str, Value); N]) -> Value {
    Value::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

fn is_fastmcp_class_path(path: &str) -> bool {
    matches!(path, "mcp.server.fastmcp.FastMCP" | "fastmcp.FastMCP")
}

fn is_fastmcp_namespace(name: &str) -> bool {
    name == "mcp"
        || name == "mcp.server"
        || name == "mcp.server.fastmcp"
        || name == "fastmcp"
        || name.starts_with("mcp.server.fastmcp.")
        || name.starts_with("fastmcp.")
}

fn valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn valid_description(desc: &str) -> Option<String> {
    let trimmed = desc.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 2048 {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn docstring_of(def: &StmtFunctionDef) -> Option<String> {
    let Stmt::Expr(first) = def.body.first()? else {
        return None;
    };
    let Expr::StringLiteral(lit) = first.value.as_ref() else {
        return None;
    };
    valid_description(lit.value.to_str())
}

fn render_provable_type(expr: &Expr, source: &str, depth: usize) -> Option<String> {
    if depth > 8 {
        return None;
    }
    let rendered = match expr {
        Expr::Name(name) => name.id.as_str().to_owned(),
        Expr::NoneLiteral(_) => "None".to_owned(),
        Expr::Attribute(attr) => {
            let base = render_provable_dotted(&attr.value, depth + 1)?;
            format!("{base}.{}", attr.attr.as_str())
        }
        Expr::BinOp(bin) if bin.op == Operator::BitOr => {
            let left = render_provable_type(&bin.left, source, depth + 1)?;
            let right = render_provable_type(&bin.right, source, depth + 1)?;
            format!("{left} | {right}")
        }
        Expr::Subscript(sub) => {
            let base = render_provable_dotted(&sub.value, depth + 1)?;
            let is_literal = base == "Literal" || base.ends_with(".Literal");
            let args = match sub.slice.as_ref() {
                Expr::Tuple(tuple) => {
                    if tuple.elts.is_empty() || tuple.elts.len() > 16 {
                        return None;
                    }
                    let mut parts = Vec::with_capacity(tuple.elts.len());
                    for elt in &tuple.elts {
                        parts.push(if is_literal {
                            render_literal_type_arg(elt, source)?
                        } else {
                            render_provable_type(elt, source, depth + 1)?
                        });
                    }
                    parts.join(", ")
                }
                other => {
                    if is_literal {
                        render_literal_type_arg(other, source)?
                    } else {
                        render_provable_type(other, source, depth + 1)?
                    }
                }
            };
            format!("{base}[{args}]")
        }
        Expr::StringLiteral(lit) => {
            // Forward-reference string annotation is only accepted when simple identifier/dotted.
            let raw = lit.value.to_str();
            if !raw.is_empty()
                && raw.len() <= 128
                && raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.".contains(&b))
                && !raw.starts_with('.')
                && !raw.ends_with('.')
            {
                raw.to_owned()
            } else {
                return None;
            }
        }
        _ => return None,
    };
    if rendered.is_empty()
        || rendered.chars().count() > 256
        || rendered.chars().any(char::is_control)
    {
        return None;
    }
    Some(rendered)
}

fn render_provable_dotted(expr: &Expr, depth: usize) -> Option<String> {
    if depth > 8 {
        return None;
    }
    match expr {
        Expr::Name(name) => Some(name.id.as_str().to_owned()),
        Expr::Attribute(attr) => {
            let base = render_provable_dotted(&attr.value, depth + 1)?;
            Some(format!("{base}.{}", attr.attr.as_str()))
        }
        _ => None,
    }
}

fn render_literal_type_arg(expr: &Expr, source: &str) -> Option<String> {
    match expr {
        Expr::StringLiteral(lit) => {
            let s = lit.value.to_str();
            if s.len() > 64 || s.chars().any(char::is_control) {
                return None;
            }
            Some(format!("{s:?}"))
        }
        Expr::BooleanLiteral(b) => Some(if b.value { "True" } else { "False" }.to_owned()),
        Expr::NoneLiteral(_) => Some("None".to_owned()),
        Expr::NumberLiteral(n) => {
            let raw = source.get(usize::from(n.range().start())..usize::from(n.range().end()))?;
            if raw.len() <= 32 && !raw.chars().any(char::is_control) {
                Some(raw.to_owned())
            } else {
                None
            }
        }
        _ => None,
    }
}

fn extract_parameters(def: &StmtFunctionDef, source: &str) -> Option<Vec<ParamFact>> {
    // Variadic `*args` / `**kwargs` make the tool input schema statically open,
    // so omit `parameters` instead of presenting an incomplete schema as closed.
    if def.parameters.vararg.is_some() || def.parameters.kwarg.is_some() {
        return None;
    }
    let mut params = Vec::new();
    for p in def.parameters.iter_non_variadic_params() {
        if params.len() >= 64 {
            return None;
        }
        let name = p.parameter.name.as_str();
        if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            return None;
        }
        let annotation = p
            .parameter
            .annotation
            .as_deref()
            .and_then(|ann| render_provable_type(ann, source, 0));
        params.push(ParamFact {
            name: name.to_owned(),
            annotation,
            has_default: p.default.is_some(),
        });
    }
    Some(params)
}

fn extract_return_annotation(def: &StmtFunctionDef, source: &str) -> Option<String> {
    def.returns
        .as_deref()
        .and_then(|ret| render_provable_type(ret, source, 0))
}

fn is_simple_literal(expr: &Expr) -> bool {
    match expr {
        Expr::StringLiteral(_)
        | Expr::NumberLiteral(_)
        | Expr::BooleanLiteral(_)
        | Expr::NoneLiteral(_) => true,
        Expr::UnaryOp(u) => is_simple_literal(&u.operand),
        Expr::Tuple(t) => t.elts.len() <= 16 && t.elts.iter().all(is_simple_literal),
        Expr::List(l) => l.elts.len() <= 16 && l.elts.iter().all(is_simple_literal),
        _ => false,
    }
}

fn is_main_guard(test: &Expr) -> bool {
    let Expr::Compare(cmp) = test else {
        return false;
    };
    if cmp.ops.len() != 1
        || !matches!(cmp.ops.first(), Some(ruff_python_ast::CmpOp::Eq))
        || cmp.operands.len() != 2
    {
        return false;
    }
    let left = &cmp.operands[0];
    let right = &cmp.operands[1];
    let left_is_name = matches!(left, Expr::Name(n) if n.id.as_str() == "__name__");
    let right_is_main = matches!(right, Expr::StringLiteral(s) if s.value.to_str() == "__main__");
    let left_is_main = matches!(left, Expr::StringLiteral(s) if s.value.to_str() == "__main__");
    let right_is_name = matches!(right, Expr::Name(n) if n.id.as_str() == "__name__");
    (left_is_name && right_is_main) || (left_is_main && right_is_name)
}

fn is_server_run_only_stmt(stmt: &Stmt, env: &Env<'_>) -> bool {
    match stmt {
        Stmt::Pass(_) => true,
        Stmt::Expr(e) if matches!(e.value.as_ref(), Expr::StringLiteral(_)) => true,
        Stmt::Expr(e) => {
            let Expr::Call(call) = e.value.as_ref() else {
                return false;
            };
            let Expr::Attribute(attr) = call.func.as_ref() else {
                return false;
            };
            if attr.attr.as_str() != "run" {
                return false;
            }
            let Expr::Name(recv) = attr.value.as_ref() else {
                return false;
            };
            let is_server = matches!(
                env.get(recv.id.as_str()).map(|b| &b.atom),
                Some(Atom::Server(_))
            );
            let safe_args = call.arguments.args.iter().all(is_simple_literal)
                && call
                    .arguments
                    .keywords
                    .iter()
                    .all(|kw| kw.arg.is_some() && is_simple_literal(&kw.value));
            is_server && safe_args
        }
        _ => false,
    }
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
            self.note(i, 1, "fastmcp-analysis-bound");
            false
        } else {
            true
        }
    }

    fn line(&self, i: usize, node: impl Ranged) -> u64 {
        self.lines[i].line_index(node.range().start()).get() as u64
    }

    fn taint_all(&mut self) {
        self.tainted_all = true;
        for server in &mut self.servers {
            server.tainted = true;
        }
    }

    fn taint_server(&mut self, id: usize) {
        if let Some(server) = self.servers.get_mut(id) {
            server.tainted = true;
        }
    }

    fn module(&mut self, i: usize, depth: usize) -> Env<'a> {
        if !self.tick(i, depth) {
            return Env::new();
        }
        if self.state[i] == 2 {
            return self.exports[i].clone();
        }
        if self.state[i] == 1 {
            self.note(i, 1, "fastmcp-import-cycle");
            return Env::new();
        }
        self.state[i] = 1;
        let Some(parsed) = &self.parsed[i] else {
            self.note(i, 1, "fastmcp-parse-error");
            self.state[i] = 2;
            return Env::new();
        };
        let mut env = Env::new();
        let mut scope = ScopeCtx {
            owner_qname: self.sources[i].module.to_owned(),
            local: false,
            registrar_native: None,
            extra_deps: BTreeSet::from([i]),
            call_stack: Vec::new(),
            _marker: std::marker::PhantomData,
        };
        for stmt in &parsed.syntax().body {
            self.statement(i, stmt, &mut env, &mut scope, depth + 1);
        }
        self.state[i] = 2;
        self.exports[i] = env.clone();
        env
    }

    fn import(&mut self, i: usize, line: u64, name: &str, depth: usize) -> Bound<'a> {
        if let Some(indices) = self.modules.get(name).cloned() {
            if indices.len() != 1 {
                self.note(i, line, "fastmcp-ambiguous-module");
                return Bound::unknown(i);
            }
            if is_fastmcp_namespace(name) {
                self.note(i, line, "fastmcp-local-shadow");
            }
            let j = indices[0];
            self.module(j, depth + 1);
            return Bound {
                atom: Atom::Module(j),
                deps: BTreeSet::from([i, j]),
            };
        }
        if name == "mcp" || name.starts_with("mcp.") {
            if self.shadows_mcp {
                self.note(i, line, "fastmcp-local-shadow");
                return Bound::unknown(i);
            }
            if is_fastmcp_namespace(name) {
                return Bound::new(Atom::External(name.to_owned()), i);
            }
            return Bound::unknown(i);
        }
        if name == "fastmcp" || name.starts_with("fastmcp.") {
            if self.shadows_fastmcp {
                self.note(i, line, "fastmcp-local-shadow");
                return Bound::unknown(i);
            }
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
        let mut value = match base.atom {
            Atom::External(path) => {
                let full = format!("{path}.{attr}");
                if is_fastmcp_class_path(&full) || is_fastmcp_namespace(&full) {
                    Bound::new(Atom::External(full), i)
                } else if attr == "FastMCP" {
                    Bound::new(Atom::LookalikeClass, i)
                } else {
                    Bound::unknown(i)
                }
            }
            Atom::Module(j) => self.exports[j].get(attr).cloned().unwrap_or_else(|| {
                let sub = format!("{}.{attr}", self.sources[j].module);
                self.import(i, line, &sub, depth + 1)
            }),
            Atom::Server(id) => Bound::new(Atom::ServerMethod(id, attr.to_owned()), i),
            Atom::LookalikeInstance {
                unverified_subclass,
            } => Bound::new(
                Atom::LookalikeMethod {
                    unverified_subclass,
                    method: attr.to_owned(),
                },
                i,
            ),
            Atom::Unknown if attr == "FastMCP" => Bound::new(Atom::LookalikeClass, i),
            _ => Bound::unknown(i),
        };
        value.deps.extend(base.deps);
        value
    }

    fn eval(&mut self, i: usize, expr: &Expr, env: &Env<'a>, depth: usize) -> Bound<'a> {
        if !self.tick(i, depth) {
            return Bound::unknown(i);
        }
        match expr {
            Expr::Name(n) => env
                .get(n.id.as_str())
                .cloned()
                .unwrap_or_else(|| Bound::unknown(i)),
            Expr::Attribute(a) => {
                let base = self.eval(i, &a.value, env, depth + 1);
                self.attribute(i, self.line(i, expr), base, a.attr.as_str(), depth + 1)
            }
            Expr::StringLiteral(s) => Bound::new(Atom::Text(s.value.to_str().to_owned()), i),
            Expr::NoneLiteral(_) => Bound::new(Atom::NoneVal, i),
            Expr::BooleanLiteral(_) | Expr::NumberLiteral(_) => Bound::new(Atom::Scalar, i),
            Expr::BinOp(b) if b.op == Operator::Add => {
                let mut left = self.eval(i, &b.left, env, depth + 1);
                let right = self.eval(i, &b.right, env, depth + 1);
                left.deps.extend(right.deps);
                left.atom = match (left.atom, right.atom) {
                    (Atom::Text(a), Atom::Text(b)) if a.len() + b.len() <= 4096 => {
                        Atom::Text(a + &b)
                    }
                    _ => Atom::Unknown,
                };
                left
            }
            _ => Bound::unknown(i),
        }
    }

    fn record_rebind_if_sensitive(&mut self, i: usize, line: u64, name: &str, env: &Env<'a>) {
        let Some(prev) = env.get(name) else {
            return;
        };
        match &prev.atom {
            Atom::Server(id) => {
                let id = *id;
                self.taint_server(id);
                self.note(i, line, "fastmcp-server-rebound");
            }
            Atom::Function { native, .. } => {
                if self
                    .registrations
                    .iter()
                    .any(|reg| reg.handler_native == *native)
                {
                    self.tainted_handlers.insert(native.clone());
                    self.note(i, line, "fastmcp-handler-rebound");
                }
            }
            Atom::External(path) if is_fastmcp_class_path(path) => {
                self.taint_all();
                self.note(i, line, "fastmcp-server-rebound");
            }
            Atom::Subclass => {
                self.taint_all();
                self.note(i, line, "fastmcp-server-rebound");
            }
            _ => {}
        }
    }

    fn escape_names(&mut self, i: usize, line: u64, names: &BTreeSet<String>, env: &Env<'a>) {
        for name in names {
            if let Some(bound) = env.get(name) {
                if let Atom::Server(id) = bound.atom {
                    self.taint_server(id);
                    self.note(i, line, "fastmcp-server-escaped");
                }
            }
        }
    }

    fn immediate_calls(
        &mut self,
        i: usize,
        immediate: ImmediateCalls<'_>,
        env: &Env<'a>,
        scope: &ScopeCtx<'a>,
        depth: usize,
    ) {
        if immediate.truncated {
            self.bounded = true;
            self.note(i, 1, "fastmcp-analysis-bound");
            self.taint_all();
        }
        for call in immediate.calls {
            self.eval_call_stmt(i, call, env, scope, depth + 1, false);
        }
    }

    fn statement(
        &mut self,
        i: usize,
        stmt: &'a Stmt,
        env: &mut Env<'a>,
        scope: &mut ScopeCtx<'a>,
        depth: usize,
    ) {
        if !self.tick(i, depth) {
            return;
        }
        match stmt {
            Stmt::Import(row) => {
                let line = self.line(i, stmt);
                for alias in &row.names {
                    let full = alias.name.as_str();
                    let bind_name = alias
                        .asname
                        .as_ref()
                        .map(|s| s.as_str())
                        .unwrap_or_else(|| full.split('.').next().unwrap_or(full));
                    let imported = if alias.asname.is_some() {
                        full
                    } else {
                        full.split('.').next().unwrap_or(full)
                    };
                    self.record_rebind_if_sensitive(i, line, bind_name, env);
                    let bound = self.import(i, line, imported, depth + 1);
                    env.insert(bind_name.to_owned(), bound);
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
                            self.note(i, line, "fastmcp-star-import");
                            self.taint_all();
                            env.clear();
                            continue;
                        }
                        let bind_name = alias.asname.as_ref().unwrap_or(&alias.name).as_str();
                        self.record_rebind_if_sensitive(i, line, bind_name, env);
                        let mut val =
                            self.attribute(i, line, base.clone(), alias.name.as_str(), depth + 1);
                        if matches!(val.atom, Atom::Unknown)
                            && alias.name.as_str() == "FastMCP"
                            && !is_fastmcp_namespace(&module)
                            && !self.modules.contains_key(&module)
                        {
                            val = Bound::new(Atom::LookalikeClass, i);
                        }
                        env.insert(bind_name.to_owned(), val);
                    }
                }
            }
            Stmt::Assign(row) => {
                let line = self.line(i, stmt);
                let single_name = if row.targets.len() == 1 {
                    if let Expr::Name(n) = &row.targets[0] {
                        Some(n.id.as_str())
                    } else {
                        None
                    }
                } else {
                    None
                };
                let value = self.eval_assignment_rhs(
                    i,
                    single_name,
                    &row.value,
                    env,
                    scope,
                    line,
                    depth + 1,
                );
                for target in &row.targets {
                    if let Expr::Name(n) = target {
                        let name = n.id.as_str();
                        let was_server =
                            matches!(env.get(name).map(|b| &b.atom), Some(Atom::Server(_)));
                        self.record_rebind_if_sensitive(i, line, name, env);
                        if was_server {
                            if let Atom::Server(new_id) = value.atom {
                                self.taint_server(new_id);
                            }
                        }
                        env.insert(name.to_owned(), value.clone());
                    } else {
                        // Attribute or subscript assignment (e.g. `server.x = ...`, `reg[k] = server`)
                        let mut probe = Probe::default();
                        probe.visit_expr(target);
                        probe.visit_expr(&row.value);
                        for name in &probe.names {
                            if let Some(Bound {
                                atom: Atom::Server(id),
                                ..
                            }) = env.get(name)
                            {
                                self.taint_server(*id);
                                self.note(i, line, "fastmcp-registry-mutated");
                            }
                        }
                    }
                }
            }
            Stmt::AnnAssign(row) => {
                let line = self.line(i, stmt);
                if let Expr::Name(n) = row.target.as_ref() {
                    let name = n.id.as_str();
                    if let Some(rhs) = row.value.as_deref() {
                        let value = self.eval_assignment_rhs(
                            i,
                            Some(name),
                            rhs,
                            env,
                            scope,
                            line,
                            depth + 1,
                        );
                        let was_server =
                            matches!(env.get(name).map(|b| &b.atom), Some(Atom::Server(_)));
                        self.record_rebind_if_sensitive(i, line, name, env);
                        if was_server {
                            if let Atom::Server(new_id) = value.atom {
                                self.taint_server(new_id);
                            }
                        }
                        env.insert(name.to_owned(), value);
                    }
                } else {
                    let mut probe = Probe::default();
                    probe.visit_stmt(stmt);
                    self.escape_names(i, line, &probe.names, env);
                }
            }
            Stmt::Delete(row) => {
                let line = self.line(i, stmt);
                let mut probe = Probe::default();
                probe.visit_stmt(stmt);
                for target in &row.targets {
                    if let Expr::Name(n) = target {
                        self.record_rebind_if_sensitive(i, line, n.id.as_str(), env);
                        env.remove(n.id.as_str());
                    } else {
                        for name in &probe.names {
                            if let Some(Bound {
                                atom: Atom::Server(id),
                                ..
                            }) = env.get(name)
                            {
                                self.taint_server(*id);
                                self.note(i, line, "fastmcp-registry-mutated");
                            }
                        }
                    }
                }
            }
            Stmt::ClassDef(cls) => {
                self.handle_class_def(i, cls, env, scope, depth + 1);
            }
            Stmt::FunctionDef(def) => {
                self.handle_function_def(i, def, env, scope, depth + 1);
            }
            Stmt::Expr(row) => {
                if let Expr::Call(call) = row.value.as_ref() {
                    self.eval_call_stmt(i, call, env, scope, depth + 1, true);
                } else if !matches!(row.value.as_ref(), Expr::StringLiteral(_)) {
                    let mut probe = Probe::default();
                    probe.visit_expr(&row.value);
                    self.escape_names(i, self.line(i, stmt), &probe.names, env);
                }
            }
            Stmt::Pass(_) | Stmt::TypeAlias(_) => {}
            Stmt::If(row) => {
                if is_main_guard(&row.test)
                    && row.elif_else_clauses.is_empty()
                    && row.body.iter().all(|s| is_server_run_only_stmt(s, env))
                {
                    return;
                }
                self.handle_control_flow(i, stmt, env);
            }
            Stmt::For(_) | Stmt::While(_) | Stmt::Try(_) | Stmt::With(_) | Stmt::Match(_) => {
                self.handle_control_flow(i, stmt, env);
            }
            Stmt::Return(ret) => {
                if let Some(val) = ret.value.as_deref() {
                    let mut probe = Probe::default();
                    probe.visit_expr(val);
                    self.escape_names(i, self.line(i, stmt), &probe.names, env);
                }
            }
            _ => {
                let mut probe = Probe::default();
                probe.visit_stmt(stmt);
                let line = self.line(i, stmt);
                if probe.tool_attr {
                    self.note(i, line, "fastmcp-dynamic-tool-registration");
                }
                self.escape_names(i, line, &probe.names, env);
            }
        }
    }

    fn handle_class_def(
        &mut self,
        i: usize,
        cls: &'a StmtClassDef,
        env: &mut Env<'a>,
        scope: &ScopeCtx<'a>,
        depth: usize,
    ) {
        let line = self.line(i, cls);
        let mut immediate = ImmediateCalls::default();
        for dec in &cls.decorator_list {
            immediate.visit_expr(&dec.expression);
        }
        if let Some(args) = cls.arguments.as_deref() {
            for arg in &args.args {
                immediate.visit_expr(arg);
            }
            for kw in &args.keywords {
                immediate.visit_expr(&kw.value);
            }
        }
        self.immediate_calls(i, immediate, env, scope, depth + 1);

        let bases = cls
            .arguments
            .as_deref()
            .map(|a| a.args.as_slice())
            .unwrap_or(&[]);
        let keywords = cls
            .arguments
            .as_deref()
            .map(|a| a.keywords.as_slice())
            .unwrap_or(&[]);

        let mut base_vals = Vec::with_capacity(bases.len());
        let mut inherits_fastmcp = false;
        let mut inherits_unverified = false;
        let mut inherits_lookalike = false;
        for base in bases {
            let val = self.eval(i, base, env, depth + 1);
            match &val.atom {
                Atom::External(p) if is_fastmcp_class_path(p) => inherits_fastmcp = true,
                Atom::Subclass => inherits_fastmcp = true,
                Atom::UnverifiedSubclass => inherits_unverified = true,
                Atom::LookalikeClass => inherits_lookalike = true,
                _ => {}
            }
            base_vals.push(val);
        }

        // Check for tool registrations hidden inside class bodies.
        let mut body_probe = Probe::default();
        for s in &cls.body {
            body_probe.visit_stmt(s);
        }
        if body_probe.tool_attr {
            self.note(i, line, "fastmcp-dynamic-tool-registration");
            self.escape_names(i, line, &body_probe.names, env);
        }

        self.record_rebind_if_sensitive(i, line, cls.name.as_str(), env);

        if inherits_unverified {
            self.note(i, line, "fastmcp-subclass-unverified");
            env.insert(
                cls.name.to_string(),
                Bound::new(Atom::UnverifiedSubclass, i),
            );
            return;
        }
        if inherits_lookalike && !inherits_fastmcp {
            env.insert(cls.name.to_string(), Bound::new(Atom::LookalikeClass, i));
            return;
        }
        if !inherits_fastmcp {
            env.insert(cls.name.to_string(), Bound::unknown(i));
            return;
        }

        let provable_body = cls.body.iter().all(|stmt| match stmt {
            Stmt::Pass(_) => true,
            Stmt::Expr(e) => matches!(e.value.as_ref(), Expr::StringLiteral(_)),
            Stmt::Assign(a) => {
                a.targets.len() == 1
                    && matches!(&a.targets[0], Expr::Name(n) if !RESERVED_SUBCLASS_ATTRS.contains(&n.id.as_str()))
                    && is_simple_literal(&a.value)
            }
            Stmt::AnnAssign(a) => {
                matches!(a.target.as_ref(), Expr::Name(n) if !RESERVED_SUBCLASS_ATTRS.contains(&n.id.as_str()))
                    && a.value.as_deref().is_none_or(is_simple_literal)
            }
            _ => false,
        });

        let provable = cls.decorator_list.is_empty()
            && keywords.is_empty()
            && bases.len() == 1
            && provable_body;

        if provable {
            let mut deps = scope.extra_deps.clone();
            deps.insert(i);
            for b in base_vals {
                deps.extend(b.deps);
            }
            env.insert(
                cls.name.to_string(),
                Bound::with_deps(Atom::Subclass, deps, i),
            );
        } else {
            self.note(i, line, "fastmcp-subclass-unverified");
            env.insert(
                cls.name.to_string(),
                Bound::new(Atom::UnverifiedSubclass, i),
            );
        }
    }

    fn handle_function_def(
        &mut self,
        i: usize,
        def: &'a StmtFunctionDef,
        env: &mut Env<'a>,
        scope: &mut ScopeCtx<'a>,
        depth: usize,
    ) {
        let line = self.line(i, def);
        let mut immediate = ImmediateCalls::default();
        immediate.function_header(def, false);
        self.immediate_calls(i, immediate, env, scope, depth + 1);

        let qualified_name = if scope.local {
            format!("{}.<locals>.{}", scope.owner_qname, def.name.as_str())
        } else {
            format!("{}.{}", scope.owner_qname, def.name.as_str())
        };
        let native_id = (self.native)(self.sources[i].path, &qualified_name, "function", line);

        // Probe whether body contains tool registrations or registrar patterns.
        let mut body_probe = Probe::default();
        for s in &def.body {
            body_probe.visit_stmt(s);
        }
        let has_tool_syntax = body_probe.tool_attr;

        // Check decorators for `@server.tool` / `@server.tool(...)` and wrappers.
        let mut tool_decs = Vec::new();
        let mut non_tool_decs = 0usize;
        let mut any_tool_attempt = false;

        for decorator in &def.decorator_list {
            let dec_line = self.line(i, decorator);
            match &decorator.expression {
                Expr::Call(call) => {
                    let mut dec_imm = ImmediateCalls::default();
                    dec_imm.visit_expr(&call.func);
                    dec_imm.visit_arguments(&call.arguments);
                    self.immediate_calls(i, dec_imm, env, scope, depth + 1);

                    let callee = self.eval(i, &call.func, env, depth + 1);
                    match callee.atom {
                        Atom::ServerMethod(server_id, ref method) if method == "tool" => {
                            any_tool_attempt = true;
                            match self.parse_tool_spec(i, dec_line, call, env, depth + 1) {
                                Some((spec, spec_deps)) => {
                                    let mut deps = callee.deps.clone();
                                    deps.extend(spec_deps);
                                    tool_decs.push((server_id, spec, dec_line, deps));
                                }
                                None => {
                                    // Uncertainty already recorded by parse_tool_spec.
                                }
                            }
                        }
                        Atom::LookalikeMethod {
                            unverified_subclass,
                            ref method,
                        } if method == "tool" => {
                            any_tool_attempt = true;
                            self.note(
                                i,
                                dec_line,
                                if unverified_subclass {
                                    "fastmcp-subclass-unverified"
                                } else {
                                    "fastmcp-lookalike-server"
                                },
                            );
                        }
                        _ => {
                            if matches!(call.func.as_ref(), Expr::Attribute(a) if a.attr.as_str() == "tool")
                            {
                                any_tool_attempt = true;
                                self.note(i, dec_line, "fastmcp-registration-target-unresolved");
                            } else {
                                non_tool_decs += 1;
                            }
                        }
                    }
                }
                Expr::Attribute(attr) => {
                    let target = self.eval(i, &decorator.expression, env, depth + 1);
                    match target.atom {
                        Atom::ServerMethod(server_id, ref method) if method == "tool" => {
                            any_tool_attempt = true;
                            tool_decs.push((
                                server_id,
                                ToolSpec {
                                    explicit_name: None,
                                    explicit_description: None,
                                },
                                dec_line,
                                target.deps,
                            ));
                        }
                        Atom::LookalikeMethod {
                            unverified_subclass,
                            ref method,
                        } if method == "tool" => {
                            any_tool_attempt = true;
                            self.note(
                                i,
                                dec_line,
                                if unverified_subclass {
                                    "fastmcp-subclass-unverified"
                                } else {
                                    "fastmcp-lookalike-server"
                                },
                            );
                        }
                        _ => {
                            if attr.attr.as_str() == "tool" {
                                any_tool_attempt = true;
                                self.note(i, dec_line, "fastmcp-registration-target-unresolved");
                            } else {
                                non_tool_decs += 1;
                            }
                        }
                    }
                }
                _ => {
                    non_tool_decs += 1;
                }
            }
        }

        let wrapped_tool = any_tool_attempt && (non_tool_decs > 0 || def.decorator_list.len() > 1);
        if wrapped_tool {
            self.note(i, line, "fastmcp-wrapper-unknown");
        } else if !tool_decs.is_empty() {
            if let Some(handler_native) = native_id.clone() {
                for (server_id, spec, dec_line, mut deps) in tool_decs {
                    deps.extend(scope.extra_deps.iter().copied());
                    deps.insert(i);
                    self.record_registration(
                        server_id,
                        spec,
                        i,
                        dec_line,
                        i,
                        handler_native.clone(),
                        def,
                        scope.registrar_native.clone(),
                        deps,
                    );
                }
            } else {
                self.note(i, line, "fastmcp-custody-bound");
            }
        }

        // Register top-level (or nested) functions as potential registrars when undecorated.
        let registrar_id = if def.decorator_list.is_empty() {
            let id = self.registrars.len();
            self.registrars.push(RegistrarDef {
                source: i,
                qualified_name,
                native: native_id.clone(),
                def,
                line,
                has_tool_syntax,
                called_unconditionally: false,
            });
            Some(id)
        } else {
            if has_tool_syntax && !any_tool_attempt {
                self.note(i, line, "fastmcp-uncalled-registrar");
            }
            None
        };

        self.record_rebind_if_sensitive(i, line, def.name.as_str(), env);
        let bound_fn = if def.decorator_list.is_empty() || (!wrapped_tool && non_tool_decs == 0) {
            if let Some(native) = native_id {
                Bound::with_deps(
                    Atom::Function {
                        source: i,
                        native,
                        def,
                        registrar: registrar_id,
                    },
                    scope.extra_deps.clone(),
                    i,
                )
            } else {
                Bound::unknown(i)
            }
        } else {
            Bound::unknown(i)
        };
        env.insert(def.name.to_string(), bound_fn);
    }

    fn eval_assignment_rhs(
        &mut self,
        i: usize,
        target_name: Option<&str>,
        expr: &Expr,
        env: &Env<'a>,
        scope: &ScopeCtx<'a>,
        line: u64,
        depth: usize,
    ) -> Bound<'a> {
        if let Expr::Call(call) = expr {
            let callee = self.eval(i, &call.func, env, depth + 1);
            match &callee.atom {
                Atom::External(path) if is_fastmcp_class_path(path) => {
                    return self.construct_server(
                        i,
                        target_name,
                        call,
                        callee.deps,
                        env,
                        scope,
                        line,
                    );
                }
                Atom::Subclass => {
                    return self.construct_server(
                        i,
                        target_name,
                        call,
                        callee.deps,
                        env,
                        scope,
                        line,
                    );
                }
                Atom::LookalikeClass => {
                    return Bound::new(
                        Atom::LookalikeInstance {
                            unverified_subclass: false,
                        },
                        i,
                    );
                }
                Atom::UnverifiedSubclass => {
                    return Bound::new(
                        Atom::LookalikeInstance {
                            unverified_subclass: true,
                        },
                        i,
                    );
                }
                Atom::ServerMethod(server_id, method) if method == "tool" => {
                    let server_id = *server_id;
                    if let Some((spec, mut spec_deps)) =
                        self.parse_tool_spec(i, line, call, env, depth + 1)
                    {
                        spec_deps.extend(callee.deps);
                        spec_deps.extend(scope.extra_deps.iter().copied());
                        return Bound::with_deps(
                            Atom::ToolDecorator {
                                server: server_id,
                                spec,
                                line,
                                reg_source: i,
                                registrar_native: scope.registrar_native.clone(),
                            },
                            spec_deps,
                            i,
                        );
                    }
                    return Bound::unknown(i);
                }
                _ => {
                    self.eval_call_stmt(i, call, env, scope, depth + 1, false);
                }
            }
        }
        let val = self.eval(i, expr, env, depth + 1);
        if matches!(val.atom, Atom::Unknown) {
            let mut probe = Probe::default();
            probe.visit_expr(expr);
            self.escape_names(i, line, &probe.names, env);
        }
        val
    }

    #[allow(clippy::too_many_arguments)]
    fn construct_server(
        &mut self,
        i: usize,
        target_name: Option<&str>,
        call: &ExprCall,
        mut deps: BTreeSet<usize>,
        env: &Env<'a>,
        scope: &ScopeCtx<'a>,
        line: u64,
    ) -> Bound<'a> {
        let mut imm = ImmediateCalls::default();
        imm.visit_arguments(&call.arguments);
        self.immediate_calls(i, imm, env, scope, 1);

        let args_safe = call.arguments.args.iter().all(is_simple_literal)
            && call
                .arguments
                .keywords
                .iter()
                .all(|kw| kw.arg.is_some() && is_simple_literal(&kw.value));
        if !args_safe || self.servers.len() >= MAX_SERVERS {
            self.note(i, line, "fastmcp-dynamic-tool-registration");
            return Bound::unknown(i);
        }
        let Some(name) = target_name else {
            self.note(i, line, "fastmcp-custody-bound");
            return Bound::unknown(i);
        };
        let qname = if scope.local {
            format!("{}.<locals>.{name}", scope.owner_qname)
        } else {
            format!("{}.{name}", scope.owner_qname)
        };
        let Some(native) = (self.native)(self.sources[i].path, &qname, "variable", line) else {
            self.note(i, line, "fastmcp-custody-bound");
            return Bound::unknown(i);
        };
        deps.extend(scope.extra_deps.iter().copied());
        deps.insert(i);
        let id = self.servers.len();
        self.servers.push(ServerObject {
            native,
            source: i,
            deps: deps.clone(),
            tainted: self.tainted_all,
        });
        Bound::with_deps(Atom::Server(id), deps, i)
    }

    fn eval_call_stmt(
        &mut self,
        i: usize,
        call: &ExprCall,
        env: &Env<'a>,
        scope: &ScopeCtx<'a>,
        depth: usize,
        top_level_stmt: bool,
    ) {
        if !self.tick(i, depth) {
            return;
        }
        let line = self.line(i, call);

        // Pattern 1: direct decorator application `server.tool(...)(handler)`!
        if let Expr::Call(inner) = call.func.as_ref() {
            let inner_callee = self.eval(i, &inner.func, env, depth + 1);
            if let Atom::ServerMethod(server_id, ref method) = inner_callee.atom {
                if method == "tool" {
                    if let Some((spec, mut spec_deps)) =
                        self.parse_tool_spec(i, line, inner, env, depth + 1)
                    {
                        spec_deps.extend(inner_callee.deps);
                        self.apply_tool_decorator_call(
                            i,
                            line,
                            server_id,
                            spec,
                            spec_deps,
                            call,
                            env,
                            scope,
                            depth + 1,
                        );
                    }
                    return;
                }
            }
            if let Atom::LookalikeMethod {
                unverified_subclass,
                ref method,
            } = inner_callee.atom
            {
                if method == "tool" {
                    self.note(
                        i,
                        line,
                        if unverified_subclass {
                            "fastmcp-subclass-unverified"
                        } else {
                            "fastmcp-lookalike-server"
                        },
                    );
                    return;
                }
            }
        }

        let callee = self.eval(i, &call.func, env, depth + 1);
        match callee.atom {
            // Pattern 2: `dec = server.tool(...); dec(handler)`
            Atom::ToolDecorator {
                server,
                spec,
                line: dec_line,
                reg_source,
                registrar_native,
            } => {
                let mut deps = callee.deps;
                deps.insert(reg_source);
                let mut inner_scope = ScopeCtx {
                    owner_qname: scope.owner_qname.clone(),
                    local: scope.local,
                    registrar_native: registrar_native.or_else(|| scope.registrar_native.clone()),
                    extra_deps: scope.extra_deps.clone(),
                    call_stack: scope.call_stack.clone(),
                    _marker: std::marker::PhantomData,
                };
                inner_scope.extra_deps.extend(deps.iter().copied());
                self.apply_tool_decorator_call(
                    i,
                    dec_line,
                    server,
                    spec,
                    deps,
                    call,
                    env,
                    &inner_scope,
                    depth + 1,
                );
                return;
            }
            // Pattern 3: `server.tool(handler)` (bare registration call) or `server.add_tool(...)` / mutation
            Atom::ServerMethod(server_id, ref method) => {
                if method == "tool" {
                    if call.arguments.args.len() == 1 && call.arguments.keywords.is_empty() {
                        let arg = self.eval(i, &call.arguments.args[0], env, depth + 1);
                        if let Atom::Function {
                            source: h_src,
                            native: h_native,
                            def: h_def,
                            ..
                        } = arg.atom
                        {
                            let mut deps = callee.deps;
                            deps.extend(arg.deps);
                            deps.extend(scope.extra_deps.iter().copied());
                            deps.insert(i);
                            self.record_registration(
                                server_id,
                                ToolSpec {
                                    explicit_name: None,
                                    explicit_description: None,
                                },
                                i,
                                line,
                                h_src,
                                h_native,
                                h_def,
                                scope.registrar_native.clone(),
                                deps,
                            );
                            return;
                        }
                    }
                    self.note(i, line, "fastmcp-dynamic-tool-registration");
                    return;
                }
                if method == "run" {
                    let safe_args = call.arguments.args.iter().all(is_simple_literal)
                        && call
                            .arguments
                            .keywords
                            .iter()
                            .all(|kw| kw.arg.is_some() && is_simple_literal(&kw.value));
                    if !safe_args {
                        self.taint_server(server_id);
                        self.note(i, line, "fastmcp-registry-mutated");
                    }
                    return;
                }
                // Any other method on the server (e.g. `add_tool`, `remove_tool`, `mount`, etc.)
                self.taint_server(server_id);
                self.note(i, line, "fastmcp-registry-mutated");
                return;
            }
            Atom::LookalikeMethod {
                unverified_subclass,
                ref method,
            } if method == "tool" => {
                self.note(
                    i,
                    line,
                    if unverified_subclass {
                        "fastmcp-subclass-unverified"
                    } else {
                        "fastmcp-lookalike-server"
                    },
                );
                return;
            }
            // Pattern 4: unconditional call to a known registrar function `register_tools(server, ...)`!
            Atom::Function {
                registrar: Some(reg_id),
                ..
            } if top_level_stmt => {
                let passes_server = call.arguments.args.iter().any(|arg| {
                    matches!(
                        self.eval(i, arg, env, depth + 1).atom,
                        Atom::Server(_) | Atom::LookalikeInstance { .. }
                    )
                }) || call.arguments.keywords.iter().any(|kw| {
                    matches!(
                        self.eval(i, &kw.value, env, depth + 1).atom,
                        Atom::Server(_) | Atom::LookalikeInstance { .. }
                    )
                });
                let has_tool_syntax = self.registrars[reg_id].has_tool_syntax;
                if passes_server || has_tool_syntax {
                    self.invoke_registrar(
                        i,
                        line,
                        reg_id,
                        callee.deps,
                        call,
                        env,
                        scope,
                        depth + 1,
                    );
                    return;
                }
            }
            _ => {}
        }

        // Fallthrough: unknown call — check if any server escapes or if an unresolved `.tool` was called.
        let mut probe = Probe::default();
        probe.visit_expr(&call.func);
        for arg in &call.arguments.args {
            probe.visit_expr(arg);
        }
        for kw in &call.arguments.keywords {
            probe.visit_expr(&kw.value);
        }
        self.escape_names(i, line, &probe.names, env);
        if let Expr::Attribute(attr) = call.func.as_ref() {
            if attr.attr.as_str() == "tool" {
                self.note(i, line, "fastmcp-registration-target-unresolved");
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_tool_decorator_call(
        &mut self,
        i: usize,
        line: u64,
        server_id: usize,
        spec: ToolSpec,
        mut deps: BTreeSet<usize>,
        call: &ExprCall,
        env: &Env<'a>,
        scope: &ScopeCtx<'a>,
        depth: usize,
    ) {
        if call.arguments.args.len() != 1 || !call.arguments.keywords.is_empty() {
            self.note(i, line, "fastmcp-dynamic-tool-registration");
            return;
        }
        let arg = self.eval(i, &call.arguments.args[0], env, depth + 1);
        match arg.atom {
            Atom::Function {
                source: h_src,
                native: h_native,
                def: h_def,
                ..
            } => {
                deps.extend(arg.deps);
                deps.extend(scope.extra_deps.iter().copied());
                deps.insert(i);
                self.record_registration(
                    server_id,
                    spec,
                    i,
                    line,
                    h_src,
                    h_native,
                    h_def,
                    scope.registrar_native.clone(),
                    deps,
                );
            }
            _ => {
                self.note(i, line, "fastmcp-wrapper-unknown");
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_registrar(
        &mut self,
        caller_source: usize,
        call_line: u64,
        reg_id: usize,
        callee_deps: BTreeSet<usize>,
        call: &ExprCall,
        caller_env: &Env<'a>,
        caller_scope: &ScopeCtx<'a>,
        depth: usize,
    ) {
        if !self.tick(caller_source, depth) || caller_scope.call_stack.contains(&reg_id) {
            self.note(caller_source, call_line, "fastmcp-analysis-bound");
            return;
        }
        let reg_source = self.registrars[reg_id].source;
        let reg_def = self.registrars[reg_id].def;
        let reg_qname = self.registrars[reg_id].qualified_name.clone();
        let reg_native = self.registrars[reg_id].native.clone();

        // Reject variadic or star-unpacked registrar invocations (cannot prove bindings).
        if reg_def.parameters.vararg.is_some()
            || reg_def.parameters.kwarg.is_some()
            || call
                .arguments
                .args
                .iter()
                .any(|a| matches!(a, Expr::Starred(_)))
            || call.arguments.keywords.iter().any(|kw| kw.arg.is_none())
        {
            let mut probe = Probe::default();
            probe.visit_arguments(&call.arguments);
            self.escape_names(caller_source, call_line, &probe.names, caller_env);
            self.note(
                caller_source,
                call_line,
                "fastmcp-dynamic-tool-registration",
            );
            return;
        }

        // Seed registrar env from its defining module's scope.
        let mut local_env = if reg_source == caller_source {
            caller_env.clone()
        } else {
            self.exports[reg_source].clone()
        };

        let mut call_deps = caller_scope.extra_deps.clone();
        call_deps.extend(callee_deps);
        call_deps.insert(caller_source);
        call_deps.insert(reg_source);

        // Bind positional and keyword parameters.
        let pos_params: Vec<_> = reg_def
            .parameters
            .posonlyargs
            .iter()
            .chain(reg_def.parameters.args.iter())
            .collect();
        if call.arguments.args.len() > pos_params.len() {
            let mut probe = Probe::default();
            probe.visit_arguments(&call.arguments);
            self.escape_names(caller_source, call_line, &probe.names, caller_env);
            self.note(
                caller_source,
                call_line,
                "fastmcp-dynamic-tool-registration",
            );
            return;
        }

        let mut bound_param_names = BTreeSet::new();
        for (idx, arg_expr) in call.arguments.args.iter().enumerate() {
            let param_name = pos_params[idx].parameter.name.as_str().to_owned();
            let val = self.eval(caller_source, arg_expr, caller_env, depth + 1);
            call_deps.extend(val.deps.iter().copied());
            bound_param_names.insert(param_name.clone());
            local_env.insert(param_name, val);
        }
        for kw in &call.arguments.keywords {
            let Some(arg_name) = kw.arg.as_ref().map(|a| a.as_str()) else {
                continue;
            };
            let known = reg_def
                .parameters
                .args
                .iter()
                .chain(reg_def.parameters.kwonlyargs.iter())
                .any(|p| p.parameter.name.as_str() == arg_name);
            if !known || !bound_param_names.insert(arg_name.to_owned()) {
                let mut probe = Probe::default();
                probe.visit_arguments(&call.arguments);
                self.escape_names(caller_source, call_line, &probe.names, caller_env);
                self.note(
                    caller_source,
                    call_line,
                    "fastmcp-dynamic-tool-registration",
                );
                return;
            }
            let val = self.eval(caller_source, &kw.value, caller_env, depth + 1);
            call_deps.extend(val.deps.iter().copied());
            local_env.insert(arg_name.to_owned(), val);
        }
        for param in reg_def.parameters.iter_non_variadic_params() {
            let pname = param.parameter.name.as_str();
            if bound_param_names.contains(pname) {
                continue;
            }
            if let Some(default_expr) = param.default.as_deref() {
                let default_val = self.eval(reg_source, default_expr, &local_env, depth + 1);
                local_env.insert(pname.to_owned(), default_val);
            } else {
                let mut probe = Probe::default();
                probe.visit_arguments(&call.arguments);
                self.escape_names(caller_source, call_line, &probe.names, caller_env);
                self.note(
                    caller_source,
                    call_line,
                    "fastmcp-dynamic-tool-registration",
                );
                return;
            }
        }

        self.registrars[reg_id].called_unconditionally = true;

        let mut next_stack = caller_scope.call_stack.clone();
        next_stack.push(reg_id);
        let mut reg_scope = ScopeCtx {
            owner_qname: reg_qname,
            local: true,
            registrar_native: reg_native.or_else(|| caller_scope.registrar_native.clone()),
            extra_deps: call_deps,
            call_stack: next_stack,
            _marker: std::marker::PhantomData,
        };
        for stmt in &reg_def.body {
            self.statement(reg_source, stmt, &mut local_env, &mut reg_scope, depth + 1);
        }
    }

    fn handle_control_flow(&mut self, i: usize, stmt: &Stmt, env: &mut Env<'a>) {
        let line = self.line(i, stmt);
        let mut probe = Probe::default();
        probe.visit_stmt(stmt);

        let references_registrar = probe.names.iter().any(|name| {
            matches!(
                env.get(name).map(|b| &b.atom),
                Some(Atom::Function { registrar: Some(id), .. }) if self.registrars[*id].has_tool_syntax
            )
        });
        let references_server = probe.names.iter().any(|name| {
            matches!(
                env.get(name).map(|b| &b.atom),
                Some(Atom::Server(_) | Atom::LookalikeInstance { .. })
            )
        });
        let references_class = probe.names.iter().any(|name| {
            matches!(
                env.get(name).map(|b| &b.atom),
                Some(Atom::External(p)) if is_fastmcp_class_path(p)
            ) || matches!(
                env.get(name).map(|b| &b.atom),
                Some(Atom::Subclass | Atom::UnverifiedSubclass | Atom::LookalikeClass)
            )
        });

        if probe.tool_attr || references_registrar || references_class {
            self.note(i, line, "fastmcp-conditional-registration");
        }
        // Check for mutations or rebinding of known servers inside the conditional block.
        for assigned in &probe.assigned {
            self.record_rebind_if_sensitive(i, line, assigned, env);
        }
        if references_server && (probe.non_run_attr || probe.calls_with_server(env)) {
            if !probe.tool_attr && !references_registrar {
                self.note(i, line, "fastmcp-registry-mutated");
            }
            for name in &probe.names {
                if let Some(Bound {
                    atom: Atom::Server(id),
                    ..
                }) = env.get(name)
                {
                    if probe.non_run_attr || probe.assigned.contains(name) {
                        self.taint_server(*id);
                    }
                }
            }
        }
    }

    fn parse_tool_spec(
        &mut self,
        i: usize,
        line: u64,
        call: &ExprCall,
        env: &Env<'a>,
        depth: usize,
    ) -> Option<(ToolSpec, BTreeSet<usize>)> {
        let mut deps = BTreeSet::from([i]);
        let mut explicit_name: Option<String> = None;
        let mut explicit_description: Option<String> = None;

        if call.arguments.args.len() > 1 {
            self.note(i, line, "fastmcp-dynamic-tool-registration");
            return None;
        }
        if let Some(first_arg) = call.arguments.args.first() {
            let val = self.eval(i, first_arg, env, depth + 1);
            deps.extend(val.deps);
            match val.atom {
                Atom::Text(s) => explicit_name = Some(s),
                Atom::NoneVal => {}
                _ => {
                    self.note(i, line, "fastmcp-dynamic-tool-name");
                    return None;
                }
            }
        }
        for kw in &call.arguments.keywords {
            let Some(arg_name) = kw.arg.as_ref().map(|a| a.as_str()) else {
                self.note(i, line, "fastmcp-dynamic-tool-registration");
                return None;
            };
            match arg_name {
                "name" => {
                    if explicit_name.is_some() {
                        self.note(i, line, "fastmcp-dynamic-tool-registration");
                        return None;
                    }
                    let val = self.eval(i, &kw.value, env, depth + 1);
                    deps.extend(val.deps);
                    match val.atom {
                        Atom::Text(s) => explicit_name = Some(s),
                        Atom::NoneVal => {}
                        _ => {
                            self.note(i, line, "fastmcp-dynamic-tool-name");
                            return None;
                        }
                    }
                }
                "description" => {
                    let val = self.eval(i, &kw.value, env, depth + 1);
                    deps.extend(val.deps);
                    match val.atom {
                        Atom::Text(s) => {
                            let Some(clean) = valid_description(&s) else {
                                self.note(i, line, "fastmcp-dynamic-tool-metadata");
                                return None;
                            };
                            explicit_description = Some(clean);
                        }
                        Atom::NoneVal => {}
                        _ => {
                            self.note(i, line, "fastmcp-dynamic-tool-metadata");
                            return None;
                        }
                    }
                }
                "title" | "structured_output" => {
                    let val = self.eval(i, &kw.value, env, depth + 1);
                    deps.extend(val.deps);
                    if !matches!(val.atom, Atom::Text(_) | Atom::Scalar | Atom::NoneVal) {
                        self.note(i, line, "fastmcp-dynamic-tool-metadata");
                        return None;
                    }
                }
                _ => {
                    // Unknown kwargs (e.g. dynamic annotations/meta) cannot be proven statically.
                    self.note(i, line, "fastmcp-dynamic-tool-metadata");
                    return None;
                }
            }
        }
        if let Some(ref name) = explicit_name {
            if !valid_tool_name(name) {
                self.note(i, line, "fastmcp-invalid-tool-name");
                return None;
            }
        }
        Some((
            ToolSpec {
                explicit_name,
                explicit_description,
            },
            deps,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn record_registration(
        &mut self,
        server_id: usize,
        spec: ToolSpec,
        registration_source: usize,
        registration_line: u64,
        handler_source: usize,
        handler_native: String,
        handler_def: &StmtFunctionDef,
        registrar_native: Option<String>,
        mut deps: BTreeSet<usize>,
    ) {
        let name = spec
            .explicit_name
            .unwrap_or_else(|| handler_def.name.as_str().to_owned());
        if !valid_tool_name(&name) {
            self.note(
                registration_source,
                registration_line,
                "fastmcp-invalid-tool-name",
            );
            return;
        }
        let description = spec
            .explicit_description
            .or_else(|| docstring_of(handler_def));
        let parameters = extract_parameters(handler_def, self.sources[handler_source].text);
        let return_annotation =
            extract_return_annotation(handler_def, self.sources[handler_source].text);
        deps.insert(registration_source);
        deps.insert(handler_source);
        deps.insert(self.servers[server_id].source);
        deps.extend(self.servers[server_id].deps.iter().copied());
        self.registrations.push(ToolReg {
            server_id,
            name,
            handler_native,
            registrar_native,
            registration_source,
            registration_line,
            description,
            parameters,
            return_annotation,
            deps,
        });
    }
}

/// Definition-time calls only: function/lambda bodies remain unevaluated.
#[derive(Default)]
struct ImmediateCalls<'a> {
    calls: Vec<&'a ExprCall>,
    visited: usize,
    truncated: bool,
}

impl<'a> ImmediateCalls<'a> {
    fn function_header(&mut self, row: &'a StmtFunctionDef, decorators: bool) {
        if decorators {
            for decorator in &row.decorator_list {
                self.visit_expr(&decorator.expression);
            }
        }
        self.visit_parameters(&row.parameters);
        if let Some(annotation) = &row.returns {
            self.visit_annotation(annotation);
        }
    }
}

impl<'a> SourceOrderVisitor<'a> for ImmediateCalls<'a> {
    fn visit_expr(&mut self, expr: &'a Expr) {
        if self.visited >= MAX_WORK {
            self.truncated = true;
            return;
        }
        self.visited += 1;
        if let Expr::Lambda(lambda) = expr {
            if let Some(parameters) = &lambda.parameters {
                self.visit_parameters(parameters);
            }
            return;
        }
        walk_expr(self, expr);
        if let Expr::Call(call) = expr {
            self.calls.push(call);
        }
    }

    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(row) => self.function_header(row, true),
            _ => walk_stmt(self, stmt),
        }
    }
}

#[derive(Default)]
struct Probe {
    names: BTreeSet<String>,
    assigned: BTreeSet<String>,
    tool_attr: bool,
    non_run_attr: bool,
    call_arg_names: BTreeSet<String>,
}

impl Probe {
    fn calls_with_server(&self, env: &Env<'_>) -> bool {
        self.call_arg_names
            .iter()
            .any(|n| matches!(env.get(n).map(|b| &b.atom), Some(Atom::Server(_))))
    }
}

impl<'a> SourceOrderVisitor<'a> for Probe {
    fn visit_expr(&mut self, expr: &'a Expr) {
        match expr {
            Expr::Name(n) => {
                self.names.insert(n.id.to_string());
            }
            Expr::Attribute(a) => {
                if a.attr.as_str() == "tool" {
                    self.tool_attr = true;
                } else if a.attr.as_str() != "run" {
                    self.non_run_attr = true;
                }
            }
            Expr::Call(call) => {
                for arg in &call.arguments.args {
                    if let Expr::Name(n) = arg {
                        self.call_arg_names.insert(n.id.to_string());
                    }
                }
                for kw in &call.arguments.keywords {
                    if let Expr::Name(n) = &kw.value {
                        self.call_arg_names.insert(n.id.to_string());
                    }
                }
            }
            _ => {}
        }
        walk_expr(self, expr);
    }

    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::Assign(a) => {
                for t in &a.targets {
                    if let Expr::Name(n) = t {
                        self.assigned.insert(n.id.to_string());
                    }
                }
            }
            Stmt::AnnAssign(a) => {
                if let Expr::Name(n) = a.target.as_ref() {
                    self.assigned.insert(n.id.to_string());
                }
            }
            Stmt::Delete(d) => {
                for t in &d.targets {
                    if let Expr::Name(n) = t {
                        self.assigned.insert(n.id.to_string());
                    }
                }
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }
}

/// Extract static FastMCP tool registration evidence plus source-bound uncertainty rows.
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
    let shadows = |pkg: &str| {
        modules.keys().any(|m| {
            m == pkg
                || m.strip_prefix(pkg)
                    .is_some_and(|rest| rest.starts_with('.'))
        })
    };

    let mut a = Analysis {
        sources,
        parsed: &parsed,
        lines,
        shadows_mcp: shadows("mcp"),
        shadows_fastmcp: shadows("fastmcp"),
        modules,
        state: vec![0; sources.len()],
        exports: vec![Env::new(); sources.len()],
        servers: Vec::new(),
        registrars: Vec::new(),
        registrations: Vec::new(),
        tainted_handlers: BTreeSet::new(),
        unknown: BTreeSet::new(),
        work: 0,
        bounded: false,
        tainted_all: false,
        native,
    };

    for (i, source) in sources.iter().enumerate() {
        if source.path.ends_with(".py") {
            a.module(i, 0);
        }
    }

    // Post-pass: any registrar containing `.tool` syntax that was never called
    // unconditionally is reported as uncertainty, never a live catalog.
    let uncalled: Vec<(usize, u64)> = a
        .registrars
        .iter()
        .filter(|r| r.has_tool_syntax && !r.called_unconditionally)
        .map(|r| (r.source, r.line))
        .collect();
    for (src, line) in uncalled {
        a.note(src, line, "fastmcp-uncalled-registrar");
    }

    // Deduplicate / detect conflicting tool slots `(server_native, tool_name)`.
    let mut slot_handlers: BTreeMap<(String, String), BTreeSet<(String, String, u64)>> =
        BTreeMap::new();
    for reg in &a.registrations {
        let server = &a.servers[reg.server_id];
        if server.tainted || a.tainted_handlers.contains(&reg.handler_native) {
            continue;
        }
        slot_handlers
            .entry((server.native.clone(), reg.name.clone()))
            .or_default()
            .insert((
                reg.handler_native.clone(),
                sources[reg.registration_source].path.to_owned(),
                reg.registration_line,
            ));
    }

    let mut unique: BTreeMap<(String, String), ToolReg> = BTreeMap::new();
    let registrations = std::mem::take(&mut a.registrations);
    for reg in registrations {
        let server = &a.servers[reg.server_id];
        if server.tainted || a.tainted_handlers.contains(&reg.handler_native) {
            continue;
        }
        let slot = (server.native.clone(), reg.name.clone());
        if slot_handlers.get(&slot).is_none_or(|set| set.len() != 1) {
            a.note(
                reg.registration_source,
                reg.registration_line,
                "fastmcp-duplicate-tool-name",
            );
            continue;
        }
        if reg.deps.len() > MAX_SOURCES_PER_FACT
            || reg
                .deps
                .iter()
                .any(|idx| !admitted_paths.contains(sources[*idx].path))
        {
            a.note(
                reg.registration_source,
                reg.registration_line,
                "fastmcp-custody-bound",
            );
            a.bounded = true;
            continue;
        }
        unique
            .entry(slot)
            .and_modify(|existing| {
                existing.deps.extend(reg.deps.iter().copied());
            })
            .or_insert(reg);
    }

    let mut facts = Vec::new();
    for ((server_native, tool_name), reg) in unique {
        if facts.len() >= MAX_FACTS {
            a.note(
                reg.registration_source,
                reg.registration_line,
                "fastmcp-inventory-bound",
            );
            a.bounded = true;
            break;
        }
        if reg.deps.len() > MAX_SOURCES_PER_FACT {
            a.note(
                reg.registration_source,
                reg.registration_line,
                "fastmcp-custody-bound",
            );
            a.bounded = true;
            continue;
        }

        // Strict path-sorted source closure.
        let mut source_entries: Vec<(&str, &str)> = reg
            .deps
            .iter()
            .map(|idx| (sources[*idx].path, sources[*idx].digest))
            .collect();
        source_entries.sort_by_key(|(path, _)| *path);
        source_entries.dedup_by_key(|(path, _)| *path);

        let slot_canonical = canonical(&Value::Array(vec![text(&server_native), text(&tool_name)]));
        let mut refs = Vec::new();
        if let Some(ref registrar) = reg.registrar_native {
            refs.push(("registrar".to_owned(), text(registrar)));
        }
        refs.push(("server".to_owned(), text(&server_native)));
        refs.sort_by(|a, b| a.0.cmp(&b.0));

        let mut payload_fields = vec![
            ("handler_native".to_owned(), text(&reg.handler_native)),
            (
                "limitations".to_owned(),
                Value::Array(vec![
                    text("runtime-catalog-unobserved"),
                    text("static-analysis-only"),
                ]),
            ),
            ("name".to_owned(), text(&tool_name)),
            (
                "registration_line".to_owned(),
                Value::Int(reg.registration_line as i64),
            ),
            (
                "registration_path".to_owned(),
                text(sources[reg.registration_source].path),
            ),
            ("server_native".to_owned(), text(&server_native)),
        ];
        if let Some(desc) = reg.description {
            payload_fields.push(("description".to_owned(), text(&desc)));
        }
        if let Some(params) = reg.parameters {
            let param_values: Vec<Value> = params
                .into_iter()
                .map(|p| {
                    let mut fields = vec![
                        ("has_default".to_owned(), Value::Bool(p.has_default)),
                        ("name".to_owned(), text(&p.name)),
                    ];
                    if let Some(ann) = p.annotation {
                        fields.push(("annotation".to_owned(), text(&ann)));
                    }
                    fields.sort_by(|a, b| a.0.cmp(&b.0));
                    Value::Object(fields)
                })
                .collect();
            payload_fields.push(("parameters".to_owned(), Value::Array(param_values)));
        }
        if let Some(ret) = reg.return_annotation {
            payload_fields.push(("return_annotation".to_owned(), text(&ret)));
        }
        payload_fields.sort_by(|a, b| a.0.cmp(&b.0));

        facts.push(object([
            ("key", text(&sha256_hex(&slot_canonical))),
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
            ("subject", text(&reg.handler_native)),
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
        ("family", text("fastmcp-tools")),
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
