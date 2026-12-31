"""Static MCP server, handler and registrar bindings."""
import ast
from collections import defaultdict
from dataclasses import dataclass

from .frameworks import inputs, keywords, literal, name
from .protocol import digest, matches
from .symbols import FUNCTION, dotted, first_line, parameters

CLASSES = {"mcp.server.fastmcp.FastMCP", "fastmcp.FastMCP"}
RESERVED = set("tool add_tool remove_tool list_tools call_tool _tool_manager __init__ __new__ __call__ __getattr__ __getattribute__ __setattr__".split())


@dataclass(eq=False)
class Server:
    native: str
    sources: set
    invalid: bool = False


def has_tool(node):
    return any(isinstance(expr, ast.Attribute) and expr.attr in ("tool", "add_tool") for expr in ast.walk(node))


def annotation(expr):
    if expr is None:
        return None
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value.strip() or None
    if any(isinstance(n, (ast.Call, ast.Lambda, ast.Dict, ast.ListComp, ast.IfExp)) for n in ast.walk(expr)):
        return None
    value = ast.unparse(expr)
    return value if len(value) <= 256 else None


def metadata(handler):
    data = {}
    params = list(parameters(handler.args))
    if not handler.args.vararg and not handler.args.kwarg and len(params) <= 64:
        data["parameters"] = []
        for arg, default, _ in params:
            row = dict(name=arg.arg, has_default=default)
            if value := annotation(arg.annotation):
                row["annotation"] = value
            data["parameters"].append(row)
    if value := annotation(handler.returns):
        data["return_annotation"] = value
    return data


class Registry:
    def __init__(self, files, entries):
        self.files = files
        self.index = {node["native"] for e in entries for node in e["evidence"]["native_symbols"]}
        self.paths = {e["path"] for e in entries}
        self.roots = {f.module.split(".")[0] for f in files}
        self.servers = {}
        self.imports = {f: f.aliases.copy() for f in files}
        self.classes = {}
        self.functions = {}
        self.constants = {}
        self.registrars = {}
        self.called = set()
        self.registrations = defaultdict(list)
        self.rebound = set()
        self.partial = self.bounded = False
        self.work = 0

    def note(self, f, line, code):
        self.partial = True
        if len(f.uncertainty) < 4097:
            f.unknown("fastmcp-" + code, line)
        else:
            self.bounded = True

    def resolve(self, f, expr):
        path = dotted(expr)
        key, dot, rest = path.partition(".")
        return self.imports[f].get(key, f.module + "." + key) + dot + rest

    def constructor(self, f, expr):
        path = name(f, expr)
        if path in CLASSES:
            if path.split(".")[0] in self.roots:
                return "registration-target-unresolved"
            return set()
        if path.endswith(".FastMCP") or path == "FastMCP":
            return "lookalike-server"
        return self.classes.get(self.resolve(f, expr))

    def predeclare(self):
        imported_assignments = []
        for f in self.files:
            for stmt in f.tree.body:
                if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                    module = stmt.module if isinstance(stmt, ast.ImportFrom) else stmt.names[0].name
                    if isinstance(stmt, ast.ImportFrom) and stmt.level == 1 and module and not f.absolute(stmt):
                        for alias in stmt.names:
                            self.imports[f][alias.asname or alias.name] = module + "." + alias.name
                    if module and module.split(".")[0] in self.roots & {"fastmcp", "mcp"}:
                        self.note(f, stmt.lineno, "local-shadow")
                    if any(a.name == "*" for a in stmt.names):
                        self.note(f, stmt.lineno, "star-import")
                elif isinstance(stmt, ast.ClassDef) and stmt.bases:
                    base = self.constructor(f, stmt.bases[0])
                    if not isinstance(base, set):
                        continue
                    invalid = (len(stmt.bases) != 1 or stmt.decorator_list or stmt.keywords
                               or any(getattr(n, "name", "") in RESERVED for n in stmt.body))
                    if has_tool(stmt):
                        self.note(f, stmt.lineno, "dynamic-tool-registration")
                        invalid = True
                    key = f.module + "." + stmt.name
                    self.classes[key] = "subclass-unverified" if invalid else base | {f}
                    if invalid:
                        self.note(f, stmt.lineno, "subclass-unverified")
                elif isinstance(stmt, FUNCTION):
                    key = f.module + "." + stmt.name
                    self.functions[key] = (f, stmt)
                    if any(has_tool(x) for x in stmt.body):
                        self.registrars[key] = f, stmt
        for f in self.files:
            for stmt in f.tree.body:
                if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                    continue
                lhs = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for item in lhs:
                    if not isinstance(item, ast.Name):
                        continue
                    key = f.module + "." + item.id
                    if item.id in self.imports[f]:
                        imported_assignments.append((f, item.lineno, self.imports[f][item.id]))
                    old = self.servers.get(key)
                    if isinstance(old, Server):
                        old.invalid = True
                        self.note(f, item.lineno, "server-rebound")
                        continue
                    if key in self.functions:
                        self.rebound.add(key)
                    value = stmt.value
                    if isinstance(value, ast.Call):
                        deps = self.constructor(f, value.func)
                        if isinstance(deps, set):
                            if len(self.servers) >= 1024:
                                self.bounded = True
                                self.note(f, stmt.lineno, "analysis-bound")
                                continue
                            self.servers[key] = Server(f.by_node[item]["native"], deps | {f})
                        elif deps:
                            self.servers[key] = deps
                    elif isinstance(value, (ast.Attribute, ast.Name)):
                        self.servers[key] = self.servers.get(self.resolve(f, value))
                    elif isinstance(value, ast.Constant):
                        self.constants[key] = value.value

        # The imported module can sort after its caller. Invalidate the same
        # server across modules, including tools attached through registrars.
        for f, line, target in imported_assignments:
            server = self.servers.get(target)
            if isinstance(server, Server):
                server.invalid = True
                self.note(f, line, "server-rebound")
            elif target in CLASSES or target in self.classes:
                self.note(f, line, "server-rebound")
                for server in self.servers.values():
                    if isinstance(server, Server):
                        server.invalid = True

    def spec(self, f, line, spec, handler):
        args = spec.args if isinstance(spec, ast.Call) else []
        kw = keywords(spec) if isinstance(spec, ast.Call) else {}
        if len(args) > 1 or (args and "name" in kw) or None in kw:
            self.note(f, line, "dynamic-tool-registration")
            return None
        if args:
            kw["name"] = args[0]
        tool = handler.name
        description = ast.get_docstring(handler, clean=False)
        for key, node in kw.items():
            value = literal(node)
            if isinstance(node, ast.Name):
                value = self.constants.get(self.resolve(f, node))
            if isinstance(node, ast.Constant) and node.value is None:
                continue
            if key == "name":
                if not isinstance(value, str):
                    self.note(f, line, "dynamic-tool-name")
                    return None
                tool = value
            elif key == "description" and isinstance(value, str) and 0 < len(value.strip()) <= 2048:
                description = value
            elif key not in ("title", "structured_output") or value is None:
                self.note(f, line, "dynamic-tool-metadata")
                return None
        if not matches("[A-Za-z0-9_.-]{1,128}", tool):
            self.note(f, line, "invalid-tool-name")
            return None
        return tool, description

    def register(self, f, spec, handler, env, deps, registrar):
        method = spec.func if isinstance(spec, ast.Call) else spec
        line = spec.lineno
        server = env.get(dotted(method.value)) or self.servers.get(self.resolve(f, method.value))
        if not isinstance(server, Server):
            self.note(f, line, server or "registration-target-unresolved")
            return
        if handler is None:
            self.note(f, line, "dynamic-tool-registration")
            return
        owner, fn = handler
        if owner.module + "." + fn.name in self.rebound:
            self.note(f, line, "handler-rebound")
            return
        if len(fn.decorator_list) > 1:
            self.note(f, first_line(fn), "wrapper-unknown")
            return
        result = self.spec(f, line, spec, fn)
        if result is None:
            return
        tool, description = result
        native = owner.by_node[fn]["native"]
        refs = {"server": server.native}
        if registrar:
            refs["registrar"] = registrar
        files = server.sources | deps | {owner, f}
        if len(files) > 64 or {native, *refs.values()} - self.index or any(x.path not in self.paths for x in files):
            self.note(f, line, "custody-bound")
            self.bounded = True
            return
        payload = dict(name=tool, server_native=server.native, handler_native=native,
                       limitations=["runtime-catalog-unobserved", "static-analysis-only"],
                       registration_line=line, registration_path=f.path, **metadata(fn))
        if description and 0 < len(description.strip()) <= 2048:
            payload["description"] = description.strip()
        key = (server.native, tool)
        fact = dict(subject=native, references=refs, sources=inputs(files), payload=payload,
                    key=digest(key).removeprefix("sha256:"))
        self.registrations[key].append((server, f, line, fact))

    def statements(self, f, body, env, deps, registrar=None, depth=0):
        for stmt in body:
            self.work += 1
            if self.work > 100_000 or depth > 32:
                self.bounded = True
                self.note(f, stmt.lineno, "analysis-bound")
                return
            if isinstance(stmt, FUNCTION):
                for dec in stmt.decorator_list:
                    method = dec.func if isinstance(dec, ast.Call) else dec
                    if isinstance(method, ast.Attribute) and method.attr == "tool":
                        self.register(f, dec, (f, stmt), env, deps, registrar)
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                call = stmt.value
                func = call.func
                if isinstance(func, ast.Call) and getattr(func.func, "attr", "") == "tool":
                    target = self.resolve(f, call.args[0]) if len(call.args) == 1 else ""
                    self.register(f, func, self.functions.get(target), env, deps, registrar)
                    continue
                key = self.resolve(f, func)
                if key in self.registrars:
                    owner, fn = self.registrars[key]
                    bindings = {}
                    for arg, val in zip(fn.args.posonlyargs + fn.args.args, call.args):
                        bindings[arg.arg] = env.get(dotted(val)) or self.servers.get(self.resolve(f, val))
                    for kw in call.keywords:
                        bindings[kw.arg] = env.get(dotted(kw.value)) or self.servers.get(self.resolve(f, kw.value))
                    if any(isinstance(v, Server) for v in bindings.values()):
                        self.called.add(key)
                        self.statements(owner, fn.body, bindings, deps | {owner, f},
                                        owner.by_node[fn]["native"], depth + 1)
                    continue
                if isinstance(func, ast.Attribute):
                    server = env.get(dotted(func.value)) or self.servers.get(self.resolve(f, func.value))
                    if isinstance(server, Server) and func.attr not in ("run", "run_async"):
                        server.invalid = True
                        self.note(f, stmt.lineno, "registry-mutated")
                for arg in call.args:
                    server = self.servers.get(self.resolve(f, arg))
                    if isinstance(server, Server):
                        self.note(f, stmt.lineno, "server-escaped")
                        server.invalid = True
            elif isinstance(stmt, (ast.If, ast.Try, ast.For, ast.While, ast.With, ast.Match)) and has_tool(stmt):
                self.note(f, stmt.lineno, "conditional-registration")

    def run(self):
        self.predeclare()
        for f in self.files:
            if any(row["detail"] == "parse-error" for row in f.uncertainty):
                self.note(f, 1, "parse-error")
            self.statements(f, f.tree.body, {}, {f})
        for key in self.registrars.keys() - self.called:
            f, fn = self.registrars[key]
            self.note(f, first_line(fn), "uncalled-registrar")
        facts = []
        for _, rows in sorted(self.registrations.items()):
            if len({(fact["subject"], f.path, line) for _, f, line, fact in rows}) > 1:
                for _, f, line, _ in rows:
                    self.note(f, line, "duplicate-tool-name")
                continue
            server, f, line, fact = rows[0]
            if len(facts) >= 2048:
                self.note(f, line, "inventory-bound")
                self.bounded = True
                break
            if not server.invalid:
                facts.append(fact)
        return facts, self.partial, self.bounded


def tools(files, entries, profile):
    return Registry(files, entries).run()
