"""Resolve static FastAPI registrations and mounted router prefixes."""
import ast
import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from .frameworks import inputs, keywords, literal
from .protocol import digest
from .symbols import FUNCTION, Source, first_line

METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
REGISTERS = METHODS | {"api_route", "add_api_route", "include_router"}
OPTIONS = set("""path response_model status_code tags dependencies summary description response_description
responses deprecated operation_id response_model_include response_model_exclude response_model_by_alias
response_model_exclude_unset response_model_exclude_defaults response_model_exclude_none include_in_schema
response_class name openapi_extra""".split())
INCLUDE = set("router prefix tags dependencies default_response_class responses deprecated include_in_schema".split())
REVISION = "fastapi-static-v1"


def printable(value, limit):
    return isinstance(value, str) and len(value) <= limit and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value)


def prefix(value):
    return value == "" or (printable(value, 2048) and value.startswith("/") and not value.endswith("/"))


@dataclass(eq=False)
class Router:
    file: object
    native: str
    app: bool
    prefix: str
    routes: list = field(default_factory=list)
    includes: list = field(default_factory=list)
    tainted: bool = False


@dataclass
class Method:
    obj: Router
    name: str


@dataclass
class Handler:
    file: object
    native: str


@dataclass
class External:
    name: str


@dataclass
class Methods:
    names: list
    valid: bool = True


class Routes:
    def __init__(self, files, policy):
        self.files = files
        self.policy = policy
        self.modules = defaultdict(list)
        for f in files:
            if not f.stub:
                self.modules[f.module].append(f)
        self.exports = {}
        self.objects = []
        self.mounted = set()
        self.tainted = self.bounded = False
        self.work = 0

    def note(self, f, line, detail):
        if len(f.uncertainty) < 4097:
            f.unknown(detail, line, "framework-route")
        else:
            self.bounded = True

    def tick(self, f, depth):
        self.work += 1
        if depth > 32 or self.work > 100_000:
            self.bounded = self.tainted = True
            self.note(f, 1, "analysis-bound")
            return False
        return True

    def imported(self, f, name, depth):
        if name in self.modules:
            if len(self.modules[name]) != 1:
                self.note(f, 1, "ambiguous-module")
                return None
            return self.module(self.modules[name][0], depth + 1)
        if name == "fastapi" or name.startswith("fastapi."):
            if any(k == "fastapi" or k.startswith("fastapi.") for k in self.modules):
                self.note(f, 1, "local-fastapi-shadow")
            else:
                return External(name)
        return None

    @staticmethod
    def attr(value, key):
        if isinstance(value, dict):
            return value.get(key)
        if isinstance(value, External):
            return External(value.name + "." + key)
        if isinstance(value, Router):
            return Method(value, key)
        return None

    def value(self, expr, env, depth=0):
        if depth > 32:
            return None
        if isinstance(expr, ast.Name):
            return env.get(expr.id)
        if isinstance(expr, ast.Attribute):
            return self.attr(self.value(expr.value, env, depth + 1), expr.attr)
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            names = [self.value(e, env, depth + 1) for e in expr.elts]
            if all(isinstance(v, str) for v in names):
                return Methods(names)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            left = self.value(expr.left, env, depth + 1)
            right = self.value(expr.right, env, depth + 1)
            if isinstance(left, str) and isinstance(right, str) and len(left) + len(right) <= 2048:
                return left + right
        return literal(expr)

    def escape(self, f, node, env):
        names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
        pending = [env.get(n) for n in names]
        seen = set()
        while pending:
            value = pending.pop()
            if isinstance(value, Method):
                value = value.obj
            if isinstance(value, Router):
                value.tainted = True
                self.note(f, node.lineno, "framework-object-escaped")
            elif isinstance(value, Methods):
                value.valid = False
                self.note(f, node.lineno, "method-list-mutation-or-escape")
            elif isinstance(value, dict) and id(value) not in seen:
                seen.add(id(value))
                pending.extend(value.values())
        return names

    def call(self, f, expr, env):
        target = self.value(expr.func, env)
        if isinstance(target, Method):
            if target.name in REGISTERS:
                self.register(f, target, expr, env)
            else:
                target.obj.tainted = True
                self.note(f, expr.lineno, "object-method-unresolved")
        else:
            self.escape(f, expr, env)
            if getattr(expr.func, "attr", "") in REGISTERS:
                self.note(f, expr.lineno, "registration-target-unresolved")

    def assign(self, f, stmt, env):
        rhs = stmt.value
        lhs = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
        value = self.value(rhs, env)
        if isinstance(rhs, ast.Call):
            constructor = self.value(rhs.func, env)
            name = constructor.name if isinstance(constructor, External) else ""
            app = name in ("fastapi.FastAPI", "fastapi.applications.FastAPI")
            if app or name in ("fastapi.APIRouter", "fastapi.routing.APIRouter"):
                kw = keywords(rhs)
                pre = self.value(kw["prefix"], env) if "prefix" in kw and not app else ""
                if (len(lhs) == 1 and lhs[0] in f.by_node and not rhs.args and not {None, "routes", "route_class"}.intersection(kw)
                        and prefix(pre) and len(self.objects) < 1024):
                    value = Router(f, f.by_node[lhs[0]]["native"], app, pre)
                    self.objects.append(value)
                else:
                    self.note(f, stmt.lineno, "constructor-unresolved")
            else:
                self.call(f, rhs, env)
        if value is None and rhs:
            self.escape(f, rhs, env)
        for left in lhs:
            if isinstance(left, ast.Name):
                env[left.id] = value
            else:
                self.unsupported(f, stmt, env)

    def unsupported(self, f, stmt, env):
        names = self.escape(f, stmt, env)
        if (any(isinstance(env.get(n), (Router, External)) for n in names)
                or any(isinstance(n, ast.Attribute) and n.attr in REGISTERS for n in ast.walk(stmt))):
            self.tainted = True
            self.note(f, stmt.lineno, "control-flow-or-mutation")
        for key in names & env.keys():
            env[key] = None

    def definition(self, f, stmt, env):
        line = first_line(stmt)
        function = isinstance(stmt, FUNCTION)
        registrations = []
        header = list(stmt.decorator_list)
        if function:
            header.extend([stmt.args, stmt.returns])
        else:
            header.extend([*stmt.bases, *stmt.keywords, *stmt.body])
        # Defaults, annotations and class initializers execute at definition time.
        pending = [node for node in header if node]
        while pending:
            node = pending.pop()
            if isinstance(node, ast.Call) and node not in stmt.decorator_list:
                self.call(f, node, env)
            if isinstance(node, FUNCTION):
                pending.extend(node.decorator_list + [node.args])
            elif isinstance(node, ast.Lambda):
                pending.append(node.args)
            else:
                pending.extend(ast.iter_child_nodes(node))
        if function:
            for dec in stmt.decorator_list:
                if isinstance(dec, ast.Call):
                    method = self.value(dec.func, env)
                    if isinstance(method, Method) and method.name in METHODS | {"api_route"}:
                        registrations.append((method, dec))
                    elif getattr(dec.func, "attr", "") in REGISTERS:
                        self.note(f, line, "registration-target-unresolved")
            if len(registrations) == len(stmt.decorator_list):
                handler = Handler(f, f.by_node[stmt]["native"])
                for method, call in registrations:
                    self.register(f, method, call, env, handler)
                env[stmt.name] = handler
            else:
                self.note(f, line, "decorated-handler-unresolved")
                self.tainted = True
                env[stmt.name] = None
        else:
            env[stmt.name] = f
        if any(isinstance(n, ast.Attribute) and n.attr in REGISTERS for s in stmt.body for n in ast.walk(s)):
            self.note(f, line, "runtime-registration" if function else "nested-registration")
            self.tainted = True

    def module(self, f, depth):
        if f in self.exports:
            if self.exports[f] is None:
                self.note(f, 1, "import-cycle")
            return self.exports[f] or {}
        self.exports[f] = None
        env = {}
        if any(u["detail"] == "parse-error" for u in f.uncertainty):
            self.note(f, 1, "framework-parse-error")
        for stmt in f.tree.body:
            if not self.tick(f, depth):
                break
            if isinstance(stmt, ast.Import):
                for a in stmt.names:
                    key = a.name if a.asname else a.name.split(".")[0]
                    env[a.asname or key] = self.imported(f, key, depth)
            elif isinstance(stmt, ast.ImportFrom):
                base = f.absolute(stmt)
                value = self.imported(f, base, depth) if base else None
                for a in stmt.names:
                    if a.name == "*":
                        self.tainted = True
                        self.note(f, stmt.lineno, "star-import")
                        env.clear()
                    else:
                        env[a.asname or a.name] = self.attr(value, a.name)
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                self.assign(f, stmt, env)
            elif isinstance(stmt, (*FUNCTION, ast.ClassDef)):
                self.definition(f, stmt, env)
            elif isinstance(stmt, ast.Expr):
                if isinstance(stmt.value, ast.Call):
                    self.call(f, stmt.value, env)
            elif not isinstance(stmt, ast.Pass):
                self.unsupported(f, stmt, env)
        self.exports[f] = env
        return env

    def register(self, f, target, call, env, handler=None):
        obj, method = target.obj, target.name
        include = method == "include_router"
        keys = ["router"] if include else ["path", "endpoint"] if method == "add_api_route" else ["path"]
        kw = keywords(call)
        safe = len(call.args) <= len(keys) and not set(keys[:len(call.args)]).intersection(kw)
        values = {k: self.value(expr, env) for k, expr in {**kw, **dict(zip(keys, call.args))}.items()}
        if include:
            router, pre = values.get("router"), values.get("prefix", "")
            if safe and values.keys() <= INCLUDE and isinstance(router, Router) and not router.app and prefix(pre) and len(obj.includes) < 2000:
                obj.includes.append((router, pre, f))
            else:
                obj.tainted = True
                self.note(f, call.lineno, "include-router-unresolved")
            return
        allowed = OPTIONS.copy()
        methods = [method.upper()]
        if method in ("api_route", "add_api_route"):
            allowed.add("methods")
            val = values.get("methods", Methods(["GET"]))
            methods = [m.upper() for m in val.names] if isinstance(val, Methods) and val.valid else []
        if method == "add_api_route":
            allowed.add("endpoint")
            handler = values.get("endpoint")
        path, op = values.get("path"), values.get("operation_id")
        if (not safe or not values.keys() <= allowed or not isinstance(handler, Handler)
                or not printable(path, 2048) or not path.startswith("/") or not methods
                or any(m.lower() not in METHODS for m in methods)
                or ("operation_id" in values and (not op or not printable(op, 256)))):
            self.note(f, call.lineno, "route-registration-unresolved")
            return
        for verb in methods:
            if len(obj.routes) >= 2000:
                self.bounded = True
                self.note(f, call.lineno, "route-registration-unresolved")
                break
            deps = {value for value in values.values() if isinstance(value, Source)}
            obj.routes.append((handler, verb, path, op, f, call.lineno, deps))

    def expand(self, obj, prefix, deps, stack, rows):
        if not self.tick(obj.file, len(stack)) or obj.tainted or obj in stack or len(stack) >= 32:
            raise ValueError
        prefix += obj.prefix
        if len(prefix.encode()) > 2048:
            raise ValueError
        deps = deps | {obj.file}
        for handler, method, path, op, source, line, route_deps in obj.routes:
            if len(prefix + path) > 2048:
                raise ValueError
            rows.append((method, prefix + path, handler, op, source, line, deps | route_deps | {handler.file, source}))
            if len(rows) > 2000:
                self.bounded = True
                raise ValueError
        for child, pre, source in obj.includes:
            self.expand(child, prefix + pre, deps | {source}, stack | {obj}, rows)

    def run(self, entries, generic):
        for file in self.files:
            if not file.stub:
                self.module(file, 0)
        apps = [o for o in self.objects if o.app]
        pending = list(apps)
        while pending:
            obj = pending.pop()
            if obj not in self.mounted:
                self.mounted.add(obj)
                pending.extend(child for child, _, _ in obj.includes)
        for obj in self.objects:
            if obj not in self.mounted and obj.routes:
                self.note(obj.file, 1, "unmounted-router-prefix-unknown")
        inventory = {s["native"] for e in entries for s in e["evidence"]["native_symbols"]}
        admitted = {e["path"] for e in entries}
        candidates = defaultdict(list)
        count = 0
        for obj in apps:
            rows = []
            try:
                if self.tainted:
                    raise ValueError
                self.expand(obj, "", set(), set(), rows)
            except ValueError:
                self.note(obj.file, 1, "router-graph-unresolved")
                continue
            for method, path, handler, op, source, line, deps in rows:
                if count >= 2000:
                    self.note(source, line, "route-inventory-bound")
                    self.bounded = True
                    break
                if (len(deps) > 64 or {obj.native, handler.native} - inventory
                        or any(f.path not in admitted for f in deps)):
                    self.note(source, line, "route-custody-bound")
                    self.bounded = True
                    continue
                candidates[obj.native, method, path].append((handler, op, source, line, deps))
                count += 1
        grouped = defaultdict(list)
        owners = {}
        for (app, method, path), rows in candidates.items():
            if len({(h.native, op) for h, op, *_ in rows}) != 1:
                for _, _, f, line, _ in rows:
                    self.note(f, line, "ambiguous-route-handler")
                continue
            handler, op, source, line, _ = min(rows, key=lambda row: (row[2].path, row[3]))
            deps = set().union(*(row[-1] for row in rows))
            if len(deps) > 64:
                self.bounded = True
                self.note(source, line, "route-custody-bound")
                continue
            route = dict(provider="fastapi", rules_revision=REVISION, policy_digest=self.policy, method=method,
                         path=path, application_native=app, handler_native=handler.native, registration_path=source.path,
                         registration_line=line, sources=inputs(deps), confidence="high")
            if op:
                route["operation_id"] = op
            grouped[handler.native].append(route)
            owners[handler.native] = handler.file
        counts = Counter(json.loads(e["detail"])["s"] for e in entries)
        facts = []
        for entry in entries:
            detail = json.loads(entry["detail"])
            key = detail["n"]
            routes = grouped.pop(key, [])
            if not routes:
                continue
            if counts[detail["s"]] != 1:
                self.note(owners[key], 1, "ambiguous-handler-carrier")
                continue
            if len(routes) > 64:
                self.note(owners[key], 1, "handler-route-bound")
                self.bounded = True
                continue
            routes.sort(key=lambda r: (r["method"], r["path"], r["application_native"]))
            ev = entry["evidence"]
            entry["kind"] = "endpoint"
            ev["signature"] = digest([REVISION, ev["signature"], routes])
            for symbol in ev["native_symbols"]:
                if symbol["native"] == key:
                    symbol["signature"] = ev["signature"]
            if generic:
                for route in routes:
                    app = route["application_native"]
                    facts.append(dict(subject=key, key=digest([app, route["method"], route["path"]]),
                                      references={"application": app}, sources=route["sources"], payload=route))
            else:
                ev["http_routes"] = routes
        for key in grouped:
            self.note(owners[key], 1, "handler-carrier-unavailable")
        return facts
