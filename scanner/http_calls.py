"""Static HTTP evidence. Resolve explicit surfaces and at most one local helper."""
import ast
import re
from collections import ChainMap, Counter, defaultdict

from .frameworks import inputs, keywords, literal, name
from .protocol import encode, hex_digest
from .symbols import FUNCTION, dotted, first_line

LIBS = {"requests", "httpx", "aiohttp"}
CLIENTS = {"httpx.Client", "httpx.AsyncClient", "requests.Session", "requests.session",
           "aiohttp.ClientSession"}
METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
LIMITATIONS = ["no-runtime-http", "payload-equivalence-unclaimed", "structural-only"]


def method(value):
    if isinstance(value, str) and value.strip().upper() in METHODS:
        return value.strip().upper()


def path(value):
    if isinstance(value, str):
        raw = re.split("[?#]", value, 1)[0].strip()
        normalized = "/" + re.sub("/+", "/", raw.strip("/"))
        if raw and not re.search(r"[\s\x00-\x1f\x7f-\x9f]", raw) and len(normalized.encode()) <= 512:
            return normalized


def base(value):
    if isinstance(value, str):
        raw = value.strip()
        m = re.fullmatch(r"(https?://)([^/@?#\s]+)(/[^?#\s]*)?", raw, re.I)
        if m and len(raw[len(m[1]):].encode()) <= 500 and raw.isprintable():
            return (m[1] + m[2]).lower() + (m[3] or "").rstrip("/")


def declared(expr, consts, depth=0):
    if depth > 32:
        raise ValueError
    if isinstance(expr, ast.Constant) and type(expr.value) in (str, bool, int, type(None)):
        return expr.value
    if isinstance(expr, ast.Name) and expr.id in consts:
        return consts[expr.id]
    if isinstance(expr, (ast.List, ast.Tuple)):
        return [declared(item, consts, depth + 1) for item in expr.elts]
    if isinstance(expr, ast.Dict):
        result = {}
        for key, val in zip(expr.keys, expr.values):
            k = literal(key)
            if not isinstance(k, str) or k in result:
                raise ValueError
            result[k] = declared(val, consts, depth + 1)
        return result
    raise ValueError


def payload(expr):
    result = dict(kind="unprovable", equivalence_claimed=False)
    if expr is None or isinstance(expr, ast.Constant) and expr.value is None:
        result.update(kind="none")
    elif isinstance(expr, ast.Dict):
        keys = set()
        for key in expr.keys:
            text = literal(key)
            if (isinstance(text, str) and text and len(text.encode()) <= 128
                    and text.isprintable() and len(keys) < 64):
                keys.add(text)
            else:
                result["has_unprovable_entries"] = True
        if result.get("has_unprovable_entries"):
            result.update(kind="partial-dict", keys=sorted(keys))
        elif keys:
            result.update(kind="provable-dict", keys=sorted(keys))
    elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
        if expr.func.attr in ("model_dump", "dict"):
            result.update(kind="model-dump")
    return result


def argument(call, param=None, pos=None):
    if param in keywords(call):
        return keywords(call)[param]
    if pos is not None and 0 <= pos < len(call.args):
        return call.args[pos]


def parameters(fn, member):
    args = fn.args.posonlyargs + fn.args.args
    params = {a.arg: i for i, a in enumerate(args[int(member):])}
    params.update({a.arg: None for a in fn.args.kwonlyargs})
    return params


def spec_args(spec, params):
    if isinstance(spec, str):
        spec = {"param": spec}
    if type(spec) is int:
        spec = {"pos": spec}
    if not isinstance(spec, dict) or not spec or spec.keys() - {"param", "pos"}:
        raise ValueError
    param, pos = spec.get("param"), spec.get("pos")
    if "pos" in spec and (type(pos) is not int or not 0 <= pos <= 64):
        raise ValueError
    if "param" in spec:
        if not isinstance(param, str) or param not in params or pos not in (None, params[param]):
            raise ValueError
        return param, params[param]
    for key, index in params.items():
        if pos == index:
            return key, index
    raise ValueError


def assignments(stmt):
    if isinstance(stmt, ast.Assign):
        for target in stmt.targets:
            yield dotted(target), stmt.value
    elif isinstance(stmt, ast.AnnAssign) and stmt.value:
        yield dotted(stmt.target), stmt.value


def qualified(f, expr):
    head = dotted(expr).partition(".")[0]
    return ("" if head in f.aliases else f.module + ".") + name(f, expr)


class Analysis:
    def __init__(self, files):
        self.files = [f for f in files if not f.stub]
        self.modules = {f.module for f in self.files}
        self.local = {f.module.partition(".")[0] for f in files}
        self.surfaces = {}
        self.wrappers = {}
        self.functions = {}
        self.clients = {}
        self.objects = {}
        self.rebound = set()
        self.tainted = set()
        self.direct = defaultdict(list)
        self.pending = []
        self.rows = []
        self.notes = set()
        self.bounded = False
        self.work = 0

    def note(self, f, line, reason):
        if f is None or (f, line, reason) in self.notes:
            return
        if len(self.notes) >= 4096:
            self.bounded = True
            return
        f.unknown("http-call-" + reason, line)
        self.notes.add((f, line, reason))

    def declare(self, kind, value, f=None, line=1):
        if not isinstance(value, dict):
            self.note(f, line, "invalid-" + kind)
            return
        for key, spec in value.items():
            try:
                if not isinstance(spec, dict):
                    raise ValueError
                if kind == "surface":
                    if len(self.surfaces) >= 128:
                        self.bounded = True
                        break
                    if not re.fullmatch("[a-z][a-z0-9._-]{0,63}", key) or spec.keys() - {"base_url", "endpoints"}:
                        raise ValueError
                    url = base(spec.get("base_url"))
                    if "base_url" in spec and not url:
                        raise ValueError
                    endpoints = {}
                    if not isinstance(spec.get("endpoints"), list):
                        raise ValueError
                    for ep in spec["endpoints"]:
                        if len(endpoints) >= 512:
                            self.bounded = True
                            break
                        if not isinstance(ep, dict) or set(ep) != {"method", "path", "id"}:
                            raise ValueError
                        slot = method(ep["method"]), path(ep["path"])
                        target = ep["id"]
                        if (not all(slot) or slot in endpoints or not isinstance(target, str)
                                or not 1 <= len(target.encode()) <= 192 or not target.isprintable()
                                or re.search(r"\s", target)):
                            raise ValueError
                        endpoints[slot] = target
                    if key in self.surfaces:
                        self.note(f, line, "ambiguous-service")
                        self.surfaces[key] = None
                    else:
                        self.surfaces[key] = url, endpoints, {f} if f else set()
                else:
                    if len(self.wrappers) >= 256:
                        self.bounded = True
                        break
                    if f and key.rpartition(".")[0] not in self.modules and key.rsplit(".", 2)[0] not in self.modules:
                        key = f.module + "." + key
                    if key in self.wrappers:
                        self.wrappers[key] = None
                        raise ValueError
                    self.wrappers[key] = spec, f
                    if (spec.keys() - {"service", "fixed_method", "method_arg", "fixed_path", "path_arg",
                                       "path_prefix", "data_arg", "json_arg", "payload_transform"}
                            or not isinstance(spec.get("service"), str)
                            or bool(method(spec.get("fixed_method"))) == ("method_arg" in spec)
                            or bool(path(spec.get("fixed_path"))) == ("path_arg" in spec)
                            or "path_prefix" in spec and not path(spec["path_prefix"])
                            or not isinstance(spec.get("payload_transform", False), bool)):
                        self.wrappers[key] = None
                        raise ValueError
            except (ValueError, UnicodeError):
                self.note(f, line, "invalid-" + kind)

    def bind(self, f, key, expr, clients, objects, constants):
        if isinstance(expr, ast.Call):
            factory = name(f, expr.func)
            if factory in CLIENTS:
                value = keywords(expr).get("base_url")
                if factory == "aiohttp.ClientSession" and expr.args:
                    value = expr.args[0]
                url = base(self.string(value, constants)) if value else ""
                clients[key] = factory.partition(".")[0], url, f
            else:
                objects[key] = qualified(f, expr.func)
        elif isinstance(literal(expr), str):
            constants[key] = literal(expr)

    def prepare(self, config):
        for kind in ("surface", "wrapper"):
            if kind + "s" in config:
                self.declare(kind, config[kind + "s"])
        for f in self.files:
            consts = {}
            seen = set()
            for node, row in f.by_node.items():
                if isinstance(node, FUNCTION):
                    q = row["qualified_name"]
                    if q in self.functions:
                        self.rebound.add(q)
                    self.functions[q] = f, node, parameters(node, row["family"] == "method")
            for stmt in f.tree.body:
                for key, expr in assignments(stmt):
                    if key in ("LEKALO_HTTP_SURFACES", "LEKALO_HTTP_WRAPPERS"):
                        kind = key.split("_")[-1][:-1].lower()
                        try:
                            if key in seen:
                                raise ValueError
                            seen.add(key)
                            self.declare(kind, declared(expr, consts), f, stmt.lineno)
                        except ValueError:
                            self.note(f, stmt.lineno, "invalid-" + kind)
                        continue
                    q = f.module + "." + key
                    if q in self.functions or q in self.clients or key in f.aliases:
                        self.rebound.add(q)
                        self.note(f, stmt.lineno, "reassigned-callable")
                    self.bind(f, q, expr, self.clients, self.objects, consts)
                    if isinstance(literal(expr), str):
                        consts[key] = literal(expr)
            f.http_constants = consts
        for q, wrapper in self.wrappers.items():
            if wrapper and q in self.functions:
                f, fn, params = self.functions[q]
                try:
                    for key, spec in wrapper[0].items():
                        if key.endswith("_arg") and spec is not None:
                            spec_args(spec, params)
                except ValueError:
                    self.wrappers[q] = None
                    self.note(f, first_line(fn), "invalid-wrapper")

    @staticmethod
    def string(expr, consts, depth=0):
        if depth > 32:
            return None
        if isinstance(expr, ast.Name):
            return consts.get(expr.id)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            left, right = Analysis.string(expr.left, consts, depth + 1), Analysis.string(expr.right, consts, depth + 1)
            if isinstance(left, str) and isinstance(right, str) and len(left) + len(right) <= 1024:
                return left + right
        if isinstance(expr, ast.JoinedStr) and all(isinstance(s, ast.Constant) for s in expr.values):
            return "".join(s.value for s in expr.values)
        return literal(expr) if isinstance(expr, ast.Constant) else None

    def resolve(self, raw, url):
        if not isinstance(raw, str) or url is None:
            raise ValueError("dynamic-path")
        if not raw.lower().startswith(("https://", "http://")):
            if not url:
                raise ValueError("ambiguous-service")
            raw = url + "/" + raw.lstrip("/")
        root, _, suffix = re.split("[?#]", raw, 1)[0].partition("://")
        authority, _, rest = suffix.partition("/")
        relative = path("/" + rest)
        if not authority or not relative:
            raise ValueError("dynamic-path")
        full = root.lower() + "://" + authority.lower() + relative.rstrip("/")
        matches = [(len(s[0]), key) for key, s in self.surfaces.items()
                   if s and s[0] and (full == s[0] or full.startswith(s[0] + "/"))]
        if not matches:
            raise ValueError("unknown-service")
        matches.sort(reverse=True)
        length, key = matches[0]
        if len(matches) > 1 and length == matches[1][0]:
            raise ValueError("ambiguous-service")
        return key, full[length:] or "/"

    def emit(self, caller, line, kind, service, verb, route, body, deps, helper=""):
        f = self.functions[caller][0]
        if service not in self.surfaces:
            raise ValueError("unknown-service")
        if not self.surfaces[service]:
            raise ValueError("ambiguous-service")
        url, endpoints, sources = self.surfaces[service]
        target = endpoints.get((verb, route))
        if not target:
            self.note(f, line, "unmatched-endpoint")
        if len(self.rows) >= 2048:
            self.bounded = True
            return
        self.rows.append(((f.path, caller, line, kind, service, verb, route, helper),
                          url, target, payload(body), deps | sources | {f}))

    def inspect(self, caller, call, clients, objects, consts, shadowed):
        f, fn, params = self.functions[caller]
        dest = qualified(f, call.func)
        root, _, attr = dest.rpartition(".")
        head = dotted(call.func).partition(".")[0]
        if head in params and head not in shadowed:
            return
        if head in shadowed or f.module + "." + head in self.rebound or dest in self.rebound:
            if dest in self.functions or head in f.aliases or root in clients:
                self.note(f, call.lineno, "reassigned-callable")
            return
        if root in objects:
            dest = objects[root] + "." + attr
        if dest in self.functions and dest != caller and root not in LIBS:
            self.pending.append((caller, call, dest, {n.id: consts[n.id] for n in ast.walk(call)
                                                     if isinstance(n, ast.Name) and n.id in consts}))
            return
        if attr not in {m.lower() for m in METHODS} | {"request"}:
            return
        if root in clients:
            lib, url, owner = clients[root]
        elif root in LIBS:
            lib, url, owner = root, "", f
        else:
            return
        try:
            if lib in self.local:
                raise ValueError("local-shadow")
            generic = attr == "request"
            verb = method(self.string(argument(call, "method", 0), consts)) if generic else attr.upper()
            if not verb:
                raise ValueError("dynamic-method")
            raw = self.string(argument(call, "url", int(generic)), consts)
            service, route = self.resolve(raw, url)
            kw = keywords(call)
            body = call if None in kw else kw.get("json", kw.get("data"))
            self.direct[caller].append((service, verb, route, body, {owner, f}))
            self.emit(caller, call.lineno, "direct", service, verb, route, body, {owner})
        except ValueError as exc:
            self.tainted.add(caller)
            self.note(f, call.lineno, str(exc))

    def walk(self, caller):
        f, fn, params = self.functions[caller]
        clients, objects = ChainMap({}, self.clients), ChainMap({}, self.objects)
        consts = f.http_constants.copy()
        shadowed = set()
        for key in params:
            consts.pop(key, None)
        # Bind only direct assignments from this class’s initializer.
        if f.by_node[fn]["slot"] == "instance" and fn.name != "__init__":
            initial = self.functions.get(caller.rpartition(".")[0] + ".__init__")
            if initial and initial[0] is f:
                for stmt in initial[1].body:
                    for key, expr in assignments(stmt):
                        if key.startswith("self."):
                            self.bind(f, f.module + "." + key, expr, clients, objects, consts)
        stack = [(stmt, 0) for stmt in reversed(fn.body)]
        while stack:
            node, depth = stack.pop()
            self.work += 1
            if self.work > 100000 or depth > 32:
                self.bounded = True
                return
            if isinstance(node, (*FUNCTION, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(node, ast.Call):
                self.inspect(caller, node, clients, objects, consts, shadowed)
            if isinstance(node, ast.withitem) and node.optional_vars:
                key = f.module + "." + dotted(node.optional_vars)
                self.bind(f, key, node.context_expr, clients, objects, consts)
            for key, expr in assignments(node):
                q = f.module + "." + key
                if q in clients or key in f.aliases or q in self.functions:
                    shadowed.add(key)
                    self.note(f, node.lineno, "reassigned-callable")
                consts.pop(key, None)
                self.bind(f, q, expr, clients, objects, consts)
                if isinstance(literal(expr), str):
                    consts[key] = literal(expr)
            stack.extend((child, depth + 1) for child in reversed(list(ast.iter_child_nodes(node))))

    def indirect(self, caller, call, helper, consts):
        f = self.functions[caller][0]
        owner, fn, params = self.functions[helper]
        kind = "helper"
        if helper in self.wrappers:
            if not self.wrappers[helper]:
                raise ValueError("invalid-wrapper")
            spec, source = self.wrappers[helper]
            kind = "wrapper"
            service = spec["service"]
            deps = {owner, source} if source else {owner}
            def read(key):
                if spec.get(key) is not None:
                    return argument(call, *spec_args(spec[key], params))
            verb = method(spec.get("fixed_method", self.string(read("method_arg"), consts)))
            if not verb:
                raise ValueError("dynamic-method")
            route = path(spec.get("fixed_path", self.string(read("path_arg"), consts)))
            if not route:
                raise ValueError("dynamic-path")
            route = path(spec.get("path_prefix", "/") + route)
            if not route:
                raise ValueError("dynamic-path")
            body = call if spec.get("payload_transform") or None in keywords(call) else read("json_arg") or read("data_arg")
        else:
            hits = self.direct[helper]
            if helper in self.tainted or len(hits) > 1:
                raise ValueError("unprovable-helper")
            if not hits:
                return
            service, verb, route, body, deps = hits[0]
            if isinstance(body, ast.Name) and body.id in params:
                body = argument(call, body.id, params[body.id]) or body
        self.emit(caller, call.lineno, kind, service, verb, route, body, deps | {f}, helper)

    def facts(self, entries):
        anchors = {s["native"]: e["evidence"] for e in entries for s in e["evidence"].get("native_symbols", [])}
        counts = Counter()
        for key, url, target, body, deps in sorted(self.rows, key=lambda row: row[0]):
            filename, caller, line, kind, service, verb, route, helper = key
            f, fn, _ = self.functions[caller]
            native = f.by_node[fn]["native"]
            if native not in anchors:
                self.note(f, line, "unanchored-caller")
                continue
            item = dict(call_kind=kind, call_line=line, call_path=filename, caller_native=native,
                        endpoint_match="matched" if target else "unmatched", limitations=LIMITATIONS,
                        method=verb, path=route, payload=body, service=service)
            if url:
                item["base_url"] = url
            refs = {}
            if helper:
                src, func, _ = self.functions[helper]
                h = src.by_node[func]["native"]
                if h not in anchors:
                    self.note(f, line, "unanchored-helper")
                    continue
                refs["helper"] = h
                item.update(helper_path=src.path, helper_line=first_line(func), helper_native=h)
                if kind == "wrapper":
                    item["wrapper_name"] = helper
            if target:
                item["matched_endpoint_id"] = target
                ev = anchors[native]
                edges = {(r["target"], r["role"], r["confidence"]) for r in ev.get("references", [])}
                edges.add((target, "call", "exact" if kind == "direct" else "high"))
                self.bounded |= len(edges) > 256
                ev["references"] = [dict(target=t, role=r, confidence=c) for t, r, c in sorted(edges)[:256]]
            seed = encode([native, filename, line, kind, service, verb, route, refs.get("helper", "")])
            ordinal = counts[seed]
            counts[seed] += 1
            seed += f"#{ordinal}" if ordinal else ""
            yield dict(subject=native, key=hex_digest(seed.encode()), references=refs, payload=item, sources=inputs(deps))


def calls(files, entries, profile):
    scan = Analysis(files)
    scan.prepare(profile.config or {})
    for q in scan.functions:
        if q not in scan.wrappers:
            scan.walk(q)
        if scan.work > 100000:
            break
    for caller, call, helper, consts in scan.pending:
        try:
            scan.indirect(caller, call, helper, consts)
        except ValueError as exc:
            scan.note(scan.functions[caller][0], call.lineno, str(exc))
    facts = list(scan.facts(entries))
    return facts, bool(scan.notes), scan.bounded
