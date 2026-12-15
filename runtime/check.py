"""Read bounded syntax evidence using the standard Python AST. Never import project code."""
import ast
import json
import sys


_TYPE_ALIAS = getattr(ast, "TypeAlias", ())
_COMPOUND_STMTS = tuple(
    cls for cls in (
        ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith,
        ast.Try, getattr(ast, "TryStar", None), getattr(ast, "Match", None),
    )
    if cls is not None
)
_IMPERATIVE_REG_METHODS = {
    "routes": {"add_api_route", "add_route"},
    "tools": {"add_tool"},
}


def parse_target_version(version):
    if not isinstance(version, str):
        return None
    parts = version.split(".")
    if len(parts) not in (2, 3):
        return None
    nums = []
    for part in parts:
        if not part or not part.isascii() or not part.isdigit():
            return None
        if len(part) > 1 and part.startswith("0"):
            return None
        nums.append(int(part))
    major, minor = nums[0], nums[1]
    patch = nums[2] if len(nums) == 3 else None
    host_major, host_minor, host_patch = sys.version_info[:3]
    if major != host_major:
        return None
    if not ((3, 8) <= (major, minor) <= (host_major, host_minor)):
        return None
    if patch is not None and (major, minor) == (host_major, host_minor) and patch > host_patch:
        return None
    return (major, minor)


def dotted(node):
    name = try_dotted(node)
    if name is None:
        raise ValueError("computed-name")
    return name


def try_dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = try_dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix is not None else None
    return None


def resolve_origin(node, imports):
    name = try_dotted(node)
    if name is None:
        return None
    parts = name.split(".")
    base = imports.get(parts[0])
    if base is None:
        return None
    return ".".join([base, *parts[1:]])


def _normalize_prefix(*parts):
    segs = [seg for part in parts for seg in part.split("/") if seg]
    return "/" + "/".join(segs) if segs else ""


def join_route_path(*parts):
    if not parts:
        return "/"
    *prefix_parts, route_path = parts
    prefix = _normalize_prefix(*prefix_parts)
    if not route_path:
        return prefix or "/"
    normalized_route = route_path
    while "//" in normalized_route:
        normalized_route = normalized_route.replace("//", "/")
    if not prefix:
        return normalized_route if normalized_route.startswith("/") else "/" + normalized_route
    return prefix + "/" + normalized_route.lstrip("/")


def _target_names(node):
    if isinstance(node, ast.Name):
        yield node.id
    elif isinstance(node, (ast.Tuple, ast.List)):
        for elt in node.elts:
            yield from _target_names(elt)
    elif isinstance(node, ast.Starred):
        yield from _target_names(node.value)


def _is_main_guard(node):
    if not isinstance(node, ast.If) or node.orelse:
        return False
    test = node.test
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return False
    if not isinstance(test.ops[0], ast.Eq):
        return False
    left, right = test.left, test.comparators[0]
    pair = (left, right)
    for a, b in (pair, (right, left)):
        if (isinstance(a, ast.Name) and a.id == "__name__"
                and isinstance(b, ast.Constant) and b.value == "__main__"):
            return True
    return False


def _binding_constructors(binding):
    raw = binding.get("constructors")
    if raw is None:
        app_constructors = {binding["constructor"]}
    elif isinstance(raw, str):
        app_constructors = {raw}
    else:
        app_constructors = set(raw)
    if "routers" in binding:
        router_constructors = set(binding["routers"])
    elif binding.get("fact") == "routes":
        router_constructors = {"fastapi.APIRouter"}
    else:
        router_constructors = set()
    return app_constructors, router_constructors


def _extract_router_prefix(call):
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        raise ValueError("dynamic-router-options")
    prefix = ""
    for kw in call.keywords:
        if kw.arg is None:
            raise ValueError("dynamic-router-options")
        if kw.arg == "prefix":
            if not (isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str)):
                raise ValueError("literal-prefix-required")
            prefix = kw.value.value
    return prefix


def _extract_include_router(call):
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        raise ValueError("dynamic-include-options")
    router_kw = None
    prefix = ""
    for kw in call.keywords:
        if kw.arg is None:
            raise ValueError("dynamic-include-options")
        if kw.arg == "router":
            router_kw = kw
        elif kw.arg == "prefix":
            if not (isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str)):
                raise ValueError("literal-prefix-required")
            prefix = kw.value.value
    if len(call.args) > 1 or (call.args and router_kw is not None):
        raise ValueError("invalid-include-router")
    if len(call.args) == 1:
        router_node = call.args[0]
    elif router_kw is not None:
        router_node = router_kw.value
    else:
        raise ValueError("invalid-include-router")
    ref = try_dotted(router_node)
    if ref is None:
        raise ValueError("unknown-router")
    return ref, prefix


def _extract_route_path(dec):
    if any(isinstance(arg, ast.Starred) for arg in dec.args):
        raise ValueError("dynamic-decorator-options")
    path_kw = None
    for kw in dec.keywords:
        if kw.arg is None:
            raise ValueError("dynamic-decorator-options")
        if kw.arg == "path":
            path_kw = kw
    if len(dec.args) > 1 or (dec.args and path_kw is not None):
        raise ValueError("literal-path-required")
    if len(dec.args) == 1:
        path_node = dec.args[0]
    elif path_kw is not None:
        path_node = path_kw.value
    else:
        raise ValueError("literal-path-required")
    if not (isinstance(path_node, ast.Constant) and isinstance(path_node.value, str)):
        raise ValueError("literal-path-required")
    return path_node.value


def _extract_tool_name(dec, func_name):
    if isinstance(dec, ast.Attribute):
        return func_name
    if any(isinstance(arg, ast.Starred) for arg in dec.args):
        raise ValueError("dynamic-decorator-options")
    name_kw = None
    for kw in dec.keywords:
        if kw.arg is None:
            raise ValueError("dynamic-decorator-options")
        if kw.arg == "name":
            name_kw = kw
    if len(dec.args) > 1 or (dec.args and name_kw is not None):
        raise ValueError("literal-tool-name-required")
    if len(dec.args) == 1:
        node = dec.args[0]
    elif name_kw is not None:
        node = name_kw.value
    else:
        return func_name
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value):
        raise ValueError("literal-tool-name-required")
    return node.value


def _iter_child_blocks(stmt):
    for field in ("body", "orelse", "finalbody"):
        block = getattr(stmt, field, None)
        if isinstance(block, list):
            yield block
    handlers = getattr(stmt, "handlers", None)
    if isinstance(handlers, list):
        for handler in handlers:
            yield handler.body
    cases = getattr(stmt, "cases", None)
    if isinstance(cases, list):
        for case in cases:
            yield case.body


def _contains_tracked_activity(stmts, tracked, imports, constructors, methods, fact):
    imperative = _IMPERATIVE_REG_METHODS.get(fact, set())
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in stmt.decorator_list:
                target = dec.func if isinstance(dec, ast.Call) else dec
                if (isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id in tracked
                        and (target.attr in methods or (fact == "routes" and target.attr == "api_route"))):
                    return True
            continue
        if isinstance(stmt, ast.ClassDef):
            continue
        if isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if any(name in tracked for name in _target_names(tgt)):
                    return True
            if isinstance(stmt.value, ast.Call) and resolve_origin(stmt.value.func, imports) in constructors:
                return True
        elif isinstance(stmt, ast.AnnAssign):
            if any(name in tracked for name in _target_names(stmt.target)):
                return True
            if isinstance(stmt.value, ast.Call) and resolve_origin(stmt.value.func, imports) in constructors:
                return True
        elif isinstance(stmt, ast.AugAssign):
            if any(name in tracked for name in _target_names(stmt.target)):
                return True
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            func = stmt.value.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in tracked:
                if func.attr in imperative or (fact == "routes" and func.attr == "include_router"):
                    return True
        elif isinstance(stmt, _COMPOUND_STMTS):
            for block in _iter_child_blocks(stmt):
                if _contains_tracked_activity(block, tracked, imports, constructors, methods, fact):
                    return True
    return False


class _ModuleInfo:
    __slots__ = ("imports", "import_bindings", "apps", "routers", "direct_routes", "direct_tools", "includes")

    def __init__(self):
        self.imports = {}
        self.import_bindings = {}
        self.apps = set()
        self.routers = {}
        self.direct_routes = {}
        self.direct_tools = {}
        self.includes = []


def _analyze_module(module, binding):
    app_constructors, router_constructors = _binding_constructors(binding)
    all_constructors = app_constructors | router_constructors
    methods = binding["methods"]
    fact = binding["fact"]
    imperative = _IMPERATIVE_REG_METHODS.get(fact, set())
    info = _ModuleInfo()

    def tracked():
        return info.apps | info.routers.keys()

    def clear_name(name):
        if name in info.apps or name in info.routers:
            raise ValueError("rebound-name")
        info.imports.pop(name, None)
        info.import_bindings.pop(name, None)

    def handle_assignment(targets, value):
        if (len(targets) == 1 and isinstance(targets[0], ast.Name)
                and isinstance(value, ast.Call)):
            origin = resolve_origin(value.func, info.imports)
            if origin in all_constructors:
                name = targets[0].id
                if name in info.apps or name in info.routers:
                    raise ValueError("rebound-name")
                info.imports.pop(name, None)
                info.import_bindings.pop(name, None)
                if origin in app_constructors:
                    info.apps.add(name)
                    info.direct_routes.setdefault(name, [])
                    info.direct_tools.setdefault(name, [])
                else:
                    prefix = _extract_router_prefix(value)
                    info.routers[name] = prefix
                    info.direct_routes.setdefault(name, [])
                return
        for tgt in targets:
            for name in _target_names(tgt):
                clear_name(name)

    for node in module.body:
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    raise ValueError("wildcard-import")
                local = alias.asname or alias.name
                clear_name(local)
                if node.level == 0 and node.module:
                    info.imports[local] = f"{node.module}.{alias.name}"
                info.import_bindings[local] = ("from", node.level, node.module, alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                clear_name(local)
                target = alias.name if alias.asname else alias.name.split(".")[0]
                info.imports[local] = target
                info.import_bindings[local] = ("import", 0, target, None)
        elif isinstance(node, ast.ClassDef):
            clear_name(node.name)
        elif _TYPE_ALIAS and isinstance(node, _TYPE_ALIAS):
            clear_name(node.name.id)
        elif isinstance(node, ast.Assign):
            handle_assignment(node.targets, node.value)
        elif isinstance(node, ast.AnnAssign):
            handle_assignment([node.target], node.value)
        elif isinstance(node, ast.AugAssign):
            for name in _target_names(node.target):
                clear_name(name)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            clear_name(node.name)
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call):
                    func = dec.func
                    if not (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)):
                        continue
                    recv = func.value.id
                    if recv not in info.apps and recv not in info.routers:
                        continue
                    attr = func.attr
                    if attr in methods:
                        if fact == "routes":
                            path = _extract_route_path(dec)
                            info.direct_routes.setdefault(recv, []).append((methods[attr], path))
                        elif fact == "tools":
                            if recv not in info.apps:
                                continue
                            tool_name = _extract_tool_name(dec, node.name)
                            info.direct_tools.setdefault(recv, []).append(tool_name)
                        else:
                            raise ValueError("unsupported-registration")
                    elif fact == "routes" and attr == "api_route":
                        raise ValueError("unsupported-registration")
                elif isinstance(dec, ast.Attribute) and isinstance(dec.value, ast.Name):
                    recv = dec.value.id
                    if recv not in info.apps and recv not in info.routers:
                        continue
                    if dec.attr in methods:
                        if fact == "tools" and recv in info.apps:
                            info.direct_tools.setdefault(recv, []).append(node.name)
                        elif fact == "routes":
                            raise ValueError("literal-path-required")
                        else:
                            raise ValueError("unsupported-registration")
        elif isinstance(node, ast.Expr):
            if isinstance(node.value, ast.Call):
                func = node.value.func
                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                    recv = func.value.id
                    if recv in info.apps or recv in info.routers:
                        if fact == "routes" and func.attr == "include_router":
                            edge = (recv, *_extract_include_router(node.value))
                            if edge not in info.includes:
                                info.includes.append(edge)
                        elif func.attr in imperative:
                            raise ValueError("unsupported-registration")
        elif _is_main_guard(node):
            continue
        elif isinstance(node, _COMPOUND_STMTS):
            for block in _iter_child_blocks(node):
                if _contains_tracked_activity(block, tracked(), info.imports, all_constructors, methods, fact):
                    raise ValueError("conditional-registration")
        else:
            continue
    return info


def _resolve_router_ref(current_path, ref, info, modules, get_info):
    parts = ref.split(".")
    if len(parts) == 1 and parts[0] in info.routers:
        return (current_path, parts[0])
    if modules is None or parts[0] not in info.import_bindings:
        return None
    kind, level, mod_name, attr = info.import_bindings[parts[0]]
    if level == 0:
        base_segs = []
    else:
        path_segs = current_path.split("/")
        pkg_segs = path_segs[:-1]
        up = level - 1
        if up > len(pkg_segs):
            return None
        base_segs = pkg_segs[:len(pkg_segs) - up]
    if kind == "import":
        full_segs = mod_name.split(".") + parts[1:]
    else:
        mod_segs = mod_name.split(".") if mod_name else []
        full_segs = base_segs + mod_segs + [attr] + parts[1:]
    if len(full_segs) < 2:
        return None
    target_mod_segs, router_attr = full_segs[:-1], full_segs[-1]
    mod_prefix = "/".join(target_mod_segs)
    for candidate in (f"{mod_prefix}.py", f"{mod_prefix}/__init__.py"):
        if candidate in modules:
            target_info = get_info(candidate)
            if router_attr in target_info.routers:
                return (candidate, router_attr)
    return None


def _expand_module(path, binding, modules, cache):
    def get_info(mod_path):
        if mod_path not in cache:
            cache[mod_path] = _analyze_module(modules[mod_path], binding)
        return cache[mod_path]

    info = get_info(path)
    fact = binding["fact"]
    if fact == "tools":
        result = []
        for app_name in sorted(info.apps):
            for tool_name in info.direct_tools.get(app_name, ()):
                result.append({"name": tool_name})
        return result

    if fact != "routes":
        raise ValueError("unsupported-registration")

    result = []

    def expand(cur_path, receiver, prefix, stack):
        cur_info = get_info(cur_path)
        for method, route_path in cur_info.direct_routes.get(receiver, ()):
            result.append({"method": method, "path": join_route_path(prefix, route_path)})
        for parent, child_ref, inc_prefix in cur_info.includes:
            if parent != receiver:
                continue
            resolved = _resolve_router_ref(cur_path, child_ref, cur_info, modules, get_info)
            if resolved is None:
                raise ValueError("unknown-router")
            if resolved in stack:
                raise ValueError("router-include-cycle")
            child_path, child_name = resolved
            child_info = get_info(child_path)
            child_prefix = _normalize_prefix(prefix, inc_prefix, child_info.routers[child_name])
            expand(child_path, child_name, child_prefix, stack | {resolved})

    for app_name in sorted(info.apps):
        expand(path, app_name, "", {(path, app_name)})
    return result


def registrations(module, binding):
    modules = {"<module>": module}
    return _expand_module("<module>", binding, modules, {})


def select_files(patterns, modules):
    selected = []
    seen = set()
    sorted_paths = sorted(modules)
    for entry in patterns:
        if not isinstance(entry, str):
            raise ValueError("invalid-file-pattern")
        if entry.endswith("/"):
            prefix = "" if entry == "./" else entry
            for path in sorted_paths:
                if path.startswith(prefix) and path.endswith(".py") and path not in seen:
                    seen.add(path)
                    selected.append(path)
        elif entry in modules and entry not in seen:
            seen.add(entry)
            selected.append(entry)
    return selected


def _resolve_pack_binding(pack, capability, shared_readers, conflicted):
    pack_reader = pack["rules"].get("bindings", {}).get("python.decorated-object/v1")
    if pack_reader and pack_reader.get("capability") == capability:
        return pack_reader
    if capability in conflicted:
        raise ValueError("conflicting-bindings")
    if capability not in shared_readers:
        raise ValueError("missing-reader")
    return shared_readers[capability]


def check(data):
    target_version = data.get("target_version")
    feature_version = None
    if target_version is not None:
        feature_version = parse_target_version(target_version)
        if feature_version is None:
            raise ValueError("unsupported-target-version")

    parse_kwargs = {"feature_version": feature_version} if feature_version is not None else {}
    modules = {
        f["path"]: ast.parse(f["content"], filename=f["path"], **parse_kwargs)
        for f in data["files"]
        if f["path"].endswith((".py", ".pyi"))
    }

    shared_readers = {}
    conflicted = set()
    for pack in data["rules"]:
        reader = pack["rules"].get("bindings", {}).get("python.decorated-object/v1")
        if reader:
            cap = reader["capability"]
            if cap in shared_readers and shared_readers[cap] != reader:
                conflicted.add(cap)
            else:
                shared_readers[cap] = reader

    declarations_cache = None

    def get_declarations():
        nonlocal declarations_cache
        if declarations_cache is None:
            declarations_cache = [
                {
                    "kind": "class" if isinstance(node, ast.ClassDef) else "function",
                    "name": node.name,
                    "path": path,
                }
                for path, module in sorted(modules.items())
                for node in module.body
                if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            ]
        return declarations_cache

    facts = {}
    for pack in data["rules"]:
        required = pack["rules"]["requires"]
        if not required:
            raise ValueError("missing-reader")
        value = {}
        for capability in required:
            if capability == "source.declarations/v1":
                value["declarations"] = get_declarations()
            else:
                binding = _resolve_pack_binding(pack, capability, shared_readers, conflicted)
                cache = {}
                rows = [
                    row
                    for path in select_files(binding["files"], modules)
                    for row in _expand_module(path, binding, modules, cache)
                ]
                key = binding["fact"]
                rows.sort(key=lambda r: (r.get("path", ""), r.get("method", ""), r.get("name", "")))
                value[key] = rows
        facts[pack["id"]] = {rule["id"]: value for rule in pack["rules"]["checks"]}
    return {"state": "complete", "facts": facts}


def main():
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    request = json.load(sys.stdin)
    if request["protocol"] != "lekalo/runtime/v1":
        raise ValueError("protocol")
    op = request["operation"]
    if op == "describe":
        result = {
            "id": "lekalo-python",
            "version": "0.2.0",
            "operations": ["check", "target.version"],
            "rules_api": ["lekalo/contract-rules/v1"],
            "capabilities": ["source.declarations/v1", "http.routes/v1", "mcp.tools/v1"],
            "binding_apis": ["python.decorated-object/v1"],
        }
    elif op == "target.version":
        version = request["input"]["version"]
        result = {"version": version, "supported": parse_target_version(version) is not None}
    elif op == "check":
        try:
            result = check(request["input"])
        except (ValueError, TypeError, SyntaxError, KeyError, RecursionError):
            result = {"state": "partial", "facts": {}}
    else:
        raise ValueError("operation")
    json.dump({"protocol": request["protocol"], "request_id": request["request_id"], "result": result}, sys.stdout)


if __name__ == "__main__":
    main()
