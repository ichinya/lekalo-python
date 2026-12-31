"""Read bounded syntax evidence using the standard Python AST. Never import project code."""
import ast
import json
import sys


_TYPE_ALIAS = getattr(ast, "TypeAlias", ())
_LOOP_STMTS = (ast.For, ast.AsyncFor, ast.While)
_WITH_STMTS = (ast.With, ast.AsyncWith)
_COND_STMTS = tuple(
    cls for cls in (ast.If, ast.Try, getattr(ast, "TryStar", None), getattr(ast, "Match", None))
    if cls is not None
)
_COMPOUND_STMTS = _LOOP_STMTS + _WITH_STMTS + _COND_STMTS
_IMPERATIVE_REG_METHODS = {
    "routes": {"add_api_route", "add_route"},
    "tools": {"add_tool"},
}
_ROUTE_BINDING_API = "python.decorated-routes/v2"
_SUPPORTED_BINDING_APIS = ("python.decorated-object/v1", "python.tool-registration/v1", _ROUTE_BINDING_API)
_LEGACY_ROUTE_SYNTAX = ("include_router", {"api_route"}, _IMPERATIVE_REG_METHODS["routes"])
_MAX_HELPER_DEPTH = 4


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


def _route_prefix(prefix):
    if prefix and (not prefix.startswith("/") or prefix.endswith("/")):
        raise ValueError("invalid-router-prefix")
    return prefix


def _target_names(node):
    if isinstance(node, ast.Name):
        yield node.id
    elif isinstance(node, (ast.Tuple, ast.List)):
        for elt in node.elts:
            yield from _target_names(elt)
    elif isinstance(node, ast.Starred):
        yield from _target_names(node.value)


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
        # Frozen v1 fallback; v2 requires an explicit routers list.
        router_constructors = {"fastapi.APIRouter"}
    else:
        router_constructors = set()
    return app_constructors, router_constructors


def _route_binding_syntax(binding):
    """Versioned, declarative route reader with no framework-name defaults."""
    keys = {"capability", "fact", "files", "constructors", "routers", "methods",
            "include_method", "unsupported_decorators", "unsupported_registrations"}
    if set(binding) != keys or binding["capability"] != "http.routes/v1" or binding["fact"] != "routes":
        raise ValueError("invalid-route-binding")
    def name_set(raw, *, dotted=False, empty=True):
        if not isinstance(raw, list) or (not empty and not raw):
            raise ValueError("invalid-route-binding")
        if any(not isinstance(x, str) or not all(p.isidentifier() for p in (x.split(".") if dotted else [x]))
               for x in raw) or len(raw) != len(set(raw)):
            raise ValueError("invalid-route-binding")
        return set(raw)
    files = binding["files"]
    if not isinstance(files, list) or not files or any(not isinstance(f, str) or not f for f in files):
        raise ValueError("invalid-route-binding")
    apps = name_set(binding["constructors"], dotted=True, empty=False)
    routers = name_set(binding["routers"], dotted=True)
    if apps & routers:
        raise ValueError("invalid-route-binding")
    methods = binding["methods"]
    if not isinstance(methods, dict) or not methods:
        raise ValueError("invalid-route-binding")
    names = name_set(list(methods))
    if any(not isinstance(v, str) or v not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE"}
           for v in methods.values()):
        raise ValueError("invalid-route-binding")
    include = binding["include_method"]
    if include is not None and (not isinstance(include, str) or not include.isidentifier()):
        raise ValueError("invalid-route-binding")
    if routers and include is None:
        raise ValueError("invalid-route-binding")
    dec = name_set(binding["unsupported_decorators"])
    reg = name_set(binding["unsupported_registrations"])
    if names & (dec | reg) or include in names | dec | reg:
        raise ValueError("invalid-route-binding")
    return include, dec, reg


def _tool_binding_methods(binding):
    raw_dec = binding.get("decorator_methods")
    if raw_dec is not None:
        decorator_methods = {raw_dec} if isinstance(raw_dec, str) else set(raw_dec)
    elif "methods" in binding:
        decorator_methods = set(binding["methods"].keys())
    else:
        decorator_methods = {"tool"}
    raw_reg = binding.get("register_methods")
    if raw_reg is not None:
        register_methods = {raw_reg} if isinstance(raw_reg, str) else set(raw_reg)
    else:
        register_methods = {"add_tool"}
    return decorator_methods, register_methods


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
    return _route_prefix(prefix)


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
    return ref, _route_prefix(prefix)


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


def _extract_tool_name_safe(dec, func_name):
    try:
        return _extract_tool_name(dec, func_name), None
    except ValueError as err:
        code = str(err)
        if code == "dynamic-decorator-options":
            return None, "dynamic-registration-options"
        return None, "dynamic-tool-name"


def _is_nonempty_str_const(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and bool(node.value)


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


def _contains_tracked_activity(stmts, tracked, imports, constructors, methods, fact, register_methods=None, route_syntax=_LEGACY_ROUTE_SYNTAX):
    imperative = set(register_methods) if register_methods is not None else _IMPERATIVE_REG_METHODS.get(fact, set())
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in stmt.decorator_list:
                target = dec.func if isinstance(dec, ast.Call) else dec
                if (isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and target.value.id in tracked
                        and (target.attr in methods or (fact == "routes" and target.attr in route_syntax[1]))):
                    return True
            continue
        if isinstance(stmt, ast.ClassDef):
            continue
        if isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if any(name in tracked for name in _target_names(tgt)):
                    return True
            if isinstance(stmt.value, ast.Call):
                if resolve_origin(stmt.value.func, imports) in constructors:
                    return True
                func = stmt.value.func
                if (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                        and func.value.id in tracked and (func.attr in imperative or (fact == "routes" and func.attr == route_syntax[0]))):
                    return True
        elif isinstance(stmt, ast.AnnAssign):
            if any(name in tracked for name in _target_names(stmt.target)):
                return True
            if isinstance(stmt.value, ast.Call):
                if resolve_origin(stmt.value.func, imports) in constructors:
                    return True
                func = stmt.value.func
                if (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                        and func.value.id in tracked and (func.attr in imperative or (fact == "routes" and func.attr == route_syntax[0]))):
                    return True
        elif isinstance(stmt, ast.AugAssign):
            if any(name in tracked for name in _target_names(stmt.target)):
                return True
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            func = stmt.value.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in tracked:
                if func.attr in imperative or (fact == "routes" and func.attr == route_syntax[0]):
                    return True
        elif isinstance(stmt, _COMPOUND_STMTS):
            for block in _iter_child_blocks(stmt):
                if _contains_tracked_activity(
                    block, tracked, imports, constructors, methods, fact, register_methods=imperative, route_syntax=route_syntax
                ):
                    return True
    return False


class _ModuleInfo:
    __slots__ = (
        "imports",
        "import_bindings",
        "apps",
        "routers",
        "direct_routes",
        "direct_tools",
        "direct_add_tools",
        "local_functions",
        "named_tools",
        "includes",
    )

    def __init__(self):
        self.imports = {}
        self.import_bindings = {}
        self.apps = set()
        self.routers = {}
        self.direct_routes = {}
        self.direct_tools = {}
        self.direct_add_tools = {}
        self.local_functions = {}
        self.named_tools = {}
        self.includes = {}


def _resolve_module_attr(current_path, ref, import_bindings, modules):
    """Resolve a dotted reference through module imports to `(target_path, attr_name)`."""
    if modules is None:
        return None
    parts = ref.split(".")
    if parts[0] not in import_bindings:
        return None
    kind, level, mod_name, attr = import_bindings[parts[0]]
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
    target_mod_segs, target_attr = full_segs[:-1], full_segs[-1]
    mod_prefix = "/".join(target_mod_segs)
    for candidate in (f"{mod_prefix}.py", f"{mod_prefix}/__init__.py"):
        if candidate in modules:
            return (candidate, target_attr)
    return None


def _is_tool_class(node, import_bindings, local_functions, named_tools):
    """Recognize the documented Tool shorthand or an imported FastMCP Tool."""
    ref = try_dotted(node)
    if not ref:
        return False
    root, *tail = ref.split(".")
    if root not in import_bindings:
        return ref == "Tool" and root not in local_functions and root not in named_tools
    kind, level, module, attr = import_bindings[root]
    if level or not module:
        return False
    if kind == "from":
        tail.insert(0, attr)
    return ".".join([module, *tail]) in {
        "fastmcp.Tool", "fastmcp.tools.Tool", "fastmcp.tools.tool.Tool",
        "mcp.server.fastmcp.tools.Tool", "mcp.server.fastmcp.tools.base.Tool",
    }


def _extract_literal_tool_expr(expr, local_functions, named_tools, current_path, import_bindings, modules, get_module_symbols):
    """Resolve a tool expression to `(literal_name, None)` or `(None, reason)`."""
    if isinstance(expr, ast.Name):
        sym = expr.id
        if sym in local_functions:
            return sym, None
        if sym in named_tools:
            return named_tools[sym], None
        resolved = _resolve_module_attr(current_path, sym, import_bindings, modules)
        if resolved is not None:
            tpath, tattr = resolved
            tfuncs, tnamed = get_module_symbols(tpath)
            if tattr in tfuncs:
                return tattr, None
            if tattr in tnamed:
                return tnamed[tattr], None
        return None, "dynamic-tool-name"

    if isinstance(expr, ast.Attribute):
        ref = try_dotted(expr)
        if ref is not None:
            resolved = _resolve_module_attr(current_path, ref, import_bindings, modules)
            if resolved is not None:
                tpath, tattr = resolved
                tfuncs, tnamed = get_module_symbols(tpath)
                if tattr in tfuncs:
                    return tattr, None
                if tattr in tnamed:
                    return tnamed[tattr], None
        return None, "dynamic-tool-name"

    if isinstance(expr, ast.Call):
        from_function = isinstance(expr.func, ast.Attribute) and expr.func.attr == "from_function"
        owner = expr.func.value if from_function else expr.func
        if not _is_tool_class(owner, import_bindings, local_functions, named_tools):
            return None, "dynamic-tool-name"
        if any(isinstance(a, ast.Starred) for a in expr.args):
            return None, "dynamic-registration-options"
        name_kw = None
        fn_kw = None
        for kw in expr.keywords:
            if kw.arg is None:
                return None, "dynamic-registration-options"
            if kw.arg == "name":
                name_kw = kw
            elif kw.arg == "fn":
                fn_kw = kw
        if name_kw is not None:
            if _is_nonempty_str_const(name_kw.value):
                return name_kw.value.value, None
            return None, "dynamic-tool-name"
        if from_function:
            if len(expr.args) >= 2:
                if _is_nonempty_str_const(expr.args[1]):
                    return expr.args[1].value, None
                return None, "dynamic-tool-name"
            fn_node = None
            if len(expr.args) == 1 and fn_kw is None:
                fn_node = expr.args[0]
            elif not expr.args and fn_kw is not None:
                fn_node = fn_kw.value
            if isinstance(fn_node, (ast.Name, ast.Attribute)):
                return _extract_literal_tool_expr(
                    fn_node, local_functions, named_tools, current_path, import_bindings, modules, get_module_symbols
                )
        return None, "dynamic-tool-name"

    return None, "dynamic-tool-name"


def _resolve_add_tool_call(call, local_functions, named_tools, current_path, import_bindings, modules, get_module_symbols):
    """Resolve `server.add_tool(...)` to `(literal_name, None)` or `(None, reason)`."""
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return None, "dynamic-registration-options"
    name_kw = None
    target_kw = None
    for kw in call.keywords:
        if kw.arg is None:
            return None, "dynamic-registration-options"
        if kw.arg == "name":
            name_kw = kw
        elif kw.arg in ("fn", "tool"):
            if target_kw is not None:
                return None, "dynamic-tool-name"
            target_kw = kw

    if name_kw is not None:
        if len(call.args) >= 2:
            return None, "dynamic-tool-name"
        if _is_nonempty_str_const(name_kw.value):
            return name_kw.value.value, None
        return None, "dynamic-tool-name"

    if len(call.args) >= 2:
        if _is_nonempty_str_const(call.args[1]):
            return call.args[1].value, None
        return None, "dynamic-tool-name"

    if len(call.args) == 1 and target_kw is None:
        target = call.args[0]
    elif not call.args and target_kw is not None:
        target = target_kw.value
    else:
        return None, "dynamic-tool-name"

    return _extract_literal_tool_expr(
        target, local_functions, named_tools, current_path, import_bindings, modules, get_module_symbols
    )


def _extract_module_symbols(module):
    """Collect top-level non-rebound function defs and literal-named tool bindings."""
    local_functions = {}
    named_tools = {}
    imports = {}
    import_bindings = {}

    def clear(name):
        local_functions.pop(name, None)
        named_tools.pop(name, None)
        imports.pop(name, None)
        import_bindings.pop(name, None)

    for node in module.body:
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                clear(local)
                if node.level == 0 and node.module:
                    imports[local] = f"{node.module}.{alias.name}"
                import_bindings[local] = ("from", node.level, node.module, alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                clear(local)
                target = alias.name if alias.asname else alias.name.split(".")[0]
                imports[local] = target
                import_bindings[local] = ("import", 0, target, None)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            clear(node.name)
            local_functions[node.name] = node
        elif isinstance(node, ast.ClassDef):
            clear(node.name)
        elif _TYPE_ALIAS and isinstance(node, _TYPE_ALIAS):
            clear(node.name.id)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = node.value
            for tgt in targets:
                for name in _target_names(tgt):
                    clear(name)
            if len(targets) == 1 and isinstance(targets[0], ast.Name) and isinstance(value, ast.Call):
                lit_name, err = _extract_literal_tool_expr(
                    value, local_functions, named_tools, "<local>", import_bindings, None, lambda _p: ({}, {})
                )
                if err is None and lit_name is not None:
                    named_tools[targets[0].id] = lit_name
        elif isinstance(node, ast.AugAssign):
            for name in _target_names(node.target):
                clear(name)
    return local_functions, named_tools


def _analyze_module(path, modules, binding, route_syntax):
    module = modules[path]
    app_constructors, router_constructors = _binding_constructors(binding)
    all_constructors = app_constructors | router_constructors
    methods = binding["methods"]
    fact = binding["fact"]
    register_methods = (
        _tool_binding_methods(binding)[1]
        if fact == "tools"
        else route_syntax[2] if fact == "routes" else _IMPERATIVE_REG_METHODS.get(fact, set())
    )
    info = _ModuleInfo()

    def tracked():
        return info.apps | info.routers.keys()

    def clear_name(name):
        if name in info.apps or name in info.routers:
            raise ValueError("rebound-name")
        info.imports.pop(name, None)
        info.import_bindings.pop(name, None)
        info.local_functions.pop(name, None)
        info.named_tools.pop(name, None)

    def maybe_record_add_tool(call):
        func = call.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            recv = func.value.id
            if recv in info.apps or recv in info.routers:
                if fact == "routes" and func.attr == route_syntax[0]:
                    # The call captures the current object, even if its alias is rebound later.
                    ref, prefix = _extract_include_router(call)
                    target = ((path, ref) if ref in info.routers else
                              _resolve_module_attr(path, ref, info.import_bindings, modules))
                    edge = (recv, target, prefix)
                    info.includes.setdefault(edge, (call.lineno, call.col_offset))
                    return True
                if fact == "tools" and recv in info.apps and func.attr in register_methods:
                    info.direct_add_tools.setdefault(recv, []).append(call)
                    return True
                if func.attr in register_methods:
                    raise ValueError("unsupported-registration")
        return False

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
                info.local_functions.pop(name, None)
                info.named_tools.pop(name, None)
                if origin in app_constructors:
                    info.apps.add(name)
                    info.direct_routes.setdefault(name, [])
                    info.direct_tools.setdefault(name, [])
                    info.direct_add_tools.setdefault(name, [])
                else:
                    prefix = _extract_router_prefix(value)
                    info.routers[name] = prefix
                    info.direct_routes.setdefault(name, [])
                return
        if isinstance(value, ast.Call):
            maybe_record_add_tool(value)
        for tgt in targets:
            for name in _target_names(tgt):
                clear_name(name)
        if fact == "tools" and len(targets) == 1 and isinstance(targets[0], ast.Name) and isinstance(value, ast.Call):
            lit_name, err = _extract_literal_tool_expr(
                value, info.local_functions, info.named_tools, "<local>", info.import_bindings, None, lambda _p: ({}, {})
            )
            if err is None and lit_name is not None:
                info.named_tools[targets[0].id] = lit_name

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
            info.local_functions[node.name] = node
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
                            route_path = _extract_route_path(dec)
                            info.direct_routes.setdefault(recv, []).append(
                                (methods[attr], route_path, (dec.lineno, dec.col_offset))
                            )
                        elif fact == "tools":
                            if recv not in info.apps:
                                continue
                            tool_name = _extract_tool_name(dec, node.name)
                            info.direct_tools.setdefault(recv, []).append(tool_name)
                        else:
                            raise ValueError("unsupported-registration")
                    elif fact == "routes" and attr in route_syntax[1]:
                        raise ValueError("unsupported-registration")
                elif isinstance(dec, ast.Attribute) and isinstance(dec.value, ast.Name):
                    recv = dec.value.id
                    if recv not in info.apps and recv not in info.routers:
                        continue
                    if fact == "routes" and dec.attr in route_syntax[1]:
                        raise ValueError("unsupported-registration")
                    if dec.attr in methods:
                        if fact == "tools" and recv in info.apps:
                            info.direct_tools.setdefault(recv, []).append(node.name)
                        elif fact == "routes":
                            raise ValueError("literal-path-required")
                        else:
                            raise ValueError("unsupported-registration")
        elif isinstance(node, ast.Expr):
            if isinstance(node.value, ast.Call):
                maybe_record_add_tool(node.value)
        elif isinstance(node, _COMPOUND_STMTS):
            for block in _iter_child_blocks(node):
                if _contains_tracked_activity(
                    block, tracked(), info.imports, all_constructors, methods, fact, register_methods=register_methods, route_syntax=route_syntax
                ):
                    raise ValueError("conditional-registration")
        else:
            continue
    return info


def _expand_module(path, binding, modules, cache, route_syntax=_LEGACY_ROUTE_SYNTAX):
    symbols_cache = {}

    def get_info(mod_path):
        if mod_path not in cache:
            cache[mod_path] = _analyze_module(mod_path, modules, binding, route_syntax)
        return cache[mod_path]

    def get_module_symbols(mod_path):
        if mod_path not in symbols_cache:
            symbols_cache[mod_path] = _extract_module_symbols(modules[mod_path])
        return symbols_cache[mod_path]

    info = get_info(path)
    fact = binding["fact"]
    if fact == "tools":
        result = []
        for app_name in sorted(info.apps):
            for tool_name in info.direct_tools.get(app_name, ()):
                result.append({"name": tool_name})
            for call in info.direct_add_tools.get(app_name, ()):
                tool_name, err = _resolve_add_tool_call(
                    call,
                    info.local_functions,
                    info.named_tools,
                    path,
                    info.import_bindings,
                    modules,
                    get_module_symbols,
                )
                if err is not None or tool_name is None:
                    raise ValueError(err or "literal-tool-name-required")
                result.append({"name": tool_name})
        return result

    if fact != "routes":
        raise ValueError("unsupported-registration")

    result = []

    def expand(cur_path, receiver, prefix, stack, included_at=None):
        # A router may be copied or retained by reference, depending on the
        # framework version. Later registrations cannot be asserted portably.
        def check_order(line):
            if included_at is not None and line > included_at:
                raise ValueError("late-router-registration")

        cur_info = get_info(cur_path)
        for method, route_path, line in cur_info.direct_routes.get(receiver, ()):
            check_order(line)
            result.append({"method": method, "path": prefix + route_path})
        for (parent, resolved, inc_prefix), line in cur_info.includes.items():
            if parent != receiver:
                continue
            check_order(line)
            if resolved is None:
                raise ValueError("unknown-router")
            if resolved in stack:
                raise ValueError("router-include-cycle")
            child_path, child_name = resolved
            child_info = get_info(child_path)
            if child_name not in child_info.routers:
                raise ValueError("unknown-router")
            child_prefix = prefix + inc_prefix + child_info.routers[child_name]
            expand(child_path, child_name, child_prefix, stack | {resolved},
                   line if cur_path == child_path else None)

    for app_name in sorted(info.apps):
        expand(path, app_name, "", {(path, app_name)})
    return result


def _child_context(parent_context, stmt):
    if isinstance(stmt, _LOOP_STMTS):
        return "loop"
    if isinstance(stmt, _WITH_STMTS):
        return "context-manager" if parent_context == "top-level" else parent_context
    return "loop" if parent_context == "loop" else "conditional"


def _unwrap_await(node):
    while isinstance(node, ast.Await):
        node = node.value
    return node


def _param_names(fn_def):
    names = {
        a.arg
        for a in (
            fn_def.args.posonlyargs
            + fn_def.args.args
            + fn_def.args.kwonlyargs
        )
    }
    if fn_def.args.vararg is not None:
        names.add(fn_def.args.vararg.arg)
    if fn_def.args.kwarg is not None:
        names.add(fn_def.args.kwarg.arg)
    return names


def _function_constructs_app(fn_def, module_imports, app_constructors):
    """Return True iff `fn_def` directly constructs a tracked `app_constructors` instance."""
    params = _param_names(fn_def)
    base_imports = {k: v for k, v in module_imports.items() if k not in params}

    def scan_stmts(stmts, local_imports):
        for stmt in stmts:
            if isinstance(stmt, ast.ImportFrom):
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    if stmt.level == 0 and stmt.module:
                        local_imports[local] = f"{stmt.module}.{alias.name}"
                    else:
                        local_imports.pop(local, None)
            elif isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    local = alias.asname or alias.name.split(".")[0]
                    target = alias.name if alias.asname else alias.name.split(".")[0]
                    local_imports[local] = target
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                val = _unwrap_await(stmt.value) if stmt.value is not None else None
                if isinstance(val, ast.Call) and resolve_origin(val.func, local_imports) in app_constructors:
                    return True
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for tgt in targets:
                    for name in _target_names(tgt):
                        local_imports.pop(name, None)
            elif isinstance(stmt, ast.Return) and stmt.value is not None:
                val = _unwrap_await(stmt.value)
                if isinstance(val, ast.Call) and resolve_origin(val.func, local_imports) in app_constructors:
                    return True
            elif isinstance(stmt, ast.AugAssign):
                for name in _target_names(stmt.target):
                    local_imports.pop(name, None)
            elif isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                local_imports.pop(stmt.name, None)
            elif isinstance(stmt, _COMPOUND_STMTS):
                for block in _iter_child_blocks(stmt):
                    if scan_stmts(block, dict(local_imports)):
                        return True
        return False

    return scan_stmts(fn_def.body, dict(base_imports))


def _bind_helper_app_params(fn_def, call, apps):
    """Map formal parameter names of `fn_def` to tracked receiver names passed in `call`."""
    args_spec = fn_def.args
    pos_params = [a.arg for a in args_spec.posonlyargs] + [a.arg for a in args_spec.args]
    kwonly_params = {a.arg for a in args_spec.kwonlyargs}
    bound = {}
    for idx, arg in enumerate(call.args):
        if isinstance(arg, ast.Name) and arg.id in apps and idx < len(pos_params):
            bound[pos_params[idx]] = apps[arg.id]
    for kw in call.keywords:
        if kw.arg is not None and isinstance(kw.value, ast.Name) and kw.value.id in apps:
            if kw.arg in pos_params or kw.arg in kwonly_params:
                bound[kw.arg] = apps[kw.value.id]
    return bound


def _collect_tool_registrations(selected_paths, binding, modules):
    """Analyze selected files for static and dynamic MCP tool registrations."""
    app_constructors, _ = _binding_constructors(binding)
    decorator_methods, register_methods = _tool_binding_methods(binding)

    symbols_cache = {}
    imports_cache = {}

    def get_module_symbols(mod_path):
        if mod_path not in symbols_cache:
            symbols_cache[mod_path] = _extract_module_symbols(modules[mod_path])
        return symbols_cache[mod_path]

    def get_module_imports(mod_path):
        if mod_path not in imports_cache:
            mod = modules[mod_path]
            imp = {}
            imp_bind = {}
            for node in mod.body:
                if isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        if alias.name == "*":
                            continue
                        local = alias.asname or alias.name
                        if node.level == 0 and node.module:
                            imp[local] = f"{node.module}.{alias.name}"
                        imp_bind[local] = ("from", node.level, node.module, alias.name)
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        local = alias.asname or alias.name.split(".")[0]
                        target = alias.name if alias.asname else alias.name.split(".")[0]
                        imp[local] = target
                        imp_bind[local] = ("import", 0, target, None)
            imports_cache[mod_path] = (imp, imp_bind)
        return imports_cache[mod_path]

    static_tools = []
    dynamic_registrations = []
    walked_factories = set()

    def record_registration(cur_path, lineno, receiver, mechanism, tool_name, err_reason, context):
        if err_reason is None and tool_name is not None and context == "top-level":
            static_tools.append({
                "name": tool_name,
                "path": cur_path,
                "line": lineno,
                "receiver": receiver,
                "mechanism": mechanism,
            })
        else:
            if err_reason is not None:
                reason = err_reason
            elif context == "loop":
                reason = "loop-registration"
            else:
                reason = "conditional-registration"
            dynamic_registrations.append({
                "path": cur_path,
                "line": lineno,
                "receiver": receiver,
                "mechanism": mechanism,
                "context": context,
                "reason": reason,
            })

    def resolve_factory_call(call, cur_path, local_functions, import_bindings):
        """If `call` invokes a module-level factory function constructing a tracked app, return `(path, fn_def)`."""
        func = call.func
        callee_path = None
        callee_def = None
        if isinstance(func, ast.Name) and func.id in local_functions:
            callee_path = cur_path
            callee_def = local_functions[func.id]
        else:
            ref = try_dotted(func)
            if ref is not None:
                resolved = _resolve_module_attr(cur_path, ref, import_bindings, modules)
                if resolved is not None:
                    tpath, tattr = resolved
                    tfuncs, _ = get_module_symbols(tpath)
                    if tattr in tfuncs:
                        callee_path = tpath
                        callee_def = tfuncs[tattr]
        if callee_def is None or callee_path is None:
            return None
        c_imp, _ = get_module_imports(callee_path)
        if _function_constructs_app(callee_def, c_imp, app_constructors):
            return (callee_path, callee_def)
        return None

    def walk_factory(f_path, f_def, f_imports, f_import_bindings, f_local_functions, f_named_tools, depth, call_stack):
        key = (f_path, f_def.name)
        if key in walked_factories or key in call_stack:
            return
        walked_factories.add(key)
        params = _param_names(f_def)
        next_imp = {k: v for k, v in f_imports.items() if k not in params}
        next_imp_bind = {k: v for k, v in f_import_bindings.items() if k not in params}
        next_funcs = {k: v for k, v in f_local_functions.items() if k not in params}
        next_named = {k: v for k, v in f_named_tools.items() if k not in params}
        walk_block(
            f_def.body,
            f_path,
            "top-level",
            {},
            next_imp,
            next_imp_bind,
            next_funcs,
            next_named,
            depth,
            call_stack | {key},
            allow_top_rebind=False,
        )

    def walk_block(
        stmts,
        cur_path,
        context,
        apps,
        imports,
        import_bindings,
        local_functions,
        named_tools,
        depth,
        call_stack,
        allow_top_rebind=False,
    ):
        def clear_local(name, allow_app_rebind):
            if name in apps:
                if not allow_app_rebind:
                    raise ValueError("rebound-name")
                apps.pop(name, None)
            imports.pop(name, None)
            import_bindings.pop(name, None)
            local_functions.pop(name, None)
            named_tools.pop(name, None)

        def inspect_call(call):
            func = call.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                recv = func.value.id
                if recv in apps and func.attr in register_methods:
                    tool_name, err_reason = _resolve_add_tool_call(
                        call, local_functions, named_tools, cur_path, import_bindings, modules, get_module_symbols
                    )
                    record_registration(
                        cur_path, call.lineno, apps[recv], func.attr, tool_name, err_reason, context
                    )
                    return True
            # Bounded helper call: local helpers (with or without explicit server arg) or
            # imported helpers passed a tracked server instance (`register_tools(server)`).
            if depth < _MAX_HELPER_DEPTH and apps:
                passes_app = any(
                    isinstance(a, ast.Name) and a.id in apps for a in call.args
                ) or any(
                    isinstance(kw.value, ast.Name) and kw.value.id in apps for kw in call.keywords
                )
                callee_path = None
                callee_def = None
                if isinstance(func, ast.Name) and func.id in local_functions:
                    callee_path = cur_path
                    callee_def = local_functions[func.id]
                elif passes_app:
                    ref = try_dotted(func)
                    if ref is not None:
                        resolved = _resolve_module_attr(cur_path, ref, import_bindings, modules)
                        if resolved is not None:
                            tpath, tattr = resolved
                            tfuncs, _ = get_module_symbols(tpath)
                            if tattr in tfuncs:
                                callee_path = tpath
                                callee_def = tfuncs[tattr]
                if callee_def is not None and callee_path is not None:
                    key = (callee_path, callee_def.name)
                    if key not in call_stack:
                        helper_apps = _bind_helper_app_params(callee_def, call, apps)
                        if callee_path == cur_path:
                            param_names = _param_names(callee_def)
                            next_apps = {k: v for k, v in apps.items() if k not in param_names}
                            next_apps.update(helper_apps)
                        else:
                            next_apps = helper_apps
                        if next_apps:
                            c_imp, c_imp_bind = get_module_imports(callee_path)
                            c_funcs, c_named = get_module_symbols(callee_path)
                            walk_block(
                                callee_def.body,
                                callee_path,
                                context,
                                dict(next_apps),
                                dict(c_imp),
                                dict(c_imp_bind),
                                dict(c_funcs),
                                dict(c_named),
                                depth + 1,
                                call_stack | {key},
                                allow_top_rebind=True,
                            )
                            return True
            return False

        for node in stmts:
            allow_rebind = context != "top-level" or allow_top_rebind
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name == "*":
                        raise ValueError("wildcard-import")
                    local = alias.asname or alias.name
                    clear_local(local, allow_app_rebind=allow_rebind)
                    if node.level == 0 and node.module:
                        imports[local] = f"{node.module}.{alias.name}"
                    import_bindings[local] = ("from", node.level, node.module, alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    clear_local(local, allow_app_rebind=allow_rebind)
                    target = alias.name if alias.asname else alias.name.split(".")[0]
                    imports[local] = target
                    import_bindings[local] = ("import", 0, target, None)
            elif isinstance(node, ast.ClassDef):
                clear_local(node.name, allow_app_rebind=allow_rebind)
            elif _TYPE_ALIAS and isinstance(node, _TYPE_ALIAS):
                clear_local(node.name.id, allow_app_rebind=allow_rebind)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                raw_value = node.value
                value = _unwrap_await(raw_value) if raw_value is not None else None
                if len(targets) == 1 and isinstance(targets[0], ast.Name) and isinstance(value, ast.Call):
                    origin = resolve_origin(value.func, imports)
                    if origin in app_constructors:
                        name = targets[0].id
                        if name in apps and not allow_rebind:
                            raise ValueError("rebound-name")
                        imports.pop(name, None)
                        import_bindings.pop(name, None)
                        local_functions.pop(name, None)
                        named_tools.pop(name, None)
                        apps[name] = name
                        continue
                    factory = resolve_factory_call(value, cur_path, local_functions, import_bindings)
                    if factory is not None:
                        f_path, f_def = factory
                        if depth < _MAX_HELPER_DEPTH:
                            if f_path == cur_path:
                                walk_factory(
                                    f_path, f_def, imports, import_bindings, local_functions, named_tools,
                                    depth + 1, call_stack,
                                )
                            else:
                                c_imp, c_imp_bind = get_module_imports(f_path)
                                c_funcs, c_named = get_module_symbols(f_path)
                                walk_factory(
                                    f_path, f_def, c_imp, c_imp_bind, c_funcs, c_named,
                                    depth + 1, call_stack,
                                )
                        name = targets[0].id
                        if name in apps and not allow_rebind:
                            raise ValueError("rebound-name")
                        imports.pop(name, None)
                        import_bindings.pop(name, None)
                        local_functions.pop(name, None)
                        named_tools.pop(name, None)
                        apps[name] = name
                        continue
                if isinstance(value, ast.Call):
                    inspect_call(value)
                for tgt in targets:
                    for name in _target_names(tgt):
                        clear_local(name, allow_app_rebind=allow_rebind)
                if (context == "top-level" and len(targets) == 1 and isinstance(targets[0], ast.Name)
                        and isinstance(value, ast.Call)):
                    lit_name, err = _extract_literal_tool_expr(
                        value, local_functions, named_tools, cur_path, import_bindings, modules, get_module_symbols
                    )
                    if err is None and lit_name is not None:
                        named_tools[targets[0].id] = lit_name
            elif isinstance(node, ast.AugAssign):
                for name in _target_names(node.target):
                    clear_local(name, allow_app_rebind=allow_rebind)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                clear_local(node.name, allow_app_rebind=allow_rebind)
                local_functions[node.name] = node
                for dec in node.decorator_list:
                    target = dec.func if isinstance(dec, ast.Call) else dec
                    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                        recv = target.value.id
                        if recv in apps and target.attr in decorator_methods:
                            tool_name, err_reason = _extract_tool_name_safe(dec, node.name)
                            record_registration(
                                cur_path, dec.lineno, apps[recv], "decorator", tool_name, err_reason, context
                            )
            elif isinstance(node, ast.Expr):
                call_val = _unwrap_await(node.value)
                if isinstance(call_val, ast.Call):
                    inspect_call(call_val)
            elif isinstance(node, ast.Return) and node.value is not None:
                call_val = _unwrap_await(node.value)
                if isinstance(call_val, ast.Call):
                    inspect_call(call_val)
            elif isinstance(node, _COMPOUND_STMTS):
                next_ctx = _child_context(context, node)
                for block in _iter_child_blocks(node):
                    walk_block(
                        block,
                        cur_path,
                        next_ctx,
                        dict(apps),
                        dict(imports),
                        dict(import_bindings),
                        dict(local_functions),
                        dict(named_tools),
                        depth,
                        call_stack,
                        allow_top_rebind=allow_top_rebind,
                    )

    module_envs = []
    for path in selected_paths:
        mod = modules[path]
        mod_imp = {}
        mod_imp_bind = {}
        mod_funcs = {}
        mod_named = {}
        walk_block(mod.body, path, "top-level", {}, mod_imp, mod_imp_bind, mod_funcs, mod_named, 0, set())
        module_envs.append((path, mod, mod_imp, mod_imp_bind, mod_funcs, mod_named))

    # Pass 2: analyze module-level factory functions that construct a tracked
    # FastMCP server internally (e.g. `def build_server(...) -> FastMCP:`),
    # skipping any factory already walked via a top-level call above.
    for path, mod, mod_imp, mod_imp_bind, mod_funcs, mod_named in module_envs:
        for node in mod.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if (path, node.name) in walked_factories:
                continue
            if _function_constructs_app(node, mod_imp, app_constructors):
                walk_factory(path, node, mod_imp, mod_imp_bind, mod_funcs, mod_named, 1, set())

    static_tools.sort(key=lambda r: (r["path"], r["line"], r["name"], r["receiver"], r["mechanism"]))
    dynamic_registrations.sort(
        key=lambda r: (r["path"], r["line"], r["receiver"], r["mechanism"], r["context"], r["reason"])
    )
    counts = {}
    for row in static_tools:
        counts[row["name"]] = counts.get(row["name"], 0) + 1
    duplicate_static_names = sorted(name for name, count in counts.items() if count > 1)
    static_count = len(static_tools)
    dynamic_count = len(dynamic_registrations)
    if dynamic_count == 0:
        uncertainty = "none"
    elif any(r["reason"] in ("dynamic-tool-name", "dynamic-registration-options") for r in dynamic_registrations):
        uncertainty = "dynamic-tool-names"
    else:
        uncertainty = "control-flow-dependent"

    return {
        "static_tools": static_tools,
        "dynamic_registrations": dynamic_registrations,
        "static_count": static_count,
        "dynamic_count": dynamic_count,
        "total_sites": static_count + dynamic_count,
        "duplicate_static_names": duplicate_static_names,
        "names_statically_known": dynamic_count == 0,
        "uncertainty": uncertainty,
    }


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


def _pack_bindings_for_capability(pack, capability):
    matches = []
    bindings = pack["rules"].get("bindings", {})
    for api in _SUPPORTED_BINDING_APIS:
        reader = bindings.get(api)
        if reader and reader.get("capability") == capability:
            matches.append((api, reader))
    if len(matches) > 1:
        raise ValueError("conflicting-bindings")
    return matches[0] if matches else None


def _resolve_pack_binding(pack, capability, shared_readers, conflicted):
    own = _pack_bindings_for_capability(pack, capability)
    if own is not None:
        return own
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
        bindings = pack["rules"].get("bindings", {})
        for api in _SUPPORTED_BINDING_APIS:
            reader = bindings.get(api)
            if reader:
                cap = reader["capability"]
                entry = (api, reader)
                if cap in shared_readers and shared_readers[cap] != entry:
                    conflicted.add(cap)
                else:
                    shared_readers[cap] = entry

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
                binding_api, binding = _resolve_pack_binding(pack, capability, shared_readers, conflicted)
                if binding_api == _ROUTE_BINDING_API:
                    route_syntax = _route_binding_syntax(binding)
                else:
                    route_syntax = _LEGACY_ROUTE_SYNTAX
                selected = select_files(binding["files"], modules)
                if binding_api == "python.tool-registration/v1" or capability == "mcp.tool-registrations/v1":
                    key = binding.get("fact", "tool_registrations")
                    value[key] = _collect_tool_registrations(selected, binding, modules)
                else:
                    cache = {}
                    rows = [
                        row
                        for path in selected
                        for row in _expand_module(path, binding, modules, cache, route_syntax)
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
            "version": "0.3.3",
            "operations": ["check", "target.version"],
            "rules_api": ["lekalo/contract-rules/v1"],
            "capabilities": [
                "source.declarations/v1",
                "http.routes/v1",
                "mcp.tools/v1",
                "mcp.tool-registrations/v1",
            ],
            "binding_apis": [
                "python.decorated-object/v1",
                "python.tool-registration/v1",
                _ROUTE_BINDING_API,
            ],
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
