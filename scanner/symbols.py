"""Static declarations and scoped reference edges. Project modules are never imported."""
import ast
import re
from collections import Counter, defaultdict

from .protocol import digest, encode, hex_digest, matches, semantic

FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)
DYNAMIC = {name: "dynamic-" + name for name in
           ("eval", "exec", "compile", "getattr", "setattr", "delattr", "globals", "locals", "vars")}
DYNAMIC.update(__import__="dynamic-import", import_module="dynamic-import")


def dotted(expr):
    parts = []
    while isinstance(expr, (ast.Attribute, ast.Call)):
        if isinstance(expr, ast.Call):
            expr = expr.func
        else:
            parts.append(expr.attr)
            expr = expr.value
    if isinstance(expr, ast.Name):
        return ".".join([expr.id, *reversed(parts)])
    return ""


def first_line(node):
    if getattr(node, "decorator_list", []):
        return node.decorator_list[0].lineno
    return node.lineno


def targets(node):
    if isinstance(node, (ast.Tuple, ast.List)):
        for child in node.elts:
            yield from targets(child)
    elif isinstance(node, ast.Starred):
        yield from targets(node.value)
    else:
        yield node


def parameters(args):
    positional = args.posonlyargs + args.args
    defaults = len(positional) - len(args.defaults)
    for i, arg in enumerate(positional):
        yield arg, i >= defaults, "posonly" if i < len(args.posonlyargs) else "regular"
    if args.vararg:
        yield args.vararg, False, "*"
    for arg, default in zip(args.kwonlyargs, args.kw_defaults):
        yield arg, default is not None, "kwonly"
    if args.kwarg:
        yield args.kwarg, False, "**"


class Source:
    def __init__(self, path, module, raw):
        self.path = path
        self.module = module
        self.digest = "sha256:" + hex_digest(raw)
        self.stub = path.endswith(".pyi")
        self.init = path.rsplit("/", 1)[-1] in ("__init__.py", "__init__.pyi")
        self.uncertainty = []
        self.truncated = False
        self.symbols = []
        self.by_node = {}
        self.forests = defaultdict(list)
        self.occurrences = Counter()
        self.refs = defaultdict(set)
        self.names = defaultdict(set)
        self.imports = []
        self.aliases = {}
        self.text = ""
        try:
            self.text = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        except UnicodeError:
            self.unknown("non-utf8-source")
        self.lines = self.text.split("\n")
        try:
            self.tree = ast.parse(self.text.removeprefix("\ufeff"), filename="<source>")
        except (SyntaxError, ValueError, RecursionError) as error:
            self.tree = ast.Module(body=[], type_ignores=[])
            self.unknown("parse-error", getattr(error, "lineno", None) or 1)
        self.root = self.add(None, module, "module", "static", None, None, [])
        self.block(self.tree.body, self.root, "module", None, False)
        self.resolve_imports()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                last = node.func.attr if isinstance(node.func, ast.Attribute) else dotted(node.func).split(".")[-1]
                if last in DYNAMIC:
                    self.unknown(DYNAMIC[last], node.lineno)

    def unknown(self, detail, line=None, kind="any-surface"):
        row = dict(kind=kind, path=self.path, source_digest=self.digest, detail=detail)
        if line:
            row["line"] = line
        self.uncertainty.append(row)
        return row

    def segment(self, expr):
        if expr is None:
            return None
        lines = self.lines[expr.lineno - 1:expr.end_lineno]
        if len(lines) == 1:
            return lines[0].encode()[expr.col_offset:expr.end_col_offset].decode()
        lines[0] = lines[0].encode()[expr.col_offset:].decode()
        lines[-1] = lines[-1].encode()[:expr.end_col_offset].decode()
        return "\n".join(lines)

    def add(self, node, name, family, slot, owner, carrier, parts):
        key = (name, family)
        native = "py1-" + hex_digest(encode(["lekalo.py.native.v1", self.path, name, family,
                                              slot, self.occurrences[key]]).encode())
        self.occurrences[key] += 1
        row = dict(native=native, qualified_name=name, path=self.path, family=family,
                   slot=slot, declaration_only=self.stub, line=first_line(node) if node else 1,
                   end_line=node.end_lineno if node else len(self.lines),
                   signature=digest(["lekalo.py.signature.v1", family, name, *parts]))
        if owner:
            row["member_of"] = owner["native"]
        self.by_node[node] = row
        self.symbols.append(row)
        self.forests[carrier or native].append(row)
        return row

    def record(self, node, carrier):
        for expr in ast.walk(node):
            if isinstance(expr, ast.Name):
                self.names[carrier].add(expr.id)
            elif isinstance(expr, ast.Call):
                name = dotted(expr.func)
                if semantic(name):
                    self.refs[carrier].add((name, "call", "low"))
            for key in ("annotation", "returns"):
                annotation = getattr(expr, key, None)
                if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
                    head = annotation.value.strip().split(".")[0]
                    if matches("[a-zA-Z0-9_]{1,128}", head):
                        self.names[carrier].add(head)

    def absolute(self, node):
        if not node.level:
            return node.module
        parts = self.module.split(".")
        pops = node.level - int(self.init)
        if pops >= len(parts):
            return None
        prefix = parts[:len(parts) - pops]
        return ".".join(prefix + ([node.module] if node.module else []))

    def import_stmt(self, node, carrier, conditional):
        base = None
        if isinstance(node, ast.ImportFrom):
            if any(alias.name == "*" for alias in node.names):
                self.unknown("star-import", node.lineno)
                return
            base = self.absolute(node)
            if not base:
                self.unknown("unresolved-relative-import", node.lineno)
        for alias in node.names:
            if isinstance(node, ast.ImportFrom) and not base:
                break
            target = base + "." + alias.name if base else alias.name
            local = alias.asname or alias.name.split(".")[0]
            if not carrier and not conditional:
                self.aliases[local] = target if alias.asname or base else local
            if semantic(target):
                row = target, "reference", "exact"
                if carrier:
                    self.refs[carrier].add(row)
                else:
                    self.imports.append((local, row))
        if conditional:
            self.unknown("conditional-import", node.lineno)

    def resolve_imports(self):
        uses = defaultdict(set)
        for carrier, names in self.names.items():
            for name in names:
                uses[name].add(carrier)
        for local, row in self.imports:
            for carrier in uses.get(local) or [None]:
                self.refs[carrier].add(row)

    def block(self, body, owner, scope, carrier, conditional):
        prefix = owner["qualified_name"] + "."
        for stmt in body:
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                self.import_stmt(stmt, carrier, conditional)
            elif isinstance(stmt, (ast.Global, ast.Nonlocal)):
                self.unknown(type(stmt).__name__.lower() + "-declaration", stmt.lineno)
            elif isinstance(stmt, (*FUNCTION, ast.ClassDef)):
                decorators = list(filter(None, map(dotted, stmt.decorator_list)))
                name = prefix + stmt.name
                if isinstance(stmt, ast.ClassDef):
                    bases = [self.segment(base) for base in stmt.bases]
                    bases.extend((kw.arg or "**") + "=" + self.segment(kw.value) for kw in stmt.keywords)
                    child = self.add(stmt, name, "class", "static", owner, carrier, [bases, decorators])
                    inner = "class"
                else:
                    if scope == "function":
                        name = prefix + "<locals>." + stmt.name
                    family = "method" if scope == "class" else "function"
                    if any(d == "property" or d.endswith((".getter", ".setter", ".deleter")) for d in decorators):
                        family = "property"
                    slot = "instance" if scope == "class" and not {"staticmethod", "classmethod"}.intersection(decorators) else "static"
                    params = [[arg.arg, self.segment(arg.annotation), default, kind in ("*", "**"), kind]
                              for arg, default, kind in parameters(stmt.args)]
                    parts = [slot, isinstance(stmt, ast.AsyncFunctionDef), params, self.segment(stmt.returns), decorators]
                    child = self.add(stmt, name, family, slot, owner, carrier, parts)
                    inner = "function"
                if not carrier:
                    self.record(stmt, child["native"])
                self.block(stmt.body, child, inner, carrier or child["native"], False)
            elif isinstance(stmt, getattr(ast, "TypeAlias", ())):
                child = self.add(stmt, prefix + stmt.name.id, "type-alias", "static", owner, carrier,
                                 [self.segment(stmt.value)])
                if not carrier:
                    self.record(stmt, child["native"])
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                lhs = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                declared = []
                for item in lhs:
                    for part in targets(item):
                        if isinstance(part, ast.Attribute) and isinstance(part.value, ast.Name):
                            if part.value.id not in {"self", "cls"}:
                                self.unknown("monkey-patch-candidate", part.lineno)
                        elif isinstance(part, ast.Name) and scope != "function":
                            kind = "property" if scope == "class" else "variable"
                            row = self.add(part, prefix + part.id, kind, "static", owner, carrier,
                                           [self.segment(getattr(stmt, "annotation", None))])
                            declared.append(row["native"])
                if not carrier:
                    for native in declared or [None]:
                        self.record(stmt, native)
            else:
                blocks, exprs = [], []
                if isinstance(stmt, (ast.If, ast.While, ast.For, ast.AsyncFor)):
                    exprs.append(stmt.test if isinstance(stmt, (ast.If, ast.While)) else stmt.iter)
                    blocks.extend([stmt.body, stmt.orelse])
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    exprs.extend(item.context_expr for item in stmt.items)
                    blocks.append(stmt.body)
                elif isinstance(stmt, (ast.Try, ast.TryStar)):
                    exprs.extend(h.type for h in stmt.handlers if h.type)
                    blocks.extend([stmt.body, *(h.body for h in stmt.handlers), stmt.orelse, stmt.finalbody])
                elif isinstance(stmt, ast.Match):
                    exprs.append(stmt.subject)
                    blocks.extend(case.body for case in stmt.cases)
                else:
                    exprs.append(stmt)
                if not carrier:
                    for expr in exprs:
                        self.record(expr, None)
                for block in blocks:
                    self.block(block, owner, scope, carrier, True)
