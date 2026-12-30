"""Pydantic v2 declarations, field contracts and statically provable handler bindings."""
import ast
import math
from collections import OrderedDict

from .frameworks import inputs, keywords, literal, name
from .protocol import digest
from .symbols import FUNCTION, dotted, first_line, parameters

LIMITATIONS = ["no-runtime-validation", "pydantic-v2-static-subset"]
PRIMITIVES = {"str": "string", "int": "integer", "bool": "boolean", "float": "number", "bytes": "bytes",
              "datetime.date": "date", "datetime.datetime": "datetime", "datetime.time": "time",
              "datetime.timedelta": "timedelta", "uuid.UUID": "uuid", "decimal.Decimal": "decimal"}
VALIDATORS = {"model_validator", "field_validator", "validator", "root_validator",
              "BeforeValidator", "AfterValidator", "WrapValidator", "PlainValidator"}
NUMERIC = {"ge", "gt", "le", "lt", "multiple_of", "min_length", "max_length"}
ALIASES = {"alias", "validation_alias", "serialization_alias"}
ROUTE = {"post", "get", "put", "patch", "delete", "head", "options", "trace", "api_route"}
UNKNOWN = object()


def scalar(expr):
    if isinstance(expr, ast.Constant) and expr.value is None:
        return None
    if isinstance(expr, ast.List) and not expr.elts:
        return []
    if isinstance(expr, ast.Dict) and not expr.keys:
        return {}
    val = literal(expr)
    if type(val) is float and math.isfinite(val):
        return int(val) if val.is_integer() else val
    if type(val) is int and -(1 << 63) <= val < (1 << 63):
        return val
    if type(val) is bool or isinstance(val, str) and len(val) <= 1024:
        return val
    return UNKNOWN


def path(f, node):
    ref = dotted(node)
    return name(f, node) if ref.split(".")[0] in f.aliases else f.module + "." + ref


def refs(schema, kind):
    if schema["kind"] == kind:
        yield schema[kind + "_native"]
    for field in ("item", "key", "value"):
        if field in schema:
            yield from refs(schema[field], kind)
    for variant in schema.get("variants", []):
        yield from refs(variant, kind)


def union(items):
    values = []
    for schema in items:
        for v in schema.get("variants", [schema]):
            if v not in values:
                values.append(v)
    return values[0] if len(values) == 1 else dict(kind="union", variants=values)


def has_unknown(schema):
    if schema["kind"] == "unknown":
        return True
    return (any(has_unknown(schema[key]) for key in ("item", "key", "value") if key in schema)
            or any(has_unknown(variant) for variant in schema.get("variants", [])))


class Models:
    def __init__(self, files, entries):
        self.files = files
        self.inventory = {s["native"] for e in entries for s in e["evidence"]["native_symbols"]}
        self.classes = {}
        self.aliases = {}
        self.enums = {}
        self.models = OrderedDict()
        self.pending = set()
        self.handlers = {}
        self.facts = []
        self.keys = set()
        self.shadowed = any(f.module.split(".")[0] == "pydantic" for f in files)
        self.partial = self.bounded = False
        self.work = 0

    def note(self, f, line, detail):
        f.unknown("pydantic-" + detail, line)
        self.partial = True
        self.bounded |= detail.endswith("-bound")

    def index(self):
        for f in self.files:
            if any(row["detail"] == "parse-error" for row in f.uncertainty):
                self.note(f, 1, "parse-error")
            for node in f.tree.body:
                if isinstance(node, ast.ImportFrom):
                    if (node.module or "").split(".")[0] == "pydantic" and self.shadowed:
                        self.note(f, node.lineno, "local-shadow")
                    if any(a.name == "*" for a in node.names):
                        self.note(f, node.lineno, "star-import")
                elif isinstance(node, ast.ClassDef):
                    key = f.module + "." + node.name
                    bases = [name(f, b) for b in node.bases]
                    if any(b in ("enum.Enum", "enum.IntEnum", "enum.StrEnum") for b in bases):
                        values = {}
                        for member in node.body:
                            if isinstance(member, ast.Assign) and isinstance(member.targets[0], ast.Name):
                                value = scalar(member.value)
                                if value is UNKNOWN:
                                    self.note(f, member.lineno, "dynamic-enum")
                                else:
                                    values[member.targets[0].id] = value
                        self.enums[key] = (f, node, values)
                    else:
                        self.classes[key] = f, node
                elif isinstance(node, FUNCTION):
                    self.handlers[f.module + "." + node.name] = (f, node)
                elif isinstance(node, ast.TypeAlias):
                    self.aliases[f.module + "." + node.name.id] = (f, node.value)
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    if name(f, node.annotation).endswith(".TypeAlias"):
                        self.aliases[f.module + "." + node.target.id] = (f, node.value)
                elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    self.aliases[f.module + "." + node.targets[0].id] = (f, node.value)

    def schema(self, f, expr, deps, options, depth=0, nested=False):
        self.work += 1
        if depth > 32 or self.work > 100_000:
            self.note(f, 1, "analysis-bound")
            return {"kind": "unknown"}

        def child(e, *, inner=False):
            return self.schema(f, e, deps, options, depth + 1, nested or inner)

        if isinstance(expr, ast.Constant):
            if expr.value is None:
                return dict(kind="primitive", primitive="null", strict=False)
            if isinstance(expr.value, str):
                try:
                    return child(ast.parse(expr.value, mode="eval").body)
                except (ValueError, SyntaxError, RecursionError):
                    return {"kind": "unknown"}
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            return union([child(e, inner=True) for e in (expr.left, expr.right)])
        if isinstance(expr, ast.Subscript):
            items = expr.slice.elts if isinstance(expr.slice, ast.Tuple) else [expr.slice]
            outer = name(f, expr.value).split(".")[-1]
            if not items:
                return {"kind": "unknown"}
            if outer == "Annotated":
                for meta in items[1:]:
                    if isinstance(meta, ast.Call) and name(f, meta.func).split(".")[-1] in VALIDATORS:
                        options["validator"] = True
                    elif isinstance(meta, ast.Call) and name(f, meta.func).endswith(".Field"):
                        # Only fieldSpec carries constraints in the evidence contract.
                        if nested or "field" not in options:
                            options["nested_metadata"] = True
                        else:
                            options["field"].update(keywords(meta))
                return child(items[0])
            if outer in ("Optional", "Union"):
                types = [child(item, inner=True) for item in items]
                if outer == "Optional":
                    types.append(dict(kind="primitive", primitive="null", strict=False))
                return union(types)
            if outer in ("list", "List") and len(items) == 1:
                return dict(kind="list", item=child(items[0], inner=True))
            if outer in ("dict", "Dict") and len(items) == 2:
                return dict(kind="dict", key=child(items[0], inner=True), value=child(items[1], inner=True))
            if outer == "Literal":
                values = [scalar(item) for item in items]
                if UNKNOWN not in values:
                    return dict(kind="literal", values=values)
        key = path(f, expr)
        ref = name(f, expr)
        if key in self.aliases:
            owner, rhs = self.aliases[key]
            deps.add(owner)
            return self.schema(owner, rhs, deps, options, depth + 1, nested)
        if key in self.enums:
            owner, node, values = self.enums[key]
            deps.add(owner)
            return dict(kind="enum", enum_native=owner.by_node[node]["native"], enum_name=node.name,
                        values=list(values.values()))
        if key in self.classes:
            model = self.model(key)
            if model:
                payload, sources = model
                deps.update(sources)
                return dict(kind="model", model_native=payload["model_native"], model_name=payload["name"])
        strict = ref.startswith("pydantic.") and ref.split(".")[-1].startswith("Strict")
        primitive = ref.split(".")[-1][6:].lower() if strict else ref
        if primitive in PRIMITIVES:
            return dict(kind="primitive", primitive=PRIMITIVES[primitive], strict=strict)
        return {"kind": "unknown"}

    def check_schema(self, f, line, schema, options):
        if has_unknown(schema):
            self.note(f, line, "unresolvable-annotation")
        if options.get("nested_metadata"):
            self.note(f, line, "nested-field-metadata")
        if options.get("validator"):
            self.note(f, line, "custom-validator")

    def field(self, f, node, strict, deps):
        line = node.lineno
        options = dict(field={})
        schema = self.schema(f, node.annotation, deps, options)
        self.check_schema(f, line, schema, options)
        # Keep null in nested unions. Only the outer field has a nullable flag.
        variants = schema.get("variants", [schema])
        non_null = [v for v in variants if v.get("primitive") != "null"]
        nullable = len(non_null) < len(variants)
        if nullable and non_null:
            schema = union(non_null)
        default = node.value
        kw = options["field"]
        if isinstance(default, ast.Call) and name(f, default.func) in ("pydantic.Field", "pydantic.fields.Field"):
            kw.update(keywords(default))
            default = default.args[0] if default.args else kw.get("default")
        result = dict(name=node.target.id, type=schema, nullable=nullable,
                      strict=strict or schema.get("strict", False))
        constraints = {}
        for key, expr in kw.items():
            value = scalar(expr)
            if key == "strict" and isinstance(value, bool):
                result["strict"] = value
            elif key in ALIASES and isinstance(value, str):
                result[key] = value
            elif key in NUMERIC and type(value) in (float, int) or key == "pattern" and isinstance(value, str):
                constraints[key] = value
            elif key in NUMERIC | ALIASES | {"pattern", "strict"}:
                self.note(f, line, "dynamic-constraint")
        if constraints:
            result["constraints"] = constraints
        kind = "none"
        if "default_factory" in kw:
            self.note(f, line, "default-factory")
            kind = "default-factory"
        elif default is not None and not (isinstance(default, ast.Constant) and default.value is Ellipsis):
            value = scalar(default)
            if isinstance(default, ast.Attribute):
                enum = self.enums.get(path(f, default.value))
                if enum:
                    value = enum[2].get(default.attr, UNKNOWN)
                    deps.add(enum[0])
            if value is UNKNOWN:
                self.note(f, line, "dynamic-default")
                kind = "dynamic"
            elif value is None:
                kind = "literal-none"
            else:
                kind = "literal"
                result["default_value"] = value
        result.update(required=kind == "none", default_kind=kind)
        return result, bool(options.get("validator"))

    def model(self, key):
        if key in self.models:
            return self.models[key]
        if key in self.pending or key not in self.classes:
            return None
        f, node = self.classes[key]
        if len(self.pending) >= 32 or len(self.models) >= 1024:
            self.note(f, node.lineno, "analysis-bound")
            return None
        self.pending.add(key)
        bases, deps, fields = [], {f}, {}
        verified = strict = validators = False
        for base in node.bases:
            ref = name(f, base)
            if ref in ("pydantic.BaseModel", "pydantic.main.BaseModel"):
                verified = not self.shadowed
            elif parent := self.model(path(f, base)):
                payload, inherited = parent
                verified = True
                bases.append(payload["model_native"])
                deps.update(inherited)
                fields.update({v["name"]: v for v in payload["fields"]})
                strict |= payload["strict"]
            elif ref.split(".")[-1] == "BaseModel":
                self.note(f, node.lineno, "lookalike-model")
        if not verified:
            self.pending.remove(key)
            return None
        if node.decorator_list:
            self.note(f, first_line(node), "class-decorator-unknown")
        for stmt in node.body:
            if isinstance(stmt, ast.Assign) and dotted(stmt.targets[0]) == "model_config":
                call = stmt.value
                if isinstance(call, ast.Call) and name(f, call.func).endswith(".ConfigDict"):
                    if "strict" in keywords(call):
                        v = literal(keywords(call)["strict"])
                        if type(v) is bool:
                            strict = v
                        else:
                            self.note(f, stmt.lineno, "dynamic-config")
                else:
                    self.note(f, stmt.lineno, "dynamic-config")
            elif isinstance(stmt, ast.ClassDef) and stmt.name == "Config":
                self.note(f, stmt.lineno, "legacy-config")
        for stmt in node.body:
            if isinstance(stmt, FUNCTION):
                for dec in stmt.decorator_list:
                    method = name(f, dec).split(".")[-1]
                    if method in VALIDATORS:
                        self.note(f, first_line(stmt), "custom-validator")
                        validators = True
                    elif method == "computed_field":
                        self.note(f, first_line(stmt), "computed-field")
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                if stmt.target.id.startswith("_") or stmt.target.id == "model_config":
                    continue
                if isinstance(stmt.annotation, ast.Subscript) and name(f, stmt.annotation.value).endswith(".ClassVar"):
                    continue
                if len(fields) >= 128:
                    self.note(f, stmt.lineno, "field-bound")
                    break
                field, custom = self.field(f, stmt, strict, deps)
                fields[field["name"]] = field
                validators |= custom
            elif isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name):
                if not stmt.targets[0].id.startswith("_") and stmt.targets[0].id != "model_config":
                    self.note(f, stmt.lineno, "unannotated-field")
        payload = dict(kind="model", name=node.name, bases=bases, fields=list(fields.values()),
                       definition_line=first_line(node), definition_path=f.path, strict=strict,
                       model_native=f.by_node[node]["native"],
                       limitations=LIMITATIONS + (["validators-uninterpreted"] if validators else []))
        self.pending.remove(key)
        self.models[key] = payload, deps
        return payload, deps

    def fact(self, f, line, payload, subject, ids, prefix, key, deps):
        if subject not in self.inventory or set(ids) - self.inventory or len(deps) > 64:
            self.note(f, line, "custody-bound")
        elif len(ids) > 16:
            self.note(f, line, "reference-bound")
        elif len(self.facts) >= 2048:
            self.note(f, line, "inventory-bound")
        else:
            slot = digest(key)[7:]
            if slot not in self.keys:
                self.keys.add(slot)
                self.facts.append(dict(subject=subject, key=slot, sources=inputs(deps), payload=payload,
                                       references={f"{prefix}-{i}": v for i, v in enumerate(sorted(ids))}))

    def binding(self, f, line, handler, direction, source, expr, param=None):
        if expr is None:
            return
        owner, fn = handler
        deps = {f, owner}
        options = {}
        schema = self.schema(f if source == "response-model" else owner, expr, deps, options)
        ids = sorted(set(refs(schema, "model")))
        if not ids:
            return
        self.check_schema(f, line, schema, options)
        native = owner.by_node[fn]["native"]
        payload = dict(kind="handler-binding", binding_line=line, binding_path=f.path, direction=direction,
                       handler_native=native, limitations=LIMITATIONS, model_natives=ids, schema=schema, source=source)
        if param:
            payload["parameter_name"] = param
        self.fact(f, line, payload, native, ids, "model", ["handler-binding", native, direction,
                                                          source, param or "", f.path, line], deps)

    def run(self):
        self.index()
        for key in self.classes:
            self.model(key)
        for key, (payload, deps) in self.models.items():
            ids = set(payload["bases"])
            for field in payload["fields"]:
                for kind in ("model", "enum"):
                    ids.update(refs(field["type"], kind))
            native = payload["model_native"]
            self.fact(self.classes[key][0], payload["definition_line"], payload, native, ids - {native},
                      "ref", ["model", native], deps)
        for f in self.files:
            for stmt in f.tree.body:
                if isinstance(stmt, FUNCTION):
                    handler = (f, stmt)
                    line = first_line(stmt)
                    for arg, _, _ in parameters(stmt.args):
                        self.binding(f, line, handler, "input", "parameter", arg.annotation, arg.arg)
                    response = [keywords(d)["response_model"] for d in stmt.decorator_list if isinstance(d, ast.Call)
                                and getattr(d.func, "attr", "") in ROUTE and "response_model" in keywords(d)]
                    if response:
                        for expr in response:
                            self.binding(f, line, handler, "output", "response-model", expr)
                    else:
                        self.binding(f, line, handler, "output", "return-annotation", stmt.returns)
                elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                    call = stmt.value
                    if getattr(call.func, "attr", "") == "add_api_route":
                        kw = keywords(call)
                        target = call.args[1] if len(call.args) > 1 else kw.get("endpoint")
                        handler = self.handlers.get(path(f, target))
                        if handler:
                            self.binding(f, stmt.lineno, handler, "output", "response-model", kw.get("response_model"))
        return self.facts, self.partial, self.bounded


def schemas(files, entries, profile):
    return Models(files, entries).run()
