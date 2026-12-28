"""Independent checks for the JSON Schema subset used by the Python scan gates."""
from functools import lru_cache
import json

from jsonschema import Draft202012Validator
from referencing import Registry
from referencing.jsonschema import DRAFT202012

DRAFT = "https://json-schema.org/draft/2020-12/schema"
TYPED = {
    "object": {"properties", "required", "additionalProperties", "propertyNames",
               "minProperties", "maxProperties"},
    "array": {"items", "minItems", "maxItems", "uniqueItems"},
    "string": {"minLength", "maxLength", "pattern"},
    "number": {"minimum", "maximum"},
}
BRANCHES = {"if", "then", "else", "not"}
COMBINATORS = {"allOf", "anyOf", "oneOf"}
KEYWORDS = {
    "$schema", "$id", "$ref", "$defs", "title", "description", "type", "const", "enum",
    *BRANCHES, *COMBINATORS,
}.union(*TYPED.values())


def check_keywords(resolver, schema, inherited=None, names=frozenset()):
    """Reject misspellings and ignored constraints, including in unused definitions."""
    if isinstance(schema, bool):
        return
    unknown = schema.keys() - KEYWORDS
    if unknown:
        raise ValueError(f"Unknown contract keywords {sorted(unknown)}")
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            raise ValueError(f"Expected a local definition, got {ref}")
        resolver.lookup(ref)
    kind = schema.get("type", inherited)
    if isinstance(kind, list):
        if len(kind) != 2 or "null" not in kind:
            raise ValueError(f"Unsupported union {kind}")
        kind = next(t for t in kind if t != "null")
    if inherited and inherited != kind and (inherited, kind) != ("number", "integer"):
        raise ValueError(f"Incompatible type {kind} inside {inherited}")
    for expected, keywords in TYPED.items():
        used = keywords.intersection(schema)
        if used and kind != expected and (kind, expected) != ("integer", "number"):
            raise ValueError(f"{sorted(used)} require type {expected}")
    if ("if" in schema) != bool({"then", "else"}.intersection(schema)):
        raise ValueError("Incomplete conditional schema")
    properties = schema.get("properties", {})
    names = names.union(properties)
    missing = set(schema.get("required", [])) - names
    if missing:
        raise ValueError(f"Undeclared required properties {sorted(missing)}")
    for child in schema.get("$defs", {}).values():
        check_keywords(resolver, child)
    for child in properties.values():
        check_keywords(resolver, child)
    for key in ("additionalProperties", "propertyNames", "items"):
        if key in schema:
            check_keywords(resolver, schema[key])
    for key in BRANCHES.intersection(schema):
        check_keywords(resolver, schema[key], kind, names)
    for key in COMBINATORS.intersection(schema):
        for child in schema[key]:
            check_keywords(resolver, child, kind, names)


def compile_schema(schema):
    if schema.get("$schema") != DRAFT:
        raise ValueError("Expected a draft 2020-12 contract")
    Draft202012Validator.check_schema(schema)
    resolver = Registry().resolver_with_root(DRAFT202012.create_resource(schema))
    check_keywords(resolver, schema)
    return Draft202012Validator(schema)


@lru_cache(maxsize=16)
def validator(path):
    return compile_schema(json.loads(path.read_bytes()))


def check(path, instance, *, accepted=True):
    compiled = validator(path)
    if accepted:
        compiled.validate(instance)
    elif compiled.is_valid(instance):
        raise AssertionError(f"{path.name} accepted a negative fixture")
