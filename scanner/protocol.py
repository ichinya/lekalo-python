"""Admission, normalization and identity for the observed Python scanner."""
import hashlib
import json
import re
from dataclasses import dataclass

WIRE = "lekalo.target/v1"
VERSION = "0.1.1"
BASE = ["0.3.2", "0.6.4", "0.9.0", "0.9.1", "1.1.0"]
FAMILIES = {"fastapi-http", "fastmcp-tools", "pydantic-schemas", "http-calls"}
REQUIRED = {"protocol", "protocol_version", "operation", "project_root", "request_id"}
ALLOWED = REQUIRED | {"dry_run", "ir_path", "limits", "lint_request", "native_request",
                      "plan_id", "profile", "profile_capabilities", "profile_digest", "target"}


class Refused(ValueError):
    """A stable wire reason, without any project-specific data."""


def require(condition, reason="profile-invalid"):
    if not condition:
        raise Refused(reason)


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def hex_digest(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return "sha256:" + hex_digest(encode(value).encode())


def parse(text, reason):
    def pairs(rows):
        result = dict(rows)
        require(len(result) == len(rows), reason)
        return result

    def reject(_):
        raise Refused(reason)

    def validate(v, depth):
        if isinstance(v, (list, dict)):
            require(depth < 128, reason)
            for x in (v.values() if isinstance(v, dict) else v):
                validate(x, depth + 1)
        elif type(v) is int:
            require(-(1 << 63) <= v < (1 << 64), reason)

    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_float=reject, parse_constant=reject)
        validate(value, 0)
        encode(value).encode()
        return value
    except (ValueError, RecursionError):
        raise Refused(reason) from None


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def token(value):
    return matches("[a-z][a-z0-9-]{0,63}", value)


def logical(path):
    if not isinstance(path, str) or len(path) > 512:
        return False
    return all(matches(r"[a-z0-9._][a-z0-9._-]{0,63}", part)
               and not part.endswith(".")
               and not matches(r"(?:con|prn|aux|nul|com[1-9]|lpt[1-9])", part.split(".")[0])
               for part in path.split("/"))


def semantic(name):
    return matches(r"[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,191}", name)


def valid_digest(value):
    return matches("sha256:[0-9a-f]{64}", value)


def fields(obj, *names):
    return isinstance(obj, dict) and obj.keys() == set(names)


def flag(args, name, limit=8192):
    key = "--lekalo-" + name + "-json"
    if key not in args:
        return None
    profile = name == "project-profile"
    require(args.count(key) == 1, "profile-flag-duplicate" if profile else name + "-duplicate")
    i = args.index(key) + 1
    invalid = "profile-invalid" if profile else name + "-invalid"
    require(i < len(args), "profile-flag-value" if profile else invalid)
    require(len(args[i].encode()) <= limit, "profile-oversize" if profile else invalid)
    value = parse(args[i], invalid)
    require(isinstance(value, dict), invalid)
    return value


def policy(args):
    data = flag(args, "framework-policy")
    if data is None:
        return None
    reason = "framework-policy-invalid"
    require(fields(data, "schema", "providers", "version") and data["schema"] == "lekalo/framework-policy"
            and type(data["version"]) is int and data["version"] == 1, reason)
    providers = data["providers"]
    require(isinstance(providers, list) and len(providers) <= 16, reason)
    seen = set()
    enabled = False
    for row in providers:
        require(fields(row, "id", "state") and token(row["id"]) and row["id"] not in seen
                and row["state"] in ("enabled", "disabled"), reason)
        seen.add(row["id"])
        if row["state"] == "enabled":
            require(row["id"] == "fastapi", "framework-provider-unsupported")
            enabled = True
    return digest({"providers": providers}) if enabled else None


@dataclass
class Profile:
    document: dict
    policy: str | None
    pins: dict
    config: dict | None

    @property
    def roots(self):
        return self.document["readRoots"]

    def excludes(self, path):
        for exclusion in self.document["exclusions"]:
            base = exclusion.removesuffix("/**")
            if path == base or path.startswith(base + "/"):
                return True
        return False

    def bind(self, request):
        resolution = self.document.get("targetResolution")
        if resolution is None:
            require("profile_digest" not in request and "profile_capabilities" not in request,
                    "profile-resolution-missing")
        else:
            require("profile_digest" in request and "profile_capabilities" in request,
                    "profile-resolution-required")
            require(resolution["digest"] == request["profile_digest"], "profile-digest-mismatch")
            require(resolution["capabilities"] == request["profile_capabilities"], "profile-capabilities-mismatch")


def load(args):
    enabled = policy(args)
    pins = flag(args, "evidence-pins")
    if pins is not None:
        require(pins and pins.keys() <= FAMILIES and all(
            fields(v, "package_digest", "schema_digest") and all(map(valid_digest, v.values()))
            for v in pins.values()), "evidence-pins-invalid")
    config = flag(args, "http-calls-config", 65536)
    require(config is None or config.keys() <= {"surfaces", "wrappers"}, "http-calls-config-invalid")
    doc = flag(args, "project-profile", 16384)
    if doc is None:
        require(not (enabled or pins or config is not None), "profile-required")
        return None
    require(doc.keys() <= {"id", "mode", "target", "readRoots", "exclusions", "provenance",
                           "targetResolution", "localReference"})
    require(token(doc.get("id")) and doc.get("mode") == "observed" and doc.get("target") == "python")
    doc.pop("localReference", None)
    roots = doc.get("readRoots")
    require(isinstance(roots, list) and 1 <= len(roots) <= 64)
    paths = []
    for root in roots:
        require(isinstance(root, dict) and root.keys() <= {"kind", "path", "scope", "semanticModule"})
        path = root.get("path")
        require(logical(path) and root.get("kind") in ("tree", "file"))
        require(all(path != other and not path.startswith(other + "/") and not other.startswith(path + "/")
                    for other in paths))
        paths.append(path)
        root["scope"] = path + ("/**" if root["kind"] == "tree" else "")
        if "semanticModule" in root:
            require(matches("[a-z][a-z0-9_]{0,62}", root["semanticModule"]))
    exclusions = doc.setdefault("exclusions", [])
    require(isinstance(exclusions, list) and len(exclusions) <= 64 and
            all(isinstance(s, str) and len(s) <= 512 and logical(s.removesuffix("/**")) for s in exclusions))
    proof = doc.get("provenance")
    require(fields(proof, "origin", "revision", "disposition")
            and proof["origin"] in ("declared", "observed", "inferred")
            and proof["disposition"] in ("public-fixture", "user-confirmed", "unconfirmed")
            and isinstance(proof["revision"], str) and 1 <= len(proof["revision"]) <= 256)
    res = doc.get("targetResolution")
    if res is None:
        doc.pop("targetResolution", None)
    else:
        require(fields(res, "digest", "capabilities") and valid_digest(res["digest"]))
        caps = res["capabilities"]
        require(isinstance(caps, list) and 1 <= len(caps) <= 64)
        last = ""
        for cap in caps:
            require(fields(cap, "id", "support") and cap["support"] in ("full", "partial", "unsupported", "unknown"))
            name = cap["id"]
            require(isinstance(name, str) and last < name and len(name) <= 128 and
                    all(matches("[a-z0-9][a-z0-9_-]*", part) for part in name.split(".")))
            last = name
    return Profile(doc, enabled, pins or {}, config)


def versions(profile):
    return BASE + (["1.2.0"] if profile and profile.policy else []) + (["1.4.0"] if profile and profile.pins else [])


def admit(req, profile):
    require(isinstance(req, dict), "shape")
    require(req.keys() <= ALLOWED, "unknown-member")
    require(all(req.get(key) is not None for key in REQUIRED), "shape")
    require(req["protocol"] == WIRE, "token")
    require(req["protocol_version"] in versions(profile), "version")
    require(matches("req-[a-f0-9]{64}", req["request_id"]), "request-id")
    require(req["project_root"] == "." and ("ir_path" not in req or logical(req["ir_path"]))
            and all(k not in req or token(req[k]) for k in ("target", "profile")), "grammar")
    require("profile_digest" not in req or valid_digest(req["profile_digest"]), "bounds")
    require(isinstance(req.get("limits", {}), dict), "shape")
