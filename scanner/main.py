"""One request on stdin or via file transport. The adapter identity covers the archive."""
import sys
from pathlib import Path

from . import inventory
from .protocol import WIRE, VERSION, Refused, admit, digest, encode, hex_digest, load, parse, versions


def envelope(req, adapter):
    return dict(protocol=WIRE, protocol_version=req.get("protocol_version"), request_id=req.get("request_id"),
                operation=req.get("operation"), evidence=dict(adapter=adapter), status="ok")


def failure(reply, code, message, category="invalid", detail=None):
    reply.update(status="error", error={"class": category, "code": code, "message": message})
    if detail:
        reply["error"]["detail"] = detail
    return reply


def dispatch(req, adapter, profile):
    reply = envelope(req, adapter)
    if req["operation"] == "describe":
        reply["capabilities"] = dict(
            adapter=adapter, capabilities={"scan.symbols": "full" if profile else "unsupported"},
            ir_versions=["0.2.16"], operations=["describe", "scan"] if profile else ["describe"],
            profiles=[profile.document["id"] if profile else "standalone"], progress=False,
            protocol_versions=versions(profile), read_scopes=sorted(r["scope"] for r in profile.roots) if profile else [],
            targets=["python"], transports=["file", "stdin"], write_scopes=[])
        return reply
    if req["operation"] != "scan":
        return failure(reply, "operation-unsupported", "the adapter implements describe and scan only", "unsupported")
    if not profile:
        return failure(reply, "profile-required", "scan requires an injected resolved project profile")
    if req.get("target", "python") != "python":
        return failure(reply, "target-mismatch", "the request targets a different adapter")
    if req.get("profile", profile.document["id"]) != profile.document["id"]:
        return failure(reply, "profile-mismatch", "the bound profile differs from the injected profile")
    try:
        profile.bind(req)
    except Refused as exc:
        return failure(reply, str(exc), "the bound target resolution differs from the injected snapshot")
    version = req["protocol_version"]
    if version == "1.4.0":
        if bool(profile.policy) != ("fastapi-http" in profile.pins):
            return failure(reply, "fastapi-policy-pins", "the FastAPI policy and evidence pin must be enabled together")
    elif bool(profile.policy) != (version == "1.2.0"):
        return failure(reply, "framework-protocol-required",
                       "FastAPI evidence requires explicit policy and protocol 1.2.0", "unsupported")
    try:
        reply["result"], errors = inventory.run(profile, version)
    except Refused as exc:
        return failure(reply, str(exc), "scan refused", "infrastructure")
    except (RecursionError, UnicodeError):
        return failure(reply, "source-invalid", "scan refused", "infrastructure")
    if version not in ("0.3.2", "0.6.4"):
        reply["evidence"]["scan_profile_digest"] = digest(profile.document)
    if version.startswith("1."):
        reply["evidence"]["native_uncertainty"] = errors
    return reply


def bound_detail(reply, found, ceiling):
    rows = [f"bytes:{found}:{ceiling}"]
    totals = dict.fromkeys(["references", "native-symbols", "http-routes", "evidence-groups", "native-uncertainty", "entries"], 0)
    paths = {}
    result = reply.get("result", {})
    for entry in result.get("entries", []):
        length = len(encode(entry).encode())
        totals["entries"] += length
        paths[entry["path"]] = paths.get(entry["path"], 0) + length
        for key in ("references", "native_symbols", "http_routes"):
            if key in entry["evidence"]:
                totals[key.replace("_", "-")] += len(encode(entry["evidence"][key]).encode())
    for item, key in [(result, "evidence_groups"), (reply["evidence"], "native_uncertainty")]:
        if key in item:
            totals[key.replace("_", "-")] = len(encode(item[key]).encode())
    section = max(reversed(totals), key=totals.get)
    if totals[section]:
        rows.append(f"section:{section}:{totals[section]}")
    if paths:
        largest = max(sorted(paths), key=paths.get)
        rows.append("scan-inventory-bound:" + hex_digest(largest.encode()) + ":1")
    return rows


def read_request(args):
    limit = 1 << 20
    try:
        if "--lekalo-request-file" in args:
            with open(args[args.index("--lekalo-request-file") + 1], "rb") as file:
                data = file.read(limit + 1)
        else:
            data = sys.stdin.buffer.read(limit + 1)
            if not data:
                raise Refused("transport-unreadable")
        if len(data) > limit:
            raise Refused("request-oversize")
        return parse(data.decode(), "request-not-json")
    except (OSError, UnicodeError, IndexError):
        raise Refused("transport-unreadable") from None


def main():
    args = sys.argv[1:]
    adapter = dict(id="lekalo-target-python", version=VERSION,
                   digest="sha256:" + hex_digest(Path(sys.argv[0]).read_bytes()))
    req = {}
    try:
        profile = load(args)
        req = read_request(args)
        admit(req, profile)
    except Refused as exc:
        reply = failure(envelope(req if isinstance(req, dict) else {}, adapter), "request-refused", str(exc))
        sys.stdout.buffer.write(encode(reply).encode())
        return 0
    reply = dispatch(req, adapter, profile)
    data = encode(reply).encode()
    ceiling = req.get("limits", {}).get("max_output_bytes")
    if type(ceiling) is not int or ceiling < 0:
        ceiling = 8 << 20
    ceiling = min(ceiling, 8 << 20)
    if len(data) > ceiling:
        refusal = failure(envelope(req, adapter), "outcome-failed-scan-inventory-bound",
                          "the scan response exceeded the declared output bound; narrow readRoots or add exclusions",
                          "infrastructure", bound_detail(reply, len(data), ceiling))
        data = encode(refusal).encode()
        if len(data) > ceiling:
            return 1
    sys.stdout.buffer.write(data)
    return 0
