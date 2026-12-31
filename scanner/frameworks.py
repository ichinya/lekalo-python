"""Evidence assembly shared by the framework analyzers."""
import ast
from .symbols import dotted


def inputs(files):
    return [dict(path=f.path, source_digest=f.digest) for f in sorted(set(files), key=lambda f: f.path)]


def name(file, expr):
    head, dot, suffix = dotted(expr).partition(".")
    return file.aliases.get(head, head) + dot + suffix


def literal(node):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        n = literal(node.operand)
        if type(n) in (float, int):
            return -n if isinstance(node.op, ast.USub) else n
    return None


def keywords(call):
    return {kw.arg: kw.value for kw in call.keywords}


def group(family, pins, facts, partial):
    return dict(family=family, **pins, facts=facts, coverage="partial" if partial else "complete")


def collect(profile, version, files, entries, bounded):
    groups = []
    if profile.policy:
        from .fastapi import Routes
        routes = Routes(files, profile.policy)
        facts = routes.run(entries, version == "1.4.0")
        bounded |= routes.bounded
        if version == "1.4.0":
            groups.append(group("fastapi-http", profile.pins["fastapi-http"], facts,
                                bounded or any(f.uncertainty for f in files)))
    partial = bounded or any(f.uncertainty for f in files)
    if version == "1.4.0":
        for family in ("fastmcp-tools", "http-calls", "pydantic-schemas"):
            if family not in profile.pins:
                continue
            if family == "fastmcp-tools":
                from .fastmcp import tools as analyze
            elif family == "http-calls":
                from .http_calls import calls as analyze
            else:
                from .pydantic import schemas as analyze
            facts, incomplete, capped = analyze(files, entries, profile)
            bounded |= capped
            groups.append(group(family, profile.pins[family], facts, partial or incomplete or bounded))
    return groups, bounded
