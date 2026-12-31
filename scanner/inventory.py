"""Read the declared roots in stable order and assemble bounded symbol forests."""
import os
import stat
from pathlib import Path

from .protocol import encode, semantic
from .symbols import Source

MAX_FILES = 4096
MAX_FILE = 1 << 20
MAX_TOTAL = 16 << 20
MAX_ENTRIES = 10000
MAX_SYMBOLS = 10000
MAX_FOREST = 256


def readable(path):
    meta = path.lstat()
    if stat.S_ISLNK(meta.st_mode) or getattr(meta, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return None
    return meta.st_mode


def sources(profile):
    files, total, bounded = [], 0, False
    markers = set()

    def visit(path, root, depth):
        nonlocal bounded, total
        if depth > 24 or len(files) >= MAX_FILES or total >= MAX_TOTAL:
            bounded = True
            return
        logical = path.as_posix()
        if profile.excludes(logical):
            return
        try:
            mode = readable(path)
            if mode is None:
                return
            if stat.S_ISDIR(mode) and root["kind"] == "tree":
                for child in sorted(path.iterdir(), key=lambda p: p.name):
                    if child.name.startswith(".") or os.fsencode(child.name).decode(errors="ignore") != child.name:
                        continue
                    visit(child, root, depth + 1)
            elif stat.S_ISREG(mode) and path.suffix in (".py", ".pyi") and (depth or root["kind"] == "file"):
                with path.open("rb") as stream:
                    raw = stream.read(MAX_FILE + 1)
                if len(raw) > MAX_FILE or total + len(raw) > MAX_TOTAL:
                    bounded = True
                    return
                files.append((logical, root, raw))
                total += len(raw)
                if path.name in ("__init__.py", "__init__.pyi"):
                    markers.add(path.parent.as_posix())
        except OSError:
            return

    for root in profile.roots:
        path = Path(root["path"])
        try:
            if all(readable(p) is not None for p in reversed(path.parents)):
                visit(path, root, 0)
        except OSError:
            continue
    result = []
    for path, root, raw in sorted(files, key=lambda row: row[0]):
        base = root["path"]
        rel = path[len(base) + 1:] if path != base else path.rsplit("/", 1)[-1]
        parts = rel.rsplit(".", 1)[0].split("/")
        if parts[-1] == "__init__":
            parts.pop()
        if base in markers:
            parts.insert(0, base.rsplit("/", 1)[-1])
        module = ".".join(parts) or Path(path).parent.name or "__init__"
        result.append((Source(path, module, raw), root.get("semanticModule")))
    return result, bounded


def forest_for(file, sym):
    native = sym["native"]
    rows = file.forests[native]
    if len(rows) > MAX_FOREST:
        depths = {native: 0}
        for item in rows[1:]:
            depths[item["native"]] = depths[item["member_of"]] + 1
        rows = sorted(rows, key=lambda r: (r["line"], depths[r["native"]], r["native"]))[:MAX_FOREST]
        file.truncated = True
    result = [dict(sym), *rows[1:]]
    result[0].pop("member_of", None)
    return sorted(result, key=lambda r: r["native"])


def file_entries(file, version, module):
    old = version in ("0.3.2", "0.6.4")
    native = version.startswith("1.")
    if native:
        excluded = set()
        for row in file.symbols:
            name = row["qualified_name"]
            if (not name or len(name) > 256 or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in name)
                    or row.get("member_of") in excluded):
                excluded.add(row["native"])
        if excluded:
            file.truncated = True
            for key, rows in file.forests.items():
                file.forests[key] = [r for r in rows if r["native"] not in excluded]
    first = True
    for carrier, forest in file.forests.items():
        if not forest or (carrier == file.root["native"] and len(file.forests) > 1):
            continue
        row = forest[0]
        name = row["qualified_name"]
        proposed = (module + "." if module else "") + name
        if not semantic(proposed):
            proposed = (module or name.split(".")[0]) + ".python:" + carrier
        if not semantic(proposed):
            file.truncated = True
            continue
        detail = dict(n=carrier[:20] if old else carrier, s=proposed)
        if not old:
            detail.update(l=row["line"], q="medium")
        if file.stub:
            detail["q"] = "low"
        text = encode(detail)
        if old and len(text.encode()) > 128:
            file.truncated = True
            continue
        refs = file.refs[carrier].copy()
        if first:
            refs.update(file.refs[None])
        first = False
        ev = dict(signature=row["signature"])
        if refs:
            limit = 256 if native else 8
            file.truncated |= len(refs) > limit
            ev["references"] = [dict(target=t, role=r, confidence=c) for t, r, c in sorted(refs)[:limit]]
        if not old:
            ev["source_digest"] = file.digest
        if native:
            ev["native_symbols"] = forest_for(file, row)
        yield dict(detail=text, path=file.path, kind="entity", evidence=ev)
    if first and file.forests[file.root["native"]]:
        file.forests = {file.root["native"]: [file.root]}
        file.refs[None] = set().union(*file.refs.values())
        if len(file.symbols) > 1:
            file.symbols = [file.root]
            yield from file_entries(file, version, module)


def run(profile, version):
    inventory, bounded = sources(profile)
    entries, count = [], 0
    files = []
    for file, module in inventory:
        files.append(file)
        for entry in file_entries(file, version, module):
            n = len(entry["evidence"].get("native_symbols", []))
            if len(entries) >= MAX_ENTRIES or count + n > MAX_SYMBOLS:
                file.truncated = True
                break
            entries.append(entry)
            count += n
        if file.truncated:
            bounded = True
            file.unknown("native-inventory-bound")
    groups = []
    if profile.policy or profile.pins:
        from .frameworks import collect
        groups, bounded = collect(profile, version, files, entries, bounded)
    errors = {encode(v): v for f in files for v in f.uncertainty}
    rows = sorted(errors.values(), key=lambda r: (r["path"], r["kind"], r["detail"], r.get("line", 0), r["source_digest"]))
    result = dict(entries=entries, truncated=bounded or len(rows) > 4096)
    if version == "1.4.0":
        result["evidence_groups"] = sorted(groups, key=lambda group: group["family"])
    return result, rows[:4096]
