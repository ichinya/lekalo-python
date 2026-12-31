"""Verify the standalone Python scanner without importing application modules."""
import argparse
import ast
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def verify(root):
    version = None
    modules = {p.stem: p for p in (root / "scanner").glob("*.py")}
    for path in [*modules.values(), root / "services/lekalo-python-discovery.py"]:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module] if node.module else [a.name for a in node.names]
                if node.level:
                    if node.level != 1 or any(n not in modules for n in names):
                        raise SystemExit(f"Unknown scanner dependency in {path}")
                    continue
            if any(name.split(".")[0] not in sys.stdlib_module_names for name in names):
                raise SystemExit(f"External dependency in {path}")
        if path == modules["protocol"]:
            for stmt in tree.body:
                if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "VERSION"
                                                         for t in stmt.targets):
                    version = ast.literal_eval(stmt.value)
    if not version:
        raise SystemExit("Missing scanner version")
    return version


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag")
    options = parser.parse_args()
    version = verify(ROOT)
    if options.tag is not None and options.tag != "v" + version:
        raise SystemExit("Release tag differs from the scanner version")
    print(json.dumps({"ok": True, "dependencies": 0, "version": version}, separators=(",", ":")))
