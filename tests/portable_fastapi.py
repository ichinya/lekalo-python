"""Run a candidate runtime against the FastAPI package's own contract fixture."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def check(rules, scratch):
    runtime = Path(__file__).resolve().parents[1]
    fixture = json.loads((rules / "test/portable-contract.json").read_text())
    project = scratch / "project"
    app = project / "app"
    app.mkdir(parents=True)
    (project / "lekalo.yaml").write_text(json.dumps({
        "schema": "lekalo/runtime-config/v1",
        "components": {"api": {
            "path": "app", "runtime": f"path:{runtime}", "rules": [f"path:{rules}"],
        }},
    }))
    env = dict(os.environ, LEKALO_PACKAGE_HOME=str(scratch / "cache"))
    env.pop("LEKALO_PROJECT", None)
    env.pop("LEKALO_SERVICES", None)
    cli = [env.get("LEKALO_BIN", "lekalo"), "--json", "runtime"]
    source = app / fixture["path"]
    source.write_text(fixture["valid"])
    for operation in ("lock", "check"):
        subprocess.run([*cli, operation], cwd=project, env=env, check=True, stdout=subprocess.DEVNULL)
    source.write_text(fixture["invalid"])
    result = subprocess.run([*cli, "check"], cwd=project, env=env, capture_output=True)
    if result.returncode != 1:
        raise RuntimeError(f"expected rule rejection, got {result.returncode}: {result.stderr!r}")
    diagnostic, = json.loads(result.stderr)["diagnostics"]
    if (diagnostic["id"], diagnostic["data"]["rule"]) != ("runtime.rule-failed", "health-route"):
        raise ValueError(diagnostic)


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        check(Path(sys.argv[1]).resolve(), Path(tmp))
