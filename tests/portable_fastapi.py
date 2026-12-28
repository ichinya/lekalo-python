"""Run a candidate runtime against the FastAPI package's own contract fixture."""

import argparse
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def check(runtime, rules, scratch, target_version):
    fixture = json.loads((rules / "test/portable-contract.json").read_bytes())
    package_id = json.loads((rules / "lekalo.package.json").read_bytes())["id"]
    project = scratch / "project"
    app = project / "app"
    app.mkdir(parents=True)
    component = {"path": "app", "runtime": f"path:{runtime}", "rules": [f"path:{rules}"]}
    if target_version:
        component["target_version"] = target_version
    (project / "lekalo.yaml").write_text(json.dumps({
        "schema": "lekalo/runtime-config/v1",
        "components": {"api": component},
    }))
    env = dict(os.environ, LEKALO_PACKAGE_HOME=str(scratch / "cache"))
    env.pop("LEKALO_PROJECT", None)
    env.pop("LEKALO_SERVICES", None)
    cli = [env.get("LEKALO_BIN", "lekalo"), "--json", "runtime"]
    source = app / fixture["path"]
    # Exercise non-ASCII wire data even when Windows pipes use a legacy code page.
    source.write_text(fixture["valid"] + "\n@app.get('/café')\ndef café(): pass\n", encoding="utf-8")

    def run(*args):
        return subprocess.check_output([*cli, *args], cwd=project, env=env)

    run("lock")
    run("lock", "--offline")
    run("check", "--component", "api")
    contract = json.loads(run("export", "--component", "api", "--package", package_id,
                              "--rule", "health-route"))["contract"]
    expected_routes = [{"method": "GET", "path": path} for path in ("/café", "/health")]
    if contract["fact"]["routes"] != expected_routes:
        raise ValueError(contract)
    for invalid in [fixture["invalid"], *(
        fixture["valid"].replace("/health", path) for path in ("health", "//health", "/health/")
    )]:
        source.write_text(invalid, encoding="utf-8")
        for args in (["check"], ["export", "--component", "api", "--package", package_id,
                                 "--rule", "health-route"]):
            result = subprocess.run([*cli, *args], cwd=project, env=env, capture_output=True)
            if result.returncode != 1:
                raise RuntimeError(f"expected rule rejection, got {result.returncode}: {result.stderr!r}")
            diagnostic, = json.loads(result.stderr)["diagnostics"]
            if (diagnostic["id"], diagnostic["data"]["rule"]) != ("runtime.rule-failed", "health-route"):
                raise ValueError(diagnostic)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path)
    parser.add_argument("--runtime-package", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--target-version")
    options = parser.parse_args()
    with TemporaryDirectory() as tmp:
        check(options.runtime_package.resolve(), options.rules.resolve(), Path(tmp).resolve(), options.target_version)
