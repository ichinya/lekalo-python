"""Public scan, binding and wire checks shared by Python evidence packages."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

PROJECT = ("--project", ".")
POLICY = {"schema": "lekalo/framework-policy", "version": 1,
          "providers": [{"id": "fastapi", "state": "enabled"}]}
QUERY_COMMANDS = ("observe inspect", "observe impact", "inspect", "impact", "context")


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def inventory(root):
    return {p.relative_to(root).as_posix(): digest(p.read_bytes()) for p in root.rglob("*") if p.is_file()}


def load(path):
    return json.loads(path.read_bytes())


def package(name, directory):
    return Path(os.environ.get(f"LEKALO_{name}_EVIDENCE_PACKAGE", directory)).resolve()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--validate-contracts", action="store_true")
    EvidenceCase.contracts = parser.parse_args().validate_contracts
    unittest.main(argv=[sys.argv[0]])


class EvidenceCase(unittest.TestCase):
    contracts = False

    def setUp(self):
        host = Path(sys.modules[type(self).__module__].__file__).resolve().parents[1]
        suffix = ".exe" if os.name == "nt" else ""
        self.cli_bin = Path(os.environ.get("LEKALO_BIN", host / f"target/debug/lekalo{suffix}")).resolve()
        default = host / "tests/external/lekalo-python/target/debug" / ("lekalo-target-python" + suffix)
        self.adapter = Path(os.environ.get("LEKALO_PYTHON_ADAPTER_BIN", default)).resolve()
        interpreter = os.environ.get("LEKALO_PYTHON_INTERPRETER")
        self.command = [Path(interpreter).resolve(), self.adapter] if interpreter else [self.adapter]
        self.schemas = Path(os.environ.get("LEKALO_TEST_CONTRACTS", host / "contracts"))
        self.fixture = host / "tests/fixtures/python-scan" / self.name
        temp = tempfile.TemporaryDirectory(prefix=f"lekalo-public-{self.name}-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.src = self.root / "src"
        self.model = self.root / "lekalo"
        self.index = self.root / ".lekalo/import/observed/index.json"
        self.profile = {
            "id": "standalone", "mode": "observed", "target": "python",
            "readRoots": [{"kind": "tree", "path": "src"}], "exclusions": [],
            "provenance": {"origin": "declared", "revision": self.name + "-public-gate",
                           "disposition": "public-fixture"},
        }
        shutil.copytree(self.fixture / "src", self.src)
        (self.root / "pyproject.toml").write_bytes(
            f'[project]\nname="{self.name}-fixture"\nversion="0.0.0"\n'.encode())
        self.originals = inventory(self.src)

    def cli(self, *args, expected=0):
        env = os.environ.copy()
        env.pop("LEKALO_PROJECT", None)
        proc = subprocess.run([self.cli_bin, "--json", *args], cwd=self.root, env=env,
                              capture_output=True, timeout=120)
        self.assertEqual(proc.returncode, expected, (args, proc.stdout, proc.stderr))
        self.assertLessEqual(max(len(proc.stdout), len(proc.stderr)), 16 * 1024 * 1024)
        return json.loads(proc.stdout.strip() or proc.stderr.strip())

    def adopt(self, project_id, modules):
        self.cli("init", "--adopt", "--target", "python", "--project-id", project_id, *PROJECT)
        for module in modules:
            if not (self.model / "modules" / module).exists():
                self.cli("module", "new", module, *PROJECT)
        for module, files in modules.items():
            for source, target in files.items():
                shutil.copyfile(self.fixture / source, self.model / "modules" / module / target)
        self.canonical = inventory(self.model)

    def check_unchanged(self):
        self.assertEqual(inventory(self.model), self.canonical)
        self.assertEqual(inventory(self.src), self.originals)

    def adapter_args(self, fastapi):
        args = ["--lekalo-project-profile-json", encode(self.profile).decode()]
        if fastapi:
            args.extend(["--lekalo-framework-policy-json", encode(POLICY).decode()])
        return args

    def scan(self, *, fastapi=False, expected=0):
        return self.cli("scan", "--target", "python", "--profile", "standalone", *PROJECT,
                        "--", *self.command, *self.adapter_args(fastapi), expected=expected)

    def pin(self, source, directory):
        target = self.root / directory
        shutil.copytree(source, target)
        files = {f: digest((target / f).read_bytes()) for f in ("lekalo.package.json", "payload.schema.json")}
        return {"source": "path:" + directory, "package_digest": digest(encode(files)),
                "schema_digest": files["payload.schema.json"]}

    def configure(self, producer, families, *, fastapi=False):
        program = digest(self.command[0].read_bytes())
        scan = {"target": "python", "profile": "standalone", "producer": producer,
                "program_digest": program, "entry_digest": digest(self.adapter.read_bytes())}
        if fastapi:
            scan["http_projection"] = "fastapi-http"
        scan["families"] = families
        (self.root / "lekalo.evidence.json").write_bytes(encode({
            "schema": "lekalo/evidence-config/v1", "scans": [scan],
        }))

    def repeated_scan(self, *, fastapi=False):
        summary = self.scan(fastapi=fastapi)
        self.assertEqual(summary["status"], "valid")
        cold = self.index.read_bytes()
        self.scan(fastapi=fastapi)
        self.assertEqual(self.index.read_bytes(), cold)
        return summary, json.loads(cold)

    def enable(self, family, source):
        self.assertEqual(self.scan()["status"], "valid")
        generic = load(self.index)
        self.assertEqual(generic["schema_version"], "lekalo/observed-index/v1.1.0")
        self.assertNotIn("evidence_groups", generic)
        self.producer = generic["adapter"]
        self.pinned = self.pin(source, self.name + "-evidence")
        self.configure(self.producer, {family: self.pinned})
        _, index = self.repeated_scan()
        self.assertEqual(index["schema_version"], "lekalo/observed-index/v1.3.0")
        group, = index["evidence_groups"]
        self.assertEqual(group["family"], family)
        self.assertEqual(group["coverage"], "complete")
        facts = [row["fact"] for row in group["facts"]]
        if self.contracts:
            from lekalo_contracts import check
            self.validate("observed-index", "1.3.0", index)
            schema = source / "payload.schema.json"
            for fact in facts:
                check(schema, fact["payload"])
            if family == "pydantic-schemas":
                check(schema, {**facts[0]["payload"], "extra": True}, accepted=False)
            pin = {key: self.pinned[key] for key in ("package_digest", "schema_digest")}
            self.validate("target-protocol", "1.4.0", self.wire("1.4.0", pins={family: pin}))
        return index, facts

    def wire(self, version, *, fastapi=False, pins=None):
        request = {"protocol": "lekalo.target/v1", "protocol_version": version, "operation": "scan",
                   "project_root": ".", "target": "python", "profile": "standalone",
                   "request_id": "req-" + "0" * 64}
        args = self.adapter_args(fastapi)
        if pins:
            args.extend(["--lekalo-evidence-pins-json", encode(pins).decode()])
        proc = subprocess.run([*self.command, *args], input=encode(request), cwd=self.root,
                              capture_output=True, timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertLessEqual(max(len(proc.stdout), len(proc.stderr)), 16 * 1024 * 1024)
        return json.loads(proc.stdout)

    def validate(self, name, version, instance, *, accepted=True):
        from lekalo_contracts import check
        check(self.schemas / f"{name}.schema.v{version}.json", instance, accepted=accepted)

    def propose(self):
        rows = self.cli("bindings", "propose", *PROJECT)["proposals"]
        return next((row for row in rows if row["symbol"] == self.symbol), None)

    def confirm(self, proposal, *, expected=0):
        return self.cli("bindings", "confirm", proposal["proposal"], *PROJECT, expected=expected)

    def audit(self, *, expected=0):
        return self.cli("bindings", "audit", *PROJECT, expected=expected)

    def check_stale(self, detail=None):
        diagnostics = self.audit(expected=1)["diagnostics"]
        self.assertTrue(any(d["id"] == "observed.stale-binding"
                            and d.get("data", {}).get("symbol") == self.symbol
                            and (detail is None or d["data"].get("detail") == detail)
                            for d in diagnostics), diagnostics)

    def check_confirmation(self, path, changed):
        accepted = self.index.read_bytes()
        proposed = self.propose()
        self.assertIsNotNone(proposed)
        self.assertIs(proposed["ambiguous"], False)
        original = path.read_bytes()
        self.assertNotEqual(original, changed)
        path.write_bytes(changed)
        self.confirm(proposed, expected=1)
        self.assertEqual(self.index.read_bytes(), accepted)
        path.write_bytes(original)
        self.confirm(proposed)
        self.audit()
        self.cli("validate", "--strict", *PROJECT)

    def queries(self, commands=QUERY_COMMANDS):
        for command in commands:
            extra = ["--budget", "4000"] if command == "context" else []
            out = self.cli(*command.split(), self.symbol, *extra, *PROJECT)
            self.assertIsInstance(out, dict)

    def partial(self, path, cases):
        original = path.read_bytes()
        for detail, code in cases.items():
            path.write_bytes(original + b"\n" + code.encode())
            self.scan()
            index = load(self.index)
            self.assertEqual(index["evidence_groups"][0]["coverage"], "partial", detail)
            self.assertIn(detail, [row["detail"] for row in index["native_uncertainty"]])
            self.check_partial(index, detail)
        path.write_bytes(original)

    def check_partial(self, index, detail):
        """Subclasses may check additional facts for individual uncertainty reasons."""

    def report(self, **fields):
        print(encode({"ok": True, "gate": "public-" + self.name + "-scan", **fields}).decode())
