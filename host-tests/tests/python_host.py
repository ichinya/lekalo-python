"""Public Python scanner acceptance checks for a staged integration host."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SUFFIX = ".exe" if os.name == "nt" else ""
HOST = Path(os.environ.get("LEKALO_BIN", ROOT / "target/debug" / ("lekalo" + SUFFIX))).resolve()
ADAPTER = Path(os.environ.get(
    "LEKALO_PYTHON_ADAPTER_BIN",
    ROOT / "tests/external/lekalo-python/target/debug" / ("lekalo-target-python" + SUFFIX),
)).resolve()
INTERPRETER = os.environ.get("LEKALO_PYTHON_INTERPRETER")
COMMAND = [Path(INTERPRETER).resolve(), ADAPTER] if INTERPRETER else [ADAPTER]
FIXTURES = ROOT / "tests/fixtures"
SCAN = FIXTURES / "python-scan"
STANDALONE = SCAN / "standalone"
PROFILE = (STANDALONE / "profile.compact.json").read_text(encoding="utf-8").strip()
PROJECT = ["--project", "."]
SCAN_ARGS = ["scan", "--target", "python", "--profile", "standalone", *PROJECT]


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def inventory(root):
    return {p.relative_to(root): hashlib.sha256(p.read_bytes()).digest()
            for p in root.rglob("*") if p.is_file()}


class PythonHost(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="lekalo-python-host-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.index = self.root / ".lekalo/import/observed/index.json"

    def project(self, module):
        shutil.copytree(FIXTURES / "loader/valid-zero-modules/lekalo", self.root / "lekalo")
        directory = self.root / "lekalo/modules" / module
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "module.yaml").write_bytes(encode({
            "schema_version": "0.2.16",
            "definitions": [{"id": module, "kind": "module", "version": 1}],
        }).encode())
        shutil.copyfile(STANDALONE / "pyproject.toml", self.root / "pyproject.toml")
        (self.root / "src").mkdir()

    def standalone(self):
        for name in ("pyproject.toml", "profile.json"):
            shutil.copyfile(STANDALONE / name, self.root / name)
        shutil.copytree(STANDALONE / "src", self.root / "src")

    def cli(self, *args, expected=0):
        proc = subprocess.run([HOST, *args], cwd=self.root, capture_output=True, timeout=120)
        self.assertEqual(proc.returncode, expected, (args[:4], proc.stdout, proc.stderr))
        self.assertLessEqual(max(len(proc.stdout), len(proc.stderr)), 16 * 1024 * 1024)
        return json.loads(proc.stdout.strip() or proc.stderr.strip())

    def scan(self, profile=PROFILE, *, expected=0, policy=None):
        args = [*SCAN_ARGS, "--json", "--", *COMMAND, "--lekalo-project-profile-json", profile]
        if policy:
            args.extend(["--lekalo-framework-policy-json", encode(policy)])
        return self.cli(*args, expected=expected)

    def test_identifiers(self):
        parent = self.root
        for identifier in ("привет", "a" * 185, "a" * 186, "a" * 249):
            with self.subTest(length=len(identifier)), tempfile.TemporaryDirectory(dir=parent) as case:
                self.root = Path(case)
                self.project("sample")
                code = f"def {identifier}():\n    pass\ndef healthy():\n    pass\n"
                (self.root / "src/sample.py").write_bytes(code.encode())
                result = self.scan()
                self.assertEqual(result["status"], "valid")
                self.assertEqual(result["symbols"], 2)

    def test_semantic_module(self):
        self.project("inventory")
        source = b"def reserve():\n    pass\n"
        path = self.root / "src/services.py"
        path.write_bytes(source)
        launch = json.loads(PROFILE)
        root = next(r for r in launch["readRoots"] if r["path"] == "src")
        root["semanticModule"] = "missing"
        rejection = self.scan(encode(launch), expected=1)
        self.assertIn("observed.unknown-module", rejection["reasonCodes"])
        root["semanticModule"] = "inventory"
        summary = self.scan(encode(launch))
        self.assertEqual(summary["symbols"], 1)
        self.assertEqual(summary["inferred"], 1)
        self.assertEqual(summary["confirmed"], 0)
        index = json.loads(self.index.read_bytes())
        self.assertEqual([s["id"] for s in index["symbols"]], ["inventory.services.reserve"])
        self.assertEqual([s["qualified_name"] for s in index["native_symbols"]], ["services.reserve"])
        self.assertEqual(path.read_bytes(), source)

    def test_large_module(self):
        self.project("api")
        directory = self.root / "src/api"
        directory.mkdir()
        (directory / "__init__.py").write_bytes(b"from .routes import app\n")
        lines = [
            "from fastapi import FastAPI",
            *(f"from app.services.mod_{i} import Service_{i}" for i in range(40)),
            "app = FastAPI()",
        ]
        for i in range(180):
            lines.extend([
                f'@app.get("/api/v1/items/{i}")',
                f"def handle_item_{i}(item_id: str, limit: int = 10) -> dict:",
                f"    return Service_{i % 40}.fetch_item_{i}(item_id, limit)",
            ])
        routes = ("\n".join(lines) + "\n").encode()
        (directory / "routes.py").write_bytes(routes)
        generic = self.scan()
        self.assertEqual(generic["status"], "valid")
        self.assertEqual(generic["symbols"], 182)
        first = self.index.read_bytes()
        self.assertLess(len(first), 1024 * 1024)
        self.scan()
        self.assertEqual(self.index.read_bytes(), first)
        fastapi = self.scan(policy={
            "schema": "lekalo/framework-policy", "version": 1,
            "providers": [{"id": "fastapi", "state": "enabled"}],
        })
        self.assertEqual(fastapi["status"], "valid")
        self.assertEqual(fastapi["symbols"], 182)
        self.assertEqual(fastapi["endpoints"], 180)
        self.assertLess(self.index.stat().st_size, 1536 * 1024)
        self.assertEqual((directory / "routes.py").read_bytes(), routes)

    def test_standalone_without_model(self):
        self.standalone()
        report = self.cli("adapter", "test", "--json", "--report", "json", "--repeats", "1",
                          "--", *COMMAND, "--lekalo-project-profile-json", PROFILE)["report"]
        self.assertEqual(report["verdict"], "pass")
        self.assertGreater(report["counts"]["pass"], 0)
        self.assertEqual(report["counts"]["fail"], 0)
        self.assertIn("structure.document-missing", self.scan(expected=1)["reasonCodes"])

    def test_public_scan(self):
        self.standalone()
        originals = inventory(self.root)
        profile = encode(json.loads((self.root / "profile.json").read_bytes()))
        adapter = ["--", *COMMAND, "--lekalo-project-profile-json", profile]

        def cli(*args, expected=0):
            return self.cli("--json", *args, expected=expected)

        def scan():
            return cli(*SCAN_ARGS, *adapter)

        def audit(expected=0):
            cli("bindings", "audit", *PROJECT, expected=expected)

        def proposals():
            return cli("bindings", "propose", *PROJECT)["proposals"]

        def total():
            results = proposals()
            self.assertIn("shop.orders.total", [row["symbol"] for row in results])
            return next(row for row in results if row["symbol"] == "shop.orders.total")

        cli("init", "--adopt", "--target", "python", "--project-id", "python_shop", *PROJECT)
        shop = self.root / "lekalo/modules/shop"
        if not shop.exists():
            cli("module", "new", "shop", *PROJECT)
        shutil.copyfile(SCAN / "model/entities.yaml", shop / "entities.yaml")
        model = inventory(self.root / "lekalo")
        cold = scan()
        self.assertEqual(cold["status"], "valid")
        initial = self.index.read_bytes()
        self.assertEqual(scan()["revision"], cold["revision"])
        self.assertEqual(self.index.read_bytes(), initial)
        selected = total()
        self.assertIs(selected["ambiguous"], False)
        confirmed = cli("bindings", "confirm", selected["proposal"], *PROJECT)
        self.assertEqual(confirmed["symbol"], selected["symbol"])
        self.assertEqual(confirmed["binding"], "confirmed")
        self.assertEqual(confirmed["state"], "current")
        audit()
        cli("validate", "--strict", *PROJECT)
        for args in (["observe", "inspect"], ["observe", "impact"], ["inspect"], ["impact"], ["context"]):
            extra = ["--budget", "4000"] if args == ["context"] else []
            cli(*args, selected["symbol"], *extra, *PROJECT)
        self.assertEqual(inventory(self.root / "lekalo"), model)
        for path, digest in originals.items():
            self.assertEqual(hashlib.sha256((self.root / path).read_bytes()).digest(), digest, path)

        source = self.root / "src/shop/orders.py"
        original = source.read_bytes()
        source.write_bytes(original + b"\n# body-only change\n")
        audit(1)
        scan()
        audit()
        source.write_bytes(original.replace(b"tax: bool = True", b"tax: bool = True, precision: int = 2"))
        audit(1)
        scan()
        fresh = total()
        self.assertNotEqual(fresh["proposal"], selected["proposal"])
        accepted = self.index.read_bytes()
        source.write_bytes(source.read_bytes() + b"\n# changed after review\n")
        refused = cli("bindings", "confirm", fresh["proposal"], *PROJECT, expected=1)
        self.assertIn("bindings.plan-mismatch", [d["id"] for d in refused["diagnostics"]])
        self.assertEqual(self.index.read_bytes(), accepted)
        scan()
        cli("bindings", "confirm", total()["proposal"], *PROJECT)
        audit()
        report = cli("adapter", "test", "--report", "json", "--repeats", "2", *adapter)["report"]
        self.assertEqual(report["verdict"], "pass")
        self.assertEqual(report["counts"]["fail"], 0)
        self.assertGreater(report["counts"]["pass"], 0)
        source.write_bytes(source.read_bytes().replace(b"def total(", b"def total_renamed("))
        scan()
        audit(1)
        renamed = {row["symbol"] for row in proposals()}
        self.assertIn("shop.orders.total_renamed", renamed)
        self.assertNotIn(selected["symbol"], renamed)
        print(encode({
            "ok": True, "gate": "public-python-scan", "platform": sys.platform,
            "symbols": cold["symbols"], "confirmed": selected["symbol"], "deterministic": True,
            "sourcePreserved": True, "canonicalPreserved": True, "bodyFreshness": True,
            "renameRefused": True, "staleConfirmationRefused": True, "conformance": report["counts"],
        }))


if __name__ == "__main__":
    unittest.main()
