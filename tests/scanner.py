"""Invoke the standalone target through the public JSON protocol."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BINARY = "lekalo-target-python" + (".exe" if os.name == "nt" else "")
EXECUTABLE = Path(os.environ.get("LEKALO_PYTHON_ADAPTER_BIN", ROOT / "target/debug" / BINARY)).resolve()


FASTAPI_POLICY = {"schema": "lekalo/framework-policy", "version": 1,
          "providers": [{"id": "fastapi", "state": "enabled"}]}
PIN = {"package_digest": "sha256:" + "a" * 64, "schema_digest": "sha256:" + "b" * 64}
SECOND_PIN = {"package_digest": "sha256:" + "c" * 64, "schema_digest": "sha256:" + "d" * 64}


def encode(obj, *, canonical=False):
    return json.dumps(obj, sort_keys=canonical, separators=(",", ":"), ensure_ascii=False)


def digest(obj, *, canonical=True):
    return "sha256:" + hashlib.sha256(encode(obj, canonical=canonical).encode()).hexdigest()


def profile(path="src", *, name="review", revision="review-regressions"):
    return {
        "id": name, "mode": "observed", "target": "python",
        "readRoots": [{"kind": "tree", "path": path}], "exclusions": [],
        "provenance": {"origin": "declared", "revision": revision, "disposition": "public-fixture"},
    }


def symbols(response):
    return [s for item in response["result"]["entries"]
            for s in item["evidence"].get("native_symbols", [])]


class ScannerCase(unittest.TestCase):
    def fixture(self, sources):
        tmp = tempfile.TemporaryDirectory(prefix="lekalo-python-")
        self.addCleanup(tmp.cleanup)
        cwd = Path(tmp.name).resolve()
        for name, text in sources.items():
            path = cwd / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text.encode())
        return cwd

    def scan(self, cwd, launch, **options):
        return json.loads(self.scan_bytes(cwd, launch, **options))

    def scan_bytes(self, cwd, launch, *, policy=None, pins=None, config=None, canonical=True,
                   timeout=20, **extra):
        request = {
            "protocol": "lekalo.target/v1", "protocol_version": "1.1.0", "operation": "scan",
            "project_root": ".", "target": "python", "profile": launch["id"], **extra,
        }
        if "request_id" not in request:
            request["request_id"] = digest(request, canonical=canonical).replace("sha256:", "req-")
        args = [EXECUTABLE, "--lekalo-project-profile-json", encode(launch)]
        if policy is not None:
            args.extend(["--lekalo-framework-policy-json", encode(policy)])
        if pins is not None:
            args.extend(["--lekalo-evidence-pins-json", encode(pins)])
        if config is not None:
            args.extend(["--lekalo-http-calls-config-json", encode(config)])
        proc = subprocess.run(args, cwd=cwd, input=encode(request).encode(), capture_output=True, timeout=timeout)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertLessEqual(len(proc.stdout), 16 * 1024 * 1024)
        return proc.stdout


class EvidenceCase(ScannerCase):
    def inspect(self, sources, *, enabled=True, additional=None, **options):
        launch = profile(name=self.name, revision=self.name + "-test")
        pins = {self.family: PIN, **(additional or {})} if enabled else None
        response = self.scan(self.fixture(sources), launch, pins=pins,
                             request_id="req-" + self.digit * 64,
                             protocol_version="1.4.0" if enabled else "1.1.0", **options)
        self.assertEqual(response["status"], "ok")
        return response

    def facts(self, response, coverage, family=None):
        groups = {g["family"]: g for g in response["result"]["evidence_groups"]}
        group = groups[family or self.family]
        self.assertEqual(group["coverage"], coverage)
        return group["facts"]

    def details(self, response):
        return {row["detail"] for row in response["evidence"].get("native_uncertainty", [])}

    def check_disabled(self, sources):
        response = self.inspect(sources, enabled=False)
        self.assertNotIn("evidence_groups", response["result"])
        return {s["qualified_name"] for s in symbols(response)}

    def check_unresolved(self, cases):
        for reason, sources in cases.items():
            with self.subTest(reason=reason):
                response = self.inspect(sources)
                self.assertEqual(self.facts(response, "partial"), [])
                self.assertIn(reason, self.details(response))
