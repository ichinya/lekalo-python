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

    def scan(self, cwd, launch, *, policy=None, pins=None, canonical=True, **extra):
        request = {
            "protocol": "lekalo.target/v1", "protocol_version": "1.1.0", "operation": "scan",
            "project_root": ".", "target": "python", "profile": launch["id"], **extra,
        }
        request["request_id"] = digest(request, canonical=canonical).replace("sha256:", "req-")
        args = [EXECUTABLE, "--lekalo-project-profile-json", encode(launch)]
        if policy is not None:
            args.extend(["--lekalo-framework-policy-json", encode(policy)])
        if pins is not None:
            args.extend(["--lekalo-evidence-pins-json", encode(pins)])
        proc = subprocess.run(args, cwd=cwd, input=encode(request).encode(), capture_output=True, timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertLessEqual(len(proc.stdout), 16 * 1024 * 1024)
        return json.loads(proc.stdout)
