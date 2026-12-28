"""Regression for issue #1. Large route modules must have bounded wire output."""
import hashlib
import json
import re

from scanner import FASTAPI_POLICY, ScannerCase, profile


class LargeModule(ScannerCase):
    def setUp(self):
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
        self.routes = "\n".join(lines) + "\n"
        self.root = self.fixture({
            "pyproject.toml": '[project]\nname="large-api"\nversion="0.1.0"\n',
            "src/api/__init__.py": "from .routes import app\n",
            "src/api/routes.py": self.routes,
        })

    def invoke(self, *, fastapi=False, **options):
        launch = profile(name="standalone", revision="issue-1-bounded-large-module")
        return self.scan_bytes(self.root, launch, policy=FASTAPI_POLICY if fastapi else None,
                               protocol_version="1.2.0" if fastapi else "1.1.0",
                               request_id="req-" + "2" * 64, timeout=30, **options)

    def entries(self, *, fastapi, limit):
        raw = self.invoke(fastapi=fastapi)
        self.assertEqual(raw, self.invoke(fastapi=fastapi))
        self.assertLess(len(raw), limit)
        response = json.loads(raw)
        self.assertEqual(response["status"], "ok")
        self.assertIs(response["result"]["truncated"], False)
        return response["result"]["entries"]

    def test_generic_and_fastapi_keep_all_edges_without_reference_fanout(self):
        entries = self.entries(fastapi=False, limit=350 * 1024)
        self.assertEqual(len(entries), 182)
        refs = [r for e in entries for r in e["evidence"].get("references", [])]
        self.assertLess(len(refs), 1000)
        targets = {r["target"] for r in refs}
        for i in range(40):
            self.assertIn(f"app.services.mod_{i}.Service_{i}", targets)
        for i in range(180):
            self.assertIn(f"Service_{i % 40}.fetch_item_{i}", targets)
        self.assertIn("fastapi.FastAPI", targets)
        self.assertIn("api.routes.app", targets)
        entries = self.entries(fastapi=True, limit=500 * 1024)
        self.assertEqual(sum(len(e["evidence"].get("http_routes", [])) for e in entries), 180)
        self.assertEqual((self.root / "src/api/routes.py").read_bytes(), self.routes.encode())

    def test_output_ceiling_reports_size_section_and_hashed_path(self):
        raw = self.invoke(limits={"max_output_bytes": 4096})
        self.assertLessEqual(len(raw), 4096)
        response = json.loads(raw)
        self.assertEqual(response["status"], "error")
        error = response["error"]
        self.assertEqual(error["code"], "outcome-failed-scan-inventory-bound")
        self.assertRegex(error["message"], "readRoots|exclusions")
        detail = error["detail"]
        self.assertIsInstance(detail, list)
        self.assertTrue(any(re.fullmatch(r"bytes:\d+:4096", row) for row in detail), detail)
        self.assertTrue(any(re.fullmatch(r"section:[a-z-]+:\d+", row) for row in detail), detail)
        path_hash = hashlib.sha256(b"src/api/routes.py").hexdigest()
        self.assertIn(f"scan-inventory-bound:{path_hash}:1", detail)
