"""Replay static evidence cases captured from scanner revision 542f3352."""
import json
from pathlib import Path

from scanner import ScannerCase, digest, profile


class FrameworkContracts(ScannerCase):
    def test_reference_evidence(self):
        cases = Path(__file__).with_name("scanner_cases.json")
        launch = profile(name="observed", revision="parity")
        pin = {"package_digest": "sha256:" + "1" * 64, "schema_digest": "sha256:" + "2" * 64}
        for index, case in enumerate(json.loads(cases.read_text(encoding="utf-8"))):
            with self.subTest(case=index, family=case["family"]):
                response = self.scan(self.fixture(case["sources"]), launch, protocol_version="1.4.0",
                                     pins={case["family"]: pin}, config=case.get("config"))
                self.assertEqual(response["status"], "ok")
                group, = response["result"]["evidence_groups"]
                self.assertEqual(group["coverage"], case["coverage"])
                self.assertEqual(len(group["facts"]), case["facts"])
                uncertainty = response["evidence"]["native_uncertainty"]
                self.assertEqual(sorted({item["detail"] for item in uncertainty}), case["uncertainty"])
                # Includes all symbol anchors, source digests, references and payload fields.
                self.assertEqual(digest([response["result"], uncertainty]), case["digest"])
