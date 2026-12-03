"""Write the example's declared trace links without claiming test results."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def digest(content):
    return "sha256:" + sha256(content).hexdigest()


def export_trace(cli, revision):
    root = Path(__file__).resolve().parent
    scenario_file = root / "scenario.json"
    scenario = json.loads(scenario_file.read_bytes())
    contract_refs = {}
    for key, args in (("model", []), ("ir", ["--ir"])):
        result = json.loads(subprocess.check_output([cli, "--json", "--no-cache", "load", *args], cwd=root))
        contract_digest = digest(compact(result[key]))
        if contract_digest != scenario[key + "Ref"]["digest"]:
            raise ValueError(f"{key} digest differs from the one pinned in scenario.json")
        contract_refs[key + "Ref"] = {
            "schemaVersion": result["modelVersion"], "digest": contract_digest,
        }

    requirement = "requirement:SHIP-001"
    scenario_node = "scenario:" + scenario["scenarioId"]
    test_id = "test_shipping.ShippingTest.test_replay_after_lost_ack"
    native_test = "test:" + test_id

    def relation(kind, source, target, occurrence, system, source_file):
        return {
            "relationId": digest(compact([
                "lekalo/trace-manifest/v0.2.16/relation", kind, source, target, occurrence,
            ])),
            "relationKind": kind,
            "fromNode": source,
            "toNode": target,
            "occurrence": occurrence,
            "provenance": {
                "origin": "declared",
                "sourceSystem": system,
                "sourceRevision": revision,
                "sourceDigest": digest(source_file.read_bytes()),
                "recordedBy": "lekalo.order-shipment",
            },
            "confidence": "exact",
            "status": "candidate",
            "evidenceRefs": [],
        }

    return {
        "schemaVersion": "lekalo/trace-manifest/v0.2.16",
        "identity": "dev.lekalo.trace-manifest@0.2.16",
        "manifestId": "order-shipment",
        "projectRef": scenario["projectId"],
        "completeness": "partial",
        "sourceRevision": revision,
        **contract_refs,
        "exportProfile": "requirement-to-test",
        "nodes": [
            {"nodeId": requirement, "nodeKind": "requirement", "requirementId": "SHIP-001"},
            {"nodeId": scenario_node, "nodeKind": "scenario", "scenarioId": scenario["scenarioId"]},
            {"nodeId": native_test, "nodeKind": "native_test", "testId": test_id},
        ],
        "relations": [
            relation("covers", scenario_node, requirement, "covers.ship_001", "lekalo", scenario_file),
            relation("verifies", native_test, scenario_node, "verifies.retry", "source-native",
                     root / "test_shipping.py"),
        ],
        "gaps": [{"gapKind": "missing-gate", "status": "candidate", "anchorNode": native_test}],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lekalo", default="lekalo", help="Lekalo executable or absolute path")
    parser.add_argument("--source-revision", required=True, help="Git revision of the example")
    args = parser.parse_args()
    print(json.dumps(export_trace(args.lekalo, args.source_revision), indent=2))
