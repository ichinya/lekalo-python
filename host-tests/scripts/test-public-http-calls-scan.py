"""Public HTTP calls from Python, with and without evidence providers."""
from pathlib import Path
import sys

from lekalo_evidence import EvidenceCase, PROJECT, digest, main, package


class HttpCalls(EvidenceCase):
    name = "http-calls"
    symbol = "orders.handlers.create_order_tool"

    def test_public_scan(self):
        token = b"SECRET_API_KEY_NEVER_READ_99999"
        (self.root / ".env").write_bytes(b"API_KEY=" + token + b"\n")
        self.adopt("orders_gateway", {
            "orders": {"entities.yaml": "entities.yaml"},
            "billing": {"billing.yaml": "entities.yaml"},
        })
        evidence = package("HTTP_CALLS", Path(__file__).resolve().parents[2] / "evidence-http-calls")
        index, facts = self.enable("http-calls", evidence)
        self.assertNotIn(token, self.index.read_bytes())
        self.assertEqual(len(facts), 4)
        symbols = {row["id"]: row["stable_key"] for row in index["symbols"]}
        create = next(f for f in facts if f["subject"] == symbols[self.symbol])
        charge = next(f for f in facts if f["subject"] == symbols["orders.handlers.charge_billing_tool"])
        for fact, service, kind in [(create, "orders", "wrapper"), (charge, "billing", "helper")]:
            payload = fact["payload"]
            self.assertEqual(payload["service"], service)
            self.assertEqual(payload["matched_endpoint_id"], service + ".create_item")
            self.assertEqual(payload["call_kind"], kind)
        self.assertIs(create["payload"]["payload"]["equivalence_claimed"], False)
        self.assertEqual([s["path"] for s in create["sources"]], [
            "src/orders/handlers.py", "src/orders/http_client.py", "src/orders/surfaces.py",
        ])

        helper = self.src / "orders/http_client.py"
        self.check_confirmation(helper, helper.read_bytes() + b"\n# helper drift before confirm\n")
        inspected = self.cli("observe", "inspect", self.symbol, *PROJECT)
        self.assertEqual(inspected["completeness"], "complete")
        refs = inspected["evidence"]["references"]
        self.assertTrue(any(r["role"] == "call" and r["target"] == "orders.create_item"
                            and r["confidence"] == "high" for r in refs), refs)
        impact = self.cli("impact", "orders.create_item", *PROJECT)
        self.assertIn("observed.incomplete-graph", impact["reasonCodes"])
        completeness = impact["impact"]["completeness"]
        self.assertEqual(completeness["state"], "incomplete")
        self.assertIn("observed.incomplete-graph", completeness["reasonRefs"])
        self.queries(("observe impact", "inspect", "context"))
        self.check_unchanged()

        handlers = self.src / "orders/handlers.py"
        for path, old, new in [
            (helper, b"https://orders.internal", b"https://orders-v2.internal"),
            (self.src / "orders/surfaces.py", b"/v1/items", b"/v2/items"),
        ]:
            original = path.read_bytes()
            self.assertIn(old, original)
            path.write_bytes(original.replace(old, new, 1))
            self.check_stale()
            self.assertEqual(digest(handlers.read_bytes()), self.originals["orders/handlers.py"])
            path.write_bytes(original)

        cases = {
            "http-call-dynamic-method": 'def dyn_m(m: str):\n    return call_orders(m, "/v1/items")\n',
            "http-call-dynamic-path": 'def dyn_p(p: str):\n    return call_orders("POST", p)\n',
            "http-call-reassigned-callable": "call_orders = lambda *a, **k: None\n",
            "http-call-ambiguous-service": 'import requests\ndef rel():\n    return requests.post("/v1/items")\n',
            "http-call-unmatched-endpoint": 'def missing():\n    return call_orders("DELETE", "/v1/ghost")\n',
        }
        self.partial(handlers, cases)
        self.check_unchanged()
        self.report(platform=sys.platform, contractsValidated=self.contracts, facts=len(facts),
                    deterministic=True, crossFileInvalidation=True, negativeCasesChecked=len(cases))

    def check_partial(self, index, detail):
        inspected = self.cli("observe", "inspect", self.symbol, *PROJECT)
        self.assertEqual(inspected["completeness"], "incomplete", detail)


if __name__ == "__main__":
    main()
