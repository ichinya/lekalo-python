from scanner import EvidenceCase, SECOND_PIN, symbols

DISABLED = {
    "src/app.py": '''import httpx
def call():
    return httpx.post("https://orders.internal/v1/items")
''',
}

GATEWAY = {
    "src/orders/__init__.py": "",
    "src/orders/handlers.py": '''from mcp.server.fastmcp import FastMCP
from .http_client import call_orders, orders_client, post_billing

mcp = FastMCP("orders-gateway")

@mcp.tool(name="orders.create")
def create_order_tool(sku: str, qty: int):
    return call_orders("POST", "/v1/items", {"sku": sku, "qty": qty})

@mcp.tool(name="billing.charge")
def charge_billing_tool(amount: int):
    return post_billing({"amount": amount})

def list_orders_tool():
    return orders_client.get("/v1/items")
''',
    "src/orders/http_client.py": '''import httpx

orders_client = httpx.Client(base_url="https://orders.internal")
billing_client = httpx.Client(base_url="https://billing.internal")

LEKALO_HTTP_WRAPPERS = {
    "call_orders": {
        "service": "orders",
        "method_arg": {"param": "method", "pos": 0},
        "path_arg": {"param": "path", "pos": 1},
        "json_arg": {"param": "payload", "pos": 2},
    }
}

def call_orders(method: str, path: str, payload: dict | None = None):
    return orders_client.request(method, path, json=payload)

def post_billing(payload: dict):
    return billing_client.post("/v1/items", json=payload)
''',
    "src/orders/surfaces.py": '''LEKALO_HTTP_SURFACES = {
    "orders": {
        "base_url": "https://orders.internal",
        "endpoints": [
            {"id": "orders.create_item", "method": "POST", "path": "/v1/items"},
            {"id": "orders.list_items", "method": "GET", "path": "/v1/items"},
        ],
    },
    "billing": {
        "base_url": "https://billing.internal",
        "endpoints": [
            {"id": "billing.create_item", "method": "POST", "path": "/v1/items"},
        ],
    },
}
''',
}

UNRESOLVED = {
    "src/app/handlers.py": '''import httpx
import requests

def post_ok():
    return requests.post("https://orders.internal/v1/items")

post_ok = lambda: None

def bad_cases(method: str, path: str):
    httpx.post("https://orders.internal/v1/items")
    requests.request(method, "https://orders.internal/v1/items")
    requests.get(path)
    requests.get("https://dup.internal/ping")
    requests.get("https://unknown.internal/x")
    requests.delete("https://orders.internal/v1/missing")
    post_ok()
''',
    "src/app/surfaces.py": '''LEKALO_HTTP_SURFACES = {
    "orders": {
        "base_url": "https://orders.internal",
        "endpoints": [{"id": "orders.create_item", "method": "POST", "path": "/v1/items"}],
    },
    "dup_a": {"base_url": "https://dup.internal", "endpoints": [{"id": "dup_a.ping", "method": "GET", "path": "/ping"}]},
    "dup_b": {"base_url": "https://dup.internal", "endpoints": [{"id": "dup_b.ping", "method": "GET", "path": "/ping"}]},
}
''',
    "src/httpx.py": '''def post(url, **kw):
    return None
''',
}

EXTERNAL = {
    "src/client.py": '''import requests
def create_item(sku: str):
    return requests.post("https://orders.internal/v1/items", json={"sku": sku})
''',
}


def references(response, qualified_name):
    for entry in response["result"]["entries"]:
        evidence = entry["evidence"]
        if any(s["qualified_name"] == qualified_name for s in evidence["native_symbols"]):
            return evidence.get("references", [])
    raise AssertionError(f"Missing symbol {qualified_name}")


class HttpCalls(EvidenceCase):
    name = "http-calls"
    family = "http-calls"
    digit = "3"

    def test_disabled(self):
        self.check_disabled(DISABLED)

    def test_service_scoped_endpoints_from_mcp_handlers(self):
        response = self.inspect(GATEWAY, additional={"fastmcp-tools": SECOND_PIN})
        self.assertEqual([g["family"] for g in response["result"]["evidence_groups"]],
                         ["fastmcp-tools", "http-calls"])
        self.assertFalse(self.details(response))
        facts = self.facts(response, "complete")
        self.assertEqual(len(facts), 4)
        names = {s["native"]: s["qualified_name"] for s in symbols(response)}
        callers = {names[f["subject"]]: f for f in facts}
        for caller, kind, service, endpoint in [
            ("create_order_tool", "wrapper", "orders", "orders.create_item"),
            ("charge_billing_tool", "helper", "billing", "billing.create_item"),
            ("list_orders_tool", "direct", "orders", "orders.list_items"),
        ]:
            payload = callers["orders.handlers." + caller]["payload"]
            self.assertEqual(payload["call_kind"], kind)
            self.assertEqual(payload["service"], service)
            self.assertEqual(payload["matched_endpoint_id"], endpoint)
        create = callers["orders.handlers.create_order_tool"]
        payload = create["payload"]
        self.assertEqual(payload["method"], "POST")
        self.assertEqual(payload["path"], "/v1/items")
        self.assertEqual(payload["endpoint_match"], "matched")
        self.assertEqual(payload["payload"], {
            "equivalence_claimed": False, "keys": ["qty", "sku"], "kind": "provable-dict",
        })
        self.assertEqual([s["path"] for s in create["sources"]], [
            "src/orders/handlers.py", "src/orders/http_client.py", "src/orders/surfaces.py",
        ])
        self.assertEqual(names[create["references"]["helper"]], "orders.http_client.call_orders")
        refs = references(response, "orders.handlers.create_order_tool")
        self.assertTrue(any(r["role"] == "call" and r["target"] == "orders.create_item"
                            and r["confidence"] == "high" for r in refs), refs)

    def test_ambiguous_dynamic_and_shadowed_calls(self):
        response = self.inspect(UNRESOLVED)
        self.facts(response, "partial")
        self.assertLessEqual({
            "http-call-local-shadow", "http-call-dynamic-method", "http-call-dynamic-path",
            "http-call-ambiguous-service", "http-call-unknown-service",
            "http-call-unmatched-endpoint", "http-call-reassigned-callable",
        }, self.details(response))
        endpoints = {"orders.create_item", "dup_a.ping", "dup_b.ping"}
        refs = references(response, "app.handlers.bad_cases")
        self.assertEqual([r for r in refs if r["role"] == "call" and
                          (r.get("confidence") != "low" or r["target"] in endpoints)], [])

    def test_external_catalog(self):
        config = {"surfaces": {"orders": {
            "base_url": "https://orders.internal",
            "endpoints": [{"id": "orders.create_item", "method": "POST", "path": "/v1/items"}],
        }}}
        response = self.inspect(EXTERNAL, config=config)
        fact, = self.facts(response, "complete")
        self.assertEqual(fact["payload"]["matched_endpoint_id"], "orders.create_item")
