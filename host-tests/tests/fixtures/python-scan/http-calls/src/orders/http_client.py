import httpx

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


def post_billing_item(payload: dict):
    return billing_client.post("/v1/items", json=payload)
