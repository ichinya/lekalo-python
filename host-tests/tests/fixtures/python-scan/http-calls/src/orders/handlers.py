from .http_client import call_orders, orders_client, post_billing_item


def create_order_tool(sku: str, qty: int):
    return call_orders("POST", "/v1/items", {"sku": sku, "qty": qty})


def charge_billing_tool(amount: int):
    return post_billing_item({"amount": amount})


def list_orders_tool():
    return orders_client.get("/v1/items")
