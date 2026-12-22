LEKALO_HTTP_SURFACES = {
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
