"""The orders component owns the OrderPlaced output."""

EVENT_FIELDS = ("event_id", "correlation_id", "order_id", "shipment_id")


def validate_order_placed(event):
    if event.keys() != set(EVENT_FIELDS):
        raise ValueError("OrderPlaced requires exactly event_id, correlation_id, order_id and shipment_id")
    for field in EVENT_FIELDS:
        if not isinstance(event[field], str) or not event[field].strip():
            raise ValueError(f"{field} must be a non-empty string")


def place_order(*, event_id, correlation_id, order_id, shipment_id):
    event = {
        "event_id": event_id,
        "correlation_id": correlation_id,
        "order_id": order_id,
        "shipment_id": shipment_id,
    }
    validate_order_placed(event)
    return event
