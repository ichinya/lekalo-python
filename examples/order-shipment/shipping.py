"""The shipping component owns the durable shipment and acknowledges delivery."""

from contextlib import closing
import sqlite3

from orders import validate_order_placed


class AcknowledgmentLost(RuntimeError):
    pass


def create_store(path):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""
            CREATE TABLE shipments (
                shipment_id TEXT PRIMARY KEY NOT NULL,
                order_id TEXT NOT NULL
            )
        """)


def ship(path, event, *, lose_ack=False):
    validate_order_placed(event)
    shipment_id, order_id = event["shipment_id"], event["order_id"]

    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            "INSERT INTO shipments VALUES (?, ?) ON CONFLICT(shipment_id) DO NOTHING",
            (shipment_id, order_id),
        )
        saved = db.execute(
            "SELECT order_id FROM shipments WHERE shipment_id = ?", (shipment_id,)
        ).fetchone()
        if saved != (order_id,):
            raise ValueError("shipment_id already belongs to a different order")

    if lose_ack:
        raise AcknowledgmentLost(event["event_id"])
    return {
        "event_id": event["event_id"],
        "correlation_id": event["correlation_id"],
        "shipment_id": shipment_id,
    }
