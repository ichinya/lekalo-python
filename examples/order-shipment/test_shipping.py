from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from orders import place_order
from shipping import AcknowledgmentLost, create_store, ship


class ShippingTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.store = Path(directory) / "shipments.sqlite3"
        create_store(self.store)
        self.event = place_order(
            event_id="event-1",
            correlation_id="trace-1",
            order_id="order-1",
            shipment_id="shipment-1",
        )

    def assert_shipments(self, expected):
        with closing(sqlite3.connect(self.store)) as db:
            rows = db.execute("SELECT shipment_id, order_id FROM shipments").fetchall()
        self.assertEqual(rows, expected)

    def test_delivery(self):
        acknowledgment = ship(self.store, self.event)
        self.assertEqual(acknowledgment, {
            "event_id": "event-1", "correlation_id": "trace-1", "shipment_id": "shipment-1",
        })
        self.assert_shipments([("shipment-1", "order-1")])

    def test_missing_field(self):
        incomplete_event = self.event.copy()
        del incomplete_event["shipment_id"]
        with self.assertRaisesRegex(ValueError, "shipment_id"):
            ship(self.store, incomplete_event)
        self.assert_shipments([])

    def test_replay_after_lost_ack(self):
        scenario = json.loads(Path(__file__).with_name("scenario.json").read_text(encoding="utf-8"))
        first, replay = scenario["when"]

        def event_for(step):
            action = step["action"]
            self.assertEqual(action["operation"], "shipping.ship")
            values = {key: value["value"] for key, value in action["input"].items()}
            self.assertEqual(action["idempotencyKey"]["value"], values["shipment_id"])
            return place_order(**values)

        self.assertEqual(replay["replay"]["of"], first["stepId"])
        first_event = event_for(first)
        with self.assertRaisesRegex(AcknowledgmentLost, first_event["event_id"]):
            ship(self.store, first_event, lose_ack=True)
        expected = [(first_event["shipment_id"], first_event["order_id"])]
        self.assert_shipments(expected)

        replay_event = event_for(replay)
        self.assertEqual(replay_event, first_event)
        acknowledgment = ship(self.store, replay_event)
        self.assertEqual(acknowledgment["shipment_id"], first_event["shipment_id"])
        self.assert_shipments(expected)
