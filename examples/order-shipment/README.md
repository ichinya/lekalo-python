# Order → shipment

**SHIP-001** — Replaying an accepted `OrderPlaced` after a lost acknowledgment
keeps exactly one durable shipment for its `shipment_id`.

The orders component validates the output of `place_order` before returning an
`OrderPlaced` event. Shipping maps the event fields directly to the
`shipping.ship` input and validates them before opening its SQLite transaction.
Both sides require the same four non-empty strings.

| Field | Owner and use |
| --- | --- |
| `event_id` | Orders assigns the delivery identity and sends the same value again on retry. |
| `correlation_id` | Orders assigns the correlation identity and shipping carries it through in the acknowledgment. |
| `order_id` | Orders supplies the order identity. Shipping records it with the shipment. |
| `shipment_id` | Orders supplies the requested shipment identity. Shipping enforces uniqueness with the database primary key. |

Shipping commits the transaction before acknowledging delivery. Each call opens
a new connection. On a retry after the commit, the same key refers to the same
saved shipment. A conflicting order for that key is rejected.

From the repository root, run the three native cases using only Python's
standard library. The test reads the database after delivery, after the injected
acknowledgment loss and after retry. The missing-field case checks for zero rows.

```sh
python3 -B -m unittest discover -s examples/order-shipment -p 'test_*.py'
```

The [Model](lekalo) declares the producer payload and the consumer input.
[Scenario IR](scenario.json) pins its compiled Model and IR and supplies the
two invocations used by the replay test. The schema check validates the scenario
shape and the typed replay declaration. The Python run exercises the actual
producer, consumer, transaction, acknowledgment failure and persisted effect.

The following commands validate the Model and export the declared links
`test_replay_after_lost_ack` → `shipping.replay_shipment` → `SHIP-001`.
Run them from a checkout of the example's commit. The resulting trace manifest
is partial and records a missing gate. Its candidate links describe coverage
intent. Use the Python test result for execution evidence.

```sh
lekalo --no-cache validate --project examples/order-shipment
python3 -B examples/order-shipment/export_trace.py \
  --source-revision "$(git rev-parse HEAD)" > order-shipment.trace.json
lekalo trace validate order-shipment.trace.json
```
