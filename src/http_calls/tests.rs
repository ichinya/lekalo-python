use std::collections::BTreeSet;

use lekalo_adapter_sdk::json::{strict_parse, Value};

use super::{evidence_group, Source};

fn pins() -> Value {
    Value::Object(vec![
        (
            "package_digest".to_owned(),
            Value::Str(format!("sha256:{}", "a".repeat(64))),
        ),
        (
            "schema_digest".to_owned(),
            Value::Str(format!("sha256:{}", "b".repeat(64))),
        ),
    ])
}

fn run_with_config(files: &[(&str, &str, &str)], extra: Option<&Value>) -> super::Outcome {
    let sources: Vec<Source<'_>> = files
        .iter()
        .enumerate()
        .map(|(idx, (path, module, text))| Source {
            path,
            module,
            text,
            digest: Box::leak(format!("sha256:{:064x}", idx + 1).into_boxed_str()),
        })
        .collect();
    let admitted: BTreeSet<&str> = sources.iter().map(|s| s.path).collect();
    evidence_group(
        &sources,
        &admitted,
        &pins(),
        false,
        extra,
        |_path, qname, family, _line| Some(format!("native:{family}:{qname}")),
    )
    .expect("evidence_group")
}

fn run(files: &[(&str, &str, &str)]) -> super::Outcome {
    run_with_config(files, None)
}

#[test]
fn matches_wrapper_and_helper_without_merging_same_path_across_services() {
    let surfaces = r#"
LEKALO_HTTP_SURFACES = {
    "orders": {
        "base_url": "https://orders.internal",
        "endpoints": [
            {"id": "orders.create_item", "method": "POST", "path": "/v1/items"},
        ],
    },
    "billing": {
        "base_url": "https://billing.internal",
        "endpoints": [
            {"id": "billing.create_item", "method": "POST", "path": "/v1/items"},
        ],
    },
}
"#;
    let client = r#"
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

def create_billing_item(payload: dict):
    return billing_client.post("/v1/items", json=payload)
"#;
    let handlers = r#"
from .http_client import call_orders, create_billing_item

def create_order_tool(sku: str, qty: int):
    return call_orders("POST", "/v1/items", {"sku": sku, "qty": qty})

def charge_tool(amount: int):
    return create_billing_item({"amount": amount})
"#;

    let out = run(&[
        ("src/app/surfaces.py", "app.surfaces", surfaces),
        ("src/app/http_client.py", "app.http_client", client),
        ("src/app/handlers.py", "app.handlers", handlers),
    ]);
    assert_eq!(
        out.group.get("coverage").and_then(Value::as_str),
        Some("complete")
    );
    assert!(out.uncertainty.is_empty(), "{:?}", out.uncertainty);
    let facts = out.group.get("facts").and_then(Value::as_array).unwrap();
    assert_eq!(facts.len(), 3);

    let order_fact = facts
        .iter()
        .find(|f| {
            f.get("subject").and_then(Value::as_str)
                == Some("native:function:app.handlers.create_order_tool")
        })
        .unwrap();
    let payload = order_fact.get("payload").unwrap();
    assert_eq!(
        payload.get("service").and_then(Value::as_str),
        Some("orders")
    );
    assert_eq!(
        payload.get("matched_endpoint_id").and_then(Value::as_str),
        Some("orders.create_item")
    );
    assert_eq!(
        payload.get("call_kind").and_then(Value::as_str),
        Some("wrapper")
    );
    assert_eq!(
        payload
            .get("payload")
            .and_then(|p| p.get("kind"))
            .and_then(Value::as_str),
        Some("provable-dict")
    );
    assert_eq!(
        payload
            .get("payload")
            .and_then(|p| p.get("equivalence_claimed"))
            .and_then(Value::as_bool),
        Some(false)
    );

    let billing_fact = facts
        .iter()
        .find(|f| {
            f.get("subject").and_then(Value::as_str)
                == Some("native:function:app.handlers.charge_tool")
        })
        .unwrap();
    let b_payload = billing_fact.get("payload").unwrap();
    assert_eq!(
        b_payload.get("service").and_then(Value::as_str),
        Some("billing")
    );
    assert_eq!(
        b_payload.get("matched_endpoint_id").and_then(Value::as_str),
        Some("billing.create_item")
    );
    assert_eq!(
        b_payload.get("call_kind").and_then(Value::as_str),
        Some("helper")
    );
}

#[test]
fn dynamic_reassigned_ambiguous_and_unmatched_record_explicit_uncertainty() {
    let surfaces = r#"
LEKALO_HTTP_SURFACES = {
    "orders": {
        "base_url": "https://orders.internal",
        "endpoints": [
            {"id": "orders.create_item", "method": "POST", "path": "/v1/items"},
        ],
    },
    "dup_a": {
        "base_url": "https://shared.internal",
        "endpoints": [{"id": "dup_a.ping", "method": "GET", "path": "/ping"}],
    },
    "dup_b": {
        "base_url": "https://shared.internal",
        "endpoints": [{"id": "dup_b.ping", "method": "GET", "path": "/ping"}],
    },
}
"#;
    let handlers = r#"
import httpx

orders_client = httpx.Client(base_url="https://orders.internal")

def bad_calls(method: str, path: str):
    httpx.request(method, "https://orders.internal/v1/items")
    orders_client.get(path)
    httpx.get("https://shared.internal/ping")
    orders_client.delete("/v1/missing")
"#;
    let out = run(&[
        ("src/app/surfaces.py", "app.surfaces", surfaces),
        ("src/app/handlers.py", "app.handlers", handlers),
    ]);
    assert_eq!(
        out.group.get("coverage").and_then(Value::as_str),
        Some("partial")
    );
    let details: BTreeSet<&str> = out
        .uncertainty
        .iter()
        .filter_map(|u| u.get("detail").and_then(Value::as_str))
        .collect();
    assert!(details.contains("http-call-dynamic-method"), "{details:?}");
    assert!(details.contains("http-call-dynamic-path"), "{details:?}");
    assert!(
        details.contains("http-call-ambiguous-service"),
        "{details:?}"
    );
    assert!(
        details.contains("http-call-unmatched-endpoint"),
        "{details:?}"
    );
    let facts = out.group.get("facts").and_then(Value::as_array).unwrap();
    assert_eq!(facts.len(), 1);
    assert_eq!(
        facts[0]
            .get("payload")
            .and_then(|p| p.get("endpoint_match"))
            .and_then(Value::as_str),
        Some("unmatched")
    );
    assert!(out.matched_edges.is_empty());
}

#[test]
fn supports_requests_aiohttp_class_wrappers_and_conservative_payloads() {
    let surfaces = r#"
LEKALO_HTTP_SURFACES = {
    "orders": {
        "base_url": "https://orders.internal",
        "endpoints": [
            {"id": "orders.create_item", "method": "POST", "path": "/v1/items"},
            {"id": "orders.list_items", "method": "GET", "path": "/v1/items"},
        ],
    },
}
"#;
    let code = r#"
import aiohttp
import httpx
import requests

class OrdersApi:
    def __init__(self):
        self.client = httpx.Client(base_url="https://orders.internal")

    def send(self, path: str, body: dict | None = None):
        return self.client.post("/v1" + path, json=body)

LEKALO_HTTP_WRAPPERS = {
    "OrdersApi.send": {
        "service": "orders",
        "fixed_method": "POST",
        "path_arg": {"param": "path", "pos": 0},
        "path_prefix": "/v1",
        "json_arg": {"param": "body", "pos": 1},
    }
}

api = OrdersApi()

async def via_aiohttp(model):
    async with aiohttp.ClientSession(base_url="https://orders.internal") as session:
        async with session.post("/v1/items", json=model.model_dump()) as resp:
            return await resp.json()

def via_requests(defaults: dict, sku: str):
    return requests.post("https://orders.internal/v1/items", json={**defaults, "sku": sku})

def via_class_wrapper(sku: str):
    return api.send("/items", {"sku": sku})
"#;
    let out = run(&[
        ("src/app/surfaces.py", "app.surfaces", surfaces),
        ("src/app/calls.py", "app.calls", code),
    ]);
    assert_eq!(
        out.group.get("coverage").and_then(Value::as_str),
        Some("complete")
    );
    assert!(out.uncertainty.is_empty(), "{:?}", out.uncertainty);
    let facts = out.group.get("facts").and_then(Value::as_array).unwrap();
    assert_eq!(facts.len(), 3);

    let by_subject = |s: &str| {
        facts
            .iter()
            .find(|f| f.get("subject").and_then(Value::as_str) == Some(s))
            .unwrap()
            .get("payload")
            .unwrap()
    };
    assert_eq!(
        by_subject("native:function:app.calls.via_aiohttp")
            .get("payload")
            .and_then(|p| p.get("kind"))
            .and_then(Value::as_str),
        Some("model-dump")
    );
    assert_eq!(
        by_subject("native:function:app.calls.via_requests")
            .get("payload")
            .and_then(|p| p.get("kind"))
            .and_then(Value::as_str),
        Some("partial-dict")
    );
    assert_eq!(
        by_subject("native:function:app.calls.via_class_wrapper")
            .get("matched_endpoint_id")
            .and_then(Value::as_str),
        Some("orders.create_item")
    );
}

#[test]
fn rejects_local_shadow_reassigned_helpers_and_undeclared_dynamic_wrappers() {
    let config = strict_parse(
        r#"{
            "surfaces": {
                "orders": {
                    "base_url": "https://orders.internal",
                    "endpoints": [
                        {"id": "orders.create_item", "method": "POST", "path": "/v1/items"}
                    ]
                }
            }
        }"#,
    )
    .unwrap();
    let shadow_httpx = "def post(url, **kw):\n    return None\n";
    let helpers = r#"
import requests

def unannotated_wrapper(method: str, path: str):
    return requests.request(method, "https://orders.internal" + path)

def post_item():
    return requests.post("https://orders.internal/v1/items")

post_item = lambda: None
"#;
    let handlers = r#"
import httpx
from .helpers import unannotated_wrapper, post_item

def call_shadow():
    return httpx.post("https://orders.internal/v1/items")

def call_guessed():
    return unannotated_wrapper("POST", "/v1/items")

def call_reassigned():
    return post_item()
"#;
    let out = run_with_config(
        &[
            ("src/httpx.py", "httpx", shadow_httpx),
            ("src/app/helpers.py", "app.helpers", helpers),
            ("src/app/handlers.py", "app.handlers", handlers),
        ],
        Some(&config),
    );
    assert_eq!(
        out.group.get("coverage").and_then(Value::as_str),
        Some("partial")
    );
    let details: BTreeSet<&str> = out
        .uncertainty
        .iter()
        .filter_map(|u| u.get("detail").and_then(Value::as_str))
        .collect();
    assert!(details.contains("http-call-local-shadow"), "{details:?}");
    assert!(
        details.contains("http-call-reassigned-callable"),
        "{details:?}"
    );
    assert!(details.contains("http-call-dynamic-method"), "{details:?}");
    assert!(
        details.contains("http-call-unprovable-helper"),
        "{details:?}"
    );
    // Zero false edges for shadowed, reassigned, or unannotated wrapper calls.
    let facts = out.group.get("facts").and_then(Value::as_array).unwrap();
    assert!(
        facts.iter().all(|f| {
            let subj = f.get("subject").and_then(Value::as_str).unwrap_or("");
            !subj.contains("app.handlers.")
        }),
        "no handler should have fabricated edges: {facts:?}"
    );
}
