use super::*;

fn pins() -> Value {
    object([
        ("package_digest", text("sha256:package")),
        ("schema_digest", text("sha256:schema")),
    ])
}

fn run_sources(files: &[(&str, &str, &str)], symbols: &[(&str, &str, &str, &str)]) -> Outcome {
    let sources: Vec<Source<'_>> = files
        .iter()
        .enumerate()
        .map(|(idx, (path, module, src))| Source {
            path,
            module,
            text: src,
            digest: match idx {
                0 => "sha256:1111111111111111111111111111111111111111111111111111111111111111",
                1 => "sha256:2222222222222222222222222222222222222222222222222222222222222222",
                2 => "sha256:3333333333333333333333333333333333333333333333333333333333333333",
                _ => "sha256:4444444444444444444444444444444444444444444444444444444444444444",
            },
        })
        .collect();
    let admitted: BTreeSet<&str> = sources.iter().map(|s| s.path).collect();
    evidence_group(
        &sources,
        &admitted,
        &pins(),
        false,
        |path, name, kind, _| {
            symbols
                .iter()
                .find(|(p, n, k, _)| *p == path && *n == name && *k == kind)
                .map(|(_, _, _, id)| (*id).to_owned())
        },
    )
    .unwrap()
}

fn facts(outcome: &Outcome) -> &[Value] {
    outcome
        .group
        .get("facts")
        .and_then(Value::as_array)
        .unwrap()
}

fn coverage(outcome: &Outcome) -> &str {
    outcome
        .group
        .get("coverage")
        .and_then(Value::as_str)
        .unwrap()
}

fn uncertainty_details(outcome: &Outcome) -> Vec<&str> {
    outcome
        .uncertainty
        .iter()
        .filter_map(|u| u.get("detail").and_then(Value::as_str))
        .collect()
}

#[test]
fn extracts_inheritance_constraints_aliases_strict_bool_vs_int_and_handler_bindings() {
    let base_py = r#"from enum import StrEnum
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt

class Status(StrEnum):
    OPEN = "open"
    CLOSED = "closed"

class EntityBase(BaseModel):
    model_config = ConfigDict(strict=False)
    id: StrictInt = Field(..., ge=1, alias="entityId")
"#;
    let schemas_py = r#"from typing import Literal, Optional
from pydantic import Field, StrictBool
from .base import EntityBase, Status

class Address(EntityBase):
    city: str = Field(..., min_length=2, max_length=64)

class CreateOrder(EntityBase):
    code: str = Field(..., pattern="^[A-Z]{3}$")
    status: Status = Status.OPEN
    channel: Literal["web", "api"] = "web"
    priority: int = Field(default=1, ge=1, le=5)
    expedited: StrictBool = False
    note: Optional[str] = None
    address: Address
    tags: list[str]
"#;
    let handlers_py = r#"from fastapi import FastAPI
from .schemas import CreateOrder, Address

app = FastAPI()

@app.post("/orders", response_model=Address)
def create_order(payload: CreateOrder) -> Address:
    return payload.address
"#;

    let syms = [
        ("src/app/base.py", "app.base.Status", "class", "cls-status"),
        (
            "src/app/base.py",
            "app.base.EntityBase",
            "class",
            "cls-base",
        ),
        (
            "src/app/schemas.py",
            "app.schemas.Address",
            "class",
            "cls-addr",
        ),
        (
            "src/app/schemas.py",
            "app.schemas.CreateOrder",
            "class",
            "cls-order",
        ),
        (
            "src/app/handlers.py",
            "app.handlers.create_order",
            "function",
            "fn-create",
        ),
    ];

    let out = run_sources(
        &[
            ("src/app/base.py", "app.base", base_py),
            ("src/app/schemas.py", "app.schemas", schemas_py),
            ("src/app/handlers.py", "app.handlers", handlers_py),
        ],
        &syms,
    );
    assert_eq!(coverage(&out), "complete", "{:?}", out.uncertainty);
    let rows = facts(&out);

    let order_fact = rows
        .iter()
        .find(|f| f.get("subject").and_then(Value::as_str) == Some("cls-order"))
        .unwrap();
    let payload = order_fact.get("payload").unwrap();
    let fields = payload.get("fields").and_then(Value::as_array).unwrap();
    let field_by = |name: &str| {
        fields
            .iter()
            .find(|f| f.get("name").and_then(Value::as_str) == Some(name))
            .unwrap()
    };

    // Inherited field with alias, ge constraint, and strict int
    let id_f = field_by("id");
    assert_eq!(id_f.get("required"), Some(&Value::Bool(true)));
    assert_eq!(id_f.get("strict"), Some(&Value::Bool(true)));
    assert_eq!(id_f.get("alias").and_then(Value::as_str), Some("entityId"));
    assert_eq!(
        id_f.get("type")
            .and_then(|t| t.get("primitive"))
            .and_then(Value::as_str),
        Some("integer")
    );
    assert_eq!(
        id_f.get("constraints").and_then(|c| c.get("ge")),
        Some(&Value::Int(1))
    );

    // Distinction between int (`priority`) and strict bool (`expedited`)
    let prio_f = field_by("priority");
    assert_eq!(
        prio_f
            .get("type")
            .and_then(|t| t.get("primitive"))
            .and_then(Value::as_str),
        Some("integer")
    );
    assert_eq!(prio_f.get("strict"), Some(&Value::Bool(false)));
    assert_eq!(
        prio_f.get("default_kind").and_then(Value::as_str),
        Some("literal")
    );
    assert_eq!(prio_f.get("default_value"), Some(&Value::Int(1)));

    let exp_f = field_by("expedited");
    assert_eq!(
        exp_f
            .get("type")
            .and_then(|t| t.get("primitive"))
            .and_then(Value::as_str),
        Some("boolean")
    );
    assert_eq!(exp_f.get("strict"), Some(&Value::Bool(true)));
    assert_eq!(exp_f.get("default_value"), Some(&Value::Bool(false)));

    // Optional field with explicit `= None` -> `literal-none`
    let note_f = field_by("note");
    assert_eq!(note_f.get("nullable"), Some(&Value::Bool(true)));
    assert_eq!(note_f.get("required"), Some(&Value::Bool(false)));
    assert_eq!(
        note_f.get("default_kind").and_then(Value::as_str),
        Some("literal-none")
    );

    // Nested model + enum + literal + list
    assert_eq!(
        field_by("address")
            .get("type")
            .and_then(|t| t.get("model_native"))
            .and_then(Value::as_str),
        Some("cls-addr")
    );
    assert_eq!(
        field_by("status")
            .get("type")
            .and_then(|t| t.get("enum_native"))
            .and_then(Value::as_str),
        Some("cls-status")
    );
    assert_eq!(
        field_by("channel")
            .get("type")
            .and_then(|t| t.get("kind"))
            .and_then(Value::as_str),
        Some("literal")
    );
    assert_eq!(
        field_by("tags")
            .get("type")
            .and_then(|t| t.get("kind"))
            .and_then(Value::as_str),
        Some("list")
    );

    // Handler input + response_model output bindings with full cross-file closure
    let handler_facts: Vec<&Value> = rows
        .iter()
        .filter(|f| f.get("subject").and_then(Value::as_str) == Some("fn-create"))
        .collect();
    assert_eq!(handler_facts.len(), 2);
    let input_b = handler_facts
        .iter()
        .find(|f| {
            f.get("payload")
                .and_then(|p| p.get("direction"))
                .and_then(Value::as_str)
                == Some("input")
        })
        .unwrap();
    let src_paths: Vec<&str> = input_b
        .get("sources")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .filter_map(|s| s.get("path").and_then(Value::as_str))
        .collect();
    assert_eq!(
        src_paths,
        vec![
            "src/app/base.py",
            "src/app/handlers.py",
            "src/app/schemas.py"
        ]
    );
}

#[test]
fn distinguishes_default_kinds_and_marks_validators_and_unknown_annotations_partial() {
    let src = r#"from pydantic import BaseModel, Field, field_validator

class PartialModel(BaseModel):
    req: str
    opt_none: str | None = None
    lit: int = 7
    dyn_default: str = make_token()
    factory_default: list[str] = Field(default_factory=list)
    bad_ann: UnknownExternalType

    @field_validator("req")
    @classmethod
    def check_req(cls, v: str) -> str:
        return v
"#;
    let out = run_sources(
        &[("src/m.py", "m", src)],
        &[("src/m.py", "m.PartialModel", "class", "cls-partial")],
    );
    assert_eq!(coverage(&out), "partial");
    let details = uncertainty_details(&out);
    assert!(details.contains(&"pydantic-dynamic-default"));
    assert!(details.contains(&"pydantic-default-factory"));
    assert!(details.contains(&"pydantic-unresolvable-annotation"));
    assert!(details.contains(&"pydantic-custom-validator"));

    let fields = facts(&out)[0]
        .get("payload")
        .unwrap()
        .get("fields")
        .and_then(Value::as_array)
        .unwrap();
    let kind_of = |name: &str| {
        fields
            .iter()
            .find(|f| f.get("name").and_then(Value::as_str) == Some(name))
            .unwrap()
            .get("default_kind")
            .and_then(Value::as_str)
            .unwrap()
    };
    assert_eq!(kind_of("req"), "none");
    assert_eq!(kind_of("opt_none"), "literal-none");
    assert_eq!(kind_of("lit"), "literal");
    assert_eq!(kind_of("dyn_default"), "dynamic");
    assert_eq!(kind_of("factory_default"), "default-factory");
}

#[test]
fn lookalike_and_local_shadow_never_produce_pydantic_models() {
    let lookalike = "from fake_pydantic import BaseModel\nclass M(BaseModel):\n    x: int\n";
    let out = run_sources(
        &[("src/m.py", "m", lookalike)],
        &[("src/m.py", "m.M", "class", "cls-m")],
    );
    assert_eq!(coverage(&out), "partial");
    assert!(facts(&out).is_empty());
    assert!(uncertainty_details(&out).contains(&"pydantic-lookalike-model"));

    let shadowed = run_sources(
        &[
            (
                "src/pydantic.py",
                "pydantic",
                "class BaseModel:\n    pass\n",
            ),
            (
                "src/m.py",
                "m",
                "from pydantic import BaseModel\nclass M(BaseModel):\n    x: int\n",
            ),
        ],
        &[("src/m.py", "m.M", "class", "cls-m")],
    );
    assert_eq!(coverage(&shadowed), "partial");
    assert!(facts(&shadowed).is_empty());
    assert!(uncertainty_details(&shadowed).contains(&"pydantic-local-shadow"));
}
