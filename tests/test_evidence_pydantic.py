from scanner import FASTAPI_POLICY, SECOND_PIN, EvidenceCase

DISABLED = {
    "src/models.py": '''from pydantic import BaseModel
class Item(BaseModel):
    name: str
''',
}

BILLING = {
    "src/billing/__init__.py": "",
    "src/billing/base.py": '''from enum import StrEnum
from typing import ClassVar
from pydantic import BaseModel as PydanticBase, Field, PrivateAttr, StrictInt

class Status(StrEnum):
    OPEN = "open"
    CLOSED = "closed"

class EntityBase(PydanticBase):
    kind_tag: ClassVar[str] = "entity"
    _internal: str = PrivateAttr(default="x")
    id: StrictInt = Field(..., ge=1, alias="entityId")
''',
    "src/billing/handlers.py": '''from fastapi import FastAPI
from .schemas import CreateOrder, StrictOrderOut

app = FastAPI()

@app.post("/orders", response_model=StrictOrderOut)
def create_order(payload: CreateOrder) -> StrictOrderOut:
    return StrictOrderOut(id=payload.id, total=payload.qty, paid=payload.is_rush)

def batch_orders(items: list[CreateOrder]) -> list[StrictOrderOut]:
    return []

app.add_api_route("/orders/batch", batch_orders, methods=["POST"], response_model=list[StrictOrderOut])
''',
    "src/billing/schemas.py": '''from typing import Annotated, Literal, Optional, TypeAlias
from pydantic import ConfigDict, Field, StrictBool
from .base import EntityBase, Status

SkuCode: TypeAlias = Annotated[str, Field(min_length=3, max_length=16, pattern="^[A-Z0-9-]+$")]

class Address(EntityBase):
    city: str = Field(..., min_length=2, max_length=80)

class CreateOrder(EntityBase):
    model_config = ConfigDict(strict=False)
    sku: SkuCode
    qty: int = Field(1, ge=1, le=100, multiple_of=1, validation_alias="orderQty")
    is_rush: StrictBool = False
    active: bool = True
    discount: float = Field(0.0, ge=0.0, lt=1.0)
    note: Optional[str] = None
    channel: Literal["web", "api"] = "web"
    status: Status = Status.OPEN
    shipping: Address
    tags: list[str] = []
    meta: dict[str, int] = {}

class StrictOrderOut(EntityBase):
    model_config = ConfigDict(strict=True)
    total: int = Field(..., serialization_alias="orderTotal")
    paid: bool
''',
}

LOOKALIKE = {
    "src/m.py": '''from fake_orm import BaseModel
class X(BaseModel):
    id: int
''',
}

SHADOW = {
    "src/m.py": '''from pydantic import BaseModel
class X(BaseModel):
    id: int
''',
    "src/pydantic/__init__.py": '''class BaseModel: pass
''',
}

PARTIAL = {
    "src/m.py": '''from typing import Annotated
from pydantic import BaseModel, BeforeValidator, Field, computed_field, field_validator
from external_lib import Mystery

def make_id() -> str:
    return "dyn"

class Tricky(BaseModel):
    items: list[str] = Field(default_factory=list)
    token: str = make_id()
    cleaned: Annotated[str, BeforeValidator(lambda v: v)]
    mystery: Mystery

    @field_validator("token")
    @classmethod
    def check_token(cls, v: str) -> str:
        return v

    @computed_field
    @property
    def count(self) -> int:
        return len(self.items)
''',
}


def fields(model):
    return {f["name"]: f for f in model["payload"]["fields"]}


class Pydantic(EvidenceCase):
    name = "pydantic"
    family = "pydantic-schemas"
    digit = "2"

    def test_disabled(self):
        self.assertIn("models.Item", self.check_disabled(DISABLED))

    def test_inheritance_constraints_types_and_handler_bindings(self):
        response = self.inspect(BILLING, additional={"fastapi-http": SECOND_PIN}, policy=FASTAPI_POLICY)
        self.assertEqual([g["family"] for g in response["result"]["evidence_groups"]],
                         ["fastapi-http", "pydantic-schemas"])
        self.assertFalse(self.details(response))
        self.assertEqual(len(self.facts(response, "complete", "fastapi-http")), 2)
        facts = self.facts(response, "complete")
        models = {f["payload"]["name"]: f for f in facts if f["payload"]["kind"] == "model"}
        self.assertEqual(sorted(models), ["Address", "CreateOrder", "EntityBase", "StrictOrderOut"])
        self.assertEqual([f["name"] for f in models["EntityBase"]["payload"]["fields"]], ["id"])
        order = models["CreateOrder"]
        self.assertEqual([s["path"] for s in order["sources"]],
                         ["src/billing/base.py", "src/billing/schemas.py"])
        props = fields(order)
        self.assertIs(props["id"]["required"], True)
        self.assertEqual(props["id"]["alias"], "entityId")
        for key, primitive, strict in [
            ("id", "integer", True), ("qty", "integer", False),
            ("is_rush", "boolean", True), ("active", "boolean", False),
        ]:
            self.assertEqual(props[key]["type"], {
                "kind": "primitive", "primitive": primitive, "strict": strict,
            })
            if key != "qty":
                self.assertIs(props[key]["strict"], strict)
        self.assertEqual(props["sku"]["constraints"], {
            "max_length": 16, "min_length": 3, "pattern": "^[A-Z0-9-]+$",
        })
        self.assertEqual(props["qty"]["validation_alias"], "orderQty")
        self.assertEqual(props["qty"]["default_kind"], "literal")
        self.assertIs(type(props["qty"]["default_value"]), int)
        self.assertEqual(props["qty"]["default_value"], 1)
        self.assertIs(props["note"]["nullable"], True)
        self.assertIs(props["note"]["required"], False)
        self.assertEqual(props["note"]["default_kind"], "literal-none")
        self.assertNotIn("default_value", props["note"])
        self.assertEqual(props["channel"]["type"], {"kind": "literal", "values": ["web", "api"]})
        self.assertEqual(props["status"]["type"]["kind"], "enum")
        self.assertEqual(props["status"]["type"]["values"], ["open", "closed"])
        self.assertEqual(props["status"]["default_kind"], "literal")
        self.assertEqual(props["status"]["default_value"], "open")
        self.assertEqual(props["shipping"]["type"]["kind"], "model")
        self.assertEqual(props["shipping"]["type"]["model_name"], "Address")
        self.assertEqual(props["tags"]["type"]["kind"], "list")
        self.assertEqual(props["meta"]["type"]["kind"], "dict")
        output = models["StrictOrderOut"]
        self.assertIs(output["payload"]["strict"], True)
        out = fields(output)
        self.assertIs(out["total"]["strict"], True)
        self.assertEqual(out["total"]["serialization_alias"], "orderTotal")
        self.assertIs(out["paid"]["strict"], True)
        self.assertEqual(out["paid"]["type"]["primitive"], "boolean")

        bindings = [f for f in facts if f["payload"]["kind"] == "handler-binding"]
        self.assertCountEqual([
            (b["payload"]["direction"], b["payload"]["source"], b["payload"].get("parameter_name"))
            for b in bindings
        ], [
            ("input", "parameter", "items"), ("input", "parameter", "payload"),
            ("output", "response-model", None), ("output", "response-model", None),
            ("output", "return-annotation", None),
        ])
        for binding in bindings:
            self.assertEqual([s["path"] for s in binding["sources"]], [
                "src/billing/base.py", "src/billing/handlers.py", "src/billing/schemas.py",
            ])
            self.assertTrue(binding["references"])

    def test_nullability_stays_at_its_declared_depth(self):
        response = self.inspect({"src/model.py": """from pydantic import BaseModel
from typing import Optional, Union
type MaybeNumber = Optional[int]
class Sample(BaseModel):
    items: list[int | None]
    container: list[int] | None
    values: dict[str, MaybeNumber]
    mixed: list[Union[int, str, None]]
"""})
        model, = self.facts(response, "complete")
        props = fields(model)
        number = {"kind": "primitive", "primitive": "integer", "strict": False}
        null = {"kind": "primitive", "primitive": "null", "strict": False}
        nullable_number = {"kind": "union", "variants": [number, null]}
        self.assertFalse(props["items"]["nullable"])
        self.assertEqual(props["items"]["type"]["item"], nullable_number)
        self.assertTrue(props["container"]["nullable"])
        self.assertEqual(props["container"]["type"]["item"], number)
        self.assertFalse(props["values"]["nullable"])
        self.assertEqual(props["values"]["type"]["value"], nullable_number)
        self.assertFalse(props["mixed"]["nullable"])
        self.assertIn(null, props["mixed"]["type"]["item"]["variants"])

    def test_nested_uncertainty_and_metadata_are_not_promoted_to_the_container(self):
        response = self.inspect({"src/model.py": """from pydantic import BaseModel, Field
from typing import Annotated
from external import Mystery
class Sample(BaseModel):
    items: list[Annotated[int, Field(gt=1)]] = Field(min_length=2)
    unknown: dict[str, list[int | Mystery]]
"""})
        model, = self.facts(response, "partial")
        props = fields(model)
        self.assertEqual(props["items"]["constraints"], {"min_length": 2})
        self.assertEqual(props["items"]["type"]["item"]["primitive"], "integer")
        self.assertIn("pydantic-nested-field-metadata", self.details(response))
        self.assertIn("pydantic-unresolvable-annotation", self.details(response))

    def test_partial_models(self):
        self.check_unresolved({"pydantic-lookalike-model": LOOKALIKE, "pydantic-local-shadow": SHADOW})
        response = self.inspect(PARTIAL)
        model, = self.facts(response, "partial")
        self.assertIn("validators-uninterpreted", model["payload"]["limitations"])
        props = fields(model)
        self.assertEqual(props["items"]["default_kind"], "default-factory")
        self.assertIs(props["items"]["required"], False)
        self.assertEqual(props["token"]["default_kind"], "dynamic")
        self.assertIs(props["token"]["required"], False)
        self.assertEqual(props["mystery"]["type"], {"kind": "unknown"})
        self.assertLessEqual({
            "pydantic-default-factory", "pydantic-dynamic-default", "pydantic-custom-validator",
            "pydantic-computed-field", "pydantic-unresolvable-annotation",
        }, self.details(response))
