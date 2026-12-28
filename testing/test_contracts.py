"""The host gates must fail on unsupported or ineffective schema constraints."""
import unittest

from jsonschema.exceptions import SchemaError
from referencing.exceptions import Unresolvable

from lekalo_contracts import DRAFT, compile_schema


class ContractChecks(unittest.TestCase):
    def test_strict_schema(self):
        for invalid in (
            {"type": "string", "maxLenght": 1},
            {"type": "string", "minimum": 1},
            {"type": "object", "required": ["missing"]},
            {"type": "object", "if": {"properties": {"field": True}}},
            {"type": "string", "then": False},
            {"$defs": {"unused": {"unknown": True}}},
            {"$ref": "https://example.invalid/contract"},
            {"$ref": "#/$defs/missing"},
            {"minLength": -1},
            {"type": "array", "items": {"type": "integer", "pattern": "x"}},
        ):
            with self.subTest(invalid=invalid), self.assertRaises((ValueError, SchemaError, Unresolvable)):
                compile_schema({"$schema": DRAFT, **invalid})

    def test_local_references_and_property_names(self):
        validator = compile_schema({
            "$schema": DRAFT,
            "$defs": {"Count": {"type": "integer", "minimum": 1}},
            "type": "object", "additionalProperties": False,
            "properties": {"unknown": {"$ref": "#/$defs/Count"}},
            "required": ["unknown"],
        })
        validator.validate({"unknown": 1})
        for invalid in ({}, {"unknown": True}, {"unknown": 0}, {"unknown": 1, "extra": 0}):
            self.assertFalse(validator.is_valid(invalid))


if __name__ == "__main__":
    unittest.main()
