"""Stable identities and reference ownership through the public scanner protocol."""
from scanner import ScannerCase, profile, symbols


class SymbolContracts(ScannerCase):
    def inspect(self, source, filename="mod.py"):
        return self.scan(self.fixture({"src/pkg/" + filename: source}), profile())

    def test_redeclared_owners(self):
        rows = symbols(self.inspect("class A:\n    def f(self): pass\n" * 2))
        owners = [s for s in rows if s["qualified_name"] == "pkg.mod.A"]
        methods = [s for s in rows if s["qualified_name"] == "pkg.mod.A.f"]
        self.assertEqual(len({s["native"] for s in owners}), 2)
        self.assertEqual(len({s["native"] for s in methods}), 2)
        self.assertEqual({s["native"] for s in owners}, {s["member_of"] for s in methods})

    def test_property_accessors(self):
        rows = symbols(self.inspect("""class A:
    @property
    def x(self): return self._x
    @x.setter
    def x(self, value): self._x = value
    @x.deleter
    def x(self): del self._x
"""))
        self.assertEqual([s["family"] for s in rows if s["qualified_name"] == "pkg.mod.A.x"],
                         ["property"] * 3)

    def test_relative_imports(self):
        def references(reply):
            return {r["target"] for e in reply["result"]["entries"]
                    for r in e["evidence"].get("references", []) if r["confidence"] == "exact"}

        refs = references(self.inspect("def f():\n    from .other import Thing\n    return Thing()\n"))
        self.assertIn("pkg.other.Thing", refs)
        self.assertNotIn("pkg.mod.other.Thing", refs)
        self.assertIn("pkg.sub.thing", references(self.inspect("from .sub import thing\n", "__init__.py")))
        bad = self.inspect("from ..elsewhere import thing\n", "__init__.py")
        self.assertFalse(any("elsewhere" in r for r in references(bad)))
        self.assertIn("unresolved-relative-import", {r["detail"] for r in bad["evidence"]["native_uncertainty"]})

    def test_parameter_kind_changes_signature(self):
        def signature(args):
            rows = symbols(self.inspect(f"def f({args}): pass\n"))
            return next(s["signature"] for s in rows if s["qualified_name"] == "pkg.mod.f")
        self.assertEqual(len({signature(params) for params in ("a", "a, /", "*, a")}), 3)
