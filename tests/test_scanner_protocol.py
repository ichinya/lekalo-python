"""Launch profiles, request binding and stable native symbol identities."""
import json

from scanner import ScannerCase, digest, profile, symbols

VERSIONS = ("0.3.2", "0.6.4", "0.9.0", "0.9.1", "1.1.0")
CAPS = [{"id": "scan.schema", "support": "partial"}, {"id": "scan.symbols", "support": "full"}]
RESOLUTION = {"digest": digest("trusted target-profile resolution"), "capabilities": CAPS}
SAMPLE = {"src/sample.py": "def short():\n    pass\n"}


def normalized(launch):
    roots = [{**root, "scope": root["path"] + ("/**" if root["kind"] == "tree" else "")}
             for root in launch["readRoots"]]
    return digest({**launch, "readRoots": roots})


def names(result):
    return sorted(item["qualified_name"] for item in symbols(result))


def details(response):
    return [json.loads(entry["detail"]) for entry in response["result"]["entries"]]


class Protocol(ScannerCase):
    def assert_forests(self, result):
        for item in result["result"]["entries"]:
            forest = item["evidence"]["native_symbols"]
            ids = {s["native"] for s in forest}
            self.assertEqual(sum("member_of" not in s for s in forest), 1)
            for s in forest:
                self.assertLessEqual(len(s["qualified_name"]), 256)
                if "member_of" in s:
                    self.assertIn(s["member_of"], ids)

    def test_resolved_snapshot(self):
        launch = dict(profile(), targetResolution=RESOLUTION)
        result = self.scan(self.fixture(SAMPLE), launch, profile_digest=RESOLUTION["digest"],
                           profile_capabilities=[dict(reversed(list(c.items()))) for c in CAPS])
        self.assertEqual(result["status"], "ok")
        actual = result["evidence"]["scan_profile_digest"]
        self.assertEqual(actual, normalized(launch))
        self.assertNotEqual(actual, RESOLUTION["digest"])

    def test_resolution_claims(self):
        cwd = self.fixture(SAMPLE)
        launch = dict(profile(), targetResolution=RESOLUTION)
        bound = dict(profile_digest=RESOLUTION["digest"], profile_capabilities=CAPS)
        for claims in [
            dict(profile_capabilities=CAPS), dict(profile_digest=RESOLUTION["digest"]),
            dict(bound, profile_digest=digest("different resolution")),
            *(dict(bound, profile_capabilities=caps) for caps in [
                [], CAPS[1:], CAPS[::-1], [dict(c, support="unsupported") for c in CAPS],
                CAPS + [dict(id="verify.schema", support="full")],
            ]),
        ]:
            with self.subTest(claims=claims):
                self.assertEqual(self.scan(cwd, launch, **claims)["status"], "error")
        self.assertEqual(self.scan(cwd, launch)["error"]["code"], "profile-resolution-required")
        self.assertEqual(self.scan(cwd, profile(), **bound)["error"]["code"], "profile-resolution-missing")

    def test_malformed_snapshot(self):
        cwd = self.fixture({"src/sample.py": "pass\n"})
        for value in [
            "not-an-object", dict(RESOLUTION, extra=True), dict(RESOLUTION, digest="invalid"),
            *(dict(RESOLUTION, capabilities=caps) for caps in [
                [], CAPS[::-1], [CAPS[0]] * 2, [dict(id="bad capability", support="full")],
                [dict(id="scan.symbols", support="invented")],
                [dict(id="scan.symbols", support="full", extra=True)],
                [dict(id=f"scan.c{i:02}", support="full") for i in range(65)],
            ]),
        ]:
            with self.subTest(value=value):
                result = self.scan(cwd, dict(profile(), targetResolution=value))
                self.assertEqual(result["status"], "error")
                self.assertEqual(result["error"]["message"], "profile-invalid")

    def test_predecessor_protocols(self):
        cwd = self.fixture(SAMPLE)
        for version in VERSIONS:
            result = self.scan(cwd, profile(), protocol_version=version)
            self.assertEqual(result["status"], "ok")
            self.assertIs(result["result"]["truncated"], False)
            if version in VERSIONS[:2]:
                self.assertNotIn("scan_profile_digest", result["evidence"])
            else:
                self.assertEqual(result["evidence"]["scan_profile_digest"], normalized(profile()))

    def test_semantic_modules_preserve_python_evidence(self):
        cwd = self.fixture({
            "apps/store/__init__.py": "",
            "apps/store/models.py": "class Item:\n    pass\ndef привет():\n    pass\n",
            "config/urls.py": "def routes():\n    pass\n",
            "tools/helper.py": "def only_local():\n    pass\n",
        })
        roots = [dict(kind="tree", path="apps/store"), dict(kind="file", path="config/urls.py"),
                 dict(kind="file", path="tools/helper.py")]
        base = dict(profile(), readRoots=roots)
        launch = dict(base, readRoots=[dict(roots[0], semanticModule="inventory"),
                                       dict(roots[1], semanticModule="public_api"), roots[2]])
        original = self.scan(cwd, base)
        mapped = self.scan(cwd, launch)
        self.assertEqual(mapped["status"], "ok")
        self.assertIs(mapped["result"]["truncated"], False)
        self.assertEqual(symbols(mapped), symbols(original))
        native = next(s["native"] for s in symbols(original) if s["qualified_name"] == "store.models.привет")
        proposals = {d["s"] for d in details(mapped)}
        for name in ("inventory.store.models.Item", "public_api.urls.routes",
                     "helper.only_local", f"inventory.python:{native}"):
            self.assertIn(name, proposals)
        self.assertEqual(mapped["evidence"]["scan_profile_digest"], normalized(launch))

    def test_bad_semantic_module(self):
        cwd = self.fixture(SAMPLE)
        for value in ["", "nested.module", "work-items", "Upper", "a" * 64, None, 1]:
            launch = profile()
            launch["readRoots"][0]["semanticModule"] = value
            result = self.scan(cwd, launch)
            self.assertEqual(result["status"], "error")
            self.assertEqual(result["error"]["message"], "profile-invalid")

    def check_package(self, extension):
        cwd = self.fixture({
            f"src/shop/__init__.{extension}": "from .orders import Order\n",
            "src/shop/orders.py": "from .models import Model\nclass Order:\n    pass\n",
            "src/shop/models.py": "class Model:\n    pass\n",
        })
        pkg = self.scan(cwd, profile("src/shop"))
        parent = self.scan(cwd, profile())
        self.assertEqual(pkg["status"], "ok")
        self.assertEqual(names(pkg), names(parent))
        self.assertIn("shop.orders.Order", names(pkg))
        refs = {r["target"] for item in pkg["result"]["entries"]
                for r in item["evidence"].get("references", [])}
        self.assertIn("shop.orders.Order", refs)
        self.assertIn("shop.models.Model", refs)
        self.assert_forests(pkg)

    def test_package_python(self):
        self.check_package("py")

    def test_package_stub(self):
        self.check_package("pyi")

    def test_hidden_package_marker(self):
        cwd = self.fixture({"src/shop/__init__.py": "from .orders import Order\n",
                            "src/shop/orders.py": "class Order:\n    pass\n"})
        for launch in [dict(profile("src/shop"), exclusions=["src/shop/__init__.py"]),
                       dict(profile(), readRoots=[dict(kind="file", path="src/shop/orders.py")])]:
            result = self.scan(cwd, launch)
            self.assertEqual(result["status"], "ok")
            self.assertEqual(names(result), ["orders.Order"])
            self.assertTrue(all(e["path"] == "src/shop/orders.py" for e in result["result"]["entries"]))

    def test_oversized_name(self):
        text = f"def {'a' * 257}():\n    pass\ndef short():\n    pass\n"
        result = self.scan(self.fixture({"src/sample.py": text}), profile())
        self.assertEqual(result["status"], "ok")
        self.assertEqual(names(result), ["sample.short"])
        self.assertIs(result["result"]["truncated"], True)
        self.assertIn("native-inventory-bound", [r["detail"] for r in result["evidence"]["native_uncertainty"]])
        self.assert_forests(result)

    def test_unicode_and_location_only_edits(self):
        identifiers = ["привет", "世界", "a" * 186, "b" * 249, "short"]
        source = "".join(f"def {name}():\n    pass\n" for name in identifiers)
        cwd = self.fixture({"src/sample.py": source})

        def identities(response):
            return sorted((entry["n"], entry["s"]) for entry in details(response))

        for version in VERSIONS:
            first = self.scan(cwd, profile(), protocol_version=version)
            self.assertEqual(first["status"], "ok")
            self.assertIs(first["result"]["truncated"], False)
            self.assertEqual(len(first["result"]["entries"]), len(identifiers))
            proposals = {d["s"] for d in details(first)}
            self.assertEqual(len(proposals), len(identifiers))
            self.assertIn("sample.short", proposals)
            for name in proposals:
                self.assertRegex(name, r"^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,191}$")
                self.assertEqual(name.split(".")[0], "sample")
            if version in VERSIONS[:2]:
                for item in first["result"]["entries"]:
                    self.assertLessEqual(len(item["detail"]), 128)
            if version == "1.1.0":
                self.assertEqual(names(first), sorted("sample." + name for name in identifiers))
                self.assert_forests(first)
            (cwd / "src/sample.py").write_bytes(("\n" + source).encode())
            moved = self.scan(cwd, profile(), protocol_version=version)
            self.assertEqual(identities(moved), identities(first))
            (cwd / "src/sample.py").write_bytes(source.encode())
