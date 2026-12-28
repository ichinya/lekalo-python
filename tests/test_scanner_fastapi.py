"""Static route evidence, including aliases, mutation and policy negotiation."""
import json

from scanner import ScannerCase, profile, symbols

POLICY = {"schema": "lekalo/framework-policy", "version": 1,
          "providers": [{"id": "fastapi", "state": "enabled"}]}
PIN = {"package_digest": "sha256:" + "a" * 64, "schema_digest": "sha256:" + "b" * 64}
SIMPLE = """from fastapi import FastAPI
app = FastAPI()
@app.get('/items', operation_id='list_items')
async def items():
    return []
"""
APP = "from fastapi import FastAPI\napp=FastAPI()\n"


def routes(result):
    return [route for entry in result["result"]["entries"]
            for route in entry["evidence"].get("http_routes", [])]


def unknowns(result):
    return [e["detail"] for e in result["evidence"]["native_uncertainty"] if e["kind"] == "framework-route"]


def handler(result):
    return next(e for e in result["result"]["entries"] if e["evidence"].get("http_routes"))


def endpoints(result):
    return [(route["method"], route["path"]) for route in routes(result)]


class FastAPI(ScannerCase):
    def inspect(self, source=SIMPLE, *, enabled=True, operation="scan", pins=None, version=None):
        files = {"shop.py": source} if isinstance(source, str) else source
        cwd = self.fixture({"src/" + path: body for path, body in files.items()})
        return self.scan(cwd, profile(name="standalone", revision="fastapi-synthetic"),
                         policy=POLICY if enabled else None, operation=operation, canonical=False,
                         protocol_version=version or ("1.2.0" if enabled else "1.1.0"), pins=pins)

    def assert_unknown(self, source, detail=None):
        result = self.inspect(source)
        self.assertEqual(routes(result), [], source)
        self.assertTrue(unknowns(result), source)
        if detail:
            self.assertIn(detail, unknowns(result), source)

    def test_explicit_policy(self):
        generic = self.inspect(enabled=False)
        self.assertEqual(generic["status"], "ok")
        self.assertFalse(routes(generic))
        self.assertNotIn("endpoint", [e["kind"] for e in generic["result"]["entries"]])
        for enabled in (False, True):
            description = self.inspect(enabled=enabled, operation="describe", version="0.3.2")
            self.assertEqual("1.2.0" in json.dumps(description["capabilities"]), enabled)
        self.assertEqual(self.inspect(version="1.1.0")["error"]["class"], "unsupported")
        for op in ("scan", "describe"):
            result = self.inspect(enabled=False, operation=op, version="1.2.0")
            self.assertEqual(result["error"]["class"], "invalid")

    def test_native_function_and_provenance(self):
        result = self.inspect()
        self.assertEqual(result["status"], "ok")
        route, = routes(result)
        self.assertEqual(endpoints(result), [("GET", "/items")])
        self.assertEqual(route["operation_id"], "list_items")
        self.assertEqual(route["provider"], "fastapi")
        self.assertEqual(route["confidence"], "high")
        entry = handler(result)
        evidence = entry["evidence"]
        symbol = next(s for s in evidence["native_symbols"] if s["native"] == route["handler_native"])
        self.assertEqual(symbol["qualified_name"], "shop.items")
        self.assertEqual(symbol["signature"], evidence["signature"])
        app = next(s for s in symbols(result) if s["native"] == route["application_native"])
        self.assertEqual(app["qualified_name"], "shop.app")
        self.assertEqual(entry["kind"], "endpoint")
        self.assertEqual([s["path"] for s in route["sources"]], ["src/shop.py"])
        self.assertRegex(route["sources"][0]["source_digest"], r"^sha256:[a-f0-9]{64}$")
        self.assertFalse(unknowns(result))
        self.assertEqual(self.inspect(), result)

    def test_aliases_and_nested_includes(self):
        result = self.inspect({
            "__init__.py": "",
            "handlers.py": "def list_items():\n    return []\n",
            "routes.py": """from fastapi import APIRouter as Router
from .handlers import list_items as actual
BASE='/items'
router=Router(prefix=BASE)
router.add_api_route('/all', actual, methods=['GET','POST'], operation_id='all_items')
""",
            "shop.py": """import fastapi as api
from .routes import router as child
app=api.FastAPI()
outer=api.APIRouter(prefix='/v1')
app.include_router(outer, prefix='/api')
outer.include_router(child, prefix='/catalog')
app.include_router(child, prefix='/direct')
""",
        })
        self.assertEqual(result["status"], "ok")
        self.assertEqual(endpoints(result), [(m, p) for m in ("GET", "POST")
                                           for p in ("/api/v1/catalog/items/all", "/direct/items/all")])
        for route in routes(result):
            self.assertTrue({"src/handlers.py", "src/routes.py", "src/shop.py"}
                            <= {s["path"] for s in route["sources"]})
        self.assertFalse(unknowns(result))

    def test_late_routes(self):
        result = self.inspect("""from fastapi import FastAPI, APIRouter
app=FastAPI()
r=APIRouter()
app.include_router(r, prefix='/v2')
@r.api_route('/late', methods=['patch','DELETE'])
def late(): pass
""")
        self.assertEqual(endpoints(result), [("DELETE", "/v2/late"), ("PATCH", "/v2/late")])

    def test_lookalikes_and_shadows(self):
        for source in [
            "class FastAPI: pass\napp=FastAPI()\n@app.get('/fake')\ndef fake(): pass\n",
            "from fastapi import FastAPI\nFastAPI=unknown\napp=FastAPI()\n@app.get('/fake')\ndef fake(): pass\n",
            APP + "@wrap\n@app.get('/wrapped')\ndef wrapped(): pass\n",
            APP + "def handler(): pass\nhandler=wrap(handler)\napp.add_api_route('/wrapped',handler)\n",
            {"fastapi.py": "class FastAPI: pass\n", "shop.py": SIMPLE},
        ]:
            self.assertFalse(routes(self.inspect(source)), source)

    def test_unresolved_handlers(self):
        result = self.inspect(SIMPLE + "\n@app.get(dynamic_path)\ndef dynamic(): pass\napp.add_api_route('/missing',missing_handler)\n")
        self.assertEqual([r["path"] for r in routes(result)], ["/items"])
        self.assertIn("route-registration-unresolved", unknowns(result))

    def test_dynamic_includes_cycles_and_escapes(self):
        base = SIMPLE.replace("import FastAPI", "import FastAPI, APIRouter")
        for suffix in [
            "r=APIRouter()\napp.include_router(r,prefix=dynamic)", "install(app)",
            "app.routes.append(unknown)", "apps=[app]\ninstall(apps)",
            "r=APIRouter()\nr.include_router(r)\napp.include_router(r)",
            "if enabled:\n    app.add_api_route('/conditional',items)",
            "def factory():\n    app.add_api_route('/runtime',items)",
        ]:
            self.assert_unknown(base + "\n" + suffix + "\n")

    def test_unmounted_repeated_and_bounded_routes(self):
        source = "from fastapi import FastAPI, APIRouter\nr=APIRouter()\n@r.get('/same')\ndef same(): pass\n"
        self.assert_unknown(source, "unmounted-router-prefix-unknown")
        repeated = self.inspect(source + "\napp=FastAPI()\napp.include_router(r)\napp.include_router(r)\n")
        self.assertEqual(len(routes(repeated)), 1)
        many = self.inspect(APP + "".join(f"@app.get('/route{i}')\n" for i in range(65)) + "def many(): pass\n")
        self.assertFalse(routes(many))
        self.assertIs(many["result"]["truncated"], True)
        self.assertIn("handler-route-bound", unknowns(many))

    def test_conflicts_are_per_application(self):
        result = self.inspect(APP + """other=FastAPI()
@app.get('/same')
@other.get('/same')
def one(): pass
@app.get('/same')
def two(): pass
""")
        self.assertEqual(len(routes(result)), 1)
        self.assertIn("ambiguous-route-handler", unknowns(result))

    def test_cross_file_revisions(self):
        files = {"handlers.py": "def actual(): pass\n",
                 "shop.py": "from fastapi import FastAPI\nfrom handlers import actual\napp=FastAPI()\napp.add_api_route('/before',actual)\n"}
        before = self.inspect(files)
        files["shop.py"] = files["shop.py"].replace("/before", "/after")
        after = self.inspect(files)
        self.assertEqual(routes(before)[0]["handler_native"], routes(after)[0]["handler_native"])
        self.assertNotEqual(handler(before)["evidence"]["signature"], handler(after)["evidence"]["signature"])

    def test_module_mutations(self):
        for mutation in ["application.app.routes.append(unknown)", "apps=[application.app]\ninstall(apps)",
                         "register=application.app.add_api_route\ninstall(register)"]:
            self.assert_unknown({"application.py": SIMPLE, "entry.py": f"import application\n{mutation}\n"})

    def test_invalid_registration_arguments(self):
        for decorator in ["app.get('/bad', methods=['POST'])", "app.get('/bad', typo=True)",
                          "app.api_route('/bad', endpoint=other)"]:
            self.assert_unknown(APP + f"@{decorator}\ndef bad(): pass\n")
        self.assert_unknown(SIMPLE + "\nother=FastAPI()\napp.include_router(other)\n")
        self.assert_unknown(SIMPLE + "\ndef items(): pass\n", "ambiguous-handler-carrier")

    def test_definition_time_mutations(self):
        for definition in [
            "def unrelated(value=app.routes.clear()): pass",
            "def unrelated(*, value=app.routes.clear()): pass",
            "def unrelated(value: app.routes.clear()): pass",
            "def unrelated() -> app.routes.clear(): pass",
            "@decorate(app.routes.clear())\ndef unrelated(): pass",
            "def unrelated(value=lambda x=app.routes.clear(): x): pass",
            "class Other:\n    changed=app.routes.clear()",
            "class Other:\n    def method(self, value=app.routes.clear()): pass",
        ]:
            self.assert_unknown(f"{SIMPLE}\n{definition}\n", "framework-object-escaped")
        passive = self.inspect(SIMPLE + "\ndef unrelated(value=lambda: app.routes.clear()): pass\n")
        self.assertEqual([r["path"] for r in routes(passive)], ["/items"])

    def test_mutated_method_lists(self):
        for mutation in ["METHODS.append('POST')", "METHODS.extend(['POST'])", "mutate(METHODS)",
                         "alias=METHODS\nalias.append('POST')", "def unrelated(value=METHODS.append('POST')): pass"]:
            self.assert_unknown(APP + f"METHODS=['GET']\n{mutation}\n@app.api_route('/items',methods=METHODS)\ndef items(): pass\n",
                                "method-list-mutation-or-escape")

    def test_imported_and_fresh_method_lists(self):
        result = self.inspect({"constants.py": "METHODS=['GET']\n", "shop.py": """from fastapi import FastAPI
import constants as config
from constants import METHODS as alias
app=FastAPI()
config.METHODS.append('POST')
@app.api_route('/unknown',methods=alias)
def unknown(): pass
FRESH=['GET']
@app.api_route('/known',methods=FRESH)
def known(): pass
"""})
        self.assertEqual(endpoints(result), [("GET", "/known")])
        self.assertIn("method-list-mutation-or-escape", unknowns(result))
        safe = self.inspect(APP + "METHODS=['GET','POST']\nalias=METHODS\n@app.api_route('/safe',methods=alias)\ndef safe(): pass\n")
        self.assertEqual([r["method"] for r in routes(safe)], ["GET", "POST"])
        self.assertFalse(unknowns(safe))

    def test_generic_http_facts(self):
        legacy = self.inspect()
        options = dict(version="1.4.0", pins={"fastapi-http": PIN})
        result = self.inspect(**options)
        self.assertEqual(result["status"], "ok")
        self.assertFalse(routes(result))
        group = result["result"]["evidence_groups"][0]
        self.assertEqual(group["family"], "fastapi-http")
        self.assertEqual(group["coverage"], "complete")
        self.assertEqual([fact["payload"] for fact in group["facts"]], routes(legacy))
        self.assertEqual(group["facts"][0]["subject"], routes(legacy)[0]["handler_native"])
        uncertain = self.inspect(SIMPLE.replace("'/items'", "dynamic_path"), **options)
        self.assertEqual(uncertain["result"]["evidence_groups"][0]["coverage"], "partial")

    def test_generic_fastmcp_facts(self):
        result = self.inspect({"server.py": """from fastmcp import FastMCP
server = FastMCP('demo')
@server.tool()
def lookup(query: str):
    return query
"""}, enabled=False, version="1.4.0", pins={"fastmcp-tools": PIN})
        self.assertEqual(result["status"], "ok")
        group = result["result"]["evidence_groups"][0]
        self.assertEqual(group["coverage"], "complete")
        tool = group["facts"][0]
        self.assertEqual(tool["payload"]["name"], "lookup")
        names = {node["native"]: node["qualified_name"] for node in symbols(result)}
        self.assertEqual(names[tool["subject"]], "server.lookup")
        self.assertEqual(names[tool["references"]["server"]], "server.server")
