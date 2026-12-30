"""Unit and protocol tests for runtime/check.py."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
CHECK_PY = ROOT / "runtime" / "check.py"

_SPEC = importlib.util.spec_from_file_location("lekalo_python_runtime_check", CHECK_PY)
runtime_check = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(runtime_check)


FASTAPI_RULES = {
    "id": "lekalo-python-fastapi",
    "version": "0.2.0",
    "rules": {
        "schema": "lekalo/contract-rules/v1",
        "requires": ["http.routes/v1"],
        "bindings": {
            "python.decorated-object/v1": {
                "capability": "http.routes/v1",
                "fact": "routes",
                "files": ["main.py", "app/main.py"],
                "constructor": "fastapi.FastAPI",
                "routers": ["fastapi.APIRouter"],
                "methods": {
                    "get": "GET",
                    "post": "POST",
                    "put": "PUT",
                    "patch": "PATCH",
                    "delete": "DELETE",
                    "options": "OPTIONS",
                },
            }
        },
        "checks": [{"id": "health-route", "schema": {"type": "object"}}],
    },
}

FASTMCP_RULES = {
    "id": "lekalo-python-fastmcp",
    "version": "0.2.0",
    "rules": {
        "schema": "lekalo/contract-rules/v1",
        "requires": ["mcp.tools/v1"],
        "bindings": {
            "python.decorated-object/v1": {
                "capability": "mcp.tools/v1",
                "fact": "tools",
                "files": ["server.py", "main.py"],
                "constructor": "fastmcp.FastMCP",
                "methods": {"tool": "tool"},
            }
        },
        "checks": [{"id": "registered-tools", "schema": {"type": "object"}}],
    },
}

DECLARATIONS_RULES = {
    "id": "declarations-pack",
    "version": "0.1.0",
    "rules": {
        "schema": "lekalo/contract-rules/v1",
        "requires": ["source.declarations/v1"],
        "checks": [{"id": "public-declaration", "schema": {"type": "object"}}],
    },
}


def invoke_cli(operation, payload):
    request = {
        "protocol": "lekalo/runtime/v1",
        "request_id": "req-test-1",
        "operation": operation,
        "input": payload,
    }
    proc = subprocess.run(
        [sys.executable, "-B", str(CHECK_PY)],
        input=json.dumps(request),
        text=True,
        encoding="utf-8",
        capture_output=True,
        check=True,
    )
    response = json.loads(proc.stdout)
    assert response["protocol"] == "lekalo/runtime/v1"
    assert response["request_id"] == "req-test-1"
    return response["result"]


class TargetVersionTests(unittest.TestCase):
    def test_describe_protocol_shape_is_strict(self):
        result = invoke_cli("describe", {})
        self.assertEqual(
            set(result.keys()),
            {"id", "version", "operations", "rules_api", "capabilities", "binding_apis"},
        )
        self.assertEqual(result["id"], "lekalo-python")
        self.assertEqual(result["version"], "0.3.3")
        self.assertEqual(result["rules_api"], ["lekalo/contract-rules/v1"])
        self.assertEqual(result["operations"], ["check", "target.version"])
        self.assertEqual(
            result["capabilities"],
            ["source.declarations/v1", "http.routes/v1", "mcp.tools/v1", "mcp.tool-registrations/v1"],
        )
        self.assertEqual(
            result["binding_apis"],
            ["python.decorated-object/v1", "python.tool-registration/v1", "python.decorated-routes/v2"],
        )

    def test_target_version_accepts_supported_range_and_rejects_invalid(self):
        major, minor, patch = sys.version_info[:3]
        self.assertGreaterEqual((major, minor), (3, 12))

        accepted = [
            "3.8",
            "3.8.0",
            "3.8.20",
            "3.10",
            "3.10.14",
            "3.11",
            "3.12.0",
            f"{major}.{minor}",
            f"{major}.{minor}.0",
            f"{major}.{minor}.{patch}",
        ]
        for version in accepted:
            with self.subTest(accepted=version):
                res = invoke_cli("target.version", {"version": version})
                self.assertEqual(res, {"version": version, "supported": True})

        rejected = [
            "2.7",
            "3.7",
            "3.7.17",
            "4.0",
            f"{major}.{minor + 1}",
            f"{major}.{minor + 1}.0",
            f"{major}.{minor}.{patch + 1}",
            "",
            "3",
            "3.10.1.2",
            "3.10a1",
            "3.08",
            "03.10",
            " 3.10",
            "3.10 ",
            "3.-1",
            "3.",
            ".10",
            "\u0663.\u0661\u0660",
            None,
            310,
        ]
        for version in rejected:
            with self.subTest(rejected=version):
                res = invoke_cli("target.version", {"version": version})
                self.assertEqual(res, {"version": version, "supported": False})

    def test_feature_version_rejects_python_312_type_statement_when_targeting_310(self):
        source = (
            "type UserId = int\n"
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            "@app.get('/health')\n"
            "def health() -> UserId:\n"
            "    return 1\n"
        )
        base_input = {
            "component": "api",
            "files": [{"path": "main.py", "content": source}],
            "rules": [FASTAPI_RULES],
        }

        rejected = invoke_cli("check", {**base_input, "target_version": "3.10"})
        self.assertEqual(rejected, {"state": "partial", "facts": {}})

        accepted_312 = invoke_cli("check", {**base_input, "target_version": "3.12"})
        self.assertEqual(accepted_312["state"], "complete")
        self.assertEqual(
            accepted_312["facts"]["lekalo-python-fastapi"]["health-route"],
            {"routes": [{"method": "GET", "path": "/health"}]},
        )

    def test_feature_version_accepts_310_code_and_rejects_match_on_39(self):
        source = (
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            "@app.get('/status')\n"
            "def status(code: int) -> str:\n"
            "    match code:\n"
            "        case 200:\n"
            "            return 'ok'\n"
            "        case _:\n"
            "            return 'err'\n"
        )
        base_input = {
            "component": "api",
            "files": [{"path": "main.py", "content": source}],
            "rules": [FASTAPI_RULES],
        }
        ok = invoke_cli("check", {**base_input, "target_version": "3.10"})
        self.assertEqual(ok["state"], "complete")
        self.assertEqual(
            ok["facts"]["lekalo-python-fastapi"]["health-route"],
            {"routes": [{"method": "GET", "path": "/status"}]},
        )
        bad = invoke_cli("check", {**base_input, "target_version": "3.9"})
        self.assertEqual(bad, {"state": "partial", "facts": {}})

        unsupported = invoke_cli("check", {**base_input, "target_version": "3.7"})
        self.assertEqual(unsupported, {"state": "partial", "facts": {}})


class PortableRouteProviderTests(unittest.TestCase):
    def pack(self, *, id="custom-route-pack", **overrides):
        binding = {
            "capability": "http.routes/v1", "fact": "routes", "files": ["main.py"],
            "constructors": ["micro.App"], "routers": ["micro.Group"],
            "methods": {"fetch": "GET"}, "include_method": "mount",
            "unsupported_decorators": ["dynamic"],
            "unsupported_registrations": ["register"],
            **overrides,
        }
        return {"id": id, "version": "0.1.0", "rules": {
            "schema": "lekalo/contract-rules/v1", "requires": ["http.routes/v1"],
            "bindings": {"python.decorated-routes/v2": binding},
            "checks": [{"id": "route", "schema": {"type": "object"}}],
        }}

    source = (
        "from micro import App, Group\nfrom fastapi import FastAPI, APIRouter\n"
        "app = App()\nchild = Group(prefix='/v1')\n"
        "@child.fetch('/items')\ndef items(): pass\n"
        "app.mount(child, prefix='/api')\n"
        "legacy = FastAPI()\nr = APIRouter()\n"
        "@r.get('/unselected')\ndef ignored(): pass\n"
        "legacy.include_router(r)\n"
    )

    def check(self, rules, source=None):
        return invoke_cli("check", {"component": "api",
            "files": [{"path": "main.py", "content": source or self.source}],
            "rules": rules})

    def test_external_provider_selected_without_framework_names_or_imports(self):
        pack = self.pack()
        self.assertEqual(self.check([pack]), {
            "state": "complete", "facts": {"custom-route-pack": {"route": {
                "routes": [{"method": "GET", "path": "/api/v1/items"}]}}}})
        self.assertEqual(self.check([]), {"state": "complete", "facts": {}})
        generic = self.check([DECLARATIONS_RULES])
        self.assertEqual(generic["state"], "complete")
        self.assertEqual(set(generic["facts"]), {"declarations-pack"})
        self.assertNotIn("routes", generic["facts"]["declarations-pack"]["public-declaration"])

    def test_provider_strict_refusal_and_no_implicit_router(self):
        partial = {"state": "partial", "facts": {}}
        for source in (
            self.source + "x = app.register('/dynamic', items)\n",
            self.source + "@app.dynamic('/bad')\ndef bad(): pass\n",
            self.source + "if flag:\n    x = app.mount(child)\n",
            self.source.replace("child = Group(prefix='/v1')", "child = APIRouter()"),
            self.source.replace("'/v1'", "PREFIX"),
        ):
            self.assertEqual(self.check([self.pack()], source), partial)
        for kwargs in ({"routers": None}, {"include_method": None},
                       {"unsupported_registrations": ["fetch"]},
                       {"methods": {"fetch": "get"}}, {"unrecognized": True}):
            self.assertEqual(self.check([self.pack(**kwargs)]), partial)
        # Requiring route facts without any selected reader cannot report complete.
        pack = self.pack()
        del pack["rules"]["bindings"]
        self.assertEqual(self.check([pack]), partial)


class FastAPIRegistrationTests(unittest.TestCase):
    def test_real_world_fastapi_module_with_models_kwargs_and_routers(self):
        source = '''"""Real-world FastAPI application."""
from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from typing import TYPE_CHECKING
from fastapi import FastAPI, APIRouter
from pydantic import BaseModel
from .models import AuditEntry

if TYPE_CHECKING:
    from typing import Any

API_TITLE = "Users API"
TIMEOUT_SECONDS: int = 30

class Role(str, Enum):
    ADMIN = "admin"
    USER = "user"

class User(BaseModel):
    id: int
    name: str
    role: Role = Role.USER

@dataclass
class Config:
    debug: bool = False

class UserNotFoundError(Exception):
    pass

@lru_cache
def get_config() -> Config:
    return Config()

def helper_format(user: User) -> dict[str, object]:
    return {"id": user.id, "name": user.name}

app: FastAPI = FastAPI(title=API_TITLE, version="1.2.0", debug=False)
app.add_middleware(object, allow_origins=["*"])

v1 = APIRouter(prefix="/v1", tags=["users"])
admin = APIRouter(prefix="/admin")

@app.exception_handler(UserNotFoundError)
async def handle_not_found(request, exc):
    return {"error": str(exc)}

@app.get("/health", status_code=200, tags=["ops"])
async def health() -> dict[str, str]:
    return {"status": "ok"}

@app.get("/café")
def cafe():
    return {"coffee": True}

@v1.get("/users", response_model=list[User], status_code=200)
async def list_users() -> list[User]:
    return []

@v1.post(path="/users", response_model=User, status_code=201)
async def create_user(user: User) -> User:
    return user

@admin.delete("/cache")
async def clear_cache():
    return {"cleared": True}

@admin.get("")
async def admin_root():
    return {"admin": True}

v1.include_router(admin)
app.include_router(v1, prefix="/api", tags=["v1"])

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
'''
        result = invoke_cli(
            "check",
            {
                "component": "api",
                "files": [{"path": "app/main.py", "content": source}],
                "rules": [FASTAPI_RULES],
            },
        )
        self.assertEqual(result["state"], "complete")
        routes = result["facts"]["lekalo-python-fastapi"]["health-route"]["routes"]
        self.assertEqual(
            routes,
            [
                {"method": "GET", "path": "/api/v1/admin"},
                {"method": "DELETE", "path": "/api/v1/admin/cache"},
                {"method": "GET", "path": "/api/v1/users"},
                {"method": "POST", "path": "/api/v1/users"},
                {"method": "GET", "path": "/café"},
                {"method": "GET", "path": "/health"},
            ],
        )

    def test_exact_route_literals_and_registration_order(self):
        header = "from fastapi import FastAPI, APIRouter\napp = FastAPI()\n"
        for path in ("/health", "health", "//health", "/health/", "/api//health"):
            with self.subTest(path=path):
                source = header + f"@app.get({path!r})\ndef health(): pass\n"
                result = invoke_cli("check", {
                    "files": [{"path": "main.py", "content": source}],
                    "rules": [FASTAPI_RULES],
                })
                self.assertEqual(result["facts"]["lekalo-python-fastapi"]["health-route"],
                                 {"routes": [{"method": "GET", "path": path}]})

        for source in (
            "r = APIRouter()\napp.include_router(r)\n@r.get('/health')\ndef health(): pass",
            "r = APIRouter()\ns = APIRouter()\n@s.get('/health')\ndef health(): pass\n"
            "app.include_router(r)\nr.include_router(s)",
            "if __name__ == '__main__':\n    @app.get('/health')\n    def health(): pass",
            "r = APIRouter(prefix='/api/')\n@r.get('/health')\ndef health(): pass\napp.include_router(r)",
        ):
            with self.subTest(source=source):
                result = invoke_cli("check", {
                    "files": [{"path": "main.py", "content": header + source}],
                    "rules": [FASTAPI_RULES],
                })
                self.assertEqual(result, {"state": "partial", "facts": {}})

    def test_router_include_uses_import_at_call_site(self):
        def routes(main):
            files = [{"path": "main.py", "content": "from fastapi import FastAPI\napp = FastAPI()\n" + main}]
            for name in ("a", "b"):
                files.append({"path": name + ".py", "content": f"""from fastapi import APIRouter
router = APIRouter()
@router.get('/{name}')
def handler(): pass"""})
            return invoke_cli("check", {"files": files, "rules": [FASTAPI_RULES]})

        for source in (
            "from a import router\napp.include_router(router)\nfrom b import router",
            "import a as routes\napp.include_router(routes.router)\nimport b as routes",
        ):
            with self.subTest(source=source):
                result = routes(source)
                self.assertEqual(result["facts"]["lekalo-python-fastapi"]["health-route"]["routes"],
                                 [{"method": "GET", "path": "/a"}])
        result = routes("from a import router\napp.include_router(router)\n"
                        "from b import router\napp.include_router(router)")
        self.assertEqual(result["facts"]["lekalo-python-fastapi"]["health-route"]["routes"],
                         [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/b"}])
        self.assertEqual(routes("app.include_router(router)\nfrom b import router"),
                         {"state": "partial", "facts": {}})

    def test_cross_file_router_include_with_distinct_prefixes(self):
        main_py = """from fastapi import FastAPI
from .routes import users
from .routes.health import router as health_router

app = FastAPI(title="Split App")
app.include_router(health_router)
app.include_router(users.router, prefix="/api")
app.include_router(users.router, prefix="/internal")
"""
        health_py = """from fastapi import APIRouter

router = APIRouter()

@router.get("/health")
def health():
    return {"ok": True}
"""
        users_py = """from fastapi import APIRouter

router = APIRouter(prefix="/v1/users")

@router.get("")
def list_users():
    return []

@router.get("/{user_id}")
def get_user(user_id: int):
    return {"id": user_id}
"""
        result = runtime_check.check(
            {
                "component": "api",
                "files": [
                    {"path": "app/main.py", "content": main_py},
                    {"path": "app/routes/health.py", "content": health_py},
                    {"path": "app/routes/users.py", "content": users_py},
                ],
                "rules": [FASTAPI_RULES],
            }
        )
        self.assertEqual(result["state"], "complete")
        routes = result["facts"]["lekalo-python-fastapi"]["health-route"]["routes"]
        self.assertEqual(
            routes,
            [
                {"method": "GET", "path": "/api/v1/users"},
                {"method": "GET", "path": "/api/v1/users/{user_id}"},
                {"method": "GET", "path": "/health"},
                {"method": "GET", "path": "/internal/v1/users"},
                {"method": "GET", "path": "/internal/v1/users/{user_id}"},
            ],
        )

    def test_default_api_router_works_without_routers_key_and_supports_custom_router(self):
        # Binding without explicit "routers" key still supports fastapi.APIRouter by default.
        legacy_binding = {
            **FASTAPI_RULES,
            "rules": {
                **FASTAPI_RULES["rules"],
                "bindings": {
                    "python.decorated-object/v1": {
                        k: v
                        for k, v in FASTAPI_RULES["rules"]["bindings"]["python.decorated-object/v1"].items()
                        if k != "routers"
                    }
                },
            },
        }
        source = (
            "from fastapi import FastAPI, APIRouter\n"
            "app = FastAPI()\n"
            "r = APIRouter(prefix='/v1')\n"
            "@r.get('/health')\n"
            "def health(): pass\n"
            "app.include_router(r, prefix='/api')\n"
        )
        result = runtime_check.check(
            {
                "component": "api",
                "files": [{"path": "main.py", "content": source}],
                "rules": [legacy_binding],
            }
        )
        self.assertEqual(
            result["facts"]["lekalo-python-fastapi"]["health-route"]["routes"],
            [{"method": "GET", "path": "/api/v1/health"}],
        )

        # Custom router constructor declared in binding["routers"].
        custom_binding = {
            **FASTAPI_RULES,
            "rules": {
                **FASTAPI_RULES["rules"],
                "bindings": {
                    "python.decorated-object/v1": {
                        **FASTAPI_RULES["rules"]["bindings"]["python.decorated-object/v1"],
                        "routers": ["myframework.CustomRouter"],
                    }
                },
            },
        }
        custom_source = (
            "from fastapi import FastAPI\n"
            "from myframework import CustomRouter\n"
            "app = FastAPI()\n"
            "r = CustomRouter(prefix='/custom')\n"
            "@r.get('/ping')\n"
            "def ping(): pass\n"
            "app.include_router(r)\n"
        )
        custom_result = runtime_check.check(
            {
                "component": "api",
                "files": [{"path": "main.py", "content": custom_source}],
                "rules": [custom_binding],
            }
        )
        self.assertEqual(
            custom_result["facts"]["lekalo-python-fastapi"]["health-route"]["routes"],
            [{"method": "GET", "path": "/custom/ping"}],
        )

    def test_soundness_rejects_dynamic_paths_prefixes_cycles_and_conditional_routes(self):
        bad_sources = {
            "computed-var-path": (
                "from fastapi import FastAPI\napp = FastAPI()\nP = '/health'\n"
                "@app.get(P)\ndef health(): pass\n"
            ),
            "fstring-path": (
                "from fastapi import FastAPI\napp = FastAPI()\nver = 'v1'\n"
                "@app.get(f'/{ver}/health')\ndef health(): pass\n"
            ),
            "concat-path": (
                "from fastapi import FastAPI\napp = FastAPI()\n"
                "@app.get('/a' + '/b')\ndef health(): pass\n"
            ),
            "dynamic-router-prefix": (
                "from fastapi import FastAPI, APIRouter\napp = FastAPI()\n"
                "P = '/v1'\nr = APIRouter(prefix=P)\napp.include_router(r)\n"
            ),
            "dynamic-include-prefix": (
                "from fastapi import FastAPI, APIRouter\napp = FastAPI()\n"
                "r = APIRouter()\nP = '/api'\napp.include_router(r, prefix=P)\n"
            ),
            "unknown-router": (
                "from fastapi import FastAPI\napp = FastAPI()\n"
                "app.include_router(external_router)\n"
            ),
            "include-app-as-router": (
                "from fastapi import FastAPI\napp = FastAPI()\nother = FastAPI()\n"
                "app.include_router(other)\n"
            ),
            "router-cycle": (
                "from fastapi import FastAPI, APIRouter\napp = FastAPI()\n"
                "r1 = APIRouter()\nr2 = APIRouter()\n"
                "r1.include_router(r2)\nr2.include_router(r1)\napp.include_router(r1)\n"
            ),
            "wildcard-import": (
                "from fastapi import *\napp = FastAPI()\n"
                "@app.get('/health')\ndef health(): pass\n"
            ),
            "conditional-route": (
                "from fastapi import FastAPI\napp = FastAPI()\nDEBUG = True\n"
                "if DEBUG:\n    @app.get('/debug')\n    def debug(): pass\n"
            ),
            "rebound-app": (
                "from fastapi import FastAPI\napp = FastAPI()\n"
                "@app.get('/health')\ndef health(): pass\napp = None\n"
            ),
            "kwargs-unpack-decorator": (
                "from fastapi import FastAPI\napp = FastAPI()\nOPTS = {'path': '/x'}\n"
                "@app.get(**OPTS)\ndef health(): pass\n"
            ),
        }
        for label, source in bad_sources.items():
            with self.subTest(case=label):
                res = invoke_cli(
                    "check",
                    {
                        "component": "api",
                        "files": [{"path": "main.py", "content": source}],
                        "rules": [FASTAPI_RULES],
                    },
                )
                self.assertEqual(res, {"state": "partial", "facts": {}})

    def test_unmounted_router_and_local_shadow_emit_no_fake_routes(self):
        unmounted = (
            "from fastapi import FastAPI, APIRouter\n"
            "app = FastAPI()\n"
            "r = APIRouter(prefix='/v1')\n"
            "@r.get('/hidden')\ndef hidden(): pass\n"
            "@app.get('/health')\ndef health(): pass\n"
        )
        res = runtime_check.check(
            {
                "component": "api",
                "files": [{"path": "main.py", "content": unmounted}],
                "rules": [FASTAPI_RULES],
            }
        )
        self.assertEqual(
            res["facts"]["lekalo-python-fastapi"]["health-route"]["routes"],
            [{"method": "GET", "path": "/health"}],
        )

        shadowed = (
            "class FastAPI:\n    def get(self, p): return lambda fn: fn\n"
            "app = FastAPI()\n@app.get('/fake')\ndef fake(): pass\n"
        )
        res_shadow = runtime_check.check(
            {
                "component": "api",
                "files": [{"path": "main.py", "content": shadowed}],
                "rules": [FASTAPI_RULES],
            }
        )
        self.assertEqual(
            res_shadow["facts"]["lekalo-python-fastapi"]["health-route"]["routes"],
            [],
        )


class FastMCPRegistrationTests(unittest.TestCase):
    def test_real_world_fastmcp_with_helper_classes_and_kwargs(self):
        source = '''"""FastMCP documentation server."""
from dataclasses import dataclass
from fastmcp import FastMCP
from pydantic import BaseModel

DEFAULT_LIMIT = 10

@dataclass
class SearchHit:
    title: str
    score: float

class QueryArgs(BaseModel):
    query: str
    limit: int = DEFAULT_LIMIT

mcp = FastMCP("docs-server", instructions="Search project docs", version="1.0.0")

def normalize(text: str) -> str:
    return text.strip().lower()

@mcp.resource("docs://index")
def docs_index() -> str:
    return "index"

@mcp.tool(name="search_docs", description="Search indexed documentation", tags={"search"})
async def search(args: QueryArgs) -> list[SearchHit]:
    return []

@mcp.tool(description="Liveness check")
def health() -> str:
    return "ok"

@mcp.tool
def version() -> str:
    return "1.0.0"

if __name__ == "__main__":
    mcp.run()
'''
        result = invoke_cli(
            "check",
            {
                "component": "mcp",
                "files": [{"path": "server.py", "content": source}],
                "rules": [FASTMCP_RULES],
            },
        )
        self.assertEqual(result["state"], "complete")
        tools = result["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tools"]
        self.assertEqual(
            tools,
            [{"name": "health"}, {"name": "search_docs"}, {"name": "version"}],
        )

    def test_fastmcp_rejects_non_literal_tool_name(self):
        source = (
            "from fastmcp import FastMCP\n"
            "mcp = FastMCP('docs')\n"
            "NAME = 'find'\n"
            "@mcp.tool(name=NAME)\n"
            "def search(): pass\n"
        )
        result = invoke_cli(
            "check",
            {
                "component": "mcp",
                "files": [{"path": "server.py", "content": source}],
                "rules": [FASTMCP_RULES],
            },
        )
        self.assertEqual(result, {"state": "partial", "facts": {}})

    def test_fastmcp_strict_mcp_tools_supports_literal_add_tool_forms(self):
        server_py = '''from fastmcp import FastMCP
from .handlers import remote_ping as rp

mcp = FastMCP("docs-server")

def local_health():
    return "ok"

def impl():
    return "x"

prebuilt = Tool(name="prebuilt_tool", fn=impl)

mcp.add_tool(local_health)
mcp.add_tool(impl, name="explicit_name")
mcp.add_tool(rp)
mcp.add_tool(Tool(name="constructed_tool"))
mcp.add_tool(Tool.from_function(impl, name="from_fn_named"))
mcp.add_tool(Tool.from_function(local_health))
mcp.add_tool(prebuilt)
'''
        handlers_py = '''def remote_ping():
    return "pong"
'''
        result = invoke_cli(
            "check",
            {
                "component": "mcp",
                "files": [
                    {"path": "server.py", "content": server_py},
                    {"path": "handlers.py", "content": handlers_py},
                ],
                "rules": [FASTMCP_RULES],
            },
        )
        self.assertEqual(result["state"], "complete")
        tools = result["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tools"]
        self.assertEqual(
            tools,
            [
                {"name": "constructed_tool"},
                {"name": "explicit_name"},
                {"name": "from_fn_named"},
                {"name": "local_health"},
                {"name": "local_health"},
                {"name": "prebuilt_tool"},
                {"name": "remote_ping"},
            ],
        )

    def test_fastmcp_tool_names_require_a_known_constructor(self):
        source = """from fastmcp import FastMCP
from fastmcp.tools import Tool as T
s = FastMCP("tools")
def special(): pass
def build(name): return special
"""
        for call in ("build(name='unused')", "other.from_function(special, name='unused')"):
            with self.subTest(call=call):
                result = invoke_cli("check", {
                    "files": [{"path": "server.py", "content": source + f"s.add_tool({call})"}],
                    "rules": [FASTMCP_RULES],
                })
                self.assertEqual(result, {"state": "partial", "facts": {}})
        result = invoke_cli("check", {
            "files": [{"path": "server.py", "content": source + "s.add_tool(T.from_function(special, name='known'))"}],
            "rules": [FASTMCP_RULES],
        })
        self.assertEqual(result["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tools"], [{"name": "known"}])

    def test_fastmcp_strict_mcp_tools_rejects_dynamic_and_loop_add_tool(self):
        cases = {
            "dynamic-loop": (
                "from fastmcp import FastMCP\n"
                "server = FastMCP(name='PushHard')\n"
                "for descriptor in build_tool_descriptors(spec):\n"
                "    server.add_tool(SpecTool(descriptor=descriptor))\n"
            ),
            "dynamic-top-level-arg": (
                "from fastmcp import FastMCP\n"
                "server = FastMCP('demo')\n"
                "server.add_tool(make_tool())\n"
            ),
            "dynamic-name-kwarg": (
                "from fastmcp import FastMCP\n"
                "server = FastMCP('demo')\n"
                "def ping(): pass\n"
                "server.add_tool(ping, name=TOOL_NAME)\n"
            ),
            "starred-options": (
                "from fastmcp import FastMCP\n"
                "server = FastMCP('demo')\n"
                "server.add_tool(*args)\n"
            ),
        }
        for label, src in cases.items():
            with self.subTest(case=label):
                result = invoke_cli(
                    "check",
                    {
                        "component": "mcp",
                        "files": [{"path": "server.py", "content": src}],
                        "rules": [FASTMCP_RULES],
                    },
                )
                self.assertEqual(result, {"state": "partial", "facts": {}})

    def test_tool_registrations_capability_records_dynamic_loop_and_static_tools_with_uncertainty(self):
        reg_pack = {
            "id": "lekalo-python-fastmcp",
            "version": "0.3.0",
            "rules": {
                "schema": "lekalo/contract-rules/v1",
                "requires": ["mcp.tool-registrations/v1"],
                "bindings": {
                    "python.tool-registration/v1": {
                        "capability": "mcp.tool-registrations/v1",
                        "fact": "tool_registrations",
                        "files": ["server.py", "main.py"],
                        "constructors": ["fastmcp.FastMCP", "mcp.server.fastmcp.FastMCP"],
                        "decorator_methods": ["tool"],
                        "register_methods": ["add_tool"],
                    }
                },
                "checks": [{"id": "registered-tools", "schema": {"type": "object"}}],
            },
        }

        source = """from fastmcp import FastMCP
s = FastMCP("tools")
def special(): pass
def build(name): return special
s.add_tool(build(name="unused"))
s.add_tool(special)
"""
        result = runtime_check.check({"files": [{"path": "server.py", "content": source}], "rules": [reg_pack]})
        fact = result["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tool_registrations"]
        self.assertEqual([t["name"] for t in fact["static_tools"]], ["special"])
        self.assertEqual(fact["dynamic_count"], 1)
        self.assertEqual(fact["uncertainty"], "dynamic-tool-names")
        self.assertFalse(fact["names_statically_known"])

        # Exact PushHard pattern from issue #22
        pushhard_src = (
            "from fastmcp import FastMCP\n"
            "\n"
            'server = FastMCP(name="PushHard")\n'
            "\n"
            "for descriptor in build_tool_descriptors(spec):\n"
            "    server.add_tool(SpecTool(descriptor=descriptor, introspector=introspector, proxy=proxy))\n"
        )
        res = invoke_cli(
            "check",
            {
                "component": "app",
                "files": [{"path": "server.py", "content": pushhard_src}],
                "rules": [reg_pack],
            },
        )
        self.assertEqual(res["state"], "complete")
        fact = res["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tool_registrations"]
        self.assertEqual(fact["static_tools"], [])
        self.assertEqual(fact["static_count"], 0)
        self.assertEqual(fact["dynamic_count"], 1)
        self.assertEqual(fact["total_sites"], 1)
        self.assertEqual(fact["duplicate_static_names"], [])
        self.assertFalse(fact["names_statically_known"])
        self.assertEqual(fact["uncertainty"], "dynamic-tool-names")
        self.assertEqual(
            fact["dynamic_registrations"],
            [
                {
                    "path": "server.py",
                    "line": 6,
                    "receiver": "server",
                    "mechanism": "add_tool",
                    "context": "loop",
                    "reason": "dynamic-tool-name",
                }
            ],
        )

        # Mixed static decorator + literal add_tool + imported helper dynamic loop + duplicate check
        mixed_server = (
            "from mcp.server.fastmcp import FastMCP\n"
            "from .reg import register_specs\n"
            "\n"
            'server = FastMCP("mixed")\n'
            "\n"
            "@server.tool()\n"
            "def health():\n"
            '    return "ok"\n'
            "\n"
            "def ping():\n"
            '    return "pong"\n'
            "\n"
            'server.add_tool(ping, name="ping_v1")\n'
            "register_specs(server)\n"
        )
        reg_py = (
            "def register_specs(mcp):\n"
            "    for desc in specs:\n"
            "        mcp.add_tool(SpecTool(descriptor=desc))\n"
        )
        mixed_res = invoke_cli(
            "check",
            {
                "component": "app",
                "files": [
                    {"path": "server.py", "content": mixed_server},
                    {"path": "reg.py", "content": reg_py},
                ],
                "rules": [reg_pack],
            },
        )
        self.assertEqual(mixed_res["state"], "complete")
        mfact = mixed_res["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tool_registrations"]
        self.assertEqual(mfact["static_count"], 2)
        self.assertEqual(mfact["dynamic_count"], 1)
        self.assertEqual(mfact["total_sites"], 3)
        self.assertFalse(mfact["names_statically_known"])
        self.assertEqual(mfact["uncertainty"], "dynamic-tool-names")
        self.assertEqual([t["name"] for t in mfact["static_tools"]], ["health", "ping_v1"])
        self.assertEqual(
            mfact["dynamic_registrations"],
            [
                {
                    "path": "reg.py",
                    "line": 3,
                    "receiver": "server",
                    "mechanism": "add_tool",
                    "context": "loop",
                    "reason": "dynamic-tool-name",
                }
            ],
        )

        # Pure static tools report names_statically_known=True and detect duplicates
        dup_src = (
            "from fastmcp import FastMCP\n"
            's = FastMCP("dup")\n'
            '@s.tool(name="same")\n'
            "def a(): pass\n"
            "def b(): pass\n"
            's.add_tool(b, name="same")\n'
        )
        dup_res = invoke_cli(
            "check",
            {
                "component": "app",
                "files": [{"path": "server.py", "content": dup_src}],
                "rules": [reg_pack],
            },
        )
        dfact = dup_res["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tool_registrations"]
        self.assertTrue(dfact["names_statically_known"])
        self.assertEqual(dfact["uncertainty"], "none")
        self.assertEqual(dfact["duplicate_static_names"], ["same"])

        # Empty server has total_sites=0 and zero false registrations
        empty_src = "from fastmcp import FastMCP\ns = FastMCP('empty')\ndef helper(): pass\n"
        empty_res = invoke_cli(
            "check",
            {
                "component": "app",
                "files": [{"path": "server.py", "content": empty_src}],
                "rules": [reg_pack],
            },
        )
        efact = empty_res["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tool_registrations"]
        self.assertEqual(efact["total_sites"], 0)
        self.assertTrue(efact["names_statically_known"])
        self.assertEqual(efact["uncertainty"], "none")

        # Conditional literal registration -> control-flow-dependent uncertainty;
        # global-closure helper works when called, uncalled helper and lookalike emit nothing.
        cond_src = (
            "from fastmcp import FastMCP\n"
            "server = FastMCP('cond')\n"
            "def ping(): pass\n"
            "if DEBUG:\n"
            "    server.add_tool(ping, name='debug_ping')\n"
            "def register_global():\n"
            "    server.add_tool(ping, name='global_ping')\n"
            "def unused_helper():\n"
            "    server.add_tool(ping, name='ghost')\n"
            "register_global()\n"
        )
        cond_res = invoke_cli(
            "check",
            {
                "component": "app",
                "files": [{"path": "server.py", "content": cond_src}],
                "rules": [reg_pack],
            },
        )
        cfact = cond_res["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tool_registrations"]
        self.assertEqual([t["name"] for t in cfact["static_tools"]], ["global_ping"])
        self.assertEqual(cfact["dynamic_count"], 1)
        self.assertFalse(cfact["names_statically_known"])
        self.assertEqual(cfact["uncertainty"], "control-flow-dependent")
        self.assertEqual(cfact["dynamic_registrations"][0]["reason"], "conditional-registration")

        for guard in ("__name__ == '__main__'", "'__main__' == __name__"):
            for registration in (
                "    @server.tool()\n    def health(): pass",
                "    server.add_tool(ping, name='health')",
            ):
                with self.subTest(guard=guard, registration=registration):
                    source = ("from fastmcp import FastMCP\nserver = FastMCP('test')\n"
                              "def ping(): pass\n" + f"if {guard}:\n{registration}\n    server.run()\n")
                    files = [{"path": "server.py", "content": source}]
                    result = invoke_cli("check", {"files": files, "rules": [reg_pack]})
                    fact = result["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tool_registrations"]
                    self.assertEqual((fact["static_count"], fact["dynamic_count"]), (0, 1))
                    self.assertEqual(fact["uncertainty"], "control-flow-dependent")
                    self.assertEqual(fact["dynamic_registrations"][0]["reason"], "conditional-registration")
                    strict = invoke_cli("check", {"files": files, "rules": [FASTMCP_RULES]})
                    self.assertEqual(strict, {"state": "partial", "facts": {}})

        # Lookalike FastMCP produces 0 sites; rebound server stays partial
        lookalike_res = invoke_cli(
            "check",
            {
                "component": "app",
                "files": [
                    {
                        "path": "server.py",
                        "content": "from fake import FastMCP\ns = FastMCP('x')\ns.add_tool(obj)\n",
                    }
                ],
                "rules": [reg_pack],
            },
        )
        self.assertEqual(
            lookalike_res["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tool_registrations"]["total_sites"],
            0,
        )
        rebound_res = invoke_cli(
            "check",
            {
                "component": "app",
                "files": [
                    {
                        "path": "server.py",
                        "content": "from fastmcp import FastMCP\ns = FastMCP('x')\ns.add_tool(obj)\ns = None\n",
                    }
                ],
                "rules": [reg_pack],
            },
        )
        self.assertEqual(rebound_res, {"state": "partial", "facts": {}})

    def test_tool_registrations_inside_factory_functions_issue_26(self):
        reg_pack = {
            "id": "lekalo-python-fastmcp",
            "version": "0.3.0",
            "rules": {
                "schema": "lekalo/contract-rules/v1",
                "requires": ["mcp.tool-registrations/v1"],
                "bindings": {
                    "python.tool-registration/v1": {
                        "capability": "mcp.tool-registrations/v1",
                        "fact": "tool_registrations",
                        "files": ["server.py", "main.py"],
                        "constructors": ["fastmcp.FastMCP", "mcp.server.fastmcp.FastMCP"],
                        "decorator_methods": ["tool"],
                        "register_methods": ["add_tool"],
                    }
                },
                "checks": [{"id": "registered-tools", "schema": {"type": "object"}}],
            },
        }

        # 1. Exact PushHard MCP factory reproduction from issue #26
        pushhard_factory = (
            "from fastmcp import FastMCP\n"
            "\n"
            "\n"
            "def build_server(spec, api_url) -> FastMCP:\n"
            "    descriptors = build_tool_descriptors(spec)\n"
            '    server = FastMCP(name="PushHard")\n'
            "\n"
            "    for descriptor in descriptors:\n"
            "        server.add_tool(\n"
            "            SpecTool(descriptor=descriptor)\n"
            "        )\n"
            "\n"
            "    return server\n"
        )
        res = invoke_cli(
            "check",
            {
                "component": "app",
                "files": [{"path": "server.py", "content": pushhard_factory}],
                "rules": [reg_pack],
            },
        )
        self.assertEqual(res["state"], "complete")
        fact = res["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tool_registrations"]
        self.assertEqual(fact["static_count"], 0)
        self.assertEqual(fact["dynamic_count"], 1)
        self.assertEqual(fact["total_sites"], 1)
        self.assertFalse(fact["names_statically_known"])
        self.assertEqual(fact["uncertainty"], "dynamic-tool-names")
        self.assertEqual(
            fact["dynamic_registrations"],
            [
                {
                    "path": "server.py",
                    "line": 9,
                    "receiver": "server",
                    "mechanism": "add_tool",
                    "context": "loop",
                    "reason": "dynamic-tool-name",
                }
            ],
        )

        # 2. Factory with static decorator, literal add_tool, local & imported helpers, and lazy import
        factory_with_helpers = (
            "from .reg import register_specs\n"
            "\n"
            "def ping():\n"
            '    return "pong"\n'
            "\n"
            "def build_server():\n"
            "    from fastmcp import FastMCP\n"
            '    server = FastMCP("factory-mixed")\n'
            "\n"
            "    @server.tool()\n"
            "    def health():\n"
            '        return "ok"\n'
            "\n"
            '    server.add_tool(ping, name="ping_v1")\n'
            "    register_specs(server)\n"
            "    return server\n"
        )
        reg_py = (
            "def register_specs(mcp):\n"
            "    for desc in specs:\n"
            "        mcp.add_tool(SpecTool(descriptor=desc))\n"
        )
        helper_res = invoke_cli(
            "check",
            {
                "component": "app",
                "files": [
                    {"path": "server.py", "content": factory_with_helpers},
                    {"path": "reg.py", "content": reg_py},
                ],
                "rules": [reg_pack],
            },
        )
        self.assertEqual(helper_res["state"], "complete")
        hfact = helper_res["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tool_registrations"]
        self.assertEqual([t["name"] for t in hfact["static_tools"]], ["health", "ping_v1"])
        self.assertEqual(hfact["dynamic_count"], 1)
        self.assertEqual(hfact["total_sites"], 3)
        self.assertEqual(hfact["dynamic_registrations"][0]["path"], "reg.py")
        self.assertEqual(hfact["uncertainty"], "dynamic-tool-names")

        # 3. Cross-file factory call (`main.py` calls `build_server()` from `server.py` and adds a tool):
        #    no double-counting of factory registrations + caller tool is captured.
        main_py = (
            "from .server import build_server\n"
            "\n"
            "app = build_server(spec, api_url)\n"
            "\n"
            "@app.tool()\n"
            "def status():\n"
            '    return "up"\n'
        )
        cross_res = invoke_cli(
            "check",
            {
                "component": "app",
                "files": [
                    {"path": "server.py", "content": pushhard_factory},
                    {"path": "main.py", "content": main_py},
                ],
                "rules": [reg_pack],
            },
        )
        self.assertEqual(cross_res["state"], "complete")
        cfact = cross_res["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tool_registrations"]
        self.assertEqual([t["name"] for t in cfact["static_tools"]], ["status"])
        self.assertEqual(cfact["dynamic_count"], 1)
        self.assertEqual(cfact["total_sites"], 2)

        # 4. Async factory with await and lookalike / rebind negative checks
        async_factory = (
            "from fastmcp import FastMCP\n"
            "async def create_server():\n"
            '    srv = FastMCP("async")\n'
            "    for item in items:\n"
            "        await srv.add_tool(item)\n"
            "    return srv\n"
        )
        async_res = invoke_cli(
            "check",
            {
                "component": "app",
                "files": [{"path": "server.py", "content": async_factory}],
                "rules": [reg_pack],
            },
        )
        afact = async_res["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tool_registrations"]
        self.assertEqual(afact["dynamic_count"], 1)
        self.assertEqual(afact["dynamic_registrations"][0]["context"], "loop")

        lookalike_factory = (
            "from fake import FastMCP\n"
            "def build_server():\n"
            '    s = FastMCP("fake")\n'
            "    s.add_tool(obj)\n"
            "    return s\n"
        )
        lookalike_res = invoke_cli(
            "check",
            {
                "component": "app",
                "files": [{"path": "server.py", "content": lookalike_factory}],
                "rules": [reg_pack],
            },
        )
        self.assertEqual(
            lookalike_res["facts"]["lekalo-python-fastmcp"]["registered-tools"]["tool_registrations"]["total_sites"],
            0,
        )

        rebound_factory = (
            "from fastmcp import FastMCP\n"
            "def build_server():\n"
            '    s = FastMCP("x")\n'
            "    s.add_tool(obj)\n"
            "    s = None\n"
            "    return s\n"
        )
        rebound_res = invoke_cli(
            "check",
            {
                "component": "app",
                "files": [{"path": "server.py", "content": rebound_factory}],
                "rules": [reg_pack],
            },
        )
        self.assertEqual(rebound_res, {"state": "partial", "facts": {}})


class MultiPackAndDirectoryPrefixTests(unittest.TestCase):
    def test_multi_pack_fastapi_fastmcp_and_declarations_in_same_component(self):
        combined_main = """from fastapi import FastAPI
from fastmcp import FastMCP

class ServiceInfo:
    pass

app = FastAPI(title="Combined")
mcp = FastMCP("combined-mcp", instructions="Tools")

@app.get("/health")
def health():
    return {"ok": True}

@mcp.tool(name="ping", description="Ping tool")
def ping_tool():
    return "pong"
"""
        result = runtime_check.check(
            {
                "component": "service",
                "files": [{"path": "main.py", "content": combined_main}],
                "rules": [FASTAPI_RULES, FASTMCP_RULES, DECLARATIONS_RULES],
            }
        )
        self.assertEqual(result["state"], "complete")
        self.assertEqual(
            result["facts"]["lekalo-python-fastapi"]["health-route"],
            {"routes": [{"method": "GET", "path": "/health"}]},
        )
        self.assertEqual(
            result["facts"]["lekalo-python-fastmcp"]["registered-tools"],
            {"tools": [{"name": "ping"}]},
        )
        self.assertEqual(
            result["facts"]["declarations-pack"]["public-declaration"],
            {
                "declarations": [
                    {"kind": "class", "name": "ServiceInfo", "path": "main.py"},
                    {"kind": "function", "name": "health", "path": "main.py"},
                    {"kind": "function", "name": "ping_tool", "path": "main.py"},
                ]
            },
        )

    def test_two_packs_same_capability_different_bindings_do_not_conflict(self):
        pack_v1 = {
            "id": "routes-v1",
            "version": "0.1.0",
            "rules": {
                "schema": "lekalo/contract-rules/v1",
                "requires": ["http.routes/v1"],
                "bindings": {
                    "python.decorated-object/v1": {
                        "capability": "http.routes/v1",
                        "fact": "routes",
                        "files": ["v1/"],
                        "constructor": "fastapi.FastAPI",
                        "methods": {"get": "GET"},
                    }
                },
                "checks": [{"id": "check-v1", "schema": {"type": "object"}}],
            },
        }
        pack_v2 = {
            "id": "routes-v2",
            "version": "0.1.0",
            "rules": {
                "schema": "lekalo/contract-rules/v1",
                "requires": ["http.routes/v1"],
                "bindings": {
                    "python.decorated-object/v1": {
                        "capability": "http.routes/v1",
                        "fact": "routes",
                        "files": ["v2/"],
                        "constructor": "fastapi.FastAPI",
                        "methods": {"get": "GET"},
                    }
                },
                "checks": [{"id": "check-v2", "schema": {"type": "object"}}],
            },
        }
        result = runtime_check.check(
            {
                "component": "gateway",
                "files": [
                    {
                        "path": "v1/api.py",
                        "content": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/v1/ping')\ndef ping(): pass\n",
                    },
                    {
                        "path": "v2/api.py",
                        "content": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/v2/ping')\ndef ping(): pass\n",
                    },
                ],
                "rules": [pack_v1, pack_v2],
            }
        )
        self.assertEqual(result["state"], "complete")
        self.assertEqual(
            result["facts"]["routes-v1"]["check-v1"]["routes"],
            [{"method": "GET", "path": "/v1/ping"}],
        )
        self.assertEqual(
            result["facts"]["routes-v2"]["check-v2"]["routes"],
            [{"method": "GET", "path": "/v2/ping"}],
        )

    def test_single_pack_requiring_multiple_capabilities(self):
        combo_pack = {
            "id": "combo-pack",
            "version": "0.1.0",
            "rules": {
                "schema": "lekalo/contract-rules/v1",
                "requires": ["source.declarations/v1", "http.routes/v1"],
                "bindings": FASTAPI_RULES["rules"]["bindings"],
                "checks": [{"id": "combined", "schema": {"type": "object"}}],
            },
        }
        source = "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/health')\ndef health(): pass\n"
        result = runtime_check.check(
            {
                "component": "api",
                "files": [{"path": "main.py", "content": source}],
                "rules": [combo_pack],
            }
        )
        self.assertEqual(result["state"], "complete")
        self.assertEqual(
            result["facts"]["combo-pack"]["combined"],
            {
                "declarations": [{"kind": "function", "name": "health", "path": "main.py"}],
                "routes": [{"method": "GET", "path": "/health"}],
            },
        )

    def test_directory_prefix_matches_py_under_dir_without_duplication(self):
        dir_pack = {
            "id": "dir-routes",
            "version": "0.1.0",
            "rules": {
                "schema": "lekalo/contract-rules/v1",
                "requires": ["http.routes/v1"],
                "bindings": {
                    "python.decorated-object/v1": {
                        "capability": "http.routes/v1",
                        "fact": "routes",
                        "files": ["app/main.py", "app/"],
                        "constructor": "fastapi.FastAPI",
                        "methods": {"get": "GET"},
                    }
                },
                "checks": [{"id": "all-routes", "schema": {"type": "object"}}],
            },
        }
        result = runtime_check.check(
            {
                "component": "api",
                "files": [
                    {
                        "path": "app/main.py",
                        "content": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/health')\ndef health(): pass\n",
                    },
                    {
                        "path": "app/admin/api.py",
                        "content": "from fastapi import FastAPI\nadmin = FastAPI()\n@admin.get('/admin')\ndef admin_home(): pass\n",
                    },
                    {
                        "path": "app/stubs.pyi",
                        "content": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/stub')\ndef stub(): ...\n",
                    },
                    {
                        "path": "app2/main.py",
                        "content": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/other')\ndef other(): pass\n",
                    },
                ],
                "rules": [dir_pack],
            }
        )
        self.assertEqual(result["state"], "complete")
        self.assertEqual(
            result["facts"]["dir-routes"]["all-routes"]["routes"],
            [
                {"method": "GET", "path": "/admin"},
                {"method": "GET", "path": "/health"},
            ],
        )


if __name__ == "__main__":
    unittest.main()
