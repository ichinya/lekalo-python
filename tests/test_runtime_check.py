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
        self.assertEqual(result["rules_api"], ["lekalo/contract-rules/v1"])
        self.assertEqual(result["operations"], ["check", "target.version"])
        self.assertEqual(result["binding_apis"], ["python.decorated-object/v1"])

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
admin = APIRouter(prefix="/admin/")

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

# Include before adding late route on admin router.
v1.include_router(admin)
app.include_router(v1, prefix="/api/", tags=["v1"])

@admin.delete("/cache")
async def clear_cache():
    return {"cleared": True}

@admin.get("")
async def admin_root():
    return {"admin": True}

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

    def test_cross_file_router_include_and_slash_normalization(self):
        main_py = """from fastapi import FastAPI
from .routes import users
from .routes.health import router as health_router

app = FastAPI(title="Split App")
app.include_router(health_router, prefix="/")
app.include_router(users.router, prefix="/api")
app.include_router(users.router, prefix="/internal/")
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
