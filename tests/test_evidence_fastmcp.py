from scanner import EvidenceCase, symbols

DISABLED = {
    "src/server.py": '''from mcp.server.fastmcp import FastMCP
server = FastMCP('demo')
@server.tool()
def ping() -> str:
    return 'ok'
''',
}

SERVER = {
    "src/app/__init__.py": "",
    "src/app/base.py": '''import mcp.server.fastmcp as fm
class AppMCP(fm.FastMCP):
    """App subclass."""
    pass
''',
    "src/app/handlers.py": '''def lookup(order_id: str, limit: int = 5) -> dict[str, str]:
    """Fetch order."""
    return {'id': order_id}
''',
    "src/app/main.py": '''from .server import server
from .reg import register_all
register_all(server)
if __name__ == '__main__':
    server.run()
''',
    "src/app/reg.py": '''from .handlers import lookup
def register_all(mcp):
    mcp.tool(name='orders.lookup')(lookup)
    @mcp.tool()
    def nested_ping() -> str:
        return 'pong'
''',
    "src/app/server.py": '''from .base import AppMCP
server = AppMCP('orders')
@server.tool(name='orders.health', description='Check status')
def health(verbose: bool = False) -> dict[str, str]:
    return {'ok': 'yes'}
''',
}

LOOKALIKE = {
    "src/s.py": '''from other_mcp import FastMCP
s = FastMCP('x')
@s.tool()
def f(): return 1
''',
}

SHADOW = {
    "src/mcp/server/fastmcp.py": '''class FastMCP: pass
''',
    "src/s.py": '''from mcp.server.fastmcp import FastMCP
s = FastMCP('x')
@s.tool()
def f(): return 1
''',
}

OVERRIDE = {
    "src/s.py": '''from mcp.server.fastmcp import FastMCP
class C(FastMCP):
    def tool(self, *a, **k): return super().tool(*a, **k)
s = C('x')
@s.tool()
def f(): return 1
''',
}

REBOUND = {
    "src/s.py": '''from mcp.server.fastmcp import FastMCP
s = FastMCP('x')
@s.tool()
def f(): return 1
s = None
''',
}

DYNAMIC = {
    "src/s.py": '''from mcp.server.fastmcp import FastMCP
s = FastMCP('x')
@s.tool(name=make_name())
def f(): return 1
''',
}

WRAPPER = {
    "src/s.py": '''from mcp.server.fastmcp import FastMCP
s = FastMCP('x')
@wrap
@s.tool()
def f(): return 1
''',
}

CONDITIONAL = {
    "src/s.py": '''from mcp.server.fastmcp import FastMCP
s = FastMCP('x')
if FLAG:
    @s.tool()
    def f(): return 1
''',
}

UNCALLED = {
    "src/s.py": '''from mcp.server.fastmcp import FastMCP
s = FastMCP('x')
def reg(mcp):
    @mcp.tool()
    def ghost(): return 1
''',
}

MUTATED = {
    "src/s.py": '''from mcp.server.fastmcp import FastMCP
s = FastMCP('x')
@s.tool()
def f(): return 1
s.remove_tool('f')
''',
}


class FastMCP(EvidenceCase):
    name = "fastmcp"
    family = "fastmcp-tools"
    digit = "1"

    def test_disabled(self):
        self.assertIn("server.ping", self.check_disabled(DISABLED))

    def test_subclasses_names_and_nested_registrars(self):
        response = self.inspect(SERVER)
        self.assertFalse(self.details(response))
        tools = {f["payload"]["name"]: f for f in self.facts(response, "complete")}
        self.assertEqual(sorted(tools), ["nested_ping", "orders.health", "orders.lookup"])
        lookup = tools["orders.lookup"]
        payload = lookup["payload"]
        self.assertEqual(payload["description"], "Fetch order.")
        self.assertEqual(payload["return_annotation"], "dict[str, str]")
        self.assertEqual(payload["parameters"], [
            {"annotation": "str", "has_default": False, "name": "order_id"},
            {"annotation": "int", "has_default": True, "name": "limit"},
        ])
        self.assertIn("runtime-catalog-unobserved", payload["limitations"])
        self.assertEqual([s["path"] for s in lookup["sources"]], [
            "src/app/base.py", "src/app/handlers.py", "src/app/main.py",
            "src/app/reg.py", "src/app/server.py",
        ])
        self.assertTrue(lookup["references"]["registrar"])
        names = {s["native"]: s["qualified_name"] for s in symbols(response)}
        self.assertEqual(names[tools["nested_ping"]["subject"]], "app.reg.register_all.<locals>.nested_ping")

    def test_unresolved_registrations(self):
        self.check_unresolved({
            "fastmcp-lookalike-server": LOOKALIKE,
            "fastmcp-local-shadow": SHADOW,
            "fastmcp-subclass-unverified": OVERRIDE,
            "fastmcp-server-rebound": REBOUND,
            "fastmcp-dynamic-tool-name": DYNAMIC,
            "fastmcp-wrapper-unknown": WRAPPER,
            "fastmcp-conditional-registration": CONDITIONAL,
            "fastmcp-uncalled-registrar": UNCALLED,
            "fastmcp-registry-mutated": MUTATED,
        })
