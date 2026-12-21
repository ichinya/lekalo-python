import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const bin = process.env.LEKALO_PYTHON_ADAPTER_BIN
  ?? fileURLToPath(new URL(`../target/debug/lekalo-target-python${process.platform === 'win32' ? '.exe' : ''}`, import.meta.url));
const parent = realpathSync(tmpdir());
const scratch = mkdtempSync(join(parent, 'lekalo-fastmcp-'));
after(() => {
  const checked = realpathSync(scratch);
  assert.equal(dirname(checked), parent);
  assert(basename(checked).startsWith('lekalo-fastmcp-'));
  rmSync(checked, { recursive: true, force: true, maxRetries: 3 });
});

const pin = {
  package_digest: 'sha256:' + 'a'.repeat(64),
  schema_digest: 'sha256:' + 'b'.repeat(64),
};

function scan(files, { enabled = true, version = '1.4.0' } = {}) {
  const cwd = mkdtempSync(join(scratch, 'case-'));
  for (const [path, text] of Object.entries(files)) {
    const full = join(cwd, 'src', path);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, text);
  }
  const profile = {
    id: 'fastmcp',
    mode: 'observed',
    target: 'python',
    readRoots: [{ kind: 'tree', path: 'src' }],
    exclusions: [],
    provenance: { origin: 'declared', revision: 'fastmcp-test', disposition: 'public-fixture' },
  };
  const args = ['--lekalo-project-profile-json', JSON.stringify(profile)];
  if (enabled) {
    args.push('--lekalo-evidence-pins-json', JSON.stringify({ 'fastmcp-tools': pin }));
  }
  const request = {
    protocol: 'lekalo.target/v1',
    protocol_version: enabled ? version : '1.1.0',
    request_id: `req-${'1'.repeat(64)}`,
    operation: 'scan',
    project_root: '.',
    target: 'python',
    profile: profile.id,
  };
  const out = spawnSync(bin, args, { cwd, input: JSON.stringify(request), encoding: 'utf8', timeout: 20_000 });
  assert.ifError(out.error);
  assert.equal(out.status, 0, out.stderr);
  return JSON.parse(out.stdout);
}

const groupOf = (res) => res.result.evidence_groups.find((g) => g.family === 'fastmcp-tools');
const uncertaintyOf = (res) => res.evidence.native_uncertainty ?? [];

test('disabled provider preserves generic Python scan without evidence_groups', () => {
  const res = scan(
    { 'server.py': "from mcp.server.fastmcp import FastMCP\nserver = FastMCP('demo')\n@server.tool()\ndef ping() -> str:\n    return 'ok'\n" },
    { enabled: false },
  );
  assert.equal(res.status, 'ok');
  assert.equal(res.result.evidence_groups, undefined);
  const names = res.result.entries.flatMap((e) => e.evidence.native_symbols).map((n) => n.qualified_name);
  assert(names.includes('server.ping'));
});

test('supports aliases, provable subclasses, explicit names, annotations, and nested registrars', () => {
  const res = scan({
    'app/__init__.py': '',
    'app/base.py': "import mcp.server.fastmcp as fm\nclass AppMCP(fm.FastMCP):\n    \"\"\"App subclass.\"\"\"\n    pass\n",
    'app/server.py': "from .base import AppMCP\nserver = AppMCP('orders')\n@server.tool(name='orders.health', description='Check status')\ndef health(verbose: bool = False) -> dict[str, str]:\n    return {'ok': 'yes'}\n",
    'app/handlers.py': "def lookup(order_id: str, limit: int = 5) -> dict[str, str]:\n    \"\"\"Fetch order.\"\"\"\n    return {'id': order_id}\n",
    'app/reg.py': "from .handlers import lookup\ndef register_all(mcp):\n    mcp.tool(name='orders.lookup')(lookup)\n    @mcp.tool()\n    def nested_ping() -> str:\n        return 'pong'\n",
    'app/main.py': "from .server import server\nfrom .reg import register_all\nregister_all(server)\nif __name__ == '__main__':\n    server.run()\n",
  });
  assert.equal(res.status, 'ok');
  const group = groupOf(res);
  assert.equal(group.coverage, 'complete', JSON.stringify(uncertaintyOf(res)));
  assert.equal(uncertaintyOf(res).length, 0);
  const byName = new Map(group.facts.map((f) => [f.payload.name, f]));
  assert.deepEqual([...byName.keys()].sort(), ['nested_ping', 'orders.health', 'orders.lookup']);

  const lookup = byName.get('orders.lookup');
  assert.equal(lookup.payload.description, 'Fetch order.');
  assert.equal(lookup.payload.return_annotation, 'dict[str, str]');
  assert.deepEqual(lookup.payload.parameters, [
    { annotation: 'str', has_default: false, name: 'order_id' },
    { annotation: 'int', has_default: true, name: 'limit' },
  ]);
  assert(lookup.payload.limitations.includes('runtime-catalog-unobserved'));
  assert.deepEqual(
    lookup.sources.map((s) => s.path),
    ['src/app/base.py', 'src/app/handlers.py', 'src/app/main.py', 'src/app/reg.py', 'src/app/server.py'],
  );
  assert(lookup.references.registrar);

  const nested = byName.get('nested_ping');
  const nativeMap = new Map(
    res.result.entries.flatMap((e) => e.evidence.native_symbols).map((n) => [n.native, n.qualified_name]),
  );
  assert.equal(nativeMap.get(nested.subject), 'app.reg.register_all.<locals>.nested_ping');
});

test('lookalikes, shadowing, rebinding, dynamic names, wrappers, conditional and uncalled registrars stay partial', () => {
  const cases = [
    ['lookalike', { 's.py': "from other_mcp import FastMCP\ns = FastMCP('x')\n@s.tool()\ndef f(): return 1\n" }, 'fastmcp-lookalike-server'],
    ['local shadow', { 'mcp/server/fastmcp.py': 'class FastMCP: pass\n', 's.py': "from mcp.server.fastmcp import FastMCP\ns = FastMCP('x')\n@s.tool()\ndef f(): return 1\n" }, 'fastmcp-local-shadow'],
    ['subclass override', { 's.py': "from mcp.server.fastmcp import FastMCP\nclass C(FastMCP):\n    def tool(self, *a, **k): return super().tool(*a, **k)\ns = C('x')\n@s.tool()\ndef f(): return 1\n" }, 'fastmcp-subclass-unverified'],
    ['rebinding', { 's.py': "from mcp.server.fastmcp import FastMCP\ns = FastMCP('x')\n@s.tool()\ndef f(): return 1\ns = None\n" }, 'fastmcp-server-rebound'],
    ['dynamic name', { 's.py': "from mcp.server.fastmcp import FastMCP\ns = FastMCP('x')\n@s.tool(name=make_name())\ndef f(): return 1\n" }, 'fastmcp-dynamic-tool-name'],
    ['wrapper', { 's.py': "from mcp.server.fastmcp import FastMCP\ns = FastMCP('x')\n@wrap\n@s.tool()\ndef f(): return 1\n" }, 'fastmcp-wrapper-unknown'],
    ['conditional', { 's.py': "from mcp.server.fastmcp import FastMCP\ns = FastMCP('x')\nif FLAG:\n    @s.tool()\n    def f(): return 1\n" }, 'fastmcp-conditional-registration'],
    ['uncalled registrar', { 's.py': "from mcp.server.fastmcp import FastMCP\ns = FastMCP('x')\ndef reg(mcp):\n    @mcp.tool()\n    def ghost(): return 1\n" }, 'fastmcp-uncalled-registrar'],
    ['mutable registry', { 's.py': "from mcp.server.fastmcp import FastMCP\ns = FastMCP('x')\n@s.tool()\ndef f(): return 1\ns.remove_tool('f')\n" }, 'fastmcp-registry-mutated'],
  ];
  for (const [label, files, expectedDetail] of cases) {
    const res = scan(files);
    assert.equal(res.status, 'ok', label);
    const group = groupOf(res);
    assert.equal(group.coverage, 'partial', `${label} must be partial`);
    assert.equal(group.facts.length, 0, `${label} must not emit false facts`);
    assert(
      uncertaintyOf(res).some((u) => u.detail === expectedDetail),
      `${label}: expected ${expectedDetail}, got ${JSON.stringify(uncertaintyOf(res))}`,
    );
  }
});
