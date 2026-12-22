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
const scratch = mkdtempSync(join(parent, 'lekalo-http-calls-'));
after(() => {
  const checked = realpathSync(scratch);
  assert.equal(dirname(checked), parent);
  assert(basename(checked).startsWith('lekalo-http-calls-'));
  rmSync(checked, { recursive: true, force: true, maxRetries: 3 });
});

const pin = {
  package_digest: 'sha256:' + 'a'.repeat(64),
  schema_digest: 'sha256:' + 'b'.repeat(64),
};

const fastmcpPin = {
  package_digest: 'sha256:' + 'c'.repeat(64),
  schema_digest: 'sha256:' + 'd'.repeat(64),
};

function scan(files, { enabled = true, withFastMcp = false, extraConfig = null, version = '1.4.0' } = {}) {
  const cwd = mkdtempSync(join(scratch, 'case-'));
  for (const [path, text] of Object.entries(files)) {
    const full = join(cwd, 'src', path);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, text);
  }
  const profile = {
    id: 'http-calls',
    mode: 'observed',
    target: 'python',
    readRoots: [{ kind: 'tree', path: 'src' }],
    exclusions: [],
    provenance: { origin: 'declared', revision: 'http-calls-test', disposition: 'public-fixture' },
  };
  const args = ['--lekalo-project-profile-json', JSON.stringify(profile)];
  if (enabled) {
    const pins = { 'http-calls': pin };
    if (withFastMcp) {
      pins['fastmcp-tools'] = fastmcpPin;
    }
    args.push('--lekalo-evidence-pins-json', JSON.stringify(pins));
  }
  if (extraConfig) {
    args.push('--lekalo-http-calls-config-json', JSON.stringify(extraConfig));
  }
  const request = {
    protocol: 'lekalo.target/v1',
    protocol_version: enabled ? version : '1.1.0',
    request_id: `req-${'3'.repeat(64)}`,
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

const groupOf = (res, family = 'http-calls') => res.result.evidence_groups.find((g) => g.family === family);
const uncertaintyOf = (res) => res.evidence.native_uncertainty ?? [];

test('disabled provider preserves generic Python scan without evidence_groups', () => {
  const res = scan(
    {
      'app.py': [
        'import httpx',
        'def call():',
        '    return httpx.post("https://orders.internal/v1/items")',
      ].join('\n') + '\n',
    },
    { enabled: false },
  );
  assert.equal(res.status, 'ok');
  assert.equal(res.result.evidence_groups, undefined);
});

test('links MCP handler -> declared wrapper / helper -> service-scoped endpoints and combines with fastmcp-tools', () => {
  const res = scan(
    {
      'orders/__init__.py': '',
      'orders/surfaces.py': [
        'LEKALO_HTTP_SURFACES = {',
        '    "orders": {',
        '        "base_url": "https://orders.internal",',
        '        "endpoints": [',
        '            {"id": "orders.create_item", "method": "POST", "path": "/v1/items"},',
        '            {"id": "orders.list_items", "method": "GET", "path": "/v1/items"},',
        '        ],',
        '    },',
        '    "billing": {',
        '        "base_url": "https://billing.internal",',
        '        "endpoints": [',
        '            {"id": "billing.create_item", "method": "POST", "path": "/v1/items"},',
        '        ],',
        '    },',
        '}',
      ].join('\n') + '\n',
      'orders/http_client.py': [
        'import httpx',
        '',
        'orders_client = httpx.Client(base_url="https://orders.internal")',
        'billing_client = httpx.Client(base_url="https://billing.internal")',
        '',
        'LEKALO_HTTP_WRAPPERS = {',
        '    "call_orders": {',
        '        "service": "orders",',
        '        "method_arg": {"param": "method", "pos": 0},',
        '        "path_arg": {"param": "path", "pos": 1},',
        '        "json_arg": {"param": "payload", "pos": 2},',
        '    }',
        '}',
        '',
        'def call_orders(method: str, path: str, payload: dict | None = None):',
        '    return orders_client.request(method, path, json=payload)',
        '',
        'def post_billing(payload: dict):',
        '    return billing_client.post("/v1/items", json=payload)',
      ].join('\n') + '\n',
      'orders/handlers.py': [
        'from mcp.server.fastmcp import FastMCP',
        'from .http_client import call_orders, orders_client, post_billing',
        '',
        'mcp = FastMCP("orders-gateway")',
        '',
        '@mcp.tool(name="orders.create")',
        'def create_order_tool(sku: str, qty: int):',
        '    return call_orders("POST", "/v1/items", {"sku": sku, "qty": qty})',
        '',
        '@mcp.tool(name="billing.charge")',
        'def charge_billing_tool(amount: int):',
        '    return post_billing({"amount": amount})',
        '',
        'def list_orders_tool():',
        '    return orders_client.get("/v1/items")',
      ].join('\n') + '\n',
    },
    { withFastMcp: true },
  );

  assert.equal(res.status, 'ok');
  assert.deepEqual(
    res.result.evidence_groups.map((g) => g.family),
    ['fastmcp-tools', 'http-calls'],
  );
  assert.equal(uncertaintyOf(res).length, 0, JSON.stringify(uncertaintyOf(res)));

  const group = groupOf(res);
  assert.equal(group.coverage, 'complete');
  assert.equal(group.facts.length, 4);

  const symbolsByNative = new Map(
    res.result.entries.flatMap((e) => e.evidence.native_symbols).map((n) => [n.native, n.qualified_name]),
  );
  const byCaller = new Map(
    group.facts.map((f) => [symbolsByNative.get(f.subject), f]),
  );

  const createFact = byCaller.get('orders.handlers.create_order_tool');
  assert(createFact);
  assert.equal(createFact.payload.call_kind, 'wrapper');
  assert.equal(createFact.payload.service, 'orders');
  assert.equal(createFact.payload.method, 'POST');
  assert.equal(createFact.payload.path, '/v1/items');
  assert.equal(createFact.payload.endpoint_match, 'matched');
  assert.equal(createFact.payload.matched_endpoint_id, 'orders.create_item');
  assert.deepEqual(createFact.payload.payload, {
    equivalence_claimed: false,
    keys: ['qty', 'sku'],
    kind: 'provable-dict',
  });
  assert.deepEqual(
    createFact.sources.map((s) => s.path),
    ['src/orders/handlers.py', 'src/orders/http_client.py', 'src/orders/surfaces.py'],
  );
  assert(createFact.references.helper);
  assert.equal(symbolsByNative.get(createFact.references.helper), 'orders.http_client.call_orders');

  const billingFact = byCaller.get('orders.handlers.charge_billing_tool');
  assert(billingFact);
  assert.equal(billingFact.payload.call_kind, 'helper');
  assert.equal(billingFact.payload.service, 'billing');
  assert.equal(billingFact.payload.matched_endpoint_id, 'billing.create_item');

  const listFact = byCaller.get('orders.handlers.list_orders_tool');
  assert(listFact);
  assert.equal(listFact.payload.call_kind, 'direct');
  assert.equal(listFact.payload.service, 'orders');
  assert.equal(listFact.payload.matched_endpoint_id, 'orders.list_items');

  // Matched endpoints are attached as outbound `call` references on the caller's ScanEntry.
  const createEntry = res.result.entries.find((e) =>
    e.evidence.native_symbols.some((n) => n.qualified_name === 'orders.handlers.create_order_tool'),
  );
  assert(
    createEntry.evidence.references.some((r) => r.role === 'call' && r.target === 'orders.create_item' && r.confidence === 'high'),
    JSON.stringify(createEntry.evidence.references),
  );
});

test('dynamic method/path, reassignment, local shadow, ambiguous/unknown service, and unmatched endpoint stay partial', () => {
  const res = scan(
    {
      'httpx.py': 'def post(url, **kw):\n    return None\n',
      'app/surfaces.py': [
        'LEKALO_HTTP_SURFACES = {',
        '    "orders": {',
        '        "base_url": "https://orders.internal",',
        '        "endpoints": [{"id": "orders.create_item", "method": "POST", "path": "/v1/items"}],',
        '    },',
        '    "dup_a": {"base_url": "https://dup.internal", "endpoints": [{"id": "dup_a.ping", "method": "GET", "path": "/ping"}]},',
        '    "dup_b": {"base_url": "https://dup.internal", "endpoints": [{"id": "dup_b.ping", "method": "GET", "path": "/ping"}]},',
        '}',
      ].join('\n') + '\n',
      'app/handlers.py': [
        'import httpx',
        'import requests',
        '',
        'def post_ok():',
        '    return requests.post("https://orders.internal/v1/items")',
        '',
        'post_ok = lambda: None',
        '',
        'def bad_cases(method: str, path: str):',
        '    httpx.post("https://orders.internal/v1/items")',
        '    requests.request(method, "https://orders.internal/v1/items")',
        '    requests.get(path)',
        '    requests.get("https://dup.internal/ping")',
        '    requests.get("https://unknown.internal/x")',
        '    requests.delete("https://orders.internal/v1/missing")',
        '    post_ok()',
      ].join('\n') + '\n',
    },
  );

  assert.equal(res.status, 'ok');
  const group = groupOf(res);
  assert.equal(group.coverage, 'partial');
  const details = new Set(uncertaintyOf(res).map((u) => u.detail));
  for (const expected of [
    'http-call-local-shadow',
    'http-call-dynamic-method',
    'http-call-dynamic-path',
    'http-call-ambiguous-service',
    'http-call-unknown-service',
    'http-call-unmatched-endpoint',
    'http-call-reassigned-callable',
  ]) {
    assert(details.has(expected), `missing ${expected} in ${JSON.stringify([...details])}`);
  }
  const badEntry = res.result.entries.find((e) =>
    e.evidence.native_symbols.some((n) => n.qualified_name === 'app.handlers.bad_cases'),
  );
  const endpointCallRefs = (badEntry.evidence.references ?? []).filter(
    (r) => r.role === 'call' && (r.confidence !== 'low' || ['orders.create_item', 'dup_a.ping', 'dup_b.ping'].includes(r.target)),
  );
  assert.deepEqual(endpointCallRefs, [], 'unmatched/ambiguous/shadowed calls must not emit endpoint call references');
});

test('supports --lekalo-http-calls-config-json external surface catalog cleanly', () => {
  const res = scan(
    {
      'client.py': [
        'import requests',
        'def create_item(sku: str):',
        '    return requests.post("https://orders.internal/v1/items", json={"sku": sku})',
      ].join('\n') + '\n',
    },
    {
      extraConfig: {
        surfaces: {
          orders: {
            base_url: 'https://orders.internal',
            endpoints: [{ id: 'orders.create_item', method: 'POST', path: '/v1/items' }],
          },
        },
      },
    },
  );
  assert.equal(res.status, 'ok');
  const group = groupOf(res);
  assert.equal(group.coverage, 'complete');
  assert.equal(group.facts.length, 1);
  assert.equal(group.facts[0].payload.matched_endpoint_id, 'orders.create_item');
});
