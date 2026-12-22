#!/usr/bin/env node
// Issue #2: public CLI + confined Python adapter gate for static outbound HTTP call sites.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdtempSync, readFileSync, realpathSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

assert(process.argv.length === 2 || (process.argv.length === 3 && process.argv[2] === '--validate-contracts'));
const contractMode = process.argv.includes('--validate-contracts');
const scriptDir = dirname(fileURLToPath(import.meta.url));
const repo = resolve(scriptDir, '..');
const evidencePackage = process.env.LEKALO_HTTP_CALLS_EVIDENCE_PACKAGE ?? resolve(repo, '..', 'evidence-http-calls');
const schemas = process.env.LEKALO_TEST_CONTRACTS ?? join(repo, 'contracts');
const suffix = process.platform === 'win32' ? '.exe' : '';
const binary = process.env.LEKALO_BIN ?? join(repo, `target/debug/lekalo${suffix}`);
const adapter = process.env.LEKALO_PYTHON_ADAPTER_BIN ?? join(repo, `tests/external/lekalo-python/target/debug/lekalo-target-python${suffix}`);

assert.ok(existsSync(binary), `build the checkout CLI first: ${binary}`);
assert.ok(existsSync(adapter), `build lekalo-target-python first: ${adapter}`);
assert.ok(existsSync(evidencePackage), `missing evidence-http-calls package: ${evidencePackage}`);

const parent = realpathSync(tmpdir());
const root = mkdtempSync(join(parent, 'lekalo-public-http-calls-'));
const profile = {
  id: 'standalone',
  mode: 'observed',
  target: 'python',
  readRoots: [{ kind: 'tree', path: 'src' }],
  exclusions: [],
  provenance: { origin: 'declared', revision: 'http-calls-public-gate', disposition: 'public-fixture' },
};

const sha256 = (bytes) => 'sha256:' + createHash('sha256').update(bytes).digest('hex');

function cli(args, expected = 0, cwd = root) {
  const env = { ...process.env };
  delete env.LEKALO_PROJECT;
  const result = spawnSync(binary, ['--json', ...args], {
    cwd,
    env,
    encoding: 'utf8',
    timeout: 120_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  assert.ifError(result.error);
  assert.equal(result.status, expected, `${args.join(' ')}\n${result.stdout}\n${result.stderr}`);
  return JSON.parse(result.stdout.trim() || result.stderr.trim());
}

function inventory(path) {
  return readdirSync(path, { withFileTypes: true })
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .flatMap((entry) => (entry.isDirectory()
      ? inventory(join(path, entry.name)).map(([p, d]) => [`${entry.name}/${p}`, d])
      : [[entry.name, createHash('sha256').update(readFileSync(join(path, entry.name))).digest('hex')]]));
}

function validateContracts(index, pin) {
  const require = createRequire(process.env.LEKALO_AJV_NODE_PATH ? `${process.env.LEKALO_AJV_NODE_PATH}/` : import.meta.url);
  assert.equal(require('ajv/package.json').version, '8.20.0');
  const Ajv = require('ajv/dist/2020.js').default;
  const ajv = new Ajv({ strict: true, allErrors: true });
  const schema = (name) => JSON.parse(readFileSync(join(schemas, `${name}.json`), 'utf8'));

  const indexValidator = ajv.compile(schema('observed-index.schema.v1.3.0'));
  assert(indexValidator(index), JSON.stringify(indexValidator.errors));

  const payloadSchema = JSON.parse(readFileSync(join(evidencePackage, 'payload.schema.json'), 'utf8'));
  const payloadValidator = ajv.compile(payloadSchema);
  for (const record of index.evidence_groups[0].facts) {
    assert(payloadValidator(record.fact.payload), JSON.stringify(payloadValidator.errors));
  }

  const request = {
    protocol: 'lekalo.target/v1',
    protocol_version: '1.4.0',
    operation: 'scan',
    project_root: '.',
    target: 'python',
    profile: profile.id,
    request_id: `req-${'0'.repeat(64)}`,
  };
  const raw = spawnSync(adapter, [
    '--lekalo-project-profile-json', JSON.stringify(profile),
    '--lekalo-evidence-pins-json', JSON.stringify({
      'http-calls': { package_digest: pin.package_digest, schema_digest: pin.schema_digest },
    }),
  ], { cwd: root, input: JSON.stringify(request), encoding: 'utf8', timeout: 20_000, maxBuffer: 16 * 1024 * 1024 });
  assert.ifError(raw.error);
  assert.equal(raw.status, 0, raw.stderr);
  const wire = JSON.parse(raw.stdout);
  const wireValidator = ajv.compile(schema('target-protocol.schema.v1.4.0'));
  assert(wireValidator(wire), JSON.stringify(wireValidator.errors));
}

try {
  const fixture = join(repo, 'tests/fixtures/python-scan/http-calls');
  cpSync(join(fixture, 'src'), join(root, 'src'), { recursive: true });
  writeFileSync(join(root, 'pyproject.toml'), '[project]\nname="http-calls-fixture"\nversion="0.0.0"\n');
  // Secret outside readRoots must never be read or leaked into the index.
  const secretToken = 'SECRET_API_KEY_NEVER_READ_99999';
  writeFileSync(join(root, '.env'), `API_KEY=${secretToken}\n`);
  const sourceBefore = inventory(join(root, 'src'));

  cli(['init', '--adopt', '--target', 'python', '--project-id', 'orders_gateway', '--project', '.']);
  for (const mod of ['orders', 'billing']) {
    if (!existsSync(join(root, 'lekalo/modules', mod))) {
      cli(['module', 'new', mod, '--project', '.']);
    }
  }
  cpSync(join(fixture, 'entities.yaml'), join(root, 'lekalo/modules/orders/entities.yaml'));
  cpSync(join(fixture, 'billing.yaml'), join(root, 'lekalo/modules/billing/entities.yaml'));
  const modelBefore = inventory(join(root, 'lekalo'));

  const runScan = () => cli([
    'scan', '--target', 'python', '--profile', 'standalone', '--project', '.',
    '--', adapter, '--lekalo-project-profile-json', JSON.stringify(profile),
  ]);

  // 1. Disabled provider preserves generic Python 1.1.0 scan.
  const genericSummary = runScan();
  assert.equal(genericSummary.status, 'valid');
  const indexPath = join(root, '.lekalo/import/observed/index.json');
  const genericIndex = JSON.parse(readFileSync(indexPath, 'utf8'));
  assert.equal(genericIndex.schema_version, 'lekalo/observed-index/v1.1.0');
  assert.equal(genericIndex.evidence_groups, undefined);

  // 2. Enable opt-in http-calls evidence package via lekalo.evidence.json.
  const packageDir = join(root, 'http-calls-evidence');
  cpSync(evidencePackage, packageDir, { recursive: true });
  const packFiles = Object.fromEntries(
    ['lekalo.package.json', 'payload.schema.json'].map((file) => [file, sha256(readFileSync(join(packageDir, file)))]),
  );
  const pin = {
    source: 'path:http-calls-evidence',
    package_digest: sha256(JSON.stringify(packFiles)),
    schema_digest: packFiles['payload.schema.json'],
  };
  const producerDigest = sha256(readFileSync(adapter));
  writeFileSync(join(root, 'lekalo.evidence.json'), JSON.stringify({
    schema: 'lekalo/evidence-config/v1',
    scans: [{
      target: 'python',
      profile: 'standalone',
      producer: genericIndex.adapter,
      program_digest: producerDigest,
      entry_digest: producerDigest,
      families: { 'http-calls': pin },
    }],
  }));

  // 3. Deterministic repeat scan with http-calls enabled.
  const cold = runScan();
  assert.equal(cold.status, 'valid');
  const bytes = readFileSync(indexPath);
  assert(!bytes.toString('utf8').includes(secretToken), 'scanner must never read secrets outside readRoots');
  runScan();
  assert.deepEqual(readFileSync(indexPath), bytes, 'repeat http-calls scan must be byte-identical');
  const index = JSON.parse(bytes);
  assert.equal(index.schema_version, 'lekalo/observed-index/v1.3.0');
  if (contractMode) validateContracts(index, pin);

  assert.equal(index.evidence_groups.length, 1);
  const [group] = index.evidence_groups;
  assert.equal(group.family, 'http-calls');
  assert.equal(group.coverage, 'complete');
  assert.equal(group.facts.length, 4);

  const createSym = index.symbols.find((s) => s.id === 'orders.handlers.create_order_tool');
  const chargeSym = index.symbols.find((s) => s.id === 'orders.handlers.charge_billing_tool');
  assert(createSym && chargeSym);

  const createFact = group.facts.find((r) => r.fact.subject === createSym.stable_key);
  const chargeFact = group.facts.find((r) => r.fact.subject === chargeSym.stable_key);
  assert(createFact && chargeFact);
  assert.equal(createFact.fact.payload.service, 'orders');
  assert.equal(createFact.fact.payload.matched_endpoint_id, 'orders.create_item');
  assert.equal(createFact.fact.payload.call_kind, 'wrapper');
  assert.equal(createFact.fact.payload.payload.equivalence_claimed, false);
  assert.deepEqual(
    createFact.fact.sources.map((s) => s.path),
    ['src/orders/handlers.py', 'src/orders/http_client.py', 'src/orders/surfaces.py'],
  );
  // Identical path POST /v1/items is never merged across distinct services.
  assert.equal(chargeFact.fact.payload.service, 'billing');
  assert.equal(chargeFact.fact.payload.matched_endpoint_id, 'billing.create_item');
  assert.equal(chargeFact.fact.payload.call_kind, 'helper');

  // 4. Proposal -> stale confirmation refusal -> confirmation -> audit -> validate -> inspect/impact/context.
  const propose = (id) => cli(['bindings', 'propose', '--project', '.']).proposals.find((p) => p.symbol === id);
  const proposed = propose('orders.handlers.create_order_tool');
  assert(proposed && !proposed.ambiguous);

  // Drift in helper file before confirmation refuses confirmation without mutating the index.
  const helperPath = join(root, 'src/orders/http_client.py');
  const helperOriginal = readFileSync(helperPath, 'utf8');
  writeFileSync(helperPath, `${helperOriginal}\n# helper drift before confirm\n`);
  cli(['bindings', 'confirm', proposed.proposal, '--project', '.'], 1);
  assert.deepEqual(readFileSync(indexPath), bytes, 'stale confirmation must refuse without writing');
  writeFileSync(helperPath, helperOriginal);

  cli(['bindings', 'confirm', proposed.proposal, '--project', '.']);
  cli(['bindings', 'audit', '--project', '.']);
  cli(['validate', '--strict', '--project', '.']);

  const obsInspect = cli(['observe', 'inspect', 'orders.handlers.create_order_tool', '--project', '.']);
  assert.equal(obsInspect.completeness, 'complete');
  assert(
    obsInspect.evidence.references.some((r) => r.role === 'call' && r.target === 'orders.create_item' && r.confidence === 'high'),
    JSON.stringify(obsInspect.evidence.references),
  );

  // Canonical impact on the called endpoint reflects the observed consumer edge.
  const canonicalImpact = cli(['impact', 'orders.create_item', '--project', '.']);
  assert(
    canonicalImpact.reasonCodes.includes('observed.incomplete-graph'),
    JSON.stringify(canonicalImpact.reasonCodes),
  );
  assert.equal(canonicalImpact.impact.completeness.state, 'incomplete');
  assert(
    canonicalImpact.impact.completeness.reasonRefs.includes('observed.incomplete-graph'),
    JSON.stringify(canonicalImpact.impact.completeness),
  );

  for (const command of [['observe', 'impact'], ['inspect'], ['context']]) {
    const out = cli([
      ...command,
      'orders.handlers.create_order_tool',
      ...(command[0] === 'context' ? ['--budget', '4000'] : []),
      '--project', '.',
    ]);
    assert(out && typeof out === 'object');
  }

  // Zero mutation of canonical model and source tree.
  assert.deepEqual(inventory(join(root, 'lekalo')), modelBefore);
  assert.deepEqual(inventory(join(root, 'src')), sourceBefore);

  // 5. Mutating ONLY http_client.py or ONLY surfaces.py (while handlers.py is unchanged) invalidates the confirmed binding.
  writeFileSync(helperPath, helperOriginal.replace('https://orders.internal', 'https://orders-v2.internal'));
  const staleHelperAudit = cli(['bindings', 'audit', '--project', '.'], 1);
  assert(
    staleHelperAudit.diagnostics.some((d) => d.id === 'observed.stale-binding' && d.data?.symbol === 'orders.handlers.create_order_tool'),
    JSON.stringify(staleHelperAudit),
  );
  writeFileSync(helperPath, helperOriginal);

  const surfacesPath = join(root, 'src/orders/surfaces.py');
  const surfacesOriginal = readFileSync(surfacesPath, 'utf8');
  writeFileSync(surfacesPath, surfacesOriginal.replace('/v1/items', '/v2/items'));
  const staleSurfaceAudit = cli(['bindings', 'audit', '--project', '.'], 1);
  assert(
    staleSurfaceAudit.diagnostics.some((d) => d.id === 'observed.stale-binding' && d.data?.symbol === 'orders.handlers.create_order_tool'),
    JSON.stringify(staleSurfaceAudit),
  );
  assert.deepEqual(
    inventory(join(root, 'src')).find(([p]) => p === 'orders/handlers.py'),
    sourceBefore.find(([p]) => p === 'orders/handlers.py'),
    'handler source stayed byte-identical',
  );
  writeFileSync(surfacesPath, surfacesOriginal);

  // 6. Negative cases: dynamic method/path, reassignment, ambiguous service, unmatched endpoint -> partial + incomplete inspect.
  const handlersPath = join(root, 'src/orders/handlers.py');
  const handlersOriginal = readFileSync(handlersPath, 'utf8');
  for (const [label, extra, expectedDetail] of [
    ['dynamic-method', 'def dyn_m(m: str):\n    return call_orders(m, "/v1/items")\n', 'http-call-dynamic-method'],
    ['dynamic-path', 'def dyn_p(p: str):\n    return call_orders("POST", p)\n', 'http-call-dynamic-path'],
    ['reassigned', 'call_orders = lambda *a, **k: None\n', 'http-call-reassigned-callable'],
    ['ambiguous', 'import requests\ndef rel():\n    return requests.post("/v1/items")\n', 'http-call-ambiguous-service'],
    ['unmatched', 'def missing():\n    return call_orders("DELETE", "/v1/ghost")\n', 'http-call-unmatched-endpoint'],
  ]) {
    writeFileSync(handlersPath, `${handlersOriginal}\n${extra}`);
    runScan();
    const negIndex = JSON.parse(readFileSync(indexPath, 'utf8'));
    assert.equal(negIndex.evidence_groups[0].coverage, 'partial', `${label} must be partial`);
    assert(
      negIndex.native_uncertainty.some((u) => u.detail === expectedDetail),
      `${label}: expected ${expectedDetail}, got ${JSON.stringify(negIndex.native_uncertainty)}`,
    );
    const negInspect = cli(['observe', 'inspect', 'orders.handlers.create_order_tool', '--project', '.']);
    assert.equal(negInspect.completeness, 'incomplete', `${label}: inspect must degrade to incomplete`);
  }
  writeFileSync(handlersPath, handlersOriginal);

  console.log(JSON.stringify({
    ok: true,
    gate: 'public-http-calls-scan',
    platform: process.platform,
    contractsValidated: contractMode,
    facts: group.facts.length,
    deterministic: true,
    crossFileInvalidation: true,
    negativeCasesChecked: 5,
  }));
} finally {
  const checked = realpathSync(root);
  assert.equal(dirname(checked), parent);
  assert(basename(checked).startsWith('lekalo-public-http-calls-'));
  rmSync(checked, { recursive: true, force: true, maxRetries: 3 });
}
