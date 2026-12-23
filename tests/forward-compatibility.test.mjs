// Forward qualification of the released CLI and exact Python/rules combination.
// The legacy v1.3.3 host workflow remains independent.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, realpathSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

const packageRoot = realpathSync(process.cwd());
const manifest = JSON.parse(readFileSync(join(packageRoot, 'lekalo.package.json'), 'utf8'));
const packages = {
  'lekalo-python': { revision: '01aa10f2b673028e4dd28dda6e48bd098b4cfd10', version: '0.3.1' },
  'lekalo-python-fastapi': { revision: '5148612a6dfd045a91ecd4d3e421def92e12e5dc', version: '0.2.0' },
  'lekalo-python-fastmcp': { revision: '04999464cade64b2e5b4a150f436b95a7dd409ea', version: '0.3.0' },
};
assert(packages[manifest.id], 'run from a supported candidate package checkout');
assert.equal(manifest.version, packages[manifest.id].version);
const cli = process.env.LEKALO_BIN;
assert(cli, 'an exact released CLI must be provided via LEKALO_BIN');
const version = spawnSync(cli, ['--version'], { encoding: 'utf8' });
assert.ifError(version.error);
assert.equal(version.status, 0, version.stderr);
assert.equal(version.stdout.trim(), 'lekalo 1.3.9');

function source(id) {
  return id === manifest.id ? 'path:' + packageRoot : `gh/ichinya/${id}#${packages[id].revision}`;
}
function assertPackage(lock, id) {
  assert.equal(lock.manifest.id, id);
  assert.equal(lock.manifest.version, packages[id].version);
  if (id !== manifest.id) assert.equal(lock.revision, packages[id].revision);
}

function fixture(t, component, rulePack, filename, content) {
  const scratch = mkdtempSync(join(realpathSync(tmpdir()), 'lekalo-forward-'));
  t.after(() => rmSync(scratch, { recursive: true, force: true }));
  const project = join(scratch, 'project');
  const app = join(project, 'app');
  mkdirSync(app, { recursive: true });
  const path = join(app, filename);
  writeFileSync(path, content);
  writeFileSync(join(project, 'lekalo.yaml'), JSON.stringify({
    schema: 'lekalo/runtime-config/v1',
    components: { [component]: {
      path: 'app',
      runtime: source('lekalo-python'),
      rules: [source(rulePack)],
    } },
  }));
  const env = { ...process.env, LEKALO_PACKAGE_HOME: join(scratch, 'cache') };
  delete env.LEKALO_PROJECT;
  delete env.LEKALO_SERVICES;
  function run(args, exit = 0) {
    const result = spawnSync(cli, ['--json', 'runtime', ...args], {
      cwd: project, env, encoding: 'utf8', timeout: 120_000,
    });
    assert.ifError(result.error);
    assert.equal(result.status, exit, result.stderr || result.stdout);
    return JSON.parse(exit === 0 ? result.stdout : result.stderr);
  }
  const lock = run(['lock']).lock;
  const locked = lock.components[component];
  assertPackage(locked.runtime.package, 'lekalo-python');
  assert.equal(locked.rules.length, 1);
  assertPackage(locked.rules[0], rulePack);
  assert.deepEqual(run(['lock', '--offline']).lock, lock);
  const check = () => run(['check', '--component', component]);
  const exported = rule => {
    const { contract } = run(['export', '--component', component, '--package', rulePack, '--rule', rule]);
    assert.equal(contract.package, rulePack);
    assert.equal(contract.rule, rule);
    return contract.fact;
  };
  const reject = rule => {
    const failed = run(['check', '--component', component], 1).diagnostics;
    assert(failed.some(d => d.id === 'runtime.rule-failed' && d.data.rule === rule),
      JSON.stringify(failed));
  };
  return { path, check, exported, reject };
}

if (manifest.id !== 'lekalo-python-fastapi') {
  test('FastMCP factory from #26: evidence is one dynamic registration, not a live catalog', t => {
    const factory = "from fastmcp import FastMCP\n\n\ndef build_server(spec, api_url) -> FastMCP:\n    descriptors = build_tool_descriptors(spec)\n    server = FastMCP(name=\"PushHard\")\n\n    for descriptor in descriptors:\n        server.add_tool(\n            SpecTool(descriptor=descriptor)\n        )\n\n    return server\n";
    const { path, check, exported, reject } = fixture(
      t, 'mcp', 'lekalo-python-fastmcp', 'server.py', factory,
    );
    check();
    const actual = exported('registered-tools').tool_registrations;
    assert.deepEqual(actual.static_tools, []);
    assert.deepEqual(actual.duplicate_static_names, []);
    assert.equal(actual.static_count, 0);
    assert.equal(actual.dynamic_count, 1);
    assert.equal(actual.total_sites, 1);
    assert.equal(actual.names_statically_known, false);
    assert.equal(actual.uncertainty, 'dynamic-tool-names');
    assert.deepEqual(actual.dynamic_registrations, [{
      path: 'server.py', line: 9, receiver: 'server', mechanism: 'add_tool',
      context: 'loop', reason: 'dynamic-tool-name',
    }]);

    writeFileSync(path, 'from fastmcp import FastMCP\ndef build_server():\n    server=FastMCP("empty")\n    return server\n');
    reject('registered-tools');
  });
}

if (manifest.id !== 'lekalo-python-fastmcp') {
  test('FastAPI: health route passes and a changed route fails the same rule', t => {
    const health = "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/health')\ndef health(): return 'ok'\n";
    const { path, check, exported, reject } = fixture(
      t, 'api', 'lekalo-python-fastapi', 'main.py', health,
    );
    check();
    assert.deepEqual(exported('health-route').routes, [{ method: 'GET', path: '/health' }]);
    writeFileSync(path, health.replace('/health', '/ready'));
    reject('health-route');
  });
}
