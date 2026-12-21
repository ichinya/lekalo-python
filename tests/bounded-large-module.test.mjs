import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const executable = process.env.LEKALO_PYTHON_ADAPTER_BIN
  ?? fileURLToPath(new URL(`../target/debug/lekalo-target-python${process.platform === "win32" ? ".exe" : ""}`, import.meta.url));
const temporaryParent = realpathSync(tmpdir());
const scratch = mkdtempSync(join(temporaryParent, "lekalo-python-large-"));
after(() => {
  const checked = realpathSync(scratch);
  assert.equal(dirname(checked), temporaryParent);
  assert(basename(checked).startsWith("lekalo-python-large-"));
  rmSync(checked, { recursive: true, force: true, maxRetries: 3 });
});

const sha256Hex = (text) => createHash("sha256").update(text, "utf8").digest("hex");

function buildLargeApiFixture() {
  const cwd = mkdtempSync(join(scratch, "large-api-"));
  mkdirSync(join(cwd, "src/api"), { recursive: true });
  writeFileSync(join(cwd, "pyproject.toml"), '[project]\nname="large-api"\nversion="0.1.0"\n');
  writeFileSync(join(cwd, "src/api/__init__.py"), "from .routes import app\n");
  const lines = [
    "from fastapi import FastAPI",
    ...Array.from({ length: 40 }, (_, i) => `from app.services.mod_${i} import Service_${i}`),
    "app = FastAPI()",
  ];
  for (let i = 0; i < 180; i++) {
    lines.push(
      `@app.get("/api/v1/items/${i}")`,
      `def handle_item_${i}(item_id: str, limit: int = 10) -> dict:`,
      `    return Service_${i % 40}.fetch_item_${i}(item_id, limit)`,
    );
  }
  const routeSource = lines.join("\n") + "\n";
  writeFileSync(join(cwd, "src/api/routes.py"), routeSource);
  return { cwd, routeSource };
}

const profile = {
  id: "standalone",
  mode: "observed",
  target: "python",
  readRoots: [{ kind: "tree", path: "src" }],
  exclusions: [],
  provenance: { origin: "declared", revision: "issue-1-bounded-large-module", disposition: "public-fixture" },
};
const fastapiPolicy = {
  schema: "lekalo/framework-policy",
  version: 1,
  providers: [{ id: "fastapi", state: "enabled" }],
};

function invoke(cwd, version, extraArgs = [], extraRequest = {}) {
  const request = {
    protocol: "lekalo.target/v1",
    protocol_version: version,
    operation: "scan",
    project_root: ".",
    target: "python",
    profile: profile.id,
    request_id: `req-${"2".repeat(64)}`,
    ...extraRequest,
  };
  const run = spawnSync(
    executable,
    ["--lekalo-project-profile-json", JSON.stringify(profile), ...extraArgs],
    { cwd, input: JSON.stringify(request), encoding: "utf8", timeout: 30_000, maxBuffer: 16 * 1024 * 1024 },
  );
  assert.ifError(run.error);
  assert.equal(run.status, 0, run.stderr);
  return { raw: run.stdout, json: JSON.parse(run.stdout) };
}

test("issue #1: large Python API module stays bounded in both generic and FastAPI lanes with zero lost symbols or edges", () => {
  const { cwd, routeSource } = buildLargeApiFixture();

  // 1. Generic Python scan (1.1.0)
  const genericFirst = invoke(cwd, "1.1.0");
  const genericRepeat = invoke(cwd, "1.1.0");
  assert.equal(genericFirst.raw, genericRepeat.raw, "generic scan must be byte-deterministic");
  assert.equal(genericFirst.json.status, "ok");
  assert.equal(genericFirst.json.result.truncated, false);
  const genericEntries = genericFirst.json.result.entries;
  assert.equal(genericEntries.length, 182, "module root for __init__.py + app + 180 handlers");

  const uniqueTargets = new Set();
  let totalRefs = 0;
  for (const entry of genericEntries) {
    for (const ref of entry.evidence?.references ?? []) {
      totalRefs += 1;
      uniqueTargets.add(ref.target);
    }
  }
  // Every import and every handler's service call survives without quadratic broadcast.
  for (let i = 0; i < 40; i++) {
    assert(uniqueTargets.has(`app.services.mod_${i}.Service_${i}`), `missing import Service_${i}`);
  }
  for (let i = 0; i < 180; i++) {
    assert(uniqueTargets.has(`Service_${i % 40}.fetch_item_${i}`), `missing call fetch_item_${i}`);
  }
  assert(uniqueTargets.has("fastapi.FastAPI"));
  assert(uniqueTargets.has("api.routes.app"), "unreferenced __init__.py re-export must survive");

  // Regression gate on wire size and reference fan-out (before fix: 3.09 MiB wire, 40,363 refs).
  const genericWireBytes = Buffer.byteLength(genericFirst.raw, "utf8");
  assert(genericWireBytes < 350 * 1024, `generic wire regressed: ${genericWireBytes} bytes`);
  assert(totalRefs < 1000, `reference fan-out regressed: ${totalRefs} refs`);

  // 2. Opt-in FastAPI scan (1.2.0)
  const fastapiArgs = ["--lekalo-framework-policy-json", JSON.stringify(fastapiPolicy)];
  const fastapiFirst = invoke(cwd, "1.2.0", fastapiArgs);
  const fastapiRepeat = invoke(cwd, "1.2.0", fastapiArgs);
  assert.equal(fastapiFirst.raw, fastapiRepeat.raw, "FastAPI scan must be byte-deterministic");
  assert.equal(fastapiFirst.json.status, "ok");
  assert.equal(fastapiFirst.json.result.truncated, false);
  const routes = fastapiFirst.json.result.entries.flatMap((e) => e.evidence?.http_routes ?? []);
  assert.equal(routes.length, 180, "every FastAPI route must survive");
  const fastapiWireBytes = Buffer.byteLength(fastapiFirst.raw, "utf8");
  assert(fastapiWireBytes < 500 * 1024, `FastAPI wire regressed: ${fastapiWireBytes} bytes`);

  // Source bytes untouched.
  assert.equal(readFileSync(join(cwd, "src/api/routes.py"), "utf8"), routeSource);
});

test("issue #1: exceeding output ceiling refuses with exact bytes, largest section, and hashed offending path", () => {
  const { cwd } = buildLargeApiFixture();
  const res = invoke(cwd, "1.1.0", [], { limits: { max_output_bytes: 4096 } });
  assert.equal(res.json.status, "error");
  assert.equal(res.json.error.code, "outcome-failed-scan-inventory-bound");
  assert.match(res.json.error.message, /readRoots|exclusions/);
  const detail = res.json.error.detail;
  assert(Array.isArray(detail), "output bound refusal must carry structured detail");
  assert(detail.some((row) => /^bytes:\d+:4096$/.test(row)), String(detail));
  assert(detail.some((row) => /^section:[a-z-]+:\d+$/.test(row)), String(detail));
  const expectedHash = sha256Hex("src/api/routes.py");
  assert(
    detail.includes(`scan-inventory-bound:${expectedHash}:1`),
    `expected hashed path ${expectedHash} in ${JSON.stringify(detail)}`,
  );
  assert(Buffer.byteLength(res.raw, "utf8") <= 4096, "refusal envelope itself must stay within ceiling");
});
