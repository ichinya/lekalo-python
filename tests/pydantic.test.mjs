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
const scratch = mkdtempSync(join(parent, 'lekalo-pydantic-'));
after(() => {
  const checked = realpathSync(scratch);
  assert.equal(dirname(checked), parent);
  assert(basename(checked).startsWith('lekalo-pydantic-'));
  rmSync(checked, { recursive: true, force: true, maxRetries: 3 });
});

const pin = {
  package_digest: 'sha256:' + 'a'.repeat(64),
  schema_digest: 'sha256:' + 'b'.repeat(64),
};

const fastapiPin = {
  package_digest: 'sha256:' + 'c'.repeat(64),
  schema_digest: 'sha256:' + 'd'.repeat(64),
};

const fastapiPolicy = {
  schema: 'lekalo/framework-policy',
  version: 1,
  providers: [{ id: 'fastapi', state: 'enabled' }],
};

function scan(files, { enabled = true, withFastApi = false, version = '1.4.0' } = {}) {
  const cwd = mkdtempSync(join(scratch, 'case-'));
  for (const [path, text] of Object.entries(files)) {
    const full = join(cwd, 'src', path);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, text);
  }
  const profile = {
    id: 'pydantic',
    mode: 'observed',
    target: 'python',
    readRoots: [{ kind: 'tree', path: 'src' }],
    exclusions: [],
    provenance: { origin: 'declared', revision: 'pydantic-test', disposition: 'public-fixture' },
  };
  const args = ['--lekalo-project-profile-json', JSON.stringify(profile)];
  if (enabled) {
    const pins = { 'pydantic-schemas': pin };
    if (withFastApi) {
      pins['fastapi-http'] = fastapiPin;
      args.push('--lekalo-framework-policy-json', JSON.stringify(fastapiPolicy));
    }
    args.push('--lekalo-evidence-pins-json', JSON.stringify(pins));
  }
  const request = {
    protocol: 'lekalo.target/v1',
    protocol_version: enabled ? version : '1.1.0',
    request_id: `req-${'2'.repeat(64)}`,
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

const groupOf = (res, family = 'pydantic-schemas') => res.result.evidence_groups.find((g) => g.family === family);
const uncertaintyOf = (res) => res.evidence.native_uncertainty ?? [];

test('disabled provider preserves generic Python scan without evidence_groups', () => {
  const res = scan(
    { 'models.py': 'from pydantic import BaseModel\nclass Item(BaseModel):\n    name: str\n' },
    { enabled: false },
  );
  assert.equal(res.status, 'ok');
  assert.equal(res.result.evidence_groups, undefined);
  const names = res.result.entries.flatMap((e) => e.evidence.native_symbols).map((n) => n.qualified_name);
  assert(names.includes('models.Item'));
});

test('extracts inheritance, constraints, aliases, strict bool vs int, handler bindings, and combines cleanly with fastapi-http', () => {
  const res = scan(
    {
      'billing/__init__.py': '',
      'billing/base.py': [
        'from enum import StrEnum',
        'from typing import ClassVar',
        'from pydantic import BaseModel as PydanticBase, Field, PrivateAttr, StrictInt',
        '',
        'class Status(StrEnum):',
        '    OPEN = "open"',
        '    CLOSED = "closed"',
        '',
        'class EntityBase(PydanticBase):',
        '    kind_tag: ClassVar[str] = "entity"',
        '    _internal: str = PrivateAttr(default="x")',
        '    id: StrictInt = Field(..., ge=1, alias="entityId")',
      ].join('\n') + '\n',
      'billing/schemas.py': [
        'from typing import Annotated, Literal, Optional, TypeAlias',
        'from pydantic import ConfigDict, Field, StrictBool',
        'from .base import EntityBase, Status',
        '',
        'SkuCode: TypeAlias = Annotated[str, Field(min_length=3, max_length=16, pattern="^[A-Z0-9-]+$")]',
        '',
        'class Address(EntityBase):',
        '    city: str = Field(..., min_length=2, max_length=80)',
        '',
        'class CreateOrder(EntityBase):',
        '    model_config = ConfigDict(strict=False)',
        '    sku: SkuCode',
        '    qty: int = Field(1, ge=1, le=100, multiple_of=1, validation_alias="orderQty")',
        '    is_rush: StrictBool = False',
        '    active: bool = True',
        '    discount: float = Field(0.0, ge=0.0, lt=1.0)',
        '    note: Optional[str] = None',
        '    channel: Literal["web", "api"] = "web"',
        '    status: Status = Status.OPEN',
        '    shipping: Address',
        '    tags: list[str] = []',
        '    meta: dict[str, int] = {}',
        '',
        'class StrictOrderOut(EntityBase):',
        '    model_config = ConfigDict(strict=True)',
        '    total: int = Field(..., serialization_alias="orderTotal")',
        '    paid: bool',
      ].join('\n') + '\n',
      'billing/handlers.py': [
        'from fastapi import FastAPI',
        'from .schemas import CreateOrder, StrictOrderOut',
        '',
        'app = FastAPI()',
        '',
        '@app.post("/orders", response_model=StrictOrderOut)',
        'def create_order(payload: CreateOrder) -> StrictOrderOut:',
        '    return StrictOrderOut(id=payload.id, total=payload.qty, paid=payload.is_rush)',
        '',
        'def batch_orders(items: list[CreateOrder]) -> list[StrictOrderOut]:',
        '    return []',
        '',
        'app.add_api_route("/orders/batch", batch_orders, methods=["POST"], response_model=list[StrictOrderOut])',
      ].join('\n') + '\n',
    },
    { withFastApi: true },
  );

  assert.equal(res.status, 'ok');
  assert.deepEqual(
    res.result.evidence_groups.map((g) => g.family),
    ['fastapi-http', 'pydantic-schemas'],
  );
  assert.equal(uncertaintyOf(res).length, 0, JSON.stringify(uncertaintyOf(res)));

  const fastapi = groupOf(res, 'fastapi-http');
  assert.equal(fastapi.coverage, 'complete');
  assert.equal(fastapi.facts.length, 2);

  const group = groupOf(res, 'pydantic-schemas');
  assert.equal(group.coverage, 'complete');

  const models = new Map(
    group.facts.filter((f) => f.payload.kind === 'model').map((f) => [f.payload.name, f]),
  );
  assert.deepEqual([...models.keys()].sort(), ['Address', 'CreateOrder', 'EntityBase', 'StrictOrderOut']);

  const entity = models.get('EntityBase');
  assert.deepEqual(entity.payload.fields.map((f) => f.name), ['id'], 'ClassVar and PrivateAttr excluded');

  const createOrder = models.get('CreateOrder');
  assert.deepEqual(
    createOrder.sources.map((s) => s.path),
    ['src/billing/base.py', 'src/billing/schemas.py'],
  );
  const fields = new Map(createOrder.payload.fields.map((f) => [f.name, f]));

  assert.equal(fields.get('id').required, true);
  assert.equal(fields.get('id').strict, true);
  assert.equal(fields.get('id').alias, 'entityId');
  assert.deepEqual(fields.get('id').type, { kind: 'primitive', primitive: 'integer', strict: true });

  assert.deepEqual(fields.get('sku').constraints, {
    max_length: 16,
    min_length: 3,
    pattern: '^[A-Z0-9-]+$',
  });
  assert.equal(fields.get('qty').validation_alias, 'orderQty');
  assert.equal(fields.get('qty').default_kind, 'literal');
  assert.equal(fields.get('qty').default_value, 1);
  assert.deepEqual(fields.get('qty').type, { kind: 'primitive', primitive: 'integer', strict: false });

  // Strict bool vs coerced bool vs int distinction
  assert.deepEqual(fields.get('is_rush').type, { kind: 'primitive', primitive: 'boolean', strict: true });
  assert.equal(fields.get('is_rush').strict, true);
  assert.deepEqual(fields.get('active').type, { kind: 'primitive', primitive: 'boolean', strict: false });
  assert.equal(fields.get('active').strict, false);

  assert.equal(fields.get('note').nullable, true);
  assert.equal(fields.get('note').required, false);
  assert.equal(fields.get('note').default_kind, 'literal-none');
  assert.equal(fields.get('note').default_value, undefined);

  assert.deepEqual(fields.get('channel').type, { kind: 'literal', values: ['web', 'api'] });
  assert.equal(fields.get('status').type.kind, 'enum');
  assert.deepEqual(fields.get('status').type.values, ['open', 'closed']);
  assert.equal(fields.get('status').default_kind, 'literal');
  assert.equal(fields.get('status').default_value, 'open');

  assert.equal(fields.get('shipping').type.kind, 'model');
  assert.equal(fields.get('shipping').type.model_name, 'Address');
  assert.equal(fields.get('tags').type.kind, 'list');
  assert.equal(fields.get('meta').type.kind, 'dict');

  const strictOut = models.get('StrictOrderOut');
  assert.equal(strictOut.payload.strict, true);
  const outFields = new Map(strictOut.payload.fields.map((f) => [f.name, f]));
  assert.equal(outFields.get('total').strict, true);
  assert.equal(outFields.get('total').serialization_alias, 'orderTotal');
  assert.equal(outFields.get('paid').strict, true);
  assert.equal(outFields.get('paid').type.primitive, 'boolean');

  const bindings = group.facts.filter((f) => f.payload.kind === 'handler-binding');
  assert.equal(bindings.length, 5);
  assert.deepEqual(
    bindings.map((b) => [b.payload.direction, b.payload.source, b.payload.parameter_name ?? null]).sort(),
    [
      ['input', 'parameter', 'items'],
      ['input', 'parameter', 'payload'],
      ['output', 'response-model', null],
      ['output', 'response-model', null],
      ['output', 'return-annotation', null],
    ],
  );
  for (const b of bindings) {
    assert.deepEqual(
      b.sources.map((s) => s.path),
      ['src/billing/base.py', 'src/billing/handlers.py', 'src/billing/schemas.py'],
    );
    assert(Object.keys(b.references).length >= 1);
  }
});

test('lookalikes, shadows, validators, computed fields, factories, dynamic defaults, and unknown types stay partial', () => {
  const noModelCases = [
    ['lookalike', { 'm.py': 'from fake_orm import BaseModel\nclass X(BaseModel):\n    id: int\n' }, 'pydantic-lookalike-model'],
    ['local shadow', { 'pydantic/__init__.py': 'class BaseModel: pass\n', 'm.py': 'from pydantic import BaseModel\nclass X(BaseModel):\n    id: int\n' }, 'pydantic-local-shadow'],
  ];
  for (const [label, files, expectedDetail] of noModelCases) {
    const res = scan(files);
    assert.equal(res.status, 'ok', label);
    const group = groupOf(res);
    assert.equal(group.coverage, 'partial', `${label} must be partial`);
    assert.equal(group.facts.length, 0, `${label} must not emit model facts`);
    assert(
      uncertaintyOf(res).some((u) => u.detail === expectedDetail),
      `${label}: expected ${expectedDetail}, got ${JSON.stringify(uncertaintyOf(res))}`,
    );
  }

  const partialRes = scan({
    'm.py': [
      'from typing import Annotated',
      'from pydantic import BaseModel, BeforeValidator, Field, computed_field, field_validator',
      'from external_lib import Mystery',
      '',
      'def make_id() -> str:',
      '    return "dyn"',
      '',
      'class Tricky(BaseModel):',
      '    items: list[str] = Field(default_factory=list)',
      '    token: str = make_id()',
      '    cleaned: Annotated[str, BeforeValidator(lambda v: v)]',
      '    mystery: Mystery',
      '',
      '    @field_validator("token")',
      '    @classmethod',
      '    def check_token(cls, v: str) -> str:',
      '        return v',
      '',
      '    @computed_field',
      '    @property',
      '    def count(self) -> int:',
      '        return len(self.items)',
    ].join('\n') + '\n',
  });

  assert.equal(partialRes.status, 'ok');
  const group = groupOf(partialRes);
  assert.equal(group.coverage, 'partial');
  assert.equal(group.facts.length, 1);
  const model = group.facts[0].payload;
  assert(model.limitations.includes('validators-uninterpreted'));
  const byName = new Map(model.fields.map((f) => [f.name, f]));
  assert.equal(byName.get('items').default_kind, 'default-factory');
  assert.equal(byName.get('items').required, false);
  assert.equal(byName.get('token').default_kind, 'dynamic');
  assert.equal(byName.get('token').required, false);
  assert.deepEqual(byName.get('mystery').type, { kind: 'unknown' });

  const details = new Set(uncertaintyOf(partialRes).map((u) => u.detail));
  for (const expected of [
    'pydantic-default-factory',
    'pydantic-dynamic-default',
    'pydantic-custom-validator',
    'pydantic-computed-field',
    'pydantic-unresolvable-annotation',
  ]) {
    assert(details.has(expected), `missing ${expected} in ${JSON.stringify([...details])}`);
  }
});
