// Backend API tests (node:test + supertest). Run with: npm test
// Engine-backed tests need a Python interpreter with engine/requirements.txt
// installed; set PYTHON_EXECUTABLE to point at it (for example the engine venv).
// They are skipped automatically when that interpreter is not available.
// No test uses AWS credentials or contacts AWS.
import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import request from 'supertest';
import { loadConfig } from '../config.js';
import { createApp } from '../app.js';
import { createLogger } from '../utils/logger.js';

const python = process.env.PYTHON_EXECUTABLE || (process.platform === 'win32' ? 'python' : 'python3');
const engineAvailable = spawnSync(python, ['-c', 'import boto3, jsonschema'], { stdio: 'ignore' }).status === 0;

let app;
let dataDir;

before(async () => {
  dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'iam-drift-auditor-test-'));
  const config = loadConfig({
    APP_MODE: 'demo',
    DATA_DIR: dataDir,
    PYTHON_EXECUTABLE: python,
    FRONTEND_ORIGIN: 'http://localhost:5173',
    LOG_LEVEL: 'silent',
    PATH: process.env.PATH,
  });
  app = await createApp(config, { logger: createLogger('silent') });
});

after(async () => {
  await fs.rm(dataDir, { recursive: true, force: true });
});

describe('error handling and validation', () => {
  test('unknown routes return a JSON 404', async () => {
    const res = await request(app).get('/api/does-not-exist');
    assert.equal(res.status, 404);
    assert.equal(res.body.error.code, 'ROUTE_NOT_FOUND');
    assert.ok(res.body.error.requestId);
  });

  test('invalid snapshot IDs and path traversal are rejected before file access', async () => {
    for (const id of ['..%2F..%2Fetc%2Fpasswd', 'snap-123', 'snap-20260101T000000Z-ABCDEF12']) {
      const res = await request(app).get(`/api/snapshots/${id}`);
      assert.equal(res.status, 400, id);
      assert.equal(res.body.error.code, 'VALIDATION_ERROR');
    }
  });

  test('missing snapshot returns 404', async () => {
    const res = await request(app).get('/api/snapshots/snap-20260101T000000Z-abcdef12');
    assert.equal(res.status, 404);
  });

  test('compare validates the request contract', async () => {
    let res = await request(app).post('/api/drift/compare').send({ baselineSnapshotId: 'x' });
    assert.equal(res.status, 400);
    assert.ok(res.body.error.details.errors.length >= 2);

    res = await request(app)
      .post('/api/drift/compare')
      .send({ baselineSnapshotId: 'snap-20260101T000000Z-abcdef12', currentSnapshotId: 'snap-20260102T000000Z-abcdef12', extra: 1 });
    assert.equal(res.status, 400);
    assert.match(res.body.error.details.errors[0], /not an allowed field/);

    res = await request(app).post('/api/drift/compare').set('Content-Type', 'application/json').send('{bad json');
    assert.equal(res.status, 400);
    assert.equal(res.body.error.code, 'INVALID_JSON');
  });

  test('collection requires explicit confirmation', async () => {
    const res = await request(app).post('/api/iam/collect').send({ mode: 'demo', confirm: false });
    assert.equal(res.status, 400);
    assert.equal(res.body.error.code, 'CONFIRMATION_REQUIRED');
  });

  test('finding filters are validated', async () => {
    const res = await request(app).get('/api/drift/findings?severity=extreme');
    assert.equal(res.status, 400);
  });
});

describe('settings', () => {
  test('settings never contain secret values', async () => {
    const res = await request(app).get('/api/settings');
    assert.equal(res.status, 200);
    const text = JSON.stringify(res.body);
    assert.doesNotMatch(text, /secret_?access|aws_session_token|accessKeyId|password/i);
    assert.equal(res.body.data.mode, 'demo');
  });

  test('invalid thresholds are rejected and valid ones persist', async () => {
    let res = await request(app).put('/api/settings').send({ riskThresholds: { critical: 50, high: 60, medium: 40 } });
    assert.equal(res.status, 400);
    res = await request(app).put('/api/settings').send({ riskThresholds: { critical: 85, high: 65, medium: 35 } });
    assert.equal(res.status, 200);
    assert.deepEqual(res.body.data.riskThresholds, { critical: 85, high: 65, medium: 35 });
    const stored = JSON.parse(await fs.readFile(path.join(dataDir, 'settings.json'), 'utf8'));
    assert.equal(stored.riskThresholds.high, 65);
    res = await request(app).put('/api/settings').send({ riskThresholds: { critical: 90, high: 70, medium: 40 } });
    assert.equal(res.status, 200);
  });

  test('settings reject credential fields', async () => {
    const res = await request(app).put('/api/settings').send({ awsSecretAccessKey: 'x' });
    assert.equal(res.status, 400);
  });
});

describe('CORS', () => {
  test('only the configured origin is allowed', async () => {
    const allowed = await request(app).get('/api/settings').set('Origin', 'http://localhost:5173');
    assert.equal(allowed.headers['access-control-allow-origin'], 'http://localhost:5173');
    const denied = await request(app).get('/api/settings').set('Origin', 'http://evil.example');
    assert.equal(denied.headers['access-control-allow-origin'], undefined);
  });
});

describe('engine-backed flow (demo data)', { skip: !engineAvailable && 'Python engine dependencies not available' }, () => {
  test('health reports the python engine', async () => {
    const res = await request(app).get('/api/health?refresh=true');
    assert.equal(res.status, 200);
    assert.equal(res.body.data.dependencies.pythonEngine.status, 'ok');
  });

  test('seed demo data, list snapshots, compare, and read findings', async () => {
    let res = await request(app).post('/api/snapshots/demo').send({});
    assert.equal(res.status, 201);
    assert.equal(res.body.data.status, 'seeded');

    res = await request(app).get('/api/snapshots');
    assert.equal(res.status, 200);
    const [current, baseline] = res.body.data.items;
    assert.equal(current.source, 'demo');

    res = await request(app).get('/api/dashboard/summary');
    assert.equal(res.status, 200);
    assert.equal(res.body.data.isDemoData, true);
    assert.equal(res.body.data.totals.snapshots, 2);
    assert.ok(res.body.data.totals.findings > 0);

    res = await request(app)
      .post('/api/drift/compare')
      .send({ baselineSnapshotId: baseline.snapshot_id, currentSnapshotId: current.snapshot_id });
    assert.equal(res.status, 201);
    assert.ok(res.body.data.findings.length > 0);

    res = await request(app)
      .post('/api/drift/compare')
      .send({ baselineSnapshotId: current.snapshot_id, currentSnapshotId: baseline.snapshot_id });
    assert.equal(res.status, 422);

    res = await request(app).get('/api/drift/findings?severity=critical&type=managed_policy_attached');
    assert.equal(res.status, 200);
    assert.ok(res.body.data.items.every((f) => f.severity === 'critical' && f.source === 'demo'));
    const findingId = res.body.data.items[0].finding_id;

    res = await request(app).get(`/api/drift/findings/${findingId}`);
    assert.equal(res.status, 200);
    assert.ok(res.body.data.finding.explanation.remediation);
    assert.ok(res.body.data.finding.evidence);

    res = await request(app).get('/api/drift/findings/fnd-0000000000000000');
    assert.equal(res.status, 404);

    res = await request(app).get(`/api/snapshots/${current.snapshot_id}/findings`);
    assert.equal(res.status, 200);
    assert.ok(res.body.data.items.length > 0);

    res = await request(app).get('/api/iam/roles?search=ci-deploy');
    assert.equal(res.body.data.total, 1);
    res = await request(app).get('/api/iam/roles/ci-deploy-role');
    assert.equal(res.status, 200);
    assert.equal(res.body.data.role.role_name, 'ci-deploy-role');

    res = await request(app).get('/api/drift/summary');
    assert.equal(res.status, 200);
    assert.equal(res.body.data.scoreDistribution.length, 10);
  });

  test('corrupted snapshot files are reported, not served', async () => {
    const badId = 'snap-20200101T000000Z-0badf11e';
    await fs.writeFile(path.join(dataDir, 'snapshots', `${badId}.json`), '{"not": "a snapshot"}');
    const res = await request(app).get(`/api/snapshots/${badId}`);
    assert.equal(res.status, 422);
    const list = await request(app).get('/api/snapshots');
    assert.ok(list.body.data.invalid.some((i) => i.snapshot_id === badId));
  });
});
