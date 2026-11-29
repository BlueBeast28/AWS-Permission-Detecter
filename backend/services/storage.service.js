// Read-only data-access layer for snapshots and reports written by the Python
// engine. All reads validate the requested ID with a strict pattern, resolve
// the path inside the configured directory, and validate file contents against
// the shared JSON schemas before returning them.
import fs from 'node:fs/promises';
import path from 'node:path';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import { AppError } from '../utils/AppError.js';
import { PATTERNS } from '../middleware/validateRequest.js';

const SCHEMA_FILES = ['iam-role.schema.json', 'snapshot.schema.json', 'finding.schema.json', 'report.schema.json'];
const SCHEMA_BASE = 'https://iam-drift-auditor.local/schemas/';

export async function loadValidators(schemasDir) {
  const ajv = new Ajv2020({ allErrors: false, strict: false });
  addFormats(ajv);
  for (const file of SCHEMA_FILES) {
    const schema = JSON.parse(await fs.readFile(path.join(schemasDir, file), 'utf8'));
    ajv.addSchema(schema);
  }
  return {
    snapshot: ajv.getSchema(`${SCHEMA_BASE}snapshot.schema.json`),
    report: ajv.getSchema(`${SCHEMA_BASE}report.schema.json`),
  };
}

function describeErrors(validate) {
  return (validate.errors || []).slice(0, 5).map((e) => `${e.instancePath || '(root)'} ${e.message}`);
}

export function createStorage(config, validators, logger) {
  const cache = new Map(); // filePath -> { mtimeMs, size, value }

  function safePath(dir, id, pattern, kind) {
    if (typeof id !== 'string' || !pattern.test(id)) {
      throw new AppError(400, 'VALIDATION_ERROR', `Invalid ${kind} ID format.`);
    }
    const resolvedDir = path.resolve(dir);
    const filePath = path.resolve(resolvedDir, `${id}.json`);
    if (path.dirname(filePath) !== resolvedDir) {
      throw new AppError(400, 'VALIDATION_ERROR', `Invalid ${kind} ID.`);
    }
    return filePath;
  }

  async function readValidated(filePath, validate, kind, id) {
    let stat;
    try {
      stat = await fs.stat(filePath);
    } catch (err) {
      if (err.code === 'ENOENT') throw new AppError(404, 'NOT_FOUND', `${kind} not found.`, { id });
      if (err.code === 'EACCES') throw new AppError(500, 'STORAGE_PERMISSION_ERROR', `Permission denied reading ${kind}.`);
      throw err;
    }
    const cached = cache.get(filePath);
    if (cached && cached.mtimeMs === stat.mtimeMs && cached.size === stat.size) {
      return cached.value;
    }
    let data;
    try {
      data = JSON.parse(await fs.readFile(filePath, 'utf8'));
    } catch (err) {
      if (err instanceof SyntaxError) {
        throw new AppError(422, 'INVALID_STORED_DATA', `Stored ${kind} is not valid JSON.`, { id });
      }
      throw err;
    }
    if (!validate(data)) {
      throw new AppError(422, 'INVALID_STORED_DATA', `Stored ${kind} does not match its schema.`, {
        id,
        errors: describeErrors(validate),
      });
    }
    cache.set(filePath, { mtimeMs: stat.mtimeMs, size: stat.size, value: data });
    return data;
  }

  async function listIds(dir, pattern) {
    try {
      const entries = await fs.readdir(dir);
      return entries
        .filter((name) => name.endsWith('.json'))
        .map((name) => name.slice(0, -5))
        .filter((id) => pattern.test(id));
    } catch (err) {
      if (err.code === 'ENOENT') return [];
      throw err;
    }
  }

  async function getSnapshot(snapshotId) {
    const filePath = safePath(config.snapshotsDir, snapshotId, PATTERNS.snapshotId, 'snapshot');
    const snapshot = await readValidated(filePath, validators.snapshot, 'Snapshot', snapshotId);
    if (snapshot.snapshot_id !== snapshotId) {
      throw new AppError(422, 'INVALID_STORED_DATA', 'Snapshot ID does not match its file name.', { id: snapshotId });
    }
    return snapshot;
  }

  async function getReport(reportId) {
    const filePath = safePath(config.reportsDir, reportId, PATTERNS.reportId, 'report');
    return readValidated(filePath, validators.report, 'Report', reportId);
  }

  function snapshotMetadata(snapshot) {
    const { roles, collection_errors: errors, ...meta } = snapshot;
    return { ...meta, collection_error_count: errors.length };
  }

  // Returns valid snapshots (newest first) and a list of files that failed validation.
  async function listSnapshots() {
    const ids = await listIds(config.snapshotsDir, PATTERNS.snapshotId);
    const snapshots = [];
    const invalid = [];
    for (const id of ids) {
      try {
        snapshots.push(snapshotMetadata(await getSnapshot(id)));
      } catch (err) {
        if (!(err instanceof AppError)) throw err;
        logger.warn('invalid snapshot file', { id, code: err.code });
        invalid.push({ snapshot_id: id, error: err.message });
      }
    }
    snapshots.sort((a, b) => (a.created_at < b.created_at ? 1 : a.created_at > b.created_at ? -1 : b.snapshot_id.localeCompare(a.snapshot_id)));
    return { snapshots, invalid };
  }

  async function listReports() {
    const ids = await listIds(config.reportsDir, PATTERNS.reportId);
    const reports = [];
    const invalid = [];
    for (const id of ids) {
      try {
        reports.push(await getReport(id));
      } catch (err) {
        if (!(err instanceof AppError)) throw err;
        logger.warn('invalid report file', { id, code: err.code });
        invalid.push({ report_id: id, error: err.message });
      }
    }
    reports.sort((a, b) => (a.generated_at < b.generated_at ? 1 : a.generated_at > b.generated_at ? -1 : 0));
    return { reports, invalid };
  }

  async function dataDirStatus() {
    try {
      await fs.mkdir(config.snapshotsDir, { recursive: true });
      await fs.mkdir(config.reportsDir, { recursive: true });
      await fs.access(config.dataDir, fs.constants.W_OK);
      return { status: 'ok', writable: true };
    } catch {
      return { status: 'error', writable: false };
    }
  }

  return { getSnapshot, getReport, listSnapshots, listReports, snapshotMetadata, dataDirStatus };
}
