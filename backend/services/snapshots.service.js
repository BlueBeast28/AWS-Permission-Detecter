import { reportMeta, summarizeFinding } from './drift.service.js';

export function createSnapshotsService({ storage, engine, settings }) {
  async function list({ source } = {}) {
    const { snapshots, invalid } = await storage.listSnapshots();
    const items = source ? snapshots.filter((s) => s.source === source) : snapshots;
    return { items, total: items.length, invalid, mode: settings.getRuntimeSettings().mode };
  }

  async function get(snapshotId) {
    const snapshot = await storage.getSnapshot(snapshotId);
    return { snapshot, isDemoData: snapshot.source === 'demo' };
  }

  // Creates a snapshot through the engine. Request contract:
  // { mode: "live" | "demo", label?: string (<= 80 chars, [A-Za-z0-9 ._:/()-]) }
  async function create({ mode, label }) {
    const result = await engine.collect({ mode: mode || settings.getRuntimeSettings().mode, label });
    return {
      snapshot: result.snapshot,
      analysisReport: result.analysis_report,
      comparisonReport: result.comparison_report,
      isDemoData: result.snapshot.source === 'demo',
    };
  }

  // Findings "associated with" a snapshot: its posture analysis report and
  // every comparison report in which it is the current (newer) snapshot.
  async function findings(snapshotId) {
    const snapshot = await storage.getSnapshot(snapshotId);
    const { reports } = await storage.listReports();
    const related = reports.filter((r) => r.current_snapshot_id === snapshotId);
    return {
      snapshotId,
      source: snapshot.source,
      isDemoData: snapshot.source === 'demo',
      reports: related.map(reportMeta),
      items: related.flatMap((r) => r.findings).sort((a, b) => b.risk_score - a.risk_score).map(summarizeFinding),
    };
  }

  async function seedDemo({ force = false } = {}) {
    return engine.demo({ force });
  }

  async function seedDemoIfEmpty() {
    const { snapshots } = await storage.listSnapshots();
    if (snapshots.some((s) => s.source === 'demo')) {
      return { status: 'already_seeded' };
    }
    return engine.demo({ force: false });
  }

  return { list, get, create, findings, seedDemo, seedDemoIfEmpty };
}
