import { summarizeFinding } from './drift.service.js';

export function createDashboardService({ storage, settings, drift }) {
  // Everything on the dashboard comes from stored snapshots and reports for
  // the active mode's data source. No metric is hard-coded.
  async function summary() {
    const source = settings.getRuntimeSettings().mode;
    const { snapshots } = await storage.listSnapshots();
    const forSource = snapshots.filter((s) => s.source === source);
    const driftSummary = await drift.summary(source);
    const active = await drift.activeFindings(source);
    const latest = forSource[0] || null;

    return {
      source,
      isDemoData: source === 'demo',
      demoNotice:
        source === 'demo'
          ? 'Demo mode: all roles, snapshots and findings shown are synthetic and do not describe a real AWS account.'
          : null,
      totals: {
        roles: latest ? latest.role_count : 0,
        snapshots: forSource.length,
        findings: driftSummary.totals.findings,
        driftFindings: driftSummary.totals.drift,
        postureFindings: driftSummary.totals.posture,
        critical: driftSummary.bySeverity.critical,
        high: driftSummary.bySeverity.high,
        medium: driftSummary.bySeverity.medium,
        low: driftSummary.bySeverity.low,
        informational: driftSummary.bySeverity.informational,
        uncertain: driftSummary.totals.uncertain,
      },
      latestScan: latest
        ? {
            snapshotId: latest.snapshot_id,
            createdAt: latest.created_at,
            status: latest.status,
            accountId: latest.account_id,
            collectionErrorCount: latest.collection_error_count,
            label: latest.label,
          }
        : null,
      latestComparison: driftSummary.latestComparison
        ? {
            reportId: driftSummary.latestComparison.report_id,
            baselineSnapshotId: driftSummary.latestComparison.baseline_snapshot_id,
            currentSnapshotId: driftSummary.latestComparison.current_snapshot_id,
            generatedAt: driftSummary.latestComparison.generated_at,
            summary: driftSummary.latestComparison.summary,
          }
        : null,
      bySeverity: driftSummary.bySeverity,
      byCategory: driftSummary.byCategory,
      recentFindings: [...active.findings]
        .sort((a, b) => b.risk_score - a.risk_score)
        .slice(0, 6)
        .map(summarizeFinding),
      recentSnapshots: forSource.slice(0, 5),
    };
  }

  return { summary };
}
