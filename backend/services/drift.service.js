import { AppError } from '../utils/AppError.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'];

// Light-weight finding representation for list views.
export function summarizeFinding(f) {
  return {
    finding_id: f.finding_id,
    report_id: f.report_id,
    title: f.title,
    finding_type: f.finding_type,
    category: f.category,
    classification: f.classification,
    analysis_method: f.analysis_method,
    uncertain: f.uncertain,
    role_name: f.role_name,
    role_arn: f.role_arn,
    severity: f.severity,
    risk_score: f.risk_score,
    confidence: f.risk.confidence,
    detected_at: f.detected_at,
    source: f.source,
    baseline_snapshot_id: f.baseline_snapshot_id,
    current_snapshot_id: f.current_snapshot_id,
    what_changed: f.explanation.what_changed,
  };
}

export function reportMeta(report) {
  if (!report) return null;
  const { findings, ...meta } = report;
  return meta;
}

function emptySeverityCounts() {
  return Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
}

export function createDriftService({ storage, engine, settings }) {
  let scoringModelCache = null;

  // "Active" findings = the newest comparison report whose current snapshot is
  // the newest snapshot for the source, plus the posture analysis of that
  // snapshot. Older reports remain available with scope=all.
  async function activeFindings(source) {
    const { snapshots } = await storage.listSnapshots();
    const latestSnapshot = snapshots.find((s) => s.source === source) || null;
    const { reports } = await storage.listReports();
    const forSource = reports.filter((r) => r.source === source);
    const forLatest = latestSnapshot ? forSource.filter((r) => r.current_snapshot_id === latestSnapshot.snapshot_id) : [];
    const comparisonReport = forLatest.find((r) => r.report_type === 'comparison') || null;
    const analysisReport = forLatest.find((r) => r.report_type === 'analysis') || null;
    const findings = [...(comparisonReport?.findings || []), ...(analysisReport?.findings || [])];
    return { latestSnapshot, comparisonReport, analysisReport, findings, allReports: forSource };
  }

  async function findingsForScope({ source, scope, reportId }) {
    if (reportId) {
      const report = await storage.getReport(reportId);
      return { findings: report.findings, reports: [reportMeta(report)] };
    }
    if (scope === 'all') {
      const { reports } = await storage.listReports();
      const forSource = reports.filter((r) => r.source === source);
      return { findings: forSource.flatMap((r) => r.findings), reports: forSource.map(reportMeta) };
    }
    const active = await activeFindings(source);
    return {
      findings: active.findings,
      reports: [active.comparisonReport, active.analysisReport].filter(Boolean).map(reportMeta),
    };
  }

  async function listFindings(filters) {
    const source = filters.source || settings.getRuntimeSettings().mode;
    const scope = filters.scope || 'latest';
    const { findings, reports } = await findingsForScope({ source, scope, reportId: filters.reportId });
    const role = filters.role?.toLowerCase();
    const fromTime = filters.from ? Date.parse(filters.from) : null;
    const toTime = filters.to ? Date.parse(filters.to) : null;

    let items = findings.filter((f) => {
      if (filters.severity && f.severity !== filters.severity) return false;
      if (filters.type && f.finding_type !== filters.type) return false;
      if (filters.category && f.category !== filters.category) return false;
      if (role && !f.role_name.toLowerCase().includes(role)) return false;
      if (filters.minScore !== undefined && f.risk_score < filters.minScore) return false;
      const detected = Date.parse(f.detected_at);
      if (fromTime !== null && detected < fromTime) return false;
      if (toTime !== null && detected > toTime) return false;
      return true;
    });

    const sort = filters.sort || 'risk_score';
    const direction = filters.order === 'asc' ? 1 : -1;
    items.sort((a, b) => {
      const av = a[sort];
      const bv = b[sort];
      if (av === bv) return a.finding_id.localeCompare(b.finding_id);
      return (av > bv ? 1 : -1) * direction;
    });

    const page = filters.page || 1;
    const pageSize = filters.pageSize || 25;
    const total = items.length;
    items = items.slice((page - 1) * pageSize, page * pageSize).map(summarizeFinding);
    return {
      items,
      total,
      page,
      pageSize,
      totalPages: Math.max(1, Math.ceil(total / pageSize)),
      source,
      scope: filters.reportId ? 'report' : scope,
      isDemoData: source === 'demo',
      reports,
    };
  }

  async function getFinding(findingId) {
    const { reports } = await storage.listReports();
    for (const report of reports) {
      const finding = report.findings.find((f) => f.finding_id === findingId);
      if (finding) {
        return { finding, report: reportMeta(report), isDemoData: finding.source === 'demo' };
      }
    }
    throw new AppError(404, 'NOT_FOUND', 'Finding not found.', { id: findingId });
  }

  async function compare(baselineSnapshotId, currentSnapshotId) {
    if (baselineSnapshotId === currentSnapshotId) {
      throw new AppError(400, 'VALIDATION_ERROR', 'Baseline and current snapshot must be different.');
    }
    // Fail fast with 404 before starting the engine.
    await storage.getSnapshot(baselineSnapshotId);
    await storage.getSnapshot(currentSnapshotId);
    const report = await engine.compare(baselineSnapshotId, currentSnapshotId);
    return {
      report: reportMeta(report),
      findings: report.findings.map(summarizeFinding),
      isDemoData: report.source === 'demo',
    };
  }

  async function summary(sourceOverride) {
    const source = sourceOverride || settings.getRuntimeSettings().mode;
    const active = await activeFindings(source);
    const bySeverity = emptySeverityCounts();
    const byType = {};
    const byCategory = { drift: 0, posture: 0 };
    const byClassification = {};
    const buckets = Array.from({ length: 10 }, (_, i) => ({
      label: i === 9 ? '90-100' : `${i * 10}-${i * 10 + 9}`,
      min: i * 10,
      max: i === 9 ? 100 : i * 10 + 9,
      count: 0,
    }));
    const roles = new Map();

    for (const f of active.findings) {
      bySeverity[f.severity] += 1;
      byType[f.finding_type] = (byType[f.finding_type] || 0) + 1;
      byCategory[f.category] += 1;
      byClassification[f.classification] = (byClassification[f.classification] || 0) + 1;
      buckets[Math.min(9, Math.floor(f.risk_score / 10))].count += 1;
      const entry = roles.get(f.role_name) || { roleName: f.role_name, maxScore: 0, severity: 'informational', findingCount: 0 };
      entry.findingCount += 1;
      if (f.risk_score >= entry.maxScore) {
        entry.maxScore = f.risk_score;
        entry.severity = f.severity;
      }
      roles.set(f.role_name, entry);
    }

    const topRoles = [...roles.values()]
      .sort((a, b) => b.maxScore - a.maxScore || b.findingCount - a.findingCount || a.roleName.localeCompare(b.roleName))
      .slice(0, 10);

    return {
      source,
      isDemoData: source === 'demo',
      scope: 'latest',
      totals: {
        findings: active.findings.length,
        drift: byCategory.drift,
        posture: byCategory.posture,
        uncertain: active.findings.filter((f) => f.uncertain).length,
      },
      bySeverity,
      byType,
      byCategory,
      byClassification,
      scoreDistribution: buckets,
      topRoles,
      latestSnapshot: active.latestSnapshot,
      latestComparison: reportMeta(active.comparisonReport),
      latestAnalysis: reportMeta(active.analysisReport),
      reportCount: active.allReports.length,
    };
  }

  async function scoringModel() {
    if (!scoringModelCache) {
      scoringModelCache = await engine.scoringModel();
    }
    return { ...scoringModelCache, thresholds: settings.getRuntimeSettings().riskThresholds };
  }

  return { activeFindings, listFindings, getFinding, compare, summary, scoringModel };
}
