export function driftController({ drift }) {
  return {
    listFindings: async (req, res) => {
      res.json({ data: await drift.listFindings(req.validated.query) });
    },
    getFinding: async (req, res) => {
      res.json({ data: await drift.getFinding(req.validated.params.findingId) });
    },
    compare: async (req, res) => {
      const { baselineSnapshotId, currentSnapshotId } = req.validated.body;
      res.status(201).json({ data: await drift.compare(baselineSnapshotId, currentSnapshotId) });
    },
    summary: async (req, res) => {
      res.json({ data: await drift.summary(req.validated.query.source) });
    },
    scoringModel: async (req, res) => {
      res.json({ data: await drift.scoringModel() });
    },
  };
}
