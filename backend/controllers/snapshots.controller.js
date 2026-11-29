export function snapshotsController({ snapshots }) {
  return {
    list: async (req, res) => {
      res.json({ data: await snapshots.list(req.validated.query) });
    },
    get: async (req, res) => {
      res.json({ data: await snapshots.get(req.validated.params.snapshotId) });
    },
    create: async (req, res) => {
      res.status(201).json({ data: await snapshots.create(req.validated.body) });
    },
    findings: async (req, res) => {
      res.json({ data: await snapshots.findings(req.validated.params.snapshotId) });
    },
    seedDemo: async (req, res) => {
      res.status(201).json({ data: await snapshots.seedDemo(req.validated.body) });
    },
  };
}
