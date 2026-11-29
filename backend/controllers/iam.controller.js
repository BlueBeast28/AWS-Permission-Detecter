export function iamController({ iam }) {
  return {
    listRoles: async (req, res) => {
      res.json({ data: await iam.listRoles(req.validated.query) });
    },
    getRole: async (req, res) => {
      res.json({ data: await iam.getRole(req.validated.params.roleName, req.validated.query.snapshotId) });
    },
    collect: async (req, res) => {
      const { mode, label } = req.validated.body;
      res.status(201).json({ data: await iam.collect({ mode, label }) });
    },
  };
}
