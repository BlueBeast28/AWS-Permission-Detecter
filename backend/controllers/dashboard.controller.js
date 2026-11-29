// Controllers translate validated HTTP input into service calls and wrap
// results in the standard { data } envelope.
export function dashboardController({ dashboard }) {
  return {
    summary: async (req, res) => {
      res.json({ data: await dashboard.summary() });
    },
  };
}
