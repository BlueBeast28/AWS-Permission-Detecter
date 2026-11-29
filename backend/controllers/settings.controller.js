export function settingsController({ settings }) {
  return {
    get: async (req, res) => {
      res.json({ data: settings.getSafeSettings() });
    },
    update: async (req, res) => {
      res.json({ data: await settings.updateSettings(req.validated.body) });
    },
    testAwsConnection: async (req, res) => {
      res.json({ data: await settings.testAwsConnection() });
    },
  };
}
