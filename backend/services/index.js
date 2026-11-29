import { loadValidators, createStorage } from './storage.service.js';
import { createPythonEngine } from './pythonEngine.service.js';
import { createSettingsService } from './settings.service.js';
import { createDriftService } from './drift.service.js';
import { createSnapshotsService } from './snapshots.service.js';
import { createIamService } from './iam.service.js';
import { createDashboardService } from './dashboard.service.js';

// Wires services together. Order matters: the engine needs runtime settings,
// and the read services share the drift service's "active findings" logic.
export async function createServices(config, logger) {
  const validators = await loadValidators(config.schemasDir);
  const storage = createStorage(config, validators, logger);
  const settings = await createSettingsService(config, logger, storage);
  const engine = createPythonEngine(config, logger, settings.getRuntimeSettings);
  settings.attachEngine(engine);

  const drift = createDriftService({ storage, engine, settings });
  const snapshots = createSnapshotsService({ storage, engine, settings, drift });
  const iam = createIamService({ storage, engine, settings, drift });
  const dashboard = createDashboardService({ storage, settings, drift });

  return { config, logger, storage, engine, settings, drift, snapshots, iam, dashboard };
}
