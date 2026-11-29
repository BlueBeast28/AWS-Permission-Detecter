# IAM Drift Auditor

IAM Drift Auditor finds risky AWS IAM role configuration and tracks how it changes over time. It collects IAM role configuration with read-only APIs, stores point-in-time **snapshots** as local JSON, compares snapshots to detect **drift** (privilege expansion, broader resource scope, trust policy changes, removed guardrails), scores each finding with an explainable 0–100 model, and explains the findings in a React dashboard.

> **Status:** a portfolio and learning project that runs locally. It is **not production-ready**. The API has no authentication, and analysis of wildcards and effective permissions is heuristic. See [Security limitations](#27-security-limitations) and [Known limitations](#28-known-limitations-of-wildcard-and-effective-permission-analysis).

---

## Table of contents

1. [Project overview](#1-project-overview)
2. [Security problem being solved](#2-security-problem-being-solved)
3. [Features](#3-features)
4. [Architecture](#4-architecture)
5. [Project directory structure](#5-project-directory-structure)
6. [Technology stack](#6-technology-stack)
7. [Prerequisites](#7-prerequisites)
8. [Installation (macOS, Linux, Windows)](#8-installation-macos-linux-windows)
9. [Python virtual environment setup](#9-python-virtual-environment-setup)
10. [Node.js dependency installation](#10-nodejs-dependency-installation)
11. [Environment configuration](#11-environment-configuration)
12. [AWS CLI profile configuration](#12-aws-cli-profile-configuration)
13. [Required read-only IAM permissions](#13-required-read-only-iam-permissions)
14. [Running demo mode](#14-running-demo-mode)
15. [Running live AWS collection](#15-running-live-aws-collection)
16. [Creating snapshots](#16-creating-snapshots)
17. [Comparing snapshots](#17-comparing-snapshots)
18. [Running the frontend](#18-running-the-frontend)
19. [Running the backend](#19-running-the-backend)
20. [Running with Docker Compose](#20-running-with-docker-compose)
21. [API endpoint documentation](#21-api-endpoint-documentation)
22. [Example API requests and responses](#22-example-api-requests-and-responses)
23. [How drift detection works](#23-how-drift-detection-works)
24. [Risk scoring methodology](#24-risk-scoring-methodology)
25. [Testing](#25-testing)
26. [Common errors and troubleshooting](#26-common-errors-and-troubleshooting)
27. [Security limitations](#27-security-limitations)
28. [Known limitations of wildcard and effective-permission analysis](#28-known-limitations-of-wildcard-and-effective-permission-analysis)
29. [Future improvements](#29-future-improvements)
30. [Portfolio and demonstration guide](#30-portfolio-and-demonstration-guide)

---

## 1. Project overview

IAM Drift Auditor has three parts:

| Part | Role |
|------|------|
| **Python engine** (`engine/`) | Collects IAM roles with Boto3, normalizes policies, stores snapshots, runs drift and posture detection, scores and explains findings. Exposed as a CLI that writes JSON to stdout. |
| **Node.js API** (`backend/`) | Express REST API under `/api`. Reads stored snapshots and reports, validates them against the shared JSON schemas, and invokes the engine with `child_process.execFile` for write operations. |
| **React dashboard** (`frontend/`) | Vite + React SPA built with plain CSS: dashboard, roles, findings, risk analysis, snapshots and settings. |

Shared JSON schemas in `shared/schemas/` define the data contracts that both the engine and the API validate.

## 2. Security problem being solved

IAM roles change all the time: someone attaches `AdministratorAccess` "temporarily", a CI role's OIDC trust is widened from one branch to the whole organization, an external ID gets dropped from a vendor trust policy, or a permissions boundary disappears. Each change is a single API call, and none of them raises an alarm by default.

The tool answers two questions:

* **What is risky right now?** Posture analysis of one snapshot, for example a role with `*` on `*`, a trust policy open to any principal, or `iam:PassRole` on every role.
* **What got riskier since last time?** Drift analysis between two snapshots, for example new actions, broader resources, new or less-restricted trusted principals, or removed Deny statements, conditions and boundaries.

It is a **detection and reporting** tool. It never modifies IAM and never remediates automatically.

## 3. Features

* Read-only IAM inventory: roles, ARNs, creation dates, managed policies (with default version documents), inline policies, trust policies, permissions boundaries, last-used data, tags, max session duration, account ID. Every list API is paginated.
* Policy normalization with stable, sorted serialization and a SHA-256 configuration hash.
* Timestamped snapshots with unique IDs, schema validation before saving, atomic writes, and no overwrites.
* Drift detection for 15 finding types (role created or deleted, policies attached, detached or modified, version changes, action expansion, resource expansion, removed conditions, trust drift, boundary changes, session duration, metadata-only changes, analysis gaps).
* Posture rules for a single snapshot.
* Deterministic, explainable risk scoring with configurable severity thresholds and confidence multipliers.
* A plain-English explanation for every finding: what changed, why it matters, evidence, impact, investigation steps, remediation and confidence limitations.
* Clear separation of **configuration differences** from **potential security risks**. Each finding also says whether it came from a **deterministic** comparison or **heuristic** reasoning, and carries an `uncertain` flag.
* Access-denied and missing data are recorded (`status: partial`, `collection_errors`, `analysis_gap` findings) and never silently treated as "no risk".
* Demo mode with clearly labelled synthetic data. No AWS account is needed.
* Responsive dark security dashboard built with React and plain CSS. Charts are CSS-only.

## 4. Architecture

```
 Browser (React SPA, Vite)                         http://localhost:5173
        │  fetch  (VITE_API_BASE_URL)
        ▼
 Express API  /api/*                               http://localhost:4000/api
   ├─ middleware: helmet, CORS (FRONTEND_ORIGIN), JSON size limit,
   │              request logger, validateRequest, notFound, errorHandler
   ├─ routes → controllers → services
   ├─ storage.service.js ── reads + Ajv-validates ──► data/snapshots/*.json
   │                                                  data/reports/*.json
   └─ pythonEngine.service.js ── execFile(python, [engine/main.py, cmd, ...args])
                                    │   (no shell, timeout, one writer at a time)
                                    ▼
 Python engine (engine/main.py CLI, JSON on stdout, logs on stderr)
   ├─ collector/   Boto3 (credential provider chain) → inventory   [live mode]
   ├─ scripts/generate_demo_data.py → synthetic inventory          [demo mode]
   ├─ snapshots/   SnapshotStore / ReportStore (jsonschema validation, atomic writes)
   ├─ detection/   action_expansion, resource_expansion, trust_drift,
   │               config_changes, posture
   ├─ risk/        scorer
   └─ explanations/ finding_explainer
```

**Data flow for a collection:** `POST /api/iam/collect` → `python main.py collect --mode <mode>` → inventory → snapshot saved → posture analysis report saved → comparison with the previous snapshot of the same source and account saved → JSON summary returned.

Collection is kept separate from analysis, so saved snapshots can be re-analyzed offline without AWS access.

## 5. Project directory structure

```
iam-drift-auditor/
├── frontend/
│   ├── package.json, index.html, vite.config.js, .env.example, Dockerfile, .dockerignore
│   └── src/
│       ├── main.jsx, App.jsx
│       ├── pages/        Dashboard, IAMRoles, DriftFindings, RiskAnalysis, Snapshots, Settings (.jsx)
│       ├── components/   Layout, Sidebar, Header, StatCard, RiskBadge, FindingsTable, LoadingSpinner,
│       │                 ErrorMessage, EmptyState, ConfirmationModal, JsonViewer,
│       │                 DemoBanner*, Pagination*, BarList*
│       ├── services/     api.js, dashboardService.js, iamService.js, driftService.js,
│       │                 snapshotService.js, settingsService.js*
│       ├── context/      AppStatusContext.jsx*   (health + mode shared with header)
│       ├── hooks/        useAsync.js*            (loading/error state, debouncing)
│       ├── utils/        format.js*
│       └── styles/       global.css, layout.css, dashboard.css, tables.css, forms.css, components.css
├── backend/
│   ├── package.json, .env.example, server.js, app.js, config.js*, Dockerfile*, .dockerignore*
│   ├── routes/        health, dashboard, iam, drift, snapshots, settings (.routes.js)
│   ├── controllers/   dashboard, iam, drift, snapshots, settings (.controller.js)
│   ├── services/      pythonEngine, dashboard, iam, drift, snapshots, settings (.service.js),
│   │                  storage.service.js* (data-access layer), index.js* (wiring)
│   ├── middleware/    errorHandler.js, notFound.js, validateRequest.js, requestLogger.js
│   ├── utils/         AppError.js*, asyncHandler.js*, logger.js*
│   └── tests/         api.test.js*
├── engine/
│   ├── requirements.txt, main.py, config.py, analysis.py*
│   ├── common/*       errors.py, policy.py, arn.py, schemas.py, jsonio.py
│   ├── collector/     __init__.py, iam_roles.py, policies.py, trust_policies.py, aws_client.py*
│   ├── snapshots/     __init__.py, snapshot_store.py, report_store.py*
│   ├── detection/     __init__.py, action_expansion.py, resource_expansion.py, trust_drift.py,
│   │                  permissions.py*, config_changes.py*, posture.py*
│   ├── risk/          __init__.py, scorer.py
│   ├── explanations/  __init__.py, finding_explainer.py
│   └── tests/         __init__.py, conftest.py*, test_action_expansion.py, test_resource_expansion.py,
│                      test_trust_drift.py, test_risk_scorer.py, test_snapshot_store.py,
│                      test_policy_normalization.py*, test_collector.py*, test_analysis.py*, test_cli.py*
├── shared/schemas/    iam-role.schema.json, snapshot.schema.json, finding.schema.json, report.schema.json*
├── data/              snapshots/.gitkeep, reports/.gitkeep   (settings.json is created at runtime)
├── scripts/           generate_demo_data.py, check_environment.py
├── .gitignore, .env.example, .dockerignore*, docker-compose.yml, README.md
```

`*` marks supporting files added beyond the required list. The spec's `init.py` files are implemented as Python package markers named `__init__.py`.

## 6. Technology stack

| Layer | Technology |
|-------|-----------|
| Frontend | React 18 (function components and hooks), React Router 6, Vite 5, native Fetch API, plain CSS (Flexbox and Grid). No TypeScript, no CSS or UI framework. |
| Backend | Node.js ≥ 18.18, Express 4, ES modules, dotenv, helmet, cors, Ajv (JSON Schema 2020-12) |
| Engine | Python 3.11 (3.10+ works; tested here on 3.13), Boto3/Botocore, jsonschema, pytest |
| Storage | Local JSON files and JSON Schemas. No database. |
| Containers | Docker and Docker Compose (optional) |

## 7. Prerequisites

* Python 3.10+ (3.11 recommended)
* Node.js 18.18+ (20 LTS recommended) and npm
* Optional, for live mode: AWS CLI v2 and an AWS identity with the read-only permissions in [section 13](#13-required-read-only-iam-permissions)
* Optional: Docker Desktop or Docker Engine with Compose v2

Check your machine with `python scripts/check_environment.py`.

## 8. Installation (macOS, Linux, Windows)

```bash
# 1. Get the code
cd iam-drift-auditor

# 2. Python engine (section 9)
python3 -m venv engine/.venv
source engine/.venv/bin/activate          # Windows: engine\.venv\Scripts\activate
pip install -r engine/requirements.txt

# 3. Node dependencies (section 10)
cd backend && npm install && cd ..
cd frontend && npm install && cd ..

# 4. Environment files (section 11)
cp backend/.env.example backend/.env       # Windows: copy backend\.env.example backend\.env
cp frontend/.env.example frontend/.env

# 5. Point the backend at the venv interpreter (edit backend/.env)
#   macOS/Linux: PYTHON_EXECUTABLE=../engine/.venv/bin/python
#   Windows:     PYTHON_EXECUTABLE=..\engine\.venv\Scripts\python.exe

# 6. Verify
python scripts/check_environment.py
```

Platform notes:

* **macOS:** `brew install python@3.11 node`.
* **Linux (Debian/Ubuntu):** `sudo apt install python3 python3-venv`, and install Node 20 from NodeSource or with nvm.
* **Windows:** install Python from python.org (tick "Add to PATH") and Node.js LTS. Use PowerShell. Use `python` instead of `python3`.

## 9. Python virtual environment setup

```bash
python3 -m venv engine/.venv
source engine/.venv/bin/activate         # PowerShell: engine\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r engine/requirements.txt
python engine/main.py health --pretty    # should report "status": "ok"
```

## 10. Node.js dependency installation

```bash
cd backend  && npm install    # express, cors, helmet, dotenv, ajv, ajv-formats (+ supertest for tests)
cd ../frontend && npm install # react, react-dom, react-router-dom, vite, @vitejs/plugin-react
```

## 11. Environment configuration

The same variable names are used everywhere. Never put AWS secret keys in any `.env` file. `.env` files are git-ignored.

| Variable | Used by | Default | Purpose |
|----------|---------|---------|---------|
| `APP_MODE` | backend, engine | `demo` | `demo` (synthetic) or `live` (AWS). Can be changed at runtime on the Settings page. |
| `DEMO_AUTO_SEED` | backend | `true` | Generate demo data on startup when no demo snapshot exists |
| `BACKEND_HOST` | backend | `127.0.0.1` | Bind address. Use `0.0.0.0` only in a container or behind an authenticating proxy. |
| `BACKEND_PORT` | backend, compose | `4000` | API port |
| `FRONTEND_ORIGIN` | backend | `http://localhost:5173` | Comma-separated CORS allow-list |
| `PYTHON_EXECUTABLE` | backend | `python3` (`python` on Windows) | Interpreter used to run the engine |
| `ENGINE_PATH` | backend | `../engine/main.py` | Engine entry point (relative to `backend/`) |
| `ENGINE_TIMEOUT_MS` | backend | `180000` | Engine process timeout |
| `DATA_DIR` | backend, engine | `../data` (backend), `data` (engine, relative to project root) | Snapshot and report storage |
| `AWS_PROFILE` | backend → engine | empty | Optional AWS CLI profile name |
| `AWS_REGION` | backend → engine | `us-east-1` | STS endpoint region (IAM is global) |
| `AWS_MAX_ATTEMPTS` | engine | `5` | Botocore standard-mode retries |
| `RISK_THRESHOLD_CRITICAL/HIGH/MEDIUM` | backend, engine | `90/70/40` | Severity bands |
| `REQUEST_BODY_LIMIT` | backend | `100kb` | Express JSON body limit |
| `LOG_LEVEL` | backend, engine | `info` | `debug`, `info`, `warn`, `error` |
| `VITE_API_BASE_URL` | frontend | `http://localhost:4000/api` | API URL as seen by the browser |
| `VITE_DEV_HOST`, `VITE_DEV_PORT` | frontend | `localhost`, `5173` | Vite dev server binding |

The backend passes `APP_MODE`, `DATA_DIR` (as an absolute path), `AWS_PROFILE`, `AWS_REGION` and the runtime thresholds to every engine process. Runtime changes made on the Settings page (mode and thresholds) are stored in `DATA_DIR/settings.json` and take precedence over the environment.

## 12. AWS CLI profile configuration

The engine uses Boto3's **default credential provider chain**. It never asks for keys, and the API has no endpoint that accepts credentials. Any of these work:

```bash
# IAM Identity Center (SSO), recommended
aws configure sso --profile auditor
aws sso login --profile auditor

# or a named profile that assumes a read-only audit role (~/.aws/config)
[profile auditor]
role_arn = arn:aws:iam::<ACCOUNT_ID>:role/IamDriftAuditorReadOnly
source_profile = default
```

Then set `AWS_PROFILE=auditor` in `backend/.env` (or export it before running the engine CLI). On EC2, ECS or Lambda, an attached IAM role is picked up automatically. Credentials are never written to snapshots, reports or logs. `test-connection` reports only the credential *source type* (for example `sso` or `assume-role`).

## 13. Required read-only IAM permissions

Minimum policy for collection (attach it to the audit role or user):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "IamDriftAuditorReadOnly",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "iam:ListRoles",
        "iam:GetRole",
        "iam:ListAttachedRolePolicies",
        "iam:ListRolePolicies",
        "iam:GetRolePolicy",
        "iam:GetPolicy",
        "iam:GetPolicyVersion"
      ],
      "Resource": "*"
    }
  ]
}
```

AWS managed `SecurityAudit` or `IAMReadOnlyAccess` also cover these. If a permission is missing, collection continues where it can. The affected calls are listed in `collection_errors` with the missing permission (for example `iam:GetPolicyVersion`), the snapshot is marked `partial`, and `analysis_gap` findings are produced. **A missing permission is never interpreted as "no risk".**

The tool only calls `List*` and `Get*` IAM APIs and `sts:GetCallerIdentity`. It does not create, modify or delete anything.

## 14. Running demo mode

Demo mode needs no AWS account. With `APP_MODE=demo` (the default):

```bash
# terminal 1
cd backend && npm run dev        # seeds demo data on first start (DEMO_AUTO_SEED=true)
# terminal 2
cd frontend && npm run dev       # open http://localhost:5173
```

You can also seed from the CLI:

```bash
python engine/main.py demo            # or: python scripts/generate_demo_data.py
python engine/main.py demo --force    # add another demo set; existing files are kept
```

Demo data uses AWS's documentation account IDs (`111122223333` and similar). Each demo snapshot has `source: "demo"`, every finding carries `source: "demo"` and an explanation that starts with "DEMO DATA", and the UI shows a purple **DEMO** badge and banner. Demo and live snapshots are never compared with each other: the engine rejects such a comparison.

Demo scenarios: S3 write and delete added with a broader bucket scope and a removed `s3:prefix` condition; `AdministratorAccess` attached; `iam:PassRole *` added through an inline policy and through a new managed policy version; a GitHub OIDC `sub` widened to `repo:example-org/*`; an unconditioned partner account trusted; an external ID removed; an MFA condition removed; a wildcard principal constrained by `aws:PrincipalOrgID` (a false-positive-prone case, scored low); a permissions boundary removed; a Deny guardrail removed; a role created and a role deleted; a metadata-only change; a session duration increase; and an access-denied policy document.

## 15. Running live AWS collection

1. Configure credentials ([section 12](#12-aws-cli-profile-configuration)) and permissions ([section 13](#13-required-read-only-iam-permissions)).
2. Test the connection: `python engine/main.py test-connection --pretty`, or use **Settings → Test AWS connection**.
3. Switch to live mode: set `APP_MODE=live` in `backend/.env`, or use **Settings → Operating mode**.
4. Collect: **Dashboard → Collect IAM snapshot**, `POST /api/iam/collect`, or the CLI:

```bash
python engine/main.py collect --mode live --profile auditor --label "baseline"
```

## 16. Creating snapshots

```bash
python engine/main.py collect                          # mode from APP_MODE
python engine/main.py collect --mode demo --label "test run"
python engine/main.py collect --mode live --no-compare  # skip auto-comparison
python engine/main.py snapshots --pretty               # list
python engine/main.py show-snapshot --snapshot snap-20261028T061733Z-3840a03c
```

Each snapshot is `data/snapshots/<snapshot_id>.json`, with the ID pattern `snap-YYYYMMDDTHHMMSSZ-<8 hex>`. It includes `account_id`, `created_at`, `source`, `status` (`complete` or `partial`), `config_hash` (the SHA-256 of normalized roles, excluding the volatile `last_used` field), `collection_errors` and `roles`. Snapshots are validated against `snapshot.schema.json` before saving, written atomically (temp file, fsync, rename), and **never overwritten**.

After saving, `collect` also runs posture analysis and compares the new snapshot with the newest earlier snapshot of the same source and account.

## 17. Comparing snapshots

```bash
python engine/main.py compare --baseline snap-20261027T061733Z-7c082003 --current snap-20261028T061733Z-3840a03c
python engine/main.py analyze --snapshot snap-20261028T061733Z-3840a03c
```

From the UI: **Snapshots →** select a *Baseline* and a *Current* radio button **→ Compare**. Rules: the snapshots must differ, have the same source and account, and the baseline must be older. Reports are saved to `data/reports/rpt-cmp-<hash>.json` (comparison) and `rpt-ana-<hash>.json` (analysis). Report and finding IDs are deterministic, so re-running a comparison regenerates the same report ID.

## 18. Running the frontend

```bash
cd frontend
cp .env.example .env     # VITE_API_BASE_URL=http://localhost:4000/api
npm run dev              # http://localhost:5173
npm run build            # production bundle in frontend/dist
npm run preview          # serve the build on http://localhost:4173 (add it to FRONTEND_ORIGIN)
```

Routes: `/`, `/roles`, `/roles/:roleName`, `/findings`, `/findings/:findingId`, `/risk`, `/snapshots`, `/settings`.

## 19. Running the backend

```bash
cd backend
cp .env.example .env     # set PYTHON_EXECUTABLE to your venv interpreter
npm run dev              # node --watch server.js
npm start                # node server.js
```

The API listens on `http://127.0.0.1:4000/api` by default.

## 20. Running with Docker Compose

```bash
cp .env.example .env              # optional; defaults run demo mode
docker compose up --build
# Frontend: http://localhost:5173    API: http://localhost:4000/api
```

* `backend/Dockerfile` builds **one image that contains Node.js and the Python engine** (a venv at `/opt/engine-venv`). The API runs the engine with `execFile` inside the container. The build context is the repository root, so `engine/`, `scripts/` and `shared/` are copied in.
* `frontend/Dockerfile` runs the Vite dev server bound to `0.0.0.0` inside the container.
* Both containers run as the non-root `node` user with `no-new-privileges`. Ports are published on `127.0.0.1` only. Both services have health checks, and the frontend waits for a healthy backend.
* `./data` is mounted at `/app/data`, so snapshots persist. On Linux the container user is uid 1000; if your host user differs, run `sudo chown -R 1000:1000 data`.
* **Live mode in Docker:** set `APP_MODE=live` and `AWS_PROFILE` in `.env`, then uncomment the read-only `~/.aws` volume line in `docker-compose.yml`. No credentials are baked into images. SSO tokens must be refreshed on the host (`aws sso login`).
* If you change `FRONTEND_PORT`, also change `FRONTEND_ORIGIN` and, if needed, `VITE_API_BASE_URL`.

## 21. API endpoint documentation

Base path `/api`. Success responses are `{ "data": ... }`. Errors are `{ "error": { "code", "message", "details"?, "requestId" } }`.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | API status and dependency health (Python engine, data directory, schemas). `?refresh=true` bypasses the 30 s cache. |
| GET | `/dashboard/summary` | Totals (roles, snapshots, findings by severity), latest scan, latest comparison, top findings, recent snapshots for the active mode's source. |
| GET | `/iam/roles` | Roles from the latest snapshot (or `?snapshotId=`). Query: `search`, `sort` (`roleName`, `createDate`, `lastUsed`, `policyCount`, `riskScore`), `order`, `page`, `pageSize` (≤100). |
| GET | `/iam/roles/:roleName` | Full role with policy documents, trust summary, findings and collection errors. |
| POST | `/iam/collect` | Body `{ "mode"?: "live"\|"demo", "label"?: string, "confirm": true }`. Collects and creates a snapshot. |
| GET | `/snapshots` | Snapshot metadata, newest first. `?source=live\|demo`. Invalid files are listed under `invalid`. |
| POST | `/snapshots` | Body `{ "mode": "live"\|"demo", "label"?: string }` (label ≤80 chars, `[A-Za-z0-9 ._:/()-]`). Creates a snapshot. |
| POST | `/snapshots/demo` | Body `{ "force"?: boolean }`. Generates synthetic demo data. |
| GET | `/snapshots/:snapshotId` | Full snapshot. |
| GET | `/snapshots/:snapshotId/findings` | Findings from the snapshot's posture report plus every comparison where it is the *current* snapshot. |
| GET | `/drift/findings` | Filters: `severity`, `type`, `role` (substring), `from`, `to` (ISO dates), `category` (`drift`/`posture`), `source`, `scope` (`latest` = latest snapshot's reports, `all` = history), `reportId`, `minScore`, `sort`, `order`, `page`, `pageSize`. |
| GET | `/drift/findings/:findingId` | One finding with full evidence, risk breakdown and explanation. |
| POST | `/drift/compare` | Body `{ "baselineSnapshotId", "currentSnapshotId" }`. Runs the comparison and returns the report summary and findings. |
| GET | `/drift/summary` | Severity, type, category and score distributions, top roles, latest reports. |
| GET | `/drift/scoring-model` | Factor catalog, multipliers, thresholds and formula. |
| GET | `/settings` | Safe configuration only (mode, thresholds, AWS profile *name* and region). Contains no secrets. |
| PUT | `/settings` | Body `{ "mode"?: "demo"\|"live", "riskThresholds"?: { critical, high, medium } }`. |
| POST | `/settings/test-aws-connection` | Runs the engine's read-only connection test and returns a status per permission. |

Status codes: 200/201 success; 400 validation or invalid JSON; 403 AWS access denied; 404 not found; 409 engine busy or snapshot conflict; 413 body too large; 422 invalid stored data or rejected comparison; 502 AWS or engine output error; 503 Python not found; 504 engine timeout; 500 unexpected error (details are logged server-side only).

## 22. Example API requests and responses

```bash
curl -s http://localhost:4000/api/health
```
```json
{ "data": { "status": "ok", "mode": "demo", "dependencies": {
  "pythonEngine": { "status": "ok", "pythonVersion": "3.11.9", "engineVersion": "1.0.0" },
  "dataDirectory": { "status": "ok", "writable": true },
  "schemas": { "status": "ok", "version": "1.0.0" } } } }
```

```bash
curl -s -X POST http://localhost:4000/api/drift/compare \
  -H 'Content-Type: application/json' \
  -d '{"baselineSnapshotId":"snap-20261027T061733Z-7c082003","currentSnapshotId":"snap-20261028T061733Z-3840a03c"}'
```
```json
{ "data": {
  "report": { "report_id": "rpt-cmp-061e029c898fa3e7", "report_type": "comparison", "source": "demo",
              "summary": { "total": 24, "by_severity": { "critical": 1, "high": 4, "medium": 7, "low": 8, "informational": 4 },
                           "roles_affected": 13, "max_score": 100, "uncertain": 5 } },
  "findings": [ { "finding_id": "fnd-…", "title": "Managed policy attached", "role_name": "analytics-readonly",
                  "finding_type": "managed_policy_attached", "severity": "critical", "risk_score": 100, "source": "demo", "…": "…" } ],
  "isDemoData": true } }
```

```bash
curl -s "http://localhost:4000/api/drift/findings?severity=high&type=trust_policy_change"
curl -s http://localhost:4000/api/drift/findings/fnd-0123456789abcdef
```

A finding (abridged):

```json
{
  "finding_id": "fnd-…", "finding_type": "trust_policy_change", "category": "drift",
  "classification": "potential_trust_exposure", "analysis_method": "deterministic", "uncertain": false,
  "title": "Trust policy condition weakened", "role_name": "vendor-access-role", "source": "demo",
  "previous_state": { "principal": "arn:aws:iam::777788889999:root", "conditions": [ { "StringEquals": { "sts:ExternalId": ["vendor-7f3c1-demo"] } } ] },
  "current_state":  { "principal": "arn:aws:iam::777788889999:root", "conditions": [ {} ] },
  "evidence": { "removed_condition_keys": ["sts:ExternalId"], "became_unconditioned": true, "…": "…" },
  "severity": "high", "risk_score": 75,
  "risk": { "score": 75, "confidence": "high", "factors": [
      { "id": "trust_condition_weakened", "points": 20 }, { "id": "external_id_removed", "points": 25 },
      { "id": "cross_account_trust", "points": 30 } ],
    "reasoning": "Score 75/100 (high) from: … This is a prioritization heuristic, not proof of exploitability." },
  "explanation": { "what_changed": "For principal arn:aws:iam::777788889999:root: removed condition keys sts:ExternalId; …",
                   "remediation": "Limit the trust policy to the specific principals …", "…": "…" }
}
```

Validation error:

```json
{ "error": { "code": "VALIDATION_ERROR", "message": "Request validation failed.",
             "details": { "errors": ["snapshotId has an invalid format."] }, "requestId": "…" } }
```

## 23. How drift detection works

Roles are matched by name. If the same name has a different `role_id`, the role is reported as deleted and re-created.

**Deterministic comparisons** are exact comparisons of normalized snapshot data: role created or deleted, managed policy attached or detached, default version changed, inline policy added, removed or modified, boundary added, removed or replaced, session duration, metadata-only changes, trust principals added or removed, condition keys removed, Deny statements removed, Allow conditions removed, and literal action and resource differences.

**Heuristic analysis** covers anything involving wildcard coverage, ARN patterns, policy variables, `NotAction`/`NotResource`/`NotPrincipal`, or condition value broadening. It is labelled `analysis_method: "heuristic"`, usually has medium confidence, and lists its uncertainties.

* **Action expansion** (`detection/action_expansion.py`): builds the union of Allow actions per role (inline and managed). A current action counts as already allowed only if a baseline pattern *provably* covers it (case-insensitive IAM glob semantics, for example `s3:*` ⊇ `s3:Get*` ⊇ `s3:GetObject`). Undecidable wildcard pairs become "actions requiring review". New actions in **Deny** statements are never treated as expansion. New allowed actions blocked by an unconditional `Deny` on `*` are listed as *offset* and not scored. Removed Deny statements whose actions are no longer denied anywhere are reported as a removed guardrail.
* **Resource expansion** (`detection/resource_expansion.py`): for actions that existed before, compares resource scope ARN-field by field (`partition:service:region:account:resource`), never by string length. Results are `all_resources` (`*`), `broadened` (the new pattern provably contains the old one), `additional_resource`, or `uncertain` (policy variables, non-ARN patterns, undecidable wildcards). It also detects Allow statements that lost their `Condition`.
* **Trust drift** (`detection/trust_drift.py`): compares principals (AWS accounts and ARNs, services, federated SAML/OIDC, wildcard). A bare account ID and `:root` are treated as the same principal. For principals present in both snapshots it compares flattened conditions: removed keys (`sts:ExternalId`, MFA, `aws:SourceAccount`, `aws:SourceArn`, `aws:PrincipalOrgID`, OIDC `sub`/`aud`), values broadened or wildcarded, and statements that became unconditioned. A wildcard principal limited by organization or source conditions is scored as *constrained*, not public.
* **Configuration changes** (`detection/config_changes.py`) and **posture rules** (`detection/posture.py`).
* **Analysis gaps:** any unavailable document or failed per-role API call produces an `analysis_gap` finding.

## 24. Risk scoring methodology

`engine/risk/scorer.py` is deterministic:

```
score = round_half_up( min( Σ points of distinct factors, 100 ) × confidence multiplier )
confidence multiplier: high 1.0 · medium 0.85 · low 0.7   (missing evidence forces low)
severity: critical ≥ 90 · high ≥ 70 · medium ≥ 40 · low ≥ 1 · informational = 0   (configurable)
```

Selected factors (the full list is in `scorer.py`, at `GET /api/drift/scoring-model`, and on the Risk Analysis page):

| Factor | Points |
|--------|-------:|
| Full administrative access (`*` on `*`) | 45 |
| Wildcard trust principal without constraints | 50 |
| OIDC trust without subject restriction | 35 |
| Cross-account trust | 30 |
| Permissions boundary removed | 30 |
| External ID requirement removed / MFA requirement removed | 25 each |
| New allowed actions / broader resource scope / wildcard action / privilege-escalation action / restrictive control removed / trust condition weakened / privileged role context | 20 each |
| Wildcard resource / condition removed / unconditioned trust / delete actions / federated trust change / constrained wildcard trust / wildcard condition value | 15 each |
| Sensitive service / write access / NotAction-NotResource / boundary changed / longer session / same-account principal | 10 each |
| Role created / policy attached / policy modified / new service principal | 5 each |
| Permission reduction / metadata only / incomplete data | 0 (context only) |

Every finding stores its factors with details, raw points, confidence, uncertainty notes, a reasoning sentence, and the thresholds used. **The score is a prioritization heuristic for this tool. It is not CVSS or any validated industry measurement, and it does not indicate that a role has been exploited.**

## 25. Testing

```bash
# Python engine: 117 tests, no AWS access (Boto3 calls use botocore Stubber)
cd engine
python -m pytest -q

# Backend API: node:test + supertest. Engine-backed tests run when PYTHON_EXECUTABLE
# points at an interpreter with engine/requirements.txt installed; otherwise they are skipped.
cd backend
PYTHON_EXECUTABLE=../engine/.venv/bin/python npm test     # PowerShell: $env:PYTHON_EXECUTABLE="..\engine\.venv\Scripts\python.exe"; npm test

# Frontend: production build check
cd frontend && npm run build
```

Engine tests cover action expansion (literals, lists, case, wildcards, undecidable patterns, Deny statements, Deny offsets, removed Deny statements, NotAction, policy versions, empty documents, gaps), resource expansion (prefix broadening, `*`, unrelated ARNs, policy variables, non-ARN patterns, Deny statements ignored, condition removal, NotResource, ARN field matching), trust drift (services, cross-account with and without ExternalId, same-account, root vs bare ID, wildcards with and without org constraints, ExternalId, MFA, OIDC `sub`, SourceAccount changes, strengthened conditions, removals, unavailable trust policies, unknown account), the risk scorer (every band boundary, custom and invalid thresholds, capping, multipliers, missing evidence, unknown factors, determinism), snapshot storage (round trip, hash stability, no overwrite, path traversal, missing files, invalid JSON, schema-invalid data, tampered hash, labels, partial status, ordering, atomic writes), policy normalization and malformed documents, the collector (pagination, policy caching, access denied, deleted and malformed policies, fatal ListRoles denial), end-to-end demo analysis validated against the schemas, and the CLI contract and exit codes.

Backend tests cover 404 JSON errors, ID and path traversal validation, compare and collect contracts, invalid JSON, filter validation, the absence of secrets in settings, threshold validation and persistence, rejection of credential fields, CORS, and a full demo flow (seed → list → dashboard → compare → reverse-order rejection → filters → finding detail → role lookup → summary) plus corrupted-file handling.

## 26. Common errors and troubleshooting

| Symptom | Cause and fix |
|---------|---------------|
| Header shows "Backend offline" | The API is not running, or `VITE_API_BASE_URL` is wrong. Start `backend`, then check the URL and port. |
| CORS error in the browser console | The frontend origin is not in `FRONTEND_ORIGIN`. Add it (comma-separated) and restart the backend. |
| `PYTHON_NOT_FOUND` (503) | `PYTHON_EXECUTABLE` is wrong. Use the venv path. On Windows use `python` or the full `.exe` path. |
| "Python engine unavailable" / `ModuleNotFoundError` in backend logs | The interpreter lacks dependencies. Run `pip install -r engine/requirements.txt` in that interpreter. |
| `AWS_CREDENTIALS_ERROR` | No credentials, an expired SSO token, or an unknown profile. Run `aws sso login --profile <p>` and check `AWS_PROFILE`. |
| `AWS_ACCESS_DENIED` with `missing_permission` | Add that permission ([section 13](#13-required-read-only-iam-permissions)). |
| Snapshot status `partial` | Some per-role calls failed. See the snapshot's collection errors on the Snapshots page; affected roles get `analysis_gap` findings. |
| `ENGINE_TIMEOUT` (504) | Large account. Increase `ENGINE_TIMEOUT_MS`. |
| `ENGINE_BUSY` (409) | Another collect or compare is running. Retry when it finishes. |
| "Demo and live snapshots cannot be compared" | Pick two snapshots with the same source. |
| `INVALID_STORED_DATA` (422) or files listed as invalid | A JSON file in `data/` was edited or corrupted. Restore or remove it. |
| Docker: `EACCES` writing `/app/data` | `sudo chown -R 1000:1000 data` on the host. |
| Dashboard shows 0 drift findings after "Create demo snapshot" | Expected: the new demo snapshot is identical to the previous one, so there is no drift. Use **Snapshots → Add demo data set** or compare older snapshots. |

## 27. Security limitations

* **No authentication or authorization** on the API or UI. This is intentional for a local demo. A real deployment needs authentication (for example OIDC behind a reverse proxy), authorization for collection and settings, TLS, and audit logging. The backend binds to `127.0.0.1` by default and logs a warning when bound to all interfaces.
* Snapshots describe your IAM configuration and are sensitive. They are stored unencrypted in `data/` and are git-ignored. Protect the directory.
* No rate limiting. The engine runs one write operation at a time.
* The API returns the caller ARN and account ID on connection tests. These are identifiers, not secrets, but treat them as internal information.
* The tool covers IAM **roles** only, not users, groups, SCPs, resource-based policies or identity providers' own configuration.

## 28. Known limitations of wildcard and effective-permission analysis

* **This tool does not evaluate effective AWS permissions.** It does not combine identity policies with SCPs, RCPs, permissions boundaries, session policies, resource-based policies or condition evaluation. String and pattern matching cannot fully model IAM policy evaluation.
* Wildcard actions are not expanded against the AWS action catalog. `s3:Get*` replacing `s3:GetObject` is reported as a *potential* expansion. Undecidable pattern pairs are reported as needing review.
* ARN comparison ignores service-specific semantics (for example, resource types that ignore region, or S3 bucket vs object ARNs). Such cases may be reported as `uncertain` or `additional_resource`.
* Conditions are compared textually (keys, operators, values) and are not evaluated. A changed `aws:SourceAccount` value is reported as a change, not as weakening.
* The trust analysis does not check whether the trusted account's principals actually have `sts:AssumeRole` permission, who owns an external account, or whether a role has been assumed. A broad trust policy is reported as potential exposure, not as an exploitable path.
* AWS managed policy documents in demo data are abbreviated synthetic versions.
* `last_used` data from IAM has a tracking window and some delay.

## 29. Future improvements

* Use `iam:GetAccountAuthorizationDetails` for faster collection of large accounts, and add IAM users, groups and customer-managed policies.
* Integrate the IAM Access Analyzer policy validation and `CheckNoNewAccess` APIs for authoritative comparisons.
* Expand wildcard actions with the AWS service authorization reference.
* Evaluate SCPs, permission boundaries and resource policies together.
* Pull CloudTrail events to show who made each change.
* Schedule collection, send notifications (Slack or email), and add a suppression or exception workflow.
* Add authentication, multi-account support (AWS Organizations), and encrypted storage.
* Add frontend unit tests (Vitest and Testing Library) and end-to-end tests (Playwright).

## 30. Portfolio and demonstration guide

A five-minute demo:

1. `cd backend && npm run dev`, then `cd frontend && npm run dev`, then open http://localhost:5173. Demo data seeds automatically, and the purple banner makes the synthetic data obvious.
2. **Dashboard:** point out the critical `AdministratorAccess` attachment, the severity distribution, and the *partial* scan (a simulated access-denied error that shows the tool refusing to treat missing data as safe).
3. **Drift Findings →** open "Trust policy condition weakened" on `ci-deploy-role` (the GitHub OIDC `sub` widened to `repo:example-org/*`). Walk through the before and after JSON, the evidence, the factor table, the remediation and the limitations.
4. Contrast it with `org-shared-reader`: a wildcard principal constrained by `aws:PrincipalOrgID` scores **low**, showing the difference between broad trust and an exploitable path. Then show `reporting-role`'s metadata-only change, which is **informational**.
5. **Risk Analysis:** the score histogram, the highest-risk roles, and the transparent scoring model.
6. **Snapshots:** select a baseline and current snapshot, compare them, and inspect the snapshot JSON and config hash.
7. **Settings:** health of the backend, engine and data directory; the AWS connection test; switching modes; changing thresholds.
8. Show `python -m pytest -q` (117 tests) and `npm test` in `backend`.

Talking points: the read-only least-privilege design, separating collection from analysis, deterministic vs heuristic detection, honest uncertainty, the shared JSON schemas as contracts, safe process execution (`execFile`, argument arrays, ID validation), and path-traversal protection.
