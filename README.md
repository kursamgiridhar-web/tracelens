# TraceLens 2.0

Architecture-aware, evidence-backed SRE investigation. PostgreSQL is the only application database. TraceLens combines a tenant-scoped FastAPI service, append-only bi-temporal architecture ledger, provenance-aware evidence, deterministic remediation Arbiter, and a LangGraph incident workflow with a React/Vite workspace.

## Local setup

1. Copy `.env.example` to `.env`. Keep the local secret for development; set a unique random `AUTH_SECRET` of at least 32 characters and `APP_ENV=production` outside local development.
2. Start PostgreSQL: `docker compose up -d postgres`.
3. Create a Python environment and install `pip install -e ".[dev]"`.
4. Apply schema: `python -m alembic upgrade head`.
5. Start API: `python -m uvicorn backend.main:app --reload` (health: `/api/v1/health`, readiness: `/api/v1/ready`, OpenAPI: `/docs`).
6. In `frontend/`, copy `.env.example` to `.env`, then run `npm install` and `npm run dev`. Set `VITE_API_BASE_URL` to the FastAPI origin when it is not `http://localhost:8000`.

## Incident investigation

The authenticated API supports `POST /api/v1/incidents/{incident_id}/investigations` with a component, environment, region, and optional search query. The graph validates tenant/project scope, reconstructs current architecture, collects scoped incident evidence and architecture provenance, retrieves component-scoped historical remediations using PostgreSQL full-text search, optionally recalls Hindsight Cloud memories, and writes a persisted report and ordered investigation timeline. Each historical candidate is independently submitted to the deterministic Arbiter; model output cannot override its verdict. Reports can be listed at `/api/v1/incidents/{incident_id}/investigations` or fetched through `/api/v1/investigations/{id}`.

Set `GROQ_API_KEY` to enable the configured `openai/gpt-oss-120b` medium-reasoning primary and `openai/gpt-oss-20b` low-reasoning fallback. Set `HINDSIGHT_API_KEY` to enable organization-scoped experience recall and retention. Hindsight banks are provisioned by TraceLens per organization. Without credentials, confirmed outcomes remain in PostgreSQL and are searchable with PostgreSQL full-text search; reports label memory as `local_only` or `not_configured`. Provider failures and retention failures are visible and retryable. Hindsight remains separate from the application database; local PostgreSQL storage is the durable resolution record/outbox.

`GET /api/v1/telemetry/components/{component_id}` returns component-scoped metrics, traces, and logs. OTLP/HTTP JSON can be sent to `/api/v1/otlp/v1/traces`, `/api/v1/otlp/v1/metrics`, and `/api/v1/otlp/v1/logs`; resource attributes must include `service.name` and `tracelens.organization.id`, and the service must already be registered. Configure `OTLP_INGEST_TOKEN` in production; production ingestion is unavailable without it. Records are persisted as organization-scoped evidence and returned by the same telemetry query with time filtering. Local development defaults to deterministic `synthetic_fixture` signals. To query configured read-only backends, set `TELEMETRY_MODE=providers` plus `PROMETHEUS_URL`, `TEMPO_URL`, and/or `LOKI_URL`; each request enforces organization, service, environment, region, and time selectors. Configure providers to attach `tracelens_organization_id`, `service_name`, `deployment_environment_name`, and `cloud_region` labels/resource attributes. Production mode refuses synthetic telemetry.

The API can export its own FastAPI request spans to an OTLP/HTTP collector by setting `OTEL_EXPORTER_OTLP_ENDPOINT` (a collector base endpoint or a full `/v1/traces` URL). Health and readiness probes are excluded. This is outbound API instrumentation; applications should send their OTLP signals to an OpenTelemetry Collector and configure the supported Prometheus, Tempo and Loki query endpoints for TraceLens exploration.

## Core API scope

Register an organization through `POST /api/v1/auth/register`, then obtain a bearer token through `POST /api/v1/auth/login` using its slug, email, and password. Authenticated endpoints support project, incident, component, evidence, architecture-event, remediation, and precondition operations. Architecture history can be read at `valid_time` and `known_at`; event corrections supersede prior events. Verification results can be created and retrieved through `/api/v1/verification`.

Historical strategies can be retrieved with `GET /api/v1/remediations/search?project_id=…&component_id=…&environment=production&region=…&q=connection%20pool`. Search uses PostgreSQL full-text search and requires a precondition recorded for the target component and scope. Results are candidates only; submit each candidate to `/api/v1/verification` before presenting its applicability.

Client-submitted evidence is marked `unverified` or `synthetic`; clients cannot self-assert authoritative evidence. OTLP records retain provider provenance and are not promoted to architecture-verification evidence. The internal trusted-provider ingestion service produces verified records with content hashes and provider provenance. LLM output is excluded from that path. The Arbiter evaluates accepted, scoped preconditions against architecture events and fresh authoritative evidence, and persists one of `APPLICABLE`, `CONTRADICTED`, or `REQUIRES_REVALIDATION` with evidence and event references. Implicit assumptions require corroboration from two distinct source incidents before acceptance.

The React application is backed by the authenticated API: overview counts, incidents, services and architecture history, evidence, telemetry source results, investigation reports, experience memory, post-mortems, and workspace settings are loaded from PostgreSQL/API responses. Incident resolution persists the engineer-confirmed cause, remediation, outcome and lessons before attempting Hindsight retention. The UI never executes infrastructure changes. Project membership and invitations, bearer-key alert ingestion, Alertmanager webhook normalization, alert grouping and lifecycle, and PostgreSQL-backed investigation workers are implemented. Alertmanager sends webhook JSON to `/api/v1/alerts/alertmanager` with a project alert-ingest key as a bearer token; labels must identify a registered service through `service.name`, `service_name`, `service`, or `app`. Provider notification channels and native Sentry, PagerDuty, Slack, GitHub, and Datadog connectors are not yet implemented.

## Railway deployment

The repository includes a PostgreSQL-compatible FastAPI image (`Dockerfile`, `railway.json`) and a static React/Nginx image (`frontend/Dockerfile`, `frontend/railway.json`). Create a Railway PostgreSQL service, then deploy the repository twice: one service using the repository root and backend config, and a second service with its root directory set to `/frontend`. The frontend image proxies same-origin `/api/` requests to the backend private origin.

Set backend variables through Railway's encrypted service variables: `APP_ENV=production`, `DATABASE_URL` referencing the PostgreSQL service's `DATABASE_URL`, a generated `AUTH_SECRET` of at least 32 characters, `TELEMETRY_MODE=providers`, and `CORS_ORIGINS` to the frontend public origin. Add any real `GROQ_API_KEY`, `HINDSIGHT_API_KEY`, `PROMETHEUS_URL`, `TEMPO_URL`, `LOKI_URL`, and telemetry auth token only when those integrations are provisioned. Set `PROMETHEUS_URL`, `TEMPO_URL`, and `LOKI_URL` to real provider endpoints before relying on telemetry-backed investigation. To export TraceLens API traces, set `OTEL_EXPORTER_OTLP_ENDPOINT` to a reachable collector endpoint. Never put secrets in repository variables or image build arguments.

Set frontend runtime variable `BACKEND_ORIGIN` to `http://<backend-private-domain>:8000`; set the backend `PORT=8000` so that value matches its listener. The backend container applies Alembic migrations before starting and reports healthy only after PostgreSQL is reachable. The frontend service uses the Railway assigned `PORT`. Configure the frontend root directory and backend private service reference in Railway's service settings. These files configure deployment; this repository has not been deployed to a Railway project from this environment.

## Canonical architecture demo

After migrating the database, set a development-only demo password and seed a dedicated local demo organization:

```bash
export TRACE_LENS_DEMO_PASSWORD='choose-a-unique-password-at-least-16-chars'
python -m backend.demo_seed
```

The seeder is repeatable, updates the dedicated demo user's password from the environment, and makes no other changes if the demo project already exists. It refuses `APP_ENV=production`. Sign in with organization slug `tracelens-demo`, email `sre@tracelens.demo`, and the value of `TRACE_LENS_DEMO_PASSWORD`. The seed creates historical connection-exhaustion incidents and an accepted pool remediation whose assumptions include direct PostgreSQL connectivity, an open current incident, and architecture history showing `orders-api` moved to PgBouncer while `legacy-worker` remains directly connected. Architecture evidence is a synthetic config fixture (`provider_connected: false`), never live provider data.

In the UI, select **Incidents**, choose the open orders incident, keep `orders-api` selected, and click **Run AI investigation**. The expected verdict is `CONTRADICTED`; its details show the current configuration evidence and migration events. In **Services**, select `legacy-worker`; from the incident view, retrieve the same historical remediation and verify it. Its expected verdict is `APPLICABLE` because its direct connection and all required accepted preconditions are independently represented in the fixture. Resolve an incident in its workspace to save a confirmed post-mortem, then search **Experience memory**. With Hindsight credentials, the outcome is retained in the organization bank; without them, the local PostgreSQL memory fallback remains searchable and the UI reports that Hindsight is not configured.

The seeded flow can also be verified through the API layer without external AI credentials:

```bash
python -m backend.demo_smoke
```

To exercise the same incident lifecycle in Chromium, keep PostgreSQL running, apply migrations, seed the demo, install Playwright’s browser runtime once, then run from `frontend/`:

```bash
npx playwright install chromium
npm run test:e2e
```

The browser test starts an isolated API process and Vite production preview on ports `8001` and `4173`; it does not stop or reuse the normal development servers. It verifies the orders-api contradiction, legacy-worker applicability, confirmed incident resolution, and post-mortem/memory views.

## Live observability integration lab

The optional `docker-compose.observability.yml` stack connects a real OTLP workload to the OpenTelemetry Collector, Prometheus, Loki, Tempo, Grafana, and Alertmanager. Prometheus scrapes metrics exported by the Collector and evaluates a real request-failure rule. Alertmanager sends firing and resolved groups to the authenticated TraceLens webhook. The Collector fans traces, metrics, and logs out to their providers and the protected TraceLens OTLP evidence endpoint. The local Grafana dashboard is provisioned with scoped service, organization, environment, and region variables.

Start PostgreSQL and the regular API on port `8000`, then provision a separate development tenant, an OTLP bearer token, and a project-scoped Alertmanager key:

```bash
python -m backend.observability_setup
```

Start the provider stack and its isolated API/worker (API on `8001`):

```bash
docker compose -f docker-compose.yml -f docker-compose.observability.yml \
  --env-file .local/observability.env --profile live-demo up -d --build
```

The `orders-api-otel-demo` workload creates measured HTTP requests, spans, request counters, latency histograms, and severity-bearing logs; `/work?fail=true` returns an actual failing response and triggers the Prometheus alert rule. `.local/observability.env` and `.local/alertmanager.yml` are generated with mode-restricted permissions and are excluded from Git. Run the end-to-end live integration test after the containers are healthy:

```bash
TRACE_LENS_LIVE_INTEGRATION=1 python -m pytest -q backend/tests/test_live_observability.py
```

The live test verifies network readiness for each provider, queries non-empty correlated Prometheus/Loki/Tempo results, checks that all three OTLP signals reached TraceLens evidence, verifies the provisioned Grafana dashboard and scoped link, observes an Alertmanager-delivered alert and linked incident, waits for the investigation worker, checks its telemetry provenance, records the confirmed resolution, and attempts Hindsight recall. The output records Groq/Hindsight integration status separately from the telemetry result. To view the same connected workspace in a browser, run `VITE_API_BASE_URL=http://localhost:8001 npm run dev -- --port 5174` in `frontend/`, then sign in with the credentials saved in `.local/observability.env`. `frontend/e2e/live-observability.spec.ts` verifies the Alertmanager incident, real telemetry sources, and Grafana link in the UI.

#### Verified local run (2026-12-17)

The Docker observability profile was exercised against running services, not fixtures. The live workflow passed through Alertmanager ingestion, persisted incident, worker investigation, and the workspace UI. The standalone verifier observed 2 Prometheus result series, 24 Loki streams, 41 Tempo traces, and persisted OTLP evidence containing 153 traces, 323 metrics, and 24 logs. A Groq investigation completed with `openai/gpt-oss-20b`; Hindsight recall connected and returned 12 experiences, and the confirmed outcome was retained. Grafana returned the provisioned `tracelens-live` dashboard. These sample counts are one run against a local store that accumulates data across verifier executions.

The verifier and browser tests establish the local connected workflow only. They do not verify a Railway deployment or production credentials.

The live observability compose profile is a local development/evaluation stack. Its single-node filesystem storage and unauthenticated provider query ports are not a production deployment configuration. OTLP ingestion and Alertmanager delivery use bearer credentials; Grafana uses a generated local admin password.

## Integration boundaries

The telemetry adapter queries configured Prometheus-compatible, Tempo, and Loki endpoints read-only; OTLP HTTP JSON ingestion persists normalized provider records. Synthetic telemetry is the development default and is identified as `synthetic_fixture`; no provider data is implied when those endpoints are absent. Alertmanager webhook ingestion is available through project-scoped bearer keys. Groq and Hindsight require real credentials for their external paths; evidence-only/local-memory operation is supported when they are unavailable. Human approval is required for operational changes, and TraceLens does not execute remediations.

PostgreSQL 16 is provided on host port `55432` for local development to avoid clashing with a local PostgreSQL installation. Tests run with `python -m pytest` and require the compose database. The health endpoint intentionally works without PostgreSQL, while readiness checks the live connection.
