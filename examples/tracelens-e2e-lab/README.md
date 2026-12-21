# TraceLens E2E Observability Lab

This is a local, synthetic workload environment for exercising project-scoped OTLP ingestion and observing traces, metrics, logs, alerts, and database-pool behavior. It runs as a separate Compose project. Its two PostgreSQL instances use dedicated named volumes; the TraceLens API database, Orders Lab database, Stage 2 database on port 55434, and the original application's database are separate.

## Local setup

Requirements: Docker Compose v2, Python 3.10+, Node 24, and the existing frontend lockfile. No production credentials or production services are used.

From the repository root:

```sh
cd examples/tracelens-e2e-lab
python3 lab.py prepare
sh ./start_lab.sh
```

The first start launches only the isolated API database, Orders database, PgBouncer, and TraceLens API. The helper creates `.local/lab.env` with random local passwords and an authentication secret; `.local/` is mode 0700 and generated files are mode 0600. Wait for the API readiness message, then create the first account in the isolated Lab API database:

```sh
python3 lab.py provision --register
```

The password is entered through a non-echoing prompt. This creates the Lab organization/project and two registered services, then creates one `synthetic_lab` OTLP credential per service through the authenticated TraceLens API. Only credential tokens are saved in the owner-only local config. No credentials are inserted directly into the database. Start the complete workload and observability stack:

```sh
sh ./start_lab.sh
```

Open the existing frontend from `frontend/` using Node 24 and the committed lockfile:

```sh
npm ci
VITE_API_BASE_URL=http://127.0.0.1:18002 npm run dev -- --host 127.0.0.1 --port 5173
```

Sign in with the local Lab administrator and select the E2E Observability Lab project. The Telemetry page shows project-scoped verified-provider discovery separately from the explicitly synthetic Lab feed. The synthetic feed is never a production incident verdict, corroboration source, architecture fact, or deterministic verification input.

## Scenario and verification

From the Lab directory:

```sh
sh ./scenario_orders.sh
sh ./scenario_pgbouncer.sh
python3 verify_lab.py
```

The Orders scenario sends one synthetic success and one controlled synthetic HTTP 503. The PgBouncer scenario switches only the disposable Orders API process between the Lab's direct PostgreSQL connection and its own PgBouncer, checks readiness, then restores direct mode. `verify_lab.py` checks local targets before writing workload data, authenticates to the local API, and confirms synthetic OTLP receipt through the project-scoped synthetic-service endpoint. It does not create an incident or invoke an LLM.

## Local endpoints

| Service | Local address |
|---|---|
| TraceLens API | `http://127.0.0.1:18002` |
| Orders API | `http://127.0.0.1:18091` |
| Orders PostgreSQL (Lab only) | `127.0.0.1:55433` |
| PgBouncer (Lab only) | `127.0.0.1:16432` |
| OTLP Collector HTTP / gRPC | `127.0.0.1:14318` / `127.0.0.1:14317` |
| Prometheus | `http://127.0.0.1:19090` |
| Alertmanager | `http://127.0.0.1:19093` |
| Loki | `http://127.0.0.1:13100` |
| Tempo | `http://127.0.0.1:13200` |
| Grafana | `http://127.0.0.1:13000` |

Every published host port is explicitly bound to loopback. Collector, Prometheus, Grafana, Loki, Tempo, Alertmanager and workload connections use the private Compose network for service-to-service traffic.

## Safe shutdown

```sh
sh ./stop_lab.sh
```

This stops the Lab containers and preserves both Lab databases and observability data. Restart with `sh ./start_lab.sh`. Do not use `docker compose down --volumes`, volume deletion, prune, or database reset commands for local use. Stage 2 port 55434 and volume are not referenced by this Compose project.
