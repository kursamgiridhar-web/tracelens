# E2E Lab security boundaries

- The Lab is synthetic and local-only. Published host ports are loopback-bound; application and telemetry service connections stay on the isolated Compose network.
- `lab.py` and `verify_lab.py` validate any `TRACE_LENS_API_URL` as HTTP loopback on port 18002 and any `LAB_DATABASE_URL` as the Lab database only before network writes. Compose database hosts and names are fixed in the Lab configuration. No production URL override is supported.
- Lab API and Orders databases have different named volumes. Neither uses the original application database nor the Stage 2 test database. Local stop preserves all volumes.
- Project OTLP credentials are created with the authenticated API, are classified `synthetic_lab`, and are stored only as owner-only files under ignored `.local/`. The backend stores credential hashes. Client OTLP resource attributes cannot promote synthetic evidence.
- Synthetic telemetry is visible only through the member-authorized synthetic discovery endpoint and is marked as synthetic in the UI. Production discovery still requires the existing verified-provider trust rules. The Lab API does not configure Prometheus, Tempo, or Loki as production investigation telemetry providers.
- The PgBouncer entrypoint uses `umask 077` for its generated temporary auth file. Alertmanager configuration contains no bearer credential.
- Do not copy `.local/` into issues, artifacts, screenshots, source control, or shared folders. Do not print the generated configuration or `docker compose config` output.
- Local shutdown is `sh ./stop_lab.sh`; it does not delete databases or volumes. Only the isolated GitHub Actions job removes its uniquely suffixed ephemeral Lab volumes.
