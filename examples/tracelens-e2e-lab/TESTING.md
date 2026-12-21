# E2E Lab checks

Offline safety regression tests:

```sh
.venv/bin/pytest -q examples/tracelens-e2e-lab/test_lab_safety.py examples/tracelens-e2e-lab/test_compose_safety.py
```

OTLP/API database regressions use the isolated merge-development database at `127.0.0.1:55434`; set `DATABASE_URL` explicitly to `tracelens_merge_test` before running the backend suite. Never use port 55432 for this Lab validation.

Local receipt check (requires the dedicated Lab Compose project and credentials):

```sh
cd examples/tracelens-e2e-lab
python3 verify_lab.py
```

The verifier uses local API/database target guards, sends only synthetic Orders requests, then checks the project-scoped synthetic telemetry endpoint. It does not contact production systems or create incident, architecture, assumption, lifecycle, investigation, or verification records.

CI uses Node 24 with `npm ci`; the frontend lockfile is retained. The manual/path-triggered Lab workflow uses a unique Compose project and volume suffix on an ephemeral runner and removes only those CI-owned volumes in its `always()` cleanup step.
