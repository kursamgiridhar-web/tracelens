"""Direct-to-PostgreSQL synthetic worker. Polls the sample order table."""
from __future__ import annotations

import logging
import os
import signal
import time

import psycopg
from applications.telemetry import configure, flush, log_event
from opentelemetry import metrics, trace

DB_USER = os.getenv("LAB_DB_USER", "lab")
DB_PASSWORD = os.getenv("LAB_DB_PASSWORD", "local-lab-only")
DSN = f"postgresql://{DB_USER}:{DB_PASSWORD}@orders-postgres:5432/lab"
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(message)s")
logger = logging.getLogger("legacy-worker")
stopping = False
SERVICE = "legacy-worker"
providers = configure(SERVICE)
provider, meter_provider, logger_provider, otel_logger = providers
tracer = trace.get_tracer("tracelens-e2e-lab.worker")
jobs = metrics.get_meter("tracelens-e2e-lab.worker").create_counter("legacy_worker_jobs")


def stop(_signum, _frame):
    global stopping
    stopping = True


def run(max_jobs: int | None = None):
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    completed = 0
    while not stopping:
        try:
            with tracer.start_as_current_span("legacy_worker.poll") as span:
                span.set_attribute("db.system", "postgresql")
                span.set_attribute("tracelens.synthetic", True)
                with psycopg.connect(DSN, connect_timeout=3) as conn:
                    conn.execute("CREATE TABLE IF NOT EXISTS lab_orders (id text PRIMARY KEY, description text NOT NULL)")
                    count = conn.execute("SELECT count(*) FROM lab_orders").fetchone()[0]
                jobs.add(1, {"outcome": "ok"})
            log_event(logger, otel_logger, "INFO", {"service": SERVICE, "event": "poll_complete",
                      "orders_seen": count, "synthetic": True, "database_path": "direct-postgresql",
                      "deployment.environment.name": "development"})
        except psycopg.Error as exc:
            log_event(logger, otel_logger, "ERROR", {"service": SERVICE, "event": "database_error",
                      "error_type": type(exc).__name__, "synthetic": True,
                      "deployment.environment.name": "development"})
        completed += 1
        if max_jobs is not None and completed >= max_jobs:
            break
        time.sleep(float(os.getenv("POLL_SECONDS", "5")))
    flush(providers)


if __name__ == "__main__":
    run(max_jobs=int(os.environ["LAB_MAX_JOBS"]) if os.getenv("LAB_MAX_JOBS") else None)
