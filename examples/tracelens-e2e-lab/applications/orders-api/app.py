"""Small synthetic Orders API used as an external TraceLens customer workload."""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from uuid import uuid4

import psycopg
from applications.telemetry import configure, flush, log_event
from fastapi import FastAPI, HTTPException, Request
from opentelemetry import metrics, trace
from pydantic import BaseModel

SERVICE = "orders-api"
DB_USER = os.getenv("LAB_DB_USER", "lab")
DB_PASSWORD = os.getenv("LAB_DB_PASSWORD", "local-lab-only")
DSN = f"postgresql://{DB_USER}:{DB_PASSWORD}@orders-postgres:5432/lab"
POOLER_DSN = f"postgresql://{DB_USER}:{DB_PASSWORD}@pgbouncer:6432/lab"
use_pgbouncer = False
FAIL_MODE = os.getenv("ORDERS_FAIL_MODE", "false").lower() == "true"
providers = configure(SERVICE)
tracer_provider, meter_provider, logger_provider, otel_logger = providers
tracer = trace.get_tracer("tracelens-e2e-lab.orders")
requests = metrics.get_meter("tracelens-e2e-lab.orders").create_counter("orders_api_requests")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(message)s")
logger = logging.getLogger("orders-api")


class NewOrder(BaseModel):
    description: str


@asynccontextmanager
async def lifespan(_app: FastAPI):
    with psycopg.connect(DSN, connect_timeout=3) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS lab_orders (id text PRIMARY KEY, description text NOT NULL)")
    yield
    flush(providers)


app = FastAPI(title="TraceLens E2E Lab Orders API", lifespan=lifespan)


def database_dsn() -> str:
    return POOLER_DSN if use_pgbouncer else DSN


@app.post("/telemetry/flush")
def flush_telemetry():
    flush(providers)
    return {"flushed": True}


@app.get("/health")
def health():
    return {"status": "ok", "service": SERVICE, "synthetic": True}


@app.get("/ready")
def ready():
    try:
        with psycopg.connect(database_dsn(), connect_timeout=2) as conn:
            conn.execute("SELECT 1")
        return {"status": "ready", "database": "reachable"}
    except psycopg.Error as exc:
        raise HTTPException(503, "Database unavailable") from exc


@app.post("/orders")
def create_order(order: NewOrder, simulate_failure: bool = False):
    fail = FAIL_MODE or simulate_failure
    outcome = "error" if fail else "ok"
    with tracer.start_as_current_span("orders.create") as span:
        span.set_attribute("db.system", "postgresql")
        span.set_attribute("tracelens.synthetic", True)
        requests.add(1, {"outcome": outcome})
        if fail:
            log_event(logger, otel_logger, "ERROR", {"service": SERVICE, "event": "db_connection_exhausted",
                      "synthetic": True, "outcome": outcome, "deployment.environment.name": "development"})
            from opentelemetry.trace import Status, StatusCode
            span.set_status(Status(StatusCode.ERROR))
            raise HTTPException(503, "Synthetic PostgreSQL connection exhaustion")
        identifier = str(uuid4())
        try:
            with psycopg.connect(database_dsn(), connect_timeout=3) as conn:
                conn.execute("INSERT INTO lab_orders (id, description) VALUES (%s, %s)",
                             (identifier, order.description))
        except psycopg.Error as exc:
            log_event(logger, otel_logger, "ERROR", {"service": SERVICE, "event": "database_error",
                      "synthetic": True, "deployment.environment.name": "development"})
            raise HTTPException(503, "Database operation failed") from exc
        log_event(logger, otel_logger, "INFO", {"service": SERVICE, "event": "order_created",
                  "synthetic": True, "deployment.environment.name": "development"})
        flush(providers)
        return {"id": identifier, "service": SERVICE, "synthetic": True}


@app.post("/lab-scenarios/connection-path")
def set_connection_path(path: str):
    """Switch only this disposable workload between its isolated DB and PgBouncer."""
    global use_pgbouncer
    if path not in {"direct", "pgbouncer"}:
        raise HTTPException(status_code=422, detail="path must be direct or pgbouncer")
    use_pgbouncer = path == "pgbouncer"
    return {"service": SERVICE, "database_path": path, "synthetic": True}


@app.post("/lab-alerts")
async def receive_lab_alert(request: Request):
    """Accept the local Alertmanager webhook without persisting operational records."""
    payload = await request.json()
    alerts = payload.get("alerts", []) if isinstance(payload, dict) else []
    if not isinstance(alerts, list):
        raise HTTPException(status_code=400, detail="alerts must be an array")
    logger.info("received %s synthetic Alertmanager event(s)", len(alerts))
    return {"accepted": len(alerts), "synthetic": True}
