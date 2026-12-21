"""Small real request workload that emits correlated OTLP traces, metrics, and logs."""

from __future__ import annotations

import asyncio
import os
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from opentelemetry import metrics, trace
from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.logs import SeverityNumber
from opentelemetry.sdk.logs import LoggerProvider
from opentelemetry.sdk.logs.export import BatchLogRecordProcessor
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor


def _signal_endpoint(base: str, signal: str) -> str:
    endpoint = base.rstrip("/")
    return endpoint if endpoint.endswith(f"/v1/{signal}") else f"{endpoint}/v1/{signal}"


def create_app() -> FastAPI:
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel-collector:4318")
    service_name = os.environ.get("OTEL_SERVICE_NAME", "orders-api")
    organization_id = os.environ["TRACE_LENS_ORGANIZATION_ID"]
    environment = os.environ.get("TRACE_LENS_ENVIRONMENT", "development")
    region = os.environ.get("TRACE_LENS_REGION")
    resource = Resource.create({
        "service.name": service_name,
        "tracelens.synthetic": True,
        "tracelens.organization.id": organization_id,
        "deployment.environment.name": environment,
        **({"cloud.region": region} if region else {}),
    })

    tracer_provider = TracerProvider(resource=resource)
    tracer_provider.add_span_processor(BatchSpanProcessor(
        OTLPSpanExporter(endpoint=_signal_endpoint(endpoint, "traces")),
    ))
    trace.set_tracer_provider(tracer_provider)

    metric_reader = PeriodicExportingMetricReader(
        OTLPMetricExporter(endpoint=_signal_endpoint(endpoint, "metrics")),
        export_interval_millis=3000,
    )
    meter_provider = MeterProvider(resource=resource, metric_readers=[metric_reader])
    metrics.set_meter_provider(meter_provider)
    meter = metrics.get_meter("tracelens.observability.demo")
    requests = meter.create_counter("http_server_request")
    duration = meter.create_histogram("http_server_request_duration", unit="s")

    logger_provider = LoggerProvider(resource=resource)
    logger_provider.add_log_record_processor(BatchLogRecordProcessor(
        OTLPLogExporter(endpoint=_signal_endpoint(endpoint, "logs")),
    ))
    workload_logger = logger_provider.get_logger("tracelens.orders_api")
    tracer = trace.get_tracer("tracelens.orders_api")

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        tracer_provider.force_flush()
        meter_provider.force_flush()
        logger_provider.force_flush()
        tracer_provider.shutdown()
        meter_provider.shutdown()
        logger_provider.shutdown()

    app = FastAPI(title="TraceLens OTLP workload", lifespan=lifespan)
    FastAPIInstrumentor.instrument_app(app, tracer_provider=tracer_provider,
                                       meter_provider=meter_provider)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": service_name}

    @app.get("/work")
    async def work(request: Request, fail: bool = False) -> dict[str, object]:
        started = time.perf_counter()
        outcome = "error" if fail else "ok"
        with tracer.start_as_current_span("orders.read") as span:
            span.set_attribute("http.route", "/work")
            span.set_attribute("db.system", "postgresql")
            span.set_attribute("orders.operation", "read")
            span.set_attribute("orders.failure_mode", "connection_pool_exhaustion" if fail else "none")
            await asyncio.sleep(0.035 if fail else 0.012)
            elapsed = time.perf_counter() - started
            attributes = {
                "http.request.method": "GET", "http.route": "/work",
                "outcome": outcome,
                "tracelens_organization_id": organization_id,
                "service_name": service_name,
                "deployment_environment_name": environment,
                "cloud_region": region,
            }
            requests.add(1, attributes)
            duration.record(elapsed, attributes)
            workload_logger.emit(
                severity_number=SeverityNumber.ERROR if fail else SeverityNumber.INFO,
                severity_text="ERROR" if fail else "INFO",
                body=(f"orders database request {outcome} "
                      f"(trace_id={format(span.get_span_context().trace_id, '032x')})"),
                attributes={"orders.operation": "read", "db.system": "postgresql",
                            "http.route": "/work"},
            )
        if fail:
            raise HTTPException(status_code=503, detail="Database connection pool exhausted")
        return {"service": service_name, "organization_id": organization_id,
                "environment": environment, "region": region, "operation": "read",
                "elapsed_seconds": elapsed, "request_id": request.headers.get("x-request-id")}

    return app


app = create_app()
