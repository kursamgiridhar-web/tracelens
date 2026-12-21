"""Project-credentialed OTLP exporters shared by the synthetic Lab workloads."""
from __future__ import annotations

import os
from typing import Any

from opentelemetry import metrics, trace
from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.logs import LoggerProvider
from opentelemetry.sdk.logs.export import BatchLogRecordProcessor
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor


def configure(service_name: str) -> tuple[Any, Any, Any, Any]:
    endpoint = os.getenv("TRACE_LENS_OTLP_ENDPOINT", "").rstrip("/")
    credential = os.getenv("TRACE_LENS_OTLP_CREDENTIAL", "")
    if bool(endpoint) != bool(credential):
        raise RuntimeError("TRACE_LENS_OTLP_ENDPOINT and TRACE_LENS_OTLP_CREDENTIAL must be configured together")
    collector = os.getenv("OTEL_COLLECTOR_OTLP_ENDPOINT", "").rstrip("/")
    destinations = []
    if endpoint:
        destinations.append((endpoint, {"Authorization": f"Bearer {credential}"}))
    if collector:
        destinations.append((collector, {}))
    resource = Resource.create({
        "service.name": service_name,
        "service.version": os.getenv("SERVICE_VERSION", "1.0.0"),
        "service.namespace": "tracelens-e2e-lab",
        "deployment.environment.name": os.getenv("DEPLOYMENT_ENVIRONMENT", "development"),
        "tracelens.synthetic": True,
    })
    headers = {"Authorization": f"Bearer {credential}"} if credential else {}
    traces = TracerProvider(resource=resource)
    metrics_provider = MeterProvider(resource=resource, metric_readers=[
        PeriodicExportingMetricReader(
            OTLPMetricExporter(endpoint=f"{base}/v1/metrics", headers=headers),
            export_interval_millis=1500,
        ) for base, headers in destinations
    ])
    logs = LoggerProvider(resource=resource)
    for base, headers in destinations:
        traces.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(
            endpoint=f"{base}/v1/traces", headers=headers)))
        logs.add_log_record_processor(BatchLogRecordProcessor(OTLPLogExporter(
            endpoint=f"{base}/v1/logs", headers=headers)))
    trace.set_tracer_provider(traces)
    metrics.set_meter_provider(metrics_provider)
    return traces, metrics_provider, logs, logs.get_logger(service_name, version=os.getenv("SERVICE_VERSION", "1.0.0"))


def flush(providers: tuple[Any, Any, Any, Any]) -> None:
    traces, metrics_provider, logs, _otel_logger = providers
    for provider in (traces, metrics_provider, logs):
        try:
            provider.force_flush(timeout_millis=5000)
        except Exception as exc:  # noqa: BLE001 - exporter implementations vary; never print payloads or headers
            print(f"OTLP export failed ({type(exc).__name__})", flush=True)


def log_event(logger: Any, otel_logger: Any, severity: str, event: dict[str, Any]) -> None:
    """Emit a structured stdout entry and a structured OTLP log record."""
    import json

    line = json.dumps(event, sort_keys=True, separators=(",", ":"))
    getattr(logger, severity.lower())(line)
    from opentelemetry.logs import SeverityNumber
    level = getattr(SeverityNumber, severity.upper(), SeverityNumber.INFO)
    otel_logger.emit(severity_text=severity.upper(), severity_number=level,
                     body=line, attributes=event)
