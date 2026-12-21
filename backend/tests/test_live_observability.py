import os

import pytest

from backend.observability_verify import verify


@pytest.mark.skipif(
    os.environ.get("TRACE_LENS_LIVE_INTEGRATION") != "1",
    reason="requires the Docker observability stack and .local demo credentials",
)
def test_connected_observability_incident_workflow():
    result = verify()
    assert result["status"] == "verified"
    assert result["provider_samples"]["prometheus_series"] > 0
    assert result["provider_samples"]["loki_streams"] > 0
    assert result["provider_samples"]["tempo_traces"] > 0
    if result["groq_configured"]:
        assert result["ai_status"].startswith("configured:"), result["ai_status"]
