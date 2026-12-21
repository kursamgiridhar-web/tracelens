"""Exercise the seeded canonical scenario through FastAPI's HTTP layer."""

import os
from types import SimpleNamespace

from fastapi.testclient import TestClient

from backend.main import app
from backend.services import investigation as investigation_service


def verify_demo() -> None:
    # This smoke check intentionally tests evidence-only degradation without external calls.
    investigation_service.get_settings = lambda: SimpleNamespace(groq_api_key=None, hindsight_api_key=None)
    with TestClient(app) as client:
        password = os.environ.get("TRACE_LENS_DEMO_PASSWORD")
        if not password:
            raise SystemExit("Set TRACE_LENS_DEMO_PASSWORD to the seeded demo password")
        login = client.post("/api/v1/auth/login", json={
            "organization_slug": "tracelens-demo", "email": "sre@tracelens.demo",
            "password": password,
        })
        assert login.status_code == 200, login.text
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        projects = client.get("/api/v1/projects", headers=headers).json()
        project = next(p for p in projects if p["slug"] == "architecture-demo")
        components = client.get("/api/v1/components", headers=headers).json()
        orders = next(c for c in components if c["external_id"] == "svc:orders-api")
        legacy = next(c for c in components if c["external_id"] == "svc:legacy-worker")
        incidents = client.get("/api/v1/incidents", headers=headers).json()
        current = next(i for i in incidents if i["status"] == "open" and i["project_id"] == project["id"])

        candidate_probe = client.get("/api/v1/remediations/search", headers=headers, params={
            "project_id": project["id"], "component_id": orders["id"],
            "environment": "production", "region": "ap-south-1", "q": "connection pool",
        })
        assert candidate_probe.status_code == 200, candidate_probe.text
        assert candidate_probe.json(), "seeded remediation was not discoverable for orders-api"

        investigation = client.post(f"/api/v1/incidents/{current['id']}/investigations", headers=headers, json={
            "component_id": orders["id"], "environment": "production", "region": "ap-south-1",
            "query": "connection pool",
        })
        assert investigation.status_code == 201, investigation.text
        report = investigation.json()["report"]
        assert report["memory_status"] == "local_only", report["memory_status"]
        assert report["verification"], f"expected a retrieved historical remediation: {report}"
        assert report["verification"][0]["verdict"] == "CONTRADICTED", report["verification"]

        historical = client.get("/api/v1/remediations/search", headers=headers, params={
            "project_id": project["id"], "component_id": legacy["id"],
            "environment": "production", "region": "ap-south-1", "q": "connection pool",
        })
        assert historical.status_code == 200, historical.text
        verified = client.post("/api/v1/verification", headers=headers, json={
            "remediation_id": historical.json()[0]["id"], "component_id": legacy["id"],
            "environment": "production", "region": "ap-south-1",
        })
        assert verified.status_code == 201, verified.text
        assert verified.json()["verdict"] == "APPLICABLE", verified.json()
        print("Canonical API scenario passed: orders-api CONTRADICTED; legacy-worker APPLICABLE; local experience recalled.")


if __name__ == "__main__":
    verify_demo()
