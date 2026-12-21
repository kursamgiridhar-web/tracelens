from fastapi.testclient import TestClient

from backend.main import app


def test_health_does_not_require_database() -> None:
    response = TestClient(app).get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_readiness_confirms_postgres() -> None:
    response = TestClient(app).get("/api/v1/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "database": "postgresql"}
