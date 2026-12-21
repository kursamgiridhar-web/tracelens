"""Static checks that the E2E Lab Compose files remain local and isolated."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).parent


def test_every_published_lab_port_is_loopback_bound():
    for name in ("docker-compose.yml", "docker-compose.observability.yml"):
        published = []
        in_ports = False
        for line in (ROOT / name).read_text(encoding="utf-8").splitlines():
            indent = len(line) - len(line.lstrip())
            stripped = line.strip()
            if indent <= 4:
                in_ports = stripped == "ports:"
            elif in_ports and stripped.startswith("-"):
                binding = stripped[1:].strip().strip("\"'")
                published.append(binding)
        assert published
        assert all(binding.startswith("127.0.0.1:") for binding in published)


def test_lab_databases_and_named_volumes_are_separate_from_application_and_stage2():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "127.0.0.1:55433:5432" in compose
    assert "127.0.0.1:55434" not in compose
    assert "127.0.0.1:55432" not in compose
    assert "tracelens_combined_e2e_lab_orders_pgdata" in compose
    assert "tracelens_combined_e2e_lab_api_pgdata" in compose
    assert "DATABASE_URL: postgresql+psycopg://tracelens_lab:${APP_DB_PASSWORD" in compose
    assert "${LAB_ORDERS_DATABASE_URL" not in compose
    assert "${LAB_WORKER_DATABASE_URL" not in compose
