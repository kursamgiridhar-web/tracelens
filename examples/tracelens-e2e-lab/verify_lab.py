"""Generate and verify synthetic OTLP observations in the isolated local Lab."""
from __future__ import annotations

import getpass
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from lab import (
    LOCAL,
    api_request,
    checked_targets,
    read_private_env,
    require_success,
    validate_api_target,
)

ORDERS_URL = "http://127.0.0.1:18091"


def request(url: str, *, payload: dict | None = None) -> tuple[int, dict | None]:
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method="POST" if payload is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=8) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as error:
        raw = error.read()
        try:
            return error.code, json.loads(raw) if raw else None
        except json.JSONDecodeError:
            return error.code, None


def main() -> int:
    try:
        api, _database = checked_targets()
        validate_api_target(api)
        if not ORDERS_URL.startswith("http://127.0.0.1:"):
            raise ValueError("Orders target must be loopback")

        # Emit a normal event and an intentionally failed synthetic request. Both
        # affect only the disposable Lab workload and are never real incidents.
        status, _ = request(ORDERS_URL + "/health")
        if status != 200:
            raise RuntimeError(f"Orders API health returned HTTP {status}")
        status, _ = request(ORDERS_URL + "/orders", payload={"description": "synthetic lab smoke order"})
        if status != 200:
            raise RuntimeError(f"Orders API smoke order returned HTTP {status}")
        failure_status, _ = request(ORDERS_URL + "/orders?simulate_failure=true",
                                    payload={"description": "synthetic lab failure scenario"})
        if failure_status != 503:
            raise RuntimeError(f"Expected isolated synthetic failure HTTP 503, received {failure_status}")

        account = read_private_env(LOCAL / "account.env")
        organization_slug = os.environ.get("TRACELENS_LAB_ORG_SLUG") or account.get("TRACELENS_LAB_ORG_SLUG") or input("Local Lab organization slug: ").strip()
        email = os.environ.get("TRACELENS_LAB_EMAIL") or account.get("TRACELENS_LAB_EMAIL") or input("Local Lab administrator email: ").strip()
        password = os.environ.get("TRACELENS_LAB_PASSWORD") or account.get("TRACELENS_LAB_PASSWORD") or getpass.getpass("Local Lab administrator password: ")
        token = require_success(api_request(api, "/api/v1/auth/login", payload={
            "organization_slug": organization_slug, "email": email, "password": password,
        }), "Local Lab login")["access_token"]
        import pathlib
        project_path = pathlib.Path(__file__).resolve().parent / ".local" / "project.json"
        project_id = json.loads(project_path.read_text(encoding="utf-8"))["project_id"]
        query = urllib.parse.urlencode({
            "start": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 900)),
            "end": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 5)),
        })
        discovery_path = f"/api/v1/projects/{project_id}/telemetry/synthetic-services?{query}"
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            result = require_success(api_request(api, discovery_path, token=token),
                                     "Synthetic Lab telemetry discovery")
            services = {item["service_name"]: item for item in result.get("services", [])}
            if "orders-api" in services:
                production_path = f"/api/v1/projects/{project_id}/telemetry/services?{query}"
                production = require_success(api_request(api, production_path, token=token),
                                             "Verified-provider telemetry discovery")
                synthetic_names = set(services)
                if synthetic_names.intersection(
                    item.get("service_name") for item in production.get("services", [])
                ):
                    raise RuntimeError("Synthetic Lab telemetry appeared in verified-provider discovery.")
                print("Local synthetic telemetry receipt verified through the project-scoped API.")
                print("Synthetic Lab observations are excluded from verified-provider discovery.")
                for name, item in sorted(services.items()):
                    print(f"{name}: traces={item['counts']['traces']} metrics={item['counts']['metrics']} logs={item['counts']['logs']} (synthetic)")
                return 0
            time.sleep(1)
        raise RuntimeError("No Orders API synthetic OTLP observations appeared in the selected Lab project.")
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        print(f"Lab verification stopped safely: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
