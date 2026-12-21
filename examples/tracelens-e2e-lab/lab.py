"""Prepare/provision the isolated, synthetic TraceLens E2E Lab."""
from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOCAL = ROOT / ".local"
ENV_FILE = LOCAL / "lab.env"
PROJECT_FILE = LOCAL / "project.json"
API_DEFAULT = "http://127.0.0.1:18002"
DB_DEFAULT = "postgresql://lab:local-lab-only@postgres:5432/lab"
APP_DB_DEFAULT = "postgresql+psycopg://tracelens_lab:local-lab-only@api-postgres:5432/tracelens_lab"


def validate_api_target(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    host = parsed.hostname or ""
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host.lower() == "localhost"
    if (parsed.scheme != "http" or not loopback or parsed.port != 18002
            or parsed.username or parsed.password or parsed.path not in {"", "/"}
            or parsed.query or parsed.fragment):
        raise ValueError("API target must be a plain loopback URL on port 18002")
    return value.rstrip("/")


def validate_database_target(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    host, database = parsed.hostname, parsed.path.lstrip("/")
    local_lab = (host == "postgres" and parsed.port == 5432) or (
        host in {"127.0.0.1", "localhost"} and parsed.port == 55433
    )
    if parsed.scheme not in {"postgresql", "postgresql+psycopg"} or not local_lab or database != "lab":
        raise ValueError("Database target must be the isolated Lab database (postgres:5432/lab or loopback:55433/lab)")
    return value


def validate_application_database_target(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    if (parsed.scheme != "postgresql+psycopg" or parsed.hostname != "api-postgres"
            or parsed.port != 5432 or parsed.path.lstrip("/") != "tracelens_lab"):
        raise ValueError("TraceLens API database target must be the private Lab api-postgres database")
    return value


def checked_targets() -> tuple[str, str]:
    api = validate_api_target(os.environ.get("TRACE_LENS_API_URL", API_DEFAULT))
    database = validate_database_target(os.environ.get("LAB_DATABASE_URL", DB_DEFAULT))
    validate_application_database_target(os.environ.get("TRACELENS_APP_DATABASE_URL", APP_DB_DEFAULT))
    if os.environ.get("DATABASE_URL"):
        validate_application_database_target(os.environ["DATABASE_URL"])
    return api, database


def private_directory() -> None:
    if LOCAL.is_symlink() or (LOCAL.exists() and not LOCAL.is_dir()):
        raise ValueError("Private Lab path must be a real directory, not a symlink or file.")
    LOCAL.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(LOCAL, 0o700)


def write_private(path: Path, content: str) -> None:
    private_directory()
    if path.is_symlink():
        raise ValueError("Refusing to write a private Lab file through a symlink.")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(content)
    os.chmod(path, 0o600)


def read_env() -> dict[str, str]:
    return read_private_env(ENV_FILE)


def read_private_env(path: Path) -> dict[str, str]:
    if path.is_symlink():
        raise ValueError("Refusing to read a private Lab file through a symlink.")
    if not path.exists():
        return {}
    result: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            result[key] = value
    return result


def write_env(values: dict[str, str]) -> None:
    write_private(ENV_FILE, "".join(f"{key}={value}\n" for key, value in values.items()))


def api_request(api: str, path: str, *, token: str | None = None,
                payload: dict | None = None) -> tuple[int, dict | list | None]:
    api = validate_api_target(api)
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(api + path, data=data, headers=headers,
                                     method="POST" if payload is not None else "GET")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as error:
        raw = error.read()
        try:
            detail = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            detail = None
        return error.code, detail


def require_success(result: tuple[int, dict | list | None], action: str) -> dict | list:
    status, response = result
    if status < 200 or status >= 300 or not isinstance(response, (dict, list)):
        detail = response.get("detail") if isinstance(response, dict) else None
        raise RuntimeError(f"{action} failed (HTTP {status})" + (f": {detail}" if detail else ""))
    return response


def prepare() -> None:
    checked_targets()
    values = read_env()
    if values:
        required = ("LAB_DB_PASSWORD", "APP_DB_PASSWORD", "LAB_AUTH_SECRET", "LAB_GRAFANA_PASSWORD")
        if not all(values.get(key) for key in required):
            raise RuntimeError("Existing private Lab configuration is incomplete; preserve it and inspect it locally.")
        os.chmod(ENV_FILE, 0o600)
        private_directory()
        account_file = LOCAL / "account.env"
        if not account_file.exists():
            write_private(account_file, "".join((
                "TRACELENS_LAB_ORG_NAME=TraceLens E2E Lab\n",
                "TRACELENS_LAB_ORG_SLUG=tracelens-e2e-lab\n",
                "TRACELENS_LAB_EMAIL=lab-admin@example.com\n",
                f"TRACELENS_LAB_PASSWORD={secrets.token_urlsafe(32)}\n",
            )))
        print("Private local Lab configuration is already prepared.")
        return
    write_env({
        "LAB_DB_USER": "lab",
        "LAB_DB_PASSWORD": secrets.token_urlsafe(32),
        "APP_DB_PASSWORD": secrets.token_urlsafe(32),
        "LAB_AUTH_SECRET": secrets.token_urlsafe(48),
        "LAB_GRAFANA_PASSWORD": secrets.token_urlsafe(24),
        "LAB_ORDERS_OTLP_CREDENTIAL": "",
        "LAB_WORKER_OTLP_CREDENTIAL": "",
    })
    write_private(LOCAL / "account.env", "".join((
        "TRACELENS_LAB_ORG_NAME=TraceLens E2E Lab\n",
        "TRACELENS_LAB_ORG_SLUG=tracelens-e2e-lab\n",
        "TRACELENS_LAB_EMAIL=lab-admin@example.com\n",
        f"TRACELENS_LAB_PASSWORD={secrets.token_urlsafe(32)}\n",
    )))
    print("Generated private Lab configuration under examples/tracelens-e2e-lab/.local (owner-only permissions).")


def provision(register: bool, non_interactive: bool, organization_name: str | None,
              organization_slug: str | None, email_address: str | None) -> None:
    api, _database = checked_targets()
    values = read_env()
    if not values:
        raise RuntimeError("Run lab.py prepare first.")
    private_directory()
    if non_interactive:
        account = read_private_env(LOCAL / "account.env")
        organization_slug = organization_slug or os.environ.get("TRACELENS_LAB_ORG_SLUG") or account.get("TRACELENS_LAB_ORG_SLUG")
        organization_name = organization_name or os.environ.get("TRACELENS_LAB_ORG_NAME") or account.get("TRACELENS_LAB_ORG_NAME")
        email = email_address or os.environ.get("TRACELENS_LAB_EMAIL") or account.get("TRACELENS_LAB_EMAIL")
        password = os.environ.get("TRACELENS_LAB_PASSWORD") or account.get("TRACELENS_LAB_PASSWORD")
        if not organization_slug or not email or not password or (register and not organization_name):
            raise ValueError("Non-interactive registration requires the Lab organization, email and password environment settings.")
    else:
        organization_slug = organization_slug or input("Local Lab organization slug: ").strip()
        organization_name = organization_name or input("Local Lab organization name: ").strip() if register else organization_name
        email = email_address or input("Local Lab administrator email: ").strip()
        password = getpass.getpass("Local Lab administrator password: ")
    if register:
        require_success(api_request(api, "/api/v1/auth/register", payload={
            "organization_name": organization_name, "organization_slug": organization_slug,
            "email": email, "password": password,
        }), "Local Lab administrator registration")
    token = require_success(api_request(api, "/api/v1/auth/login", payload={
        "organization_slug": organization_slug, "email": email, "password": password,
    }), "Local Lab login")["access_token"]

    project_id = None
    if PROJECT_FILE.exists():
        project_id = json.loads(PROJECT_FILE.read_text(encoding="utf-8")).get("project_id")
    if not project_id:
        projects = require_success(api_request(api, "/api/v1/projects", token=token), "Project discovery")
        project = next((row for row in projects if row.get("slug") == "e2e-observability-lab"), None)
        if project is None:
            project = require_success(api_request(api, "/api/v1/projects", token=token, payload={
                "name": "E2E Observability Lab", "slug": "e2e-observability-lab",
            }), "Lab project creation")
        project_id = project["id"]
        write_private(PROJECT_FILE, json.dumps({"project_id": project_id}, indent=2) + "\n")

    components = require_success(api_request(
        api, f"/api/v1/components?project_id={urllib.parse.quote(project_id)}", token=token,
    ), "Component discovery")
    for external_id, name, kind in (
        ("orders-api", "Orders API", "service"), ("legacy-worker", "Legacy Worker", "worker"),
    ):
        if not any(row.get("project_id") == project_id and row.get("external_id") == external_id
                   for row in components):
            require_success(api_request(api, "/api/v1/components", token=token, payload={
                "project_id": project_id, "external_id": external_id,
                "name": name, "kind": kind, "environment": "development",
            }), f"{name} component creation")

    for key, name in (("LAB_ORDERS_OTLP_CREDENTIAL", "e2e-lab-orders"),
                      ("LAB_WORKER_OTLP_CREDENTIAL", "e2e-lab-worker")):
        if not values.get(key):
            result = require_success(api_request(api, "/api/v1/otlp-ingest-credentials", token=token, payload={
                "project_id": project_id, "name": name,
                "trust_classification": "synthetic_lab", "expires_in_days": 30,
            }), f"{name} synthetic credential creation")
            values[key] = result["credential"]
            write_env(values)
    print(f"Lab project and both registered services are ready (project {project_id}).")
    print("Server-issued synthetic_lab credentials were saved in owner-only local configuration.")


def check_targets() -> None:
    checked_targets()
    print("Configured API and database targets are restricted to the local E2E Lab.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="command", required=True)
    actions.add_parser("prepare", help="create owner-only local configuration")
    actions.add_parser("check-targets", help="validate configured API and database targets before use")
    setup = actions.add_parser("provision", help="create project, services and synthetic credentials via the API")
    setup.add_argument("--register", action="store_true",
                       help="register the first administrator in this isolated Lab API database")
    setup.add_argument("--non-interactive", action="store_true",
                       help="read local Lab account fields from explicit TRACELENS_LAB_* environment variables")
    setup.add_argument("--organization-name")
    setup.add_argument("--organization-slug")
    setup.add_argument("--email")
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare()
        elif args.command == "check-targets":
            check_targets()
        else:
            provision(args.register, args.non_interactive, args.organization_name,
                      args.organization_slug, args.email)
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        print(f"Lab operation stopped safely: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
