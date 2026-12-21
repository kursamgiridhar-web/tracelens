#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 lab.py check-targets
test -f .local/lab.env || { echo "Run python3 lab.py prepare first." >&2; exit 2; }
project=${LAB_COMPOSE_PROJECT:-tracelens-e2e-lab}
suffix=${LAB_VOLUME_SUFFIX:-local}
case "$project" in tracelens-e2e-lab|tracelens-e2e-lab-ci-*) ;; *) echo "Refusing unexpected Compose project." >&2; exit 2;; esac
case "$suffix" in local|ci[0-9]*) ;; *) echo "Refusing unexpected Lab volume suffix." >&2; exit 2;; esac
compose() {
  docker compose --project-name "$project" --env-file .local/lab.env \
    -f docker-compose.yml -f docker-compose.observability.yml "$@"
}
if ! grep -q '^LAB_ORDERS_OTLP_CREDENTIAL=.' .local/lab.env \
  || ! grep -q '^LAB_WORKER_OTLP_CREDENTIAL=.' .local/lab.env; then
  # Compose interpolates the full project even for a subset of services. These
  # bootstrap-only values satisfy interpolation for services that are not
  # started; real synthetic_lab credentials are provisioned before full startup.
  LAB_ORDERS_OTLP_CREDENTIAL=bootstrap-only-unused \
  LAB_WORKER_OTLP_CREDENTIAL=bootstrap-only-unused \
  compose up -d --build orders-postgres api-postgres pgbouncer tracelens-api
  attempt=0
  until python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:18002/api/v1/health", timeout=2)' 2>/dev/null; do
    attempt=$((attempt + 1)); test "$attempt" -lt 60 || { echo "Lab API did not become healthy." >&2; exit 2; }
    sleep 2
  done
  echo "Core Lab services are starting. After the API is healthy, run: python3 lab.py provision --register"
  exit 0
fi
compose up -d --build
