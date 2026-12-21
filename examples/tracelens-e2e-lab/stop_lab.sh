#!/bin/sh
set -eu
cd "$(dirname "$0")"
project=${LAB_COMPOSE_PROJECT:-tracelens-e2e-lab}
case "$project" in tracelens-e2e-lab|tracelens-e2e-lab-ci-*) ;; *) echo "Refusing unexpected Compose project." >&2; exit 2;; esac
docker compose --project-name "$project" --env-file .local/lab.env \
  -f docker-compose.yml -f docker-compose.observability.yml stop
