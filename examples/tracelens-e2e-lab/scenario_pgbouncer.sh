#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 lab.py check-targets
restore_direct() {
  curl --silent --show-error -X POST \
    'http://127.0.0.1:18091/lab-scenarios/connection-path?path=direct' >/dev/null 2>&1 || true
}
trap restore_direct EXIT HUP INT TERM
curl --fail --silent --show-error -X POST \
  'http://127.0.0.1:18091/lab-scenarios/connection-path?path=pgbouncer'
printf '\n'
curl --fail --silent --show-error http://127.0.0.1:18091/ready
printf '\n'
curl --fail --silent --show-error -X POST \
  'http://127.0.0.1:18091/lab-scenarios/connection-path?path=direct'
printf '\n'
trap - EXIT HUP INT TERM
