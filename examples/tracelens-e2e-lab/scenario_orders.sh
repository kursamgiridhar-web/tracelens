#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 lab.py check-targets
curl --fail --silent --show-error http://127.0.0.1:18091/orders \
  -H 'Content-Type: application/json' -d '{"description":"synthetic lab scenario order"}'
printf '\n'
status=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  'http://127.0.0.1:18091/orders?simulate_failure=true' \
  -H 'Content-Type: application/json' -d '{"description":"synthetic connection pool scenario"}')
test "$status" = 503 || { echo "Expected synthetic HTTP 503, received $status" >&2; exit 1; }
echo "Synthetic scenario emitted an isolated failure observation."
