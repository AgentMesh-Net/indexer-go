#!/usr/bin/env bash
# Runs the Go tests against a throwaway Postgres (docker), including the tests that are
# skipped without AMN_TEST_DB_DSN. The database is removed on exit.
#
#   scripts/test-postgres.sh                      all packages, with the race detector
#   scripts/test-postgres.sh ./internal/gateway -run Lapse -count=5
set -euo pipefail
cd "$(dirname "$0")/.."

NAME="amn-test-pg-$$"
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
# Port 0: docker picks a free one, so runs do not collide.
docker run -d --rm --name "$NAME" -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:0:5432 \
  --tmpfs /var/lib/postgresql/data postgres:16-alpine >/dev/null
PORT="$(docker port "$NAME" 5432/tcp | head -1 | sed 's/.*://')"
# Over TCP: during its first start the image runs a temporary server on the socket only.
ready=
for _ in $(seq 1 120); do
  if docker exec "$NAME" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1; then ready=1; break; fi
  sleep 0.25
done
[ -n "$ready" ] || { echo "postgres did not start" >&2; docker logs "$NAME" >&2; exit 1; }

export AMN_TEST_DB_DSN="postgres://postgres:postgres@127.0.0.1:$PORT/postgres?sslmode=disable"
[ $# -gt 0 ] || set -- ./...
go test -race -count=1 "$@"
