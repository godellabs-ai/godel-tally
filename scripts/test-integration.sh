#!/usr/bin/env bash
# Runs the ignored database-backed tests against disposable PostgreSQL 18 and ClickHouse 26.9
# containers (Docker required). Every test starts from freshly created databases. Tests that need a
# live preview, an authorized external service or a Postman simulation are listed in
# testing/integration-skip.txt and are not run.
#
#   make test-integration            # all runnable ignored tests
#   scripts/test-integration.sh NAME # only tests whose path contains NAME
#   KEEP=1 ...                       # leave the containers running afterwards
set -o pipefail  # no -u: macOS ships bash 3.2, which treats an empty array as unset
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command -v docker >/dev/null && docker info >/dev/null 2>&1 || { echo "Docker is required and must be running" >&2; exit 2; }
filter="${1:-}"
suffix="$$-$RANDOM"
pg="tally-it-pg-$suffix"; ch="tally-it-ch-$suffix"
password="$(openssl rand -hex 12)"
cleanup() { rm -f "${log:-}"; [ "${KEEP:-0}" = 1 ] || docker rm -f "$pg" "$ch" >/dev/null 2>&1; }
trap cleanup EXIT
docker run -d --rm --name "$pg" -e POSTGRES_USER=tally -e POSTGRES_PASSWORD="$password" -e POSTGRES_DB=tally -p 127.0.0.1::5432 postgres:18-alpine >/dev/null || exit 2
docker run -d --rm --name "$ch" -e CLICKHOUSE_USER=tally -e CLICKHOUSE_PASSWORD="$password" -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 -p 127.0.0.1::8123 clickhouse:26.9 >/dev/null || exit 2
pg_port="$(docker port "$pg" 5432/tcp | head -1 | sed 's/.*://')"; ch_port="$(docker port "$ch" 8123/tcp | head -1 | sed 's/.*://')"
for _ in $(seq 1 60); do docker exec "$pg" pg_isready -U tally >/dev/null 2>&1 && break; sleep 1; done
for _ in $(seq 1 90); do docker exec "$ch" clickhouse-client --user tally --password "$password" --query 'select 1' >/dev/null 2>&1 && break; sleep 1; done

# variable -> database name (the tests check these names so they cannot touch a real database)
postgres_databases=(
  TALLY_DISPOSABLE_POSTGRES_URL:tally_disposable
  TALLY_AI_INVENTORY_TEST_POSTGRES_URL:tally_ai_inventory_test
  TALLY_AUTH_TEST_DATABASE_URL:tally_auth_test
  TALLY_EVENT_STATUS_TEST_POSTGRES_URL:tally_event_status_test_it
  TALLY_OAUTH_PAGES_TEST_POSTGRES_URL:tally_oauth_pages_test
  TALLY_OAUTH_TEST_POSTGRES_URL:tally_oauth_test
  TALLY_OAUTH_UPGRADE_TEST_POSTGRES_URL:tally_oauth_upgrade
  TALLY_P0_UPGRADE_TEST_POSTGRES_URL:tally_enhancements_upgrade
  TALLY_PROCESS_TEST_POSTGRES_URL:tally_process_test
  TALLY_SAAS_API_TEST_POSTGRES_URL:tally_saas_api_test
  TALLY_SAAS_COLLECTOR_TEST_POSTGRES_URL:tally_saas_collector_test
  TALLY_SAAS_TEST_POSTGRES_URL:tally_saas_test
  TALLY_SAMPLE_TEST_POSTGRES_URL:tally_sample_test
  TALLY_TERMINAL_TEST_POSTGRES_URL:tally_terminal_test
)
for entry in "${postgres_databases[@]}"; do
  export "${entry%%:*}=postgres://tally:$password@127.0.0.1:$pg_port/${entry##*:}"
done
export TALLY_TEST_CLICKHOUSE_URL="http://tally:$password@127.0.0.1:$ch_port"
export TALLY_SAMPLE_TEST_CLICKHOUSE_URL="$TALLY_TEST_CLICKHOUSE_URL"
export TALLY_TEST_CLICKHOUSE_DATABASE=tally_estate_test_it
export TALLY_SOFTWARE_TEST_CLICKHOUSE_DATABASE=tally_enhancements_test_it
export TALLY_URL=https://tally.example.test

reset_databases() {
  local sql="" entry
  for entry in "${postgres_databases[@]}"; do
    sql+="DROP DATABASE IF EXISTS ${entry##*:} WITH (FORCE); CREATE DATABASE ${entry##*:}; "
  done
  # Statements arrive on stdin so each runs on its own (DROP DATABASE cannot share a transaction).
  printf '%s' "$sql" | docker exec -i "$pg" psql -U tally -d tally -q >/dev/null 2>&1 || return 1
  local database
  # Some tests expect a ClickHouse database named after their PostgreSQL one to exist already.
  for database in "$TALLY_TEST_CLICKHOUSE_DATABASE" "$TALLY_SOFTWARE_TEST_CLICKHOUSE_DATABASE" \
      tally_oauth_test tally_sample_test tally_saas_api_test tally_saas_test; do
    docker exec "$ch" clickhouse-client --user tally --password "$password" --query "DROP DATABASE IF EXISTS $database" >/dev/null 2>&1
    docker exec "$ch" clickhouse-client --user tally --password "$password" --query "CREATE DATABASE $database" >/dev/null 2>&1 || return 1
  done
}

skipped="$(grep -v '^#' testing/integration-skip.txt | grep -v '^$')"
tests=()
while IFS= read -r line; do tests+=("$line"); done < <(cargo test --workspace --all-features -- --ignored --list 2>/dev/null | sed -n 's/: test$//p' | sort -u)
log="$(mktemp)"
passed=0; failed=(); ran=0
for name in "${tests[@]}"; do
  [ -z "$filter" ] || [[ "$name" == *"$filter"* ]] || continue
  if printf '%s\n' "$skipped" | grep -qx "${name##*::}"; then continue; fi
  reset_databases || { echo "could not reset the disposable databases" >&2; exit 2; }
  ran=$((ran + 1))
  if cargo test --workspace --all-features -- --ignored --exact "$name" --test-threads=1 >"$log" 2>&1 \
     && grep -q 'test result: ok. 1 passed' "$log"; then
    passed=$((passed + 1)); echo "ok    $name"
  else
    failed+=("$name"); echo "FAIL  $name"; grep -E 'panicked|assertion|Error' "$log" | head -3 | sed 's/^/        /'
  fi
done
echo; echo "integration tests: $passed passed, ${#failed[@]} failed of $ran run"
[ "${#failed[@]}" = 0 ]
