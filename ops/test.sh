#!/bin/bash
# Runs the provider's tests against a PostgreSQL and a Redis made for them.
#
# The end-to-end test runs a real eunha: the binary EUNHA_BIN names, or one
# built from the checkout at EUNHA_DIR, by default an eunha checkout beside
# this one. WITHOUT_EUNHA=1 leaves that test out.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export LC_ALL="${LC_ALL:-en_US.UTF-8}"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
PG_BIN="${PG_BIN:-$(pg_config --bindir)}"
# Short, because a socket's path has to be.
TEST_ROOT="$(mktemp -d /tmp/discovery.XXXXXX)"
cleanup() {
  "$PG_BIN/pg_ctl" -D "$TEST_ROOT/data" -m immediate stop >/dev/null 2>&1 || true
  [ -z "${REDIS_PID:-}" ] || kill "$REDIS_PID" 2>/dev/null || true
  rm -rf "$TEST_ROOT"
}
trap cleanup EXIT

SKIP=()
if [ -n "${WITHOUT_EUNHA:-}" ]; then
  echo "Leaving out the end-to-end test: WITHOUT_EUNHA is set." >&2
  SKIP=(--skip a_real_eunha)
elif [ -z "${EUNHA_BIN:-}" ]; then
  if [ -z "${EUNHA_DIR:-}" ]; then
    # Beside this repository, or beside the one it is a directory of.
    for EUNHA_DIR in "$ROOT/../eunha" "$ROOT/../../eunha"; do
      [ -f "$EUNHA_DIR/Cargo.toml" ] && break
    done
  fi
  [ -f "$EUNHA_DIR/Cargo.toml" ] || {
    echo "No eunha checkout at $EUNHA_DIR: set EUNHA_DIR or EUNHA_BIN, or WITHOUT_EUNHA=1." >&2
    exit 1
  }
  (cd "$EUNHA_DIR" && SQLX_OFFLINE=true mise exec -- cargo build --bin eunha)
  EUNHA_BIN="$EUNHA_DIR/target/debug/eunha"
fi
export EUNHA_BIN="${EUNHA_BIN:-}"

"$PG_BIN/initdb" -D "$TEST_ROOT/data" -U postgres -A trust --no-locale -E UTF8 >/dev/null
"$PG_BIN/pg_ctl" -D "$TEST_ROOT/data" -l "$TEST_ROOT/server.log" \
  -o "-c listen_addresses='' -c max_connections=300 -k $TEST_ROOT -p 56441" -w start >/dev/null
export DATABASE_URL="postgresql://postgres@localhost/postgres?host=$TEST_ROOT&port=56441"
if [ -z "${WITHOUT_EUNHA:-}" ]; then
  redis-server --bind 127.0.0.1 --port 56442 --save '' --dir "$TEST_ROOT" \
    >"$TEST_ROOT/redis.log" &
  REDIS_PID=$!
  export REDIS_URL="redis://127.0.0.1:56442"
fi

cd "$ROOT"
mise exec -- cargo test --locked -- --include-ignored ${SKIP[@]+"${SKIP[@]}"} "$@"
