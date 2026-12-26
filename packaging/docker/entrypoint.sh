#!/bin/sh
set -eu

PG_ENV=/etc/daharness/pg.env
APP_PID=

if [ -f "$PG_ENV" ]; then
    daharness-pg start
else
    echo "daharness-container: PostgreSQL not initialized; run 'daharness-pg init' to enable it." >&2
fi

stop_services() {
    trap - TERM INT
    if [ -n "$APP_PID" ]; then
        kill -TERM "$APP_PID" 2>/dev/null || true
        wait "$APP_PID" || true
    fi
    if [ -f "$PG_ENV" ]; then
        daharness-pg stop || echo "daharness-container: warning: PostgreSQL shutdown failed" >&2
    fi
}

trap 'stop_services; exit 0' TERM INT

python3 /workspace/daharness/bootstrap.py --daemon &
APP_PID=$!

set +e
wait "$APP_PID"
APP_STATUS=$?
set -e

if [ -f "$PG_ENV" ]; then
    daharness-pg stop
fi

exit "$APP_STATUS"
