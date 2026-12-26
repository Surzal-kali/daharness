#!/bin/sh
set -eu

PG_ENV=/etc/daharness/pg.env
REPO_ENV=/workspace/daharness/.env
AUTO_PG=${DAHARNESS_AUTO_PG:-1}
APP_PID=

seed_pg_env_from_repo() {
    [ -f "$REPO_ENV" ] || return 0
    python3 - "$REPO_ENV" "$PG_ENV" <<'PY'
import os
import shlex
import sys
from pathlib import Path
from dotenv import dotenv_values

repo_env = Path(sys.argv[1])
pg_env = Path(sys.argv[2])
keys = (
    "HARNESS_DB_HOST",
    "HARNESS_DB_PORT",
    "HARNESS_DB_NAME",
    "HARNESS_DB_PASSWORD_OPERATOR",
    "HARNESS_DB_PASSWORD_BRAIN",
    "HARNESS_DB_PASSWORD_GATEWAY",
    "HARNESS_DB_PASSWORD_REPL",
)
values = dotenv_values(repo_env)
lines = []
for key in keys:
    val = values.get(key)
    if val is not None and val.strip() != "" and not val.lstrip().startswith("#"):
        lines.append(f"{key}={shlex.quote(val)}")

if not lines:
    sys.exit(0)

pg_env.parent.mkdir(parents=True, exist_ok=True)
pg_env.write_text(
    "# Seeded from /workspace/daharness/.env before daharness-pg init.\n"
    + "\n".join(lines)
    + "\n"
)
os.chmod(pg_env, 0o640)
PY
    chown root:daharness "$PG_ENV" 2>/dev/null || true
}

pg_cluster_exists() {
    pg_lsclusters --no-header 2>/dev/null | awk '$2 == "daharness" { found=1 } END { exit !found }'
}

if [ "$AUTO_PG" = "1" ]; then
    if [ ! -f "$PG_ENV" ] || ! pg_cluster_exists; then
        if [ ! -f "$PG_ENV" ]; then
            seed_pg_env_from_repo
        fi
        daharness-pg init
    else
        daharness-pg start
    fi
elif [ -f "$PG_ENV" ]; then
    daharness-pg start
else
    echo "daharness-container: PostgreSQL auto-init disabled (DAHARNESS_AUTO_PG=$AUTO_PG)." >&2
fi

stop_services() {
    trap - TERM INT
    if [ -n "$APP_PID" ]; then
        kill -TERM "$APP_PID" 2>/dev/null || true
        wait "$APP_PID" || true
    fi
    if [ -f "$PG_ENV" ] && pg_cluster_exists; then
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

if [ -f "$PG_ENV" ] && pg_cluster_exists; then
    daharness-pg stop
fi

exit "$APP_STATUS"
