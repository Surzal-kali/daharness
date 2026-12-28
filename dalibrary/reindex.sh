#!/usr/bin/env bash
# Re-index all dalibrary sources into dahelp.db.
# Usage:
#   ./reindex.sh          # re-index in place (preserves curation marks)
#   ./reindex.sh --fresh  # delete dahelp.db first for a completely clean rebuild

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DB="$DIR/dahelp.db"
FRESH=0

if [[ "${1:-}" == "--fresh" ]]; then
  FRESH=1
elif [[ $# -gt 0 ]]; then
  echo "Usage: $0 [--fresh]" >&2
  exit 2
fi

if [[ "$FRESH" -eq 1 ]]; then
  rm -f "$DB" "$DB-wal" "$DB-shm"
  echo "Removed old DB: $DB"
fi

SOURCES=()
add_source() {
  local kind="$1" name="$2" path="$3"
  if [[ -d "$path" ]]; then
    SOURCES+=("${kind}:${name}:${path}")
  else
    echo "WARN: skipping missing source ${kind}:${name} ($path)" >&2
  fi
}

add_source skills  acs  "$DIR/Anthropic-Cybersecurity-Skills"
add_source patt    patt "$DIR/PayloadsAllTheThings"
add_source wiki    ht   "$DIR/hacktricks/src"
add_source wiki    thr  "$DIR/The-Hacker-Recipes/docs/src"
add_source runbook dh   "$DIR/knowledge"

if [[ ${#SOURCES[@]} -eq 0 ]]; then
  echo "ERROR: no source directories found under $DIR" >&2
  exit 1
fi

python3 "$DIR/dahelp.py" --db "$DB" index "${SOURCES[@]}"
python3 "$DIR/dahelp.py" --db "$DB" stats
