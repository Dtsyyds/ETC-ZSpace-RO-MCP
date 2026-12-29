#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -P -- "$(dirname -- "$0")"
run_isolated() {
  exec /usr/bin/env -i LANG=C.UTF-8 PATH=/usr/bin:/bin HOME="$PWD/tmp" TMPDIR="$PWD/tmp" "$PWD/.venv/bin/python" -I -B "$@"
}
case "${1:-}" in
  check) run_isolated "$PWD/etc_zspace_mcp.py" --check ;;
  stdio) run_isolated "$PWD/gateway.py" --stdio ;;
  *) printf '%s\n' 'Usage: bash start.sh check|stdio' >&2; exit 2 ;;
esac
