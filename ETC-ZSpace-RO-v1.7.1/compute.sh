#!/bin/bash
set -euo pipefail
umask 077
ulimit -c 0
cd -P -- "$(dirname -- "$0")"
case "${1:-}" in stdio|web|worker|once) ;; *) exit 2 ;; esac
exec /usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 HOME="$PWD/tmp" TMPDIR="$PWD/tmp" "$PWD/.venv/bin/python" -IB "$PWD/jobs.py" "$1"
