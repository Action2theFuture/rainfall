#!/usr/bin/env bash
# run.sh [host [port]] -- run this level's step-by-step exploit and print its flag.
# The exploit is a pwntools+SSH script that runs HERE (not scp'd to the VM) and
# connects over SSH itself (host/user/password are set inside exploit.py).
# Args and $SSHPASS are accepted for run_all.sh compatibility but unused.
set -euo pipefail
dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
exec python3 "$dir/exploit.py"
