#!/usr/bin/env bash
# run.sh [host [port]] -- run this level's step-by-step exploit and print its flag.
#
# The exploit is now a pwntools+SSH script that runs HERE (not scp'd to the VM)
# and connects over SSH itself (host/user/password are set inside exploit.py).
# host/port args and $SSHPASS are accepted for compatibility with run_all.sh but
# are not needed. run_all.sh still greps the flag from this script's stdout.
set -euo pipefail
dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
exec python3 "$dir/exploit.py"
