#!/usr/bin/env bash
# run.sh [host [port]] -- scp this level's scripts to the VM and run them.
# user (levelXX) from the path; password from $SSHPASS. Prints the flag to stdout.
set -euo pipefail
dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
host=${1:-127.0.0.1}; port=${2:-4242}
user=$(basename -- "$(dirname -- "$dir")")
: "${SSHPASS:?set SSHPASS=<password for $user>}"; export SSHPASS
opts=(-o StrictHostKeyChecking=accept-new -o PreferredAuthentications=password \
      -o PubkeyAuthentication=no -o LogLevel=ERROR)
cmd=
for f in setup.py exploit.py; do
    [[ -f "$dir/$f" ]] || continue
    # scp (no stdin), not `cat >`: piped stdin collides with sshpass's password PTY.
    sshpass -e scp -P "$port" "${opts[@]}" "$dir/$f" "$user@$host:.rf_$f"
    cmd+="python3 ~/.rf_$f && "
done
exec sshpass -e ssh -p "$port" "${opts[@]}" "$user@$host" "cd; ${cmd}true; rm -f ~/.rf_*.py"