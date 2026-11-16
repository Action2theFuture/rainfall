#!/usr/bin/env bash
# run.sh - run ONE level's exploit on the VM over SSH.   ./run.sh [host [port]]
# Lives at levelXX/resources/run.sh ; the level/user is read from the path.
# Password comes from $SSHPASS (run_all.sh sets it; set it yourself for a single run).
set -euo pipefail

dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
host=${1:-127.0.0.1}; port=${2:-4242}
user=$(basename -- "$(dirname -- "$dir")")          # levelXX
: "${SSHPASS:?set SSHPASS=<password for $user>}"
export SSHPASS

opts=(-o StrictHostKeyChecking=accept-new -o PreferredAuthentications=password \
      -o PubkeyAuthentication=no -o LogLevel=ERROR)

# Copy scripts with scp -- NOT a piped `cat > file < local`: redirecting stdin
# breaks sshpass's password injection (the PTY it uses for the password collides
# with the piped stdin) and auth fails. scp uses no stdin, so sshpass works.
cmd=
for f in setup.py exploit.py; do
    [[ -f "$dir/$f" ]] || continue
    sshpass -e scp -P "$port" "${opts[@]}" "$dir/$f" "$user@$host:.rf_$f"
    cmd+="python3 ~/.rf_$f && "
done
exec sshpass -e ssh -p "$port" "${opts[@]}" "$user@$host" "cd; ${cmd}true; rm -f ~/.rf_*.py"