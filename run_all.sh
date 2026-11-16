#!/usr/bin/env bash
# run_all.sh - level00..level10 then bonus01..bonus05, with per-level retries.
set -uo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

host=${1:-127.0.0.1}; port=${2:-4242}
TIMEOUT=${TIMEOUT:-300}
RETRIES=${RETRIES:-3}                               # flaky shell-timing levels

lookup() { [[ -f passwords.txt ]] && awk -v L="$1" '!/^#/ && $1==L {print $2; exit}' passwords.txt; }

printf '====== RainFall - all flags (level00 -> bonus05) ======\n'
printf 'target: %s:%s   timeout: %ss   retries: %s\n\n' "$host" "$port" "$TIMEOUT" "$RETRIES"
printf '%-9s  %s\n' "level" "flag"
printf '%-9s  %s\n' "---------" "--------------------------------"

carry=""
for name in level00 level01 level02 level03 level04 level05 level06 \
            level07 level08 level09 level10 \
            bonus01 bonus02 bonus03 bonus04 bonus05; do
    run=""
    for d in resources ressource; do
        [[ -f "$name/$d/run.sh" ]] && { run="$name/$d/run.sh"; break; }
    done
    [[ -n "$run" ]] || { printf '%-9s  %s\n' "$name" "(no run.sh)"; continue; }

    pass="$carry"
    [[ -z "$pass" ]] && pass="$(lookup "$name")"
    [[ -z "$pass" && "$name" == "level00" ]] && pass="level00"
    [[ -n "$pass" ]] || { printf '%-9s  %s\n' "$name" "(no password)"; carry=""; continue; }

    flag=""
    for attempt in $(seq 1 "$RETRIES"); do          # retry flaky timing failures
        out=$(timeout "$TIMEOUT" env SSHPASS="$pass" bash "$run" "$host" "$port" 2>&1 || true)
        flag=$(printf '%s\n' "$out" | LC_ALL=C grep -aoE '[a-z0-9]{32}' | tail -1 || true)
        [[ -n "$flag" ]] && break
        sleep 1
    done
    printf '%-9s  %s\n' "$name" "${flag:-** FAIL **}"
    carry="$flag"
done

printf '\n============================================================\n'