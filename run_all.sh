#!/usr/bin/env bash
# run_all.sh - run every level's step-by-step exploit (pwntools+SSH) and verify it.
#
# Each exploit.py is now self-sufficient: it connects over SSH itself with a
# hard-coded host/user/password, so there is NO password chaining anymore and the
# levels run independently (one failure no longer cascades). Each captured flag is
# compared against the committed levelNN/flag file.
#
# Requires a local pwntools (run inside a venv that has it):
#   python3 -m venv ./venv && source venv/bin/activate && pip install pwntools
set -uo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

TIMEOUT=${TIMEOUT:-60}                               # per-attempt cap: generous so a slow
                                                    # (VM-loaded) attempt is not cut off
RETRIES=${RETRIES:-6}                               # absorb transient load + canary 0x0a
                                                    # flakiness (random canary truncates gets)
GAP=${GAP:-2}                                        # pause between levels so the VM recovers

printf '====== RainFall - verify all flags (step-by-step exploits) ======\n\n'
printf '%-9s  %-34s %s\n' "level" "flag" "status"
printf '%-9s  %-34s %s\n' "---------" "----------------------------------" "------"

ok=0; total=0
for name in level00 level01 level02 level03 level04 level05 level06 \
            level07 level08 level09 level10 \
            bonus01 bonus02 bonus03 bonus04 bonus05; do
    run=""
    for d in resources ressource; do
        [[ -f "$name/$d/run.sh" ]] && { run="$name/$d/run.sh"; break; }
    done
    [[ -n "$run" ]] || { printf '%-9s  %-34s %s\n' "$name" "-" "(no run.sh)"; continue; }
    total=$((total + 1))
    expected=$(cat "$name/flag" 2>/dev/null || true)

    flag=""
    for attempt in $(seq 1 "$RETRIES"); do
        out=$(timeout "$TIMEOUT" bash "$run" 2>&1 || true)
        flag=$(printf '%s\n' "$out" | LC_ALL=C grep -aoE '[a-z0-9]{32}' | tail -1 || true)
        [[ -n "$flag" ]] && break
        sleep "$GAP"                                 # let the VM recover before retrying
    done

    if   [[ -z "$flag" ]];                                  then status="** FAIL **"
    elif [[ -n "$expected" && "$flag" != "$expected" ]];    then status="MISMATCH"
    else status="OK"; ok=$((ok + 1)); fi
    printf '%-9s  %-34s %s\n' "$name" "${flag:--}" "$status"
    sleep "$GAP"                                      # pause between levels
done

printf '\n============================================================\n'
printf 'passed: %s/%s\n' "$ok" "$total"
