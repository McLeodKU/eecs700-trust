#!/usr/bin/env bash
# lamp-driver.sh (Apache): run the BugSpray Apache httpd LLM experiments headless,
# one fresh Claude Code session per (target row, experiment), recording cost/time.
#
# Targets come from binaries/apache2-study/targets.tsv (one row per version x function).
# The Apache binaries and Debian debug symbols are already on disk under
# build/<version>/rootfs/ (produced by ./fetch.sh); this driver does NOT build or fetch.
#
# Experiments:
#   q1    C reconstruction            prompts/claude_prompt_apache_q1.txt
#   q2c1  Rust translation, Case 1    prompts/claude_prompt_apache_q2_case1.txt
#   q2c2  Rust translation, Case 2    prompts/claude_prompt_apache_q2_case2.txt
#
# Usage (run it from anywhere; it cds to the repo root, where the 'ghidra' MCP
# server is registered). MUST run inside WSL, where claude + podman live:
#   binaries/apache2-study/lamp-driver.sh [--dry-run] [--force] <q1|q2c1|q2c2|all> [test-substring]
#
# Env:
#   MODEL=claude-opus-4-8   model id passed to --model; also names the output folders
#   RUN_TIMEOUT=120m        per-run wall-clock cap (large binary; analysis is slow)
#   RESTART_GHIDRA=1        restart the headless Ghidra server between runs
#   GHIDRA_SERVER=ghidra-mcp-server   podman container name to restart / health-check
#
# Per run, inside the row's output directory:
#   run.json       Claude Code's final result (duration_ms, tokens, cost, is_error)
#   run_meta.json  driver-side facts: model, version, function, prompt hash, timing
#   audit.txt      (q2c2 only) any decompiler use found in the transcript
# Full stream-json transcripts live OUTSIDE the output dir, in .runlogs/, so a tidy
# run by the model cannot delete the result event we parse for metrics.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO"

MODEL="${MODEL:-claude-opus-4-8}"
RUN_TIMEOUT="${RUN_TIMEOUT:-120m}"
RESTART_GHIDRA="${RESTART_GHIDRA:-1}"
GHIDRA_SERVER="${GHIDRA_SERVER:-ghidra-mcp-server}"

# Network resilience: a dropped WiFi/DNS link must not torch the queue. Before each
# run we wait for the API to be reachable, and a run that dies from a transient
# connectivity error is retried (same run) once the network returns.
API_HOST="${API_HOST:-api.anthropic.com}"
NET_POLL="${NET_POLL:-20}"               # seconds between connectivity probes
NET_WAIT_MAX="${NET_WAIT_MAX:-21600}"    # max seconds to wait for the network (default 6h)
MAX_NET_RETRIES="${MAX_NET_RETRIES:-5}"  # per-run retries after a transient API/network error

STUDY="binaries/apache2-study/"              # trailing slash
TSV="${STUDY}targets.tsv"
LOGDIR="$REPO/${STUDY}.runlogs"
mkdir -p "$LOGDIR"

DRY_RUN=0; FORCE=0
while [[ "${1:-}" == --* ]]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --force)   FORCE=1 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
    shift
done
WHICH="${1:-}"; FILTER="${2:-}"

# experiment -> prompt file | output sub-root (claude/) | our output sub-root ($MODEL/)
# The sub-root is replaced literally in the prompt text, and also forms the output path.
spec() {
    case "$1" in
        q1)   echo "prompts/claude_prompt_apache_q1.txt|reconstructions/claude/|reconstructions/$MODEL/" ;;
        q2c1) echo "prompts/claude_prompt_apache_q2_case1.txt|translations/claude/|translations/case1/$MODEL/" ;;
        q2c2) echo "prompts/claude_prompt_apache_q2_case2.txt|translations/case2/claude/|translations/case2/$MODEL/" ;;
        *) return 1 ;;
    esac
}

case "$WHICH" in
    all) EXPERIMENTS=(q1 q2c1 q2c2) ;;
    q1|q2c1|q2c2) EXPERIMENTS=("$WHICH") ;;
    *) sed -n '2,32p' "$0"; exit 2 ;;
esac

[[ -f "$TSV" ]] || { echo "missing target table: $TSV" >&2; exit 1; }

# Tools the session may use without prompting. Anything else is denied in -p mode.
ALLOWED="mcp__ghidra Bash Read Write Edit Glob Grep"
# Keep the model away from ground truth: the CVE/defect columns in the target tables,
# and the network (no looking up the CVE or the upstream source).
DENY_COMMON=(
    "WebFetch" "WebSearch"
    "Read(./binaries/apache2-study/targets.tsv)"
    "Read(./binaries/php-study/targets.tsv)"
)

CHILD=""
on_interrupt() {
    echo; echo "interrupted; stopping current run" >&2
    [[ -n "$CHILD" ]] && kill -TERM "$CHILD" 2>/dev/null && wait "$CHILD" 2>/dev/null
    exit 130
}
trap on_interrupt INT TERM

restart_ghidra() {
    [[ "$RESTART_GHIDRA" == 1 ]] || return 0
    podman restart "$GHIDRA_SERVER" >/dev/null
    for _ in $(seq 1 90); do
        podman exec "$GHIDRA_SERVER" curl -sf http://127.0.0.1:8089/mcp/health >/dev/null 2>&1 && return 0
        sleep 2
    done
    echo "Ghidra server did not come back healthy" >&2; exit 1
}

# True while the Anthropic API is reachable (DNS resolves AND the host answers).
# A 404 from the bare host is fine: it proves connectivity. curl exits 0 on any
# HTTP response; non-zero only on DNS/TCP/TLS failure, which is what we test for.
net_up() {
    getent hosts "$API_HOST" >/dev/null 2>&1 || return 1
    curl -s -o /dev/null --max-time 10 "https://$API_HOST/" >/dev/null 2>&1
}

# Block until the network returns, up to NET_WAIT_MAX seconds. Return 1 if it never does.
wait_for_network() {
    net_up && return 0
    echo "    network down; waiting for $API_HOST (up to $((NET_WAIT_MAX/60)) min)..." >&2
    local waited=0
    while (( waited < NET_WAIT_MAX )); do
        sleep "$NET_POLL"; waited=$((waited + NET_POLL))
        if net_up; then echo "    network back after ${waited}s" >&2; return 0; fi
    done
    echo "    network still down after ${waited}s; giving up" >&2
    return 1
}

# Does this run.json look like a transient connectivity failure (not real work done)?
# Matches the observed EAI_AGAIN/connection_failed signature and socket/overload errors,
# but NOT genuine request errors (e.g. a 400), which retrying would not fix.
is_net_error() {
    grep -qE 'connection_failed|EAI_AGAIN|ENOTFOUND|ETIMEDOUT|ECONNRESET|ECONNREFUSED|overloaded' "$1" 2>/dev/null
}

# Write an error run.json + run_meta.json so collect_metrics still sees the row.
fail_run() {
    local out="$1" exp="$2" test="$3" note="$4"
    mkdir -p "$out"
    printf '{"is_error":true,"note":"%s"}\n' "$note" > "$out/run.json"
    cat > "$out/run_meta.json" <<EOF
{ "experiment": "$exp", "test_identifier": "$test", "model": "$MODEL",
  "started_utc": "$(date -u +%FT%TZ)", "finished_utc": "$(date -u +%FT%TZ)",
  "exit_code": -1, "note": "$note" }
EOF
    echo "FAIL  $exp $test ($note)"
}

run_one() {
    local exp="$1" row="$2"
    local version func addr cve defect test_id locator
    IFS=$'\t' read -r version func addr cve defect test_id locator <<<"$row"

    local prompt_file old_sub new_sub
    IFS='|' read -r prompt_file old_sub new_sub <<<"$(spec "$exp")"
    local out="${STUDY}${new_sub}${test_id}"
    local run_id="${MODEL}_${exp}_${test_id}"
    local transcript="$LOGDIR/$run_id.jsonl"

    if [[ -f "$out/run.json" && $FORCE == 0 ]] && ! grep -q '"is_error":true' "$out/run.json"; then
        echo "skip  $exp $test_id (done)"; return
    fi
    echo "run   $exp $test_id ($version $func) -> $out"
    [[ $DRY_RUN == 1 ]] && return

    # Precondition: the Apache binary for this version must already be on disk.
    local hostbin="${STUDY}build/${version}/rootfs/usr/sbin/apache2"
    if [[ ! -f "$hostbin" ]]; then
        fail_run "$out" "$exp" "$test_id" "missing binary $hostbin (run ./fetch.sh $version)"
        return
    fi

    rm -rf -- "$out"; mkdir -p "$out"

    # Fill placeholders with literal (non-regex) bash replacement, so locator text
    # with slashes/quotes/parentheses is substituted verbatim. Then point the output
    # root at the model-specific folder and append a uniform isolation footer.
    local prompt; prompt="$(cat "$prompt_file")"
    prompt="${prompt//REPLACE_WITH_VERSION/$version}"
    prompt="${prompt//REPLACE_WITH_TARGET_FUNCTION/$func}"
    prompt="${prompt//REPLACE_WITH_TARGET_LOCATOR/$locator}"
    prompt="${prompt//REPLACE_WITH_TEST_IDENTIFIER/$test_id}"
    prompt="${prompt//$old_sub/$new_sub}"
    prompt+=$'\n\nRun isolation\n'
    prompt+="Create and use a new Ghidra project named $run_id under /projects/runs/. "
    prompt+="Do not open or import into any other Ghidra project. Read only the target "
    prompt+="binary identified above, its debug symbols, and your own output directory; "
    prompt+="do not read other repository directories, other versions' builds, the prompts "
    prompt+="directory, or any targets/CVE table. Do not access the network."

    local extra_deny=()
    [[ "$exp" == q2c2 ]] && extra_deny=("mcp__ghidra__decompile_function" "mcp__ghidra__force_decompile")
    # Other experiments' outputs for this model are off limits too.
    local e _p _o o
    for e in q1 q2c1 q2c2; do
        [[ "$e" == "$exp" ]] && continue
        IFS='|' read -r _p _o o <<<"$(spec "$e")"
        extra_deny+=("Read(./${STUDY}${o}**)")
    done

    local started finished rc=0 attempt=0
    while :; do
        # Don't launch a doomed attempt into a dead network: wait for it first.
        if ! wait_for_network; then
            fail_run "$out" "$exp" "$test_id" "network unavailable after ${NET_WAIT_MAX}s wait"
            return
        fi
        restart_ghidra

        rc=0
        started="$(date -u +%FT%TZ)"
        timeout "$RUN_TIMEOUT" claude -p "$prompt" \
            --model "$MODEL" \
            --output-format stream-json --verbose \
            --allowedTools "$ALLOWED" \
            --disallowedTools "${DENY_COMMON[@]}" "${extra_deny[@]}" \
            < /dev/null > "$transcript" &
        CHILD=$!
        wait "$CHILD" || rc=$?
        CHILD=""
        finished="$(date -u +%FT%TZ)"

        grep '"type":"result"' "$transcript" | tail -n1 > "$out/run.json" || true
        [[ -s "$out/run.json" ]] || echo '{"is_error":true,"note":"no result event (timeout or crash)"}' > "$out/run.json"

        # Transient connectivity failure? Wait for the network and retry the SAME run,
        # rather than recording a doomed result and marching on through the queue.
        if is_net_error "$out/run.json" && (( attempt < MAX_NET_RETRIES )); then
            attempt=$((attempt + 1))
            echo "    transient API/network error on $test_id; retry $attempt/$MAX_NET_RETRIES once the network recovers" >&2
            wait_for_network || { echo "    network did not recover; leaving failed result" >&2; break; }
            continue
        fi
        break
    done

    cat > "$out/run_meta.json" <<EOF
{
  "experiment": "$exp",
  "test_identifier": "$test_id",
  "target": "apache",
  "version": "$version",
  "target_function": "$func",
  "cve": "$cve",
  "defect_type": "$defect",
  "model": "$MODEL",
  "binary": "$hostbin",
  "prompt_file": "$prompt_file",
  "prompt_sha256": "$(printf '%s' "$prompt" | sha256sum | cut -d' ' -f1)",
  "ghidra_project": "/projects/runs/$run_id",
  "started_utc": "$started",
  "finished_utc": "$finished",
  "exit_code": $rc,
  "timeout": "$RUN_TIMEOUT"
}
EOF

    if [[ "$exp" == q2c2 ]]; then
        { echo "Decompiler use in tool calls (empty = none):"
          grep -oE '"name":"mcp__ghidra__[a-z_]*decompil[a-z_]*"|decompiled_code' "$transcript" | sort | uniq -c || true
        } > "$out/audit.txt"
    fi
    echo "done  $exp $test_id (exit $rc)"
}

mapfile -t ROWS < <(tail -n +2 "$TSV" | sed '/^[[:space:]]*$/d')
for exp in "${EXPERIMENTS[@]}"; do
    for row in "${ROWS[@]}"; do
        test_id="$(cut -f6 <<<"$row")"
        [[ -n "$FILTER" && "$test_id" != *"$FILTER"* ]] && continue
        run_one "$exp" "$row"
    done
done
