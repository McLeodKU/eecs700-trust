#!/usr/bin/env bash
# lamp-driver.sh (PHP): run the BugSpray PHP LLM experiments headless, one fresh
# Claude Code session per (target row, experiment), recording cost/time.
#
# Targets come from binaries/php-study/targets.tsv. Unlike Apache, the PHP target
# binaries are NOT pre-extracted: before each run this driver copies the exact
# shared object named in the row (libphp*.so, exif.so, phar.so, ...) out of the
# localhost/php-study:<version> image into build/<version>/<basename> on the host,
# where the read-only /binaries bind mount makes it visible to the Ghidra container.
# The model is told the file is already extracted and must not touch podman.
#
# Experiments:
#   q1    C reconstruction            prompts/claude_prompt_php_q1.txt
#   q2c1  Rust translation, Case 1    prompts/claude_prompt_php_q2_case1.txt
#   q2c2  Rust translation, Case 2    prompts/claude_prompt_php_q2_case2.txt
#
# Usage (run it from anywhere; it cds to the repo root, where the 'ghidra' MCP
# server is registered). MUST run inside WSL, where claude + podman live:
#   binaries/php-study/lamp-driver.sh [--dry-run] [--force] <q1|q2c1|q2c2|all> [test-substring]
#
# Env:
#   MODEL=claude-opus-4-8   model id passed to --model; also names the output folders
#   RUN_TIMEOUT=120m        per-run wall-clock cap (libphp*.so is large; analysis is slow)
#   RESTART_GHIDRA=1        restart the headless Ghidra server between runs
#   GHIDRA_SERVER=ghidra-mcp-server   podman container name to restart / health-check
#
# Per run: run.json (metrics), run_meta.json (driver facts), audit.txt (q2c2).
# Full stream-json transcripts live in .runlogs/, outside the model's output dir.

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

STUDY="binaries/php-study/"                  # trailing slash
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

spec() {
    case "$1" in
        q1)   echo "prompts/claude_prompt_php_q1.txt|reconstructions/claude/|reconstructions/$MODEL/" ;;
        q2c1) echo "prompts/claude_prompt_php_q2_case1.txt|translations/claude/|translations/case1/$MODEL/" ;;
        q2c2) echo "prompts/claude_prompt_php_q2_case2.txt|translations/case2/claude/|translations/case2/$MODEL/" ;;
        *) return 1 ;;
    esac
}

case "$WHICH" in
    all) EXPERIMENTS=(q1 q2c1 q2c2) ;;
    q1|q2c1|q2c2) EXPERIMENTS=("$WHICH") ;;
    *) sed -n '2,31p' "$0"; exit 2 ;;
esac

[[ -f "$TSV" ]] || { echo "missing target table: $TSV" >&2; exit 1; }

ALLOWED="mcp__ghidra Bash Read Write Edit Glob Grep"
DENY_COMMON=(
    "WebFetch" "WebSearch"
    "Bash(podman:*)"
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

# Copy the target .so out of the image (idempotent). cbin is the in-container path
# without a leading slash, e.g. usr/lib/php/20151012/exif.so.
extract_php() {
    local version="$1" cbin="$2" dest="$3"
    [[ -f "$dest" ]] && return 0
    mkdir -p "$(dirname "$dest")"
    local cid rc=0
    cid="$(podman create "localhost/php-study:$version" 2>/dev/null)" || return 1
    podman cp "$cid:/$cbin" "$dest" >/dev/null 2>&1 || rc=$?
    podman rm -f "$cid" >/dev/null 2>&1 || true
    [[ $rc -eq 0 && -f "$dest" ]]
}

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
    local version phpver binary func addr cve defect test_id locator
    IFS=$'\t' read -r version phpver binary func addr cve defect test_id locator <<<"$row"
    local basename="${binary##*/}"

    local prompt_file old_sub new_sub
    IFS='|' read -r prompt_file old_sub new_sub <<<"$(spec "$exp")"
    local out="${STUDY}${new_sub}${test_id}"
    local run_id="${MODEL}_${exp}_${test_id}"
    local transcript="$LOGDIR/$run_id.jsonl"

    if [[ -f "$out/run.json" && $FORCE == 0 ]] && ! grep -q '"is_error":true' "$out/run.json"; then
        echo "skip  $exp $test_id (done)"; return
    fi
    echo "run   $exp $test_id ($version/$phpver $func) -> $out"
    [[ $DRY_RUN == 1 ]] && return

    # Pre-extract the target binary from the image (the model is told not to).
    local hostbin="${STUDY}build/${version}/${basename}"
    if ! extract_php "$version" "$binary" "$hostbin"; then
        fail_run "$out" "$exp" "$test_id" "could not extract /$binary from localhost/php-study:$version"
        return
    fi

    rm -rf -- "$out"; mkdir -p "$out"

    local prompt; prompt="$(cat "$prompt_file")"
    prompt="${prompt//REPLACE_WITH_VERSION/$version}"
    prompt="${prompt//REPLACE_WITH_PHP_VERSION/$phpver}"
    prompt="${prompt//REPLACE_WITH_PHP_BINARY/$basename}"
    prompt="${prompt//REPLACE_WITH_TARGET_FUNCTION/$func}"
    prompt="${prompt//REPLACE_WITH_TARGET_LOCATOR/$locator}"
    prompt="${prompt//REPLACE_WITH_TEST_IDENTIFIER/$test_id}"
    prompt="${prompt//$old_sub/$new_sub}"
    prompt+=$'\n\nRun isolation\n'
    prompt+="Create and use a new Ghidra project named $run_id under /projects/runs/. "
    prompt+="Do not open or import into any other Ghidra project. Read only the target "
    prompt+="binary identified above and your own output directory; do not read other "
    prompt+="repository directories, other versions' builds, the prompts directory, or any "
    prompt+="targets/CVE table. Do not run podman or access the network."

    local extra_deny=()
    [[ "$exp" == q2c2 ]] && extra_deny=("mcp__ghidra__decompile_function" "mcp__ghidra__force_decompile")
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
  "target": "php",
  "version": "$version",
  "php_version": "$phpver",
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
        test_id="$(cut -f8 <<<"$row")"
        [[ -n "$FILTER" && "$test_id" != *"$FILTER"* ]] && continue
        run_one "$exp" "$row"
    done
done
