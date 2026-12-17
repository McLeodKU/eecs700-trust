#!/usr/bin/env bash
# llm-driver.sh: run the BugSpray Juliet LLM experiments headless, one fresh
# Claude Code session per (test, experiment), and record cost/time per run.
#
# Experiments:
#   q1    C reconstruction            prompts/claude_prompt_juliet.txt
#   q2c1  Rust translation, Case 1    prompts/claude_prompt_juliet_rust.txt
#   q2c2  Rust translation, Case 2    prompts/claude_prompt_juliet_rust_case2.txt
#
# Usage (from anywhere; the script cds to the repo root, where the 'ghidra' MCP
# server is registered):
#   binaries/juliet-study/llm-driver.sh [--dry-run] [--force] <q1|q2c1|q2c2|all> [test-substring]
#
# Env:
#   MODEL=claude-opus-4-8   model id passed to --model; also names the output folders
#   RUN_TIMEOUT=90m         per-run wall-clock cap
#   RESTART_GHIDRA=1        restart the headless Ghidra server between runs
#
# Per run, inside the test's output directory:
#   transcript.jsonl   full stream-json session (every tool call; used for auditing)
#   run.json           Claude Code's final result: duration_ms, duration_api_ms,
#                      num_turns, total_cost_usd, usage (token counts), is_error
#   run_meta.json      driver-side facts: model, prompt hash, wall-clock start/end
#   audit.txt          (q2c2 only) any decompiler use found in the transcript

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO"

MODEL="${MODEL:-claude-opus-4-8}"
RUN_TIMEOUT="${RUN_TIMEOUT:-90m}"
RESTART_GHIDRA="${RESTART_GHIDRA:-1}"
BIN_DIR="binaries/juliet-study/bin"
GHIDRA_SERVER="ghidra-mcp-server"
# Transcripts live OUTSIDE each run's output dir: the model is told to populate and tidy
# its output dir, and a tidy run deletes the stream-json transcript (an "unexpected" file)
# that claude -p is writing into, losing the result event (tokens/time/cost). Keep it here,
# where the model can't see or delete it.
LOGDIR="$REPO/binaries/juliet-study/.runlogs"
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

# experiment -> prompt file | output root written in the prompt | our output root
spec() {
    case "$1" in
        q1)   echo "prompts/claude_prompt_juliet.txt|binaries/juliet-study/reconstructions/claude/|binaries/juliet-study/reconstructions/$MODEL/" ;;
        q2c1) echo "prompts/claude_prompt_juliet_rust.txt|binaries/juliet-study/translations/claude/|binaries/juliet-study/translations/case1/$MODEL/" ;;
        q2c2) echo "prompts/claude_prompt_juliet_rust_case2.txt|binaries/juliet-study/translations/case2/claude/|binaries/juliet-study/translations/case2/$MODEL/" ;;
        *) return 1 ;;
    esac
}

case "$WHICH" in
    all) EXPERIMENTS=(q1 q2c1 q2c2) ;;
    q1|q2c1|q2c2) EXPERIMENTS=("$WHICH") ;;
    *) sed -n '2,26p' "$0"; exit 2 ;;
esac

# Tools the session may use without prompting. Anything else is denied in -p mode.
ALLOWED="mcp__ghidra Bash Read Write Edit Glob Grep"
# Keep the model away from the answers: original sources and other runs' outputs.
# (Its own output root stays readable: Edit needs to read the files it wrote.)
DENY_COMMON=(
    "Read(./binaries/juliet-study/src/**)"
    "Read(./binaries/juliet-study/support/**)"
    "Read(./binaries/juliet-study/reconstructions/claude-opus-5-5/**)"
    "Read(./binaries/juliet-study/translations/case1/claude-opus-5-5/**)"
    "Read(./binaries/juliet-study/translations/case2/claude-opus-5-5/**)"
    "WebFetch" "WebSearch"
)

# Ctrl-C / kill: stop the running session and exit, instead of moving on to the
# next test. The interrupted run has no run.json, so the next invocation redoes it.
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

run_one() {
    local exp="$1" test="$2"
    local prompt_file old_root new_root
    IFS='|' read -r prompt_file old_root new_root <<<"$(spec "$exp")"
    local out="$new_root$test"
    local run_id="${MODEL}_${exp}_${test}"
    local transcript="$LOGDIR/$run_id.jsonl"

    if [[ -f "$out/run.json" && $FORCE == 0 ]] && ! grep -q '"is_error":true' "$out/run.json"; then
        echo "skip  $exp $test (done)"; return
    fi
    echo "run   $exp $test -> $out"
    [[ $DRY_RUN == 1 ]] && return

    # An unfinished earlier attempt leaves partial files; start from an empty dir
    # so this session can't build on them.
    rm -rf -- "$out"
    mkdir -p "$out"
    # Fill placeholders, point the output root at the model-specific folder, and
    # append a uniform isolation note (same text for every run and experiment).
    local prompt
    prompt="$(sed -e "s|REPLACE_WITH_BINARY_FILENAME|$test|g" \
                  -e "s|REPLACE_WITH_TEST_IDENTIFIER|$test|g" \
                  -e "s|$old_root|$new_root|g" "$prompt_file")
Run isolation
Create and use a new Ghidra project named $run_id under /projects/runs/. Do not open any other Ghidra project, and do not read any repository directory other than your own output directory and $BIN_DIR."

    local extra_deny=()
    # Case 2 forbids the decompiler. Block the dedicated tools here; decompiled_code
    # fields on other tools can't be blocked by name, so audit.txt checks for them.
    [[ "$exp" == q2c2 ]] && extra_deny=("mcp__ghidra__decompile_function" "mcp__ghidra__force_decompile")
    # Other experiments' outputs for this model are off limits too.
    local e o
    for e in q1 q2c1 q2c2; do
        [[ "$e" == "$exp" ]] && continue
        IFS='|' read -r _ _ o <<<"$(spec "$e")"
        extra_deny+=("Read(./$o**)")
    done

    restart_ghidra

    local started finished rc=0
    started="$(date -u +%FT%TZ)"
    # Run in the background and wait, so Ctrl-C reaches the trap right away
    # (timeout puts claude in its own process group, out of the terminal's reach).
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

    # The last stream-json event is the result record with timing, tokens and cost.
    grep '"type":"result"' "$transcript" | tail -n1 > "$out/run.json" || true
    [[ -s "$out/run.json" ]] || echo '{"is_error":true,"note":"no result event (timeout or crash)"}' > "$out/run.json"

    cat > "$out/run_meta.json" <<EOF
{
  "experiment": "$exp",
  "test_identifier": "$test",
  "model": "$MODEL",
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
    echo "done  $exp $test (exit $rc)"
}

mapfile -t TESTS < <(ls "$BIN_DIR" | grep -v '^MANIFEST$' | grep -- "$FILTER")
for exp in "${EXPERIMENTS[@]}"; do
    for test in "${TESTS[@]}"; do
        run_one "$exp" "$test"
    done
done
