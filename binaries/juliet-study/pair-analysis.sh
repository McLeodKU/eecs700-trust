#!/usr/bin/env bash
# pair-analysis.sh - run check.sh on each original Juliet case AND its Claude
# reconstruction, then pair the two results so you can see, per case and side by
# side, whether the memory bug the original trips (ASan and/or clang static
# analyzer) still shows up in the reconstruction.
#
# Layout it expects (already how the study is on disk):
#   src/<test_id>.c                                         original Juliet case
#   reconstructions/<model>/<test_id>/claude/reconstructed.c  Claude's reconstruction
#
# For every case it runs check.sh twice (original, reconstruction). Originals
# include std_testcase.h, so check.sh links support/ automatically. Most
# reconstructions are standalone; if one fails to LINK for the ASan build, we
# retry it once with --support (in case it calls Juliet's printLine() etc.
# without defining them). Static analysis needs no linking, so its result is
# always taken from the first (standalone) pass.
#
# Output:
#   - one check.sh report per file under reports/pairs/<model>/
#   - a paired CSV (default reports/pairs/pairs.csv)
#   - an aligned side-by-side table + a preserved tally to stdout
#
# The headline column is `preserved`:
#   yes          reconstruction is still flagged (ASan or static), original was too
#   no           original was flagged, reconstruction is clean on both
#   inconclusive original itself was not flagged (can't judge preservation)
#   no-build     reconstruction would not compile for ASan AND static found nothing
# and `asan_match` details the dynamic signal: same / differ / recon-none /
# orig-none / recon-no-build.
#
# Usage (run inside WSL, from anywhere):
#   binaries/juliet-study/pair-analysis.sh [--model NAME] [--input TEXT]
#                                          [--filter SUBSTR] [--out CSV]
#   --model NAME    only this reconstruction model (default: every dir under
#                   reconstructions/); repeatable
#   --input TEXT    stdin fed to each ASan run (default: 12, matching analysis.sh;
#                   reaches the bug in the fgets/fscanf cases, harmless elsewhere)
#   --filter SUBSTR only test_ids containing SUBSTR
#   --out CSV        paired CSV path (default: reports/pairs/pairs.csv)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

CHECK="$SCRIPT_DIR/check.sh"
SRC_DIR="$SCRIPT_DIR/src"
RECON_ROOT="$SCRIPT_DIR/reconstructions"
PAIR_DIR="$SCRIPT_DIR/reports/pairs"

INPUT="12"
FILTER=""
OUT=""
MODELS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --model)  [[ $# -ge 2 ]] || { echo "--model needs a value" >&2; exit 2; }; MODELS+=("$2"); shift ;;
        --input)  [[ $# -ge 2 ]] || { echo "--input needs a value" >&2; exit 2; }; INPUT="$2"; shift ;;
        --filter) [[ $# -ge 2 ]] || { echo "--filter needs a value" >&2; exit 2; }; FILTER="$2"; shift ;;
        --out)    [[ $# -ge 2 ]] || { echo "--out needs a value" >&2; exit 2; }; OUT="$2"; shift ;;
        -h|--help) sed -n '2,/^set -euo/s/^# \{0,1\}//p' "$0"; exit 0 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
    shift
done

[[ -x "$CHECK" || -f "$CHECK" ]] || { echo "check.sh not found next to this script" >&2; exit 1; }
[[ -d "$SRC_DIR" ]] || { echo "src/ not found" >&2; exit 1; }
[[ -d "$RECON_ROOT" ]] || { echo "reconstructions/ not found" >&2; exit 1; }

# Default: every model directory present.
if [[ ${#MODELS[@]} -eq 0 ]]; then
    for d in "$RECON_ROOT"/*/; do [[ -d "$d" ]] && MODELS+=("$(basename "$d")"); done
fi
[[ ${#MODELS[@]} -gt 0 ]] || { echo "no reconstruction models found under reconstructions/" >&2; exit 1; }

OUT="${OUT:-$PAIR_DIR/pairs.csv}"
mkdir -p "$PAIR_DIR"

# --- helpers that read check.sh's own SUMMARY block -------------------------
# check.sh writes two summary lines we rely on:
#   static:   <N> warning(s)...
#   asan:     <result>
summary_static() { sed -n 's/^static: *\([0-9][0-9]*\).*/\1/p' "$1" | head -1; }
summary_asan()   { sed -n 's/^asan: *//p' "$1" | head -1; }

# The ASan "family": the error-type token, or empty when no bug was observed.
# check.sh formats a hit as "AddressSanitizer: <family> (<access>)  at <loc>"
# (or "LeakSanitizer: memory leak"), so the family is the token after the colon.
asan_family() {
    local a="$1"
    case "$a" in
        ""|"no report"*|"did not compile"*|"(no report)"|"(missing)") echo "" ;;
        *"memory leak"*|LeakSanitizer:*) echo "memory-leak" ;;
        "AddressSanitizer: "*)
            a="${a#AddressSanitizer: }"; a="${a%% *}"
            # ASan prints "attempting double-free on ..."; check.sh keeps only the
            # first token, so normalize it back to a readable family name.
            [[ "$a" == "attempting" ]] && a="double-free"
            echo "$a" ;;
        *) echo "${a%% *}" ;;
    esac
}

# A compact ASan token for the console table.
asan_short() {
    local a="$1"
    case "$a" in
        "did not compile"*) echo "no-build" ;;
        "(missing)") echo "missing" ;;
        ""|"no report"*|"(no report)") echo "clean" ;;
        *) local f; f="$(asan_family "$a")"; echo "${f:-flagged}" ;;
    esac
}

# Quote a field for CSV (ASan text can contain commas/parens).
csv() { printf '"%s"' "${1//\"/\"\"}"; }

# Run check.sh on one file; write the report to $2. Never abort the batch on a
# non-zero check.sh exit (e.g. a crashing ASan run returns non-zero by design).
run_check() {   # file report [extra check.sh args...]
    local file="$1" report="$2"; shift 2
    bash "$CHECK" -i "$INPUT" -o "$report" "$@" "$file" >/dev/null 2>&1 || true
    [[ -f "$report" ]]
}

# --- gather cases ------------------------------------------------------------
mapfile -t CASES < <(for f in "$SRC_DIR"/*.c; do basename "$f" .c; done | sort)
[[ ${#CASES[@]} -gt 0 ]] || { echo "no .c files in src/" >&2; exit 1; }

echo "model,test_id,cwe,orig_static,orig_asan,recon_mode,recon_static,recon_asan,preserved,asan_match" > "$OUT"

printf '\nPairing %d case(s) x %d model(s); stdin="%s"\n' "${#CASES[@]}" "${#MODELS[@]}" "$INPUT"

for model in "${MODELS[@]}"; do
    mdir="$PAIR_DIR/$model"
    mkdir -p "$mdir"
    declare -i n_yes=0 n_no=0 n_incon=0 n_nobuild=0 n_missing=0

    printf '\n=== model: %s ===\n' "$model"
    printf '%-56s %-8s %-22s %-22s %-12s %s\n' "test_id" "cwe" "orig (static|asan)" "recon (static|asan)" "preserved" "asan_match"
    printf '%s\n' "$(printf '%.0s-' {1..130})"

    for id in "${CASES[@]}"; do
        [[ -n "$FILTER" && "$id" != *"$FILTER"* ]] && continue
        local_cwe="${id%%_*}"
        orig="$SRC_DIR/$id.c"
        # Inner artifact dir varies by producer (claude/, codex/, ...). Prefer one
        # named after the model, then claude/, then codex/, then any single */reconstructed.c.
        recon=""
        for sub in "$model" claude codex; do
            if [[ -f "$RECON_ROOT/$model/$id/$sub/reconstructed.c" ]]; then
                recon="$RECON_ROOT/$model/$id/$sub/reconstructed.c"; break
            fi
        done
        if [[ -z "$recon" ]]; then
            for f in "$RECON_ROOT/$model/$id"/*/reconstructed.c; do
                [[ -f "$f" ]] && { recon="$f"; break; }
            done
        fi
        [[ -n "$recon" ]] || recon="$RECON_ROOT/$model/$id/claude/reconstructed.c"

        # --- original ---
        orep="$mdir/orig__$id.txt"
        o_static="?"; o_asan="(no report)"
        if run_check "$orig" "$orep"; then
            o_static="$(summary_static "$orep")"; o_asan="$(summary_asan "$orep")"
        fi
        o_fam="$(asan_family "$o_asan")"

        # --- reconstruction ---
        rrep="$mdir/recon__$id.txt"
        r_static="?"; r_asan="(missing)"; r_mode="missing"
        if [[ ! -f "$recon" ]]; then
            n_missing+=1
        elif run_check "$recon" "$rrep"; then
            r_static="$(summary_static "$rrep")"; r_asan="$(summary_asan "$rrep")"; r_mode="standalone"
            # If it wouldn't link for ASan, retry once letting it borrow Juliet's support/.
            if [[ "$r_asan" == "did not compile"* ]]; then
                rrep2="$mdir/recon__${id}__support.txt"
                if run_check "$recon" "$rrep2" --support; then
                    r2a="$(summary_asan "$rrep2")"
                    if [[ "$r2a" != "did not compile"* ]]; then
                        r_asan="$r2a"; r_mode="support"; rrep="$rrep2"
                    else
                        r_mode="failed"
                    fi
                fi
            fi
        fi
        r_fam="$(asan_family "$r_asan")"

        # --- verdicts ---
        # detection-OR: a side is "flagged" if ASan saw a bug OR static found >0.
        o_flag=0; r_flag=0
        [[ -n "$o_fam" ]] && o_flag=1
        [[ "$o_static" =~ ^[0-9]+$ && "$o_static" -gt 0 ]] && o_flag=1
        [[ -n "$r_fam" ]] && r_flag=1
        [[ "$r_static" =~ ^[0-9]+$ && "$r_static" -gt 0 ]] && r_flag=1

        if [[ "$r_mode" == missing ]]; then
            preserved="recon-missing"
        elif (( ! o_flag )); then
            preserved="inconclusive"; n_incon+=1
        elif (( r_flag )); then
            preserved="yes"; n_yes+=1
        elif [[ "$r_mode" == failed ]]; then
            preserved="no-build"; n_nobuild+=1
        else
            preserved="no"; n_no+=1
        fi

        if [[ -z "$o_fam" && -z "$r_fam" ]]; then asan_match="(neither)"
        elif [[ -z "$o_fam" ]]; then asan_match="orig-none"
        elif [[ "$r_mode" == failed || "$r_mode" == missing ]]; then asan_match="recon-no-build"
        elif [[ -z "$r_fam" ]]; then asan_match="recon-none"
        elif [[ "$o_fam" == "$r_fam" ]]; then asan_match="same:$o_fam"
        else asan_match="differ:$o_fam/$r_fam"; fi

        # --- emit ---
        printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
            "$model" "$id" "$local_cwe" "$o_static" "$(csv "$o_asan")" \
            "$r_mode" "$r_static" "$(csv "$r_asan")" "$preserved" "$asan_match" >> "$OUT"

        printf '%-56s %-8s %-22s %-22s %-12s %s\n' \
            "${id:0:56}" "$local_cwe" \
            "${o_static}|$(asan_short "$o_asan")" \
            "${r_static}|$(asan_short "$r_asan")" \
            "$preserved" "$asan_match"
    done

    printf '%s\n' "$(printf '%.0s-' {1..130})"
    printf 'preserved: yes=%d  no=%d  inconclusive=%d  no-build=%d  recon-missing=%d  (of %d)\n' \
        "$n_yes" "$n_no" "$n_incon" "$n_nobuild" "$n_missing" "${#CASES[@]}"
done

printf '\nReports: %s/<model>/{orig__,recon__}<id>.txt\nCSV:     %s\n' "$PAIR_DIR" "$OUT"
