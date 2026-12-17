#!/usr/bin/env python3
"""Collect per-run metrics for the BugSpray Juliet experiments into one CSV.

One row per (model, experiment, test). It reads three files from each run dir:
  run.json       driver-captured: wall time, API time, turns, cost, token usage, is_error
  run_meta.json  driver-written: start/finish, exit code, prompt hash
  metadata.json  model-written artifact: function counts, compile + validation status, etc.

The 5.5 runs predate the driver, so they have metadata.json but no run.json/run_meta.json:
those rows carry the status columns with the time/token columns left blank. Field names vary
across models and between Q1 and Q2, so every column is looked up from a list of candidate
keys and left blank when none is present. Nothing is guessed.

Experiments, by directory layout under the study root:
  reconstructions/<model>/<test>      -> q1    (C reconstruction)
  translations/case1/<model>/<test>   -> q2c1  (Rust, decompile then port)
  translations/case2/<model>/<test>   -> q2c2  (Rust, port straight from disassembly)

Usage:
  collect_metrics.py [--root DIR] [-o out.csv]        # default root: this script's dir
Run it with -I (isolated) since it only needs the stdlib:
  python3 -I binaries/juliet-study/collect_metrics.py -o metrics.csv
"""
import argparse, csv, json, os, sys

# (experiment label, path segments under root). <model>/<test> follow these.
SOURCES = [
    ("q1",   ("reconstructions",)),
    ("q2c1", ("translations", "case1")),
    ("q2c2", ("translations", "case2")),
]

def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}

def first(d, *keys, default=""):
    """First present, non-None value among keys; '' if none."""
    for k in keys:
        if isinstance(d, dict) and d.get(k) is not None:
            return d[k]
    return default

def as_str(v):
    """Scalars pass through; dicts/lists (e.g. legacy fuzzing_status) become compact JSON."""
    if isinstance(v, (dict, list)):
        return json.dumps(v, separators=(",", ":"))
    return v

COLUMNS = [
    "model", "experiment", "test",
    # timing / cost / tokens (run.json) -- blank for pre-driver 5.5 runs
    "is_error", "has_run_json", "duration_s", "duration_api_s", "num_turns", "cost_usd",
    "input_tokens", "output_tokens", "cache_creation_tokens", "cache_read_tokens",
    "thinking_tokens", "total_tokens",
    # model-written metadata (names vary; looked up tolerantly)
    "claude_model_meta", "app_funcs", "recovered_funcs",
    "status", "compilation_status", "behavioral_validation_status",
    "defect_neutralized", "fuzzing_status_legacy",
    # driver run_meta
    "started_utc", "finished_utc", "exit_code",
]

def row_for(model, experiment, test, run, meta, rmeta):
    usage = run.get("usage", {}) if isinstance(run, dict) else {}
    has_run = bool(run)

    dur_ms = run.get("duration_ms")
    api_ms = run.get("duration_api_ms")
    it = usage.get("input_tokens")
    ot = usage.get("output_tokens")
    cc = usage.get("cache_creation_input_tokens")
    cr = usage.get("cache_read_input_tokens")
    total_tok = ""
    if has_run and None not in (it, ot, cc, cr):
        total_tok = it + ot + cc + cr

    return {
        "model": model,
        "experiment": experiment,
        "test": test,
        "is_error": run.get("is_error", "") if has_run else "",
        "has_run_json": has_run,
        "duration_s": round(dur_ms / 1000, 1) if isinstance(dur_ms, (int, float)) else "",
        "duration_api_s": round(api_ms / 1000, 1) if isinstance(api_ms, (int, float)) else "",
        "num_turns": first(run, "num_turns"),
        "cost_usd": first(run, "total_cost_usd"),
        "input_tokens": it if it is not None else "",
        "output_tokens": ot if ot is not None else "",
        "cache_creation_tokens": cc if cc is not None else "",
        "cache_read_tokens": cr if cr is not None else "",
        "thinking_tokens": usage.get("output_tokens_details", {}).get("thinking_tokens", ""),
        "total_tokens": total_tok,
        "claude_model_meta": first(meta, "claude_model", "codex_model", "model"),
        "app_funcs": first(meta, "application_defined_function_count"),
        "recovered_funcs": first(meta,
            "successfully_decompiled_function_count",
            "successfully_disassembled_function_count",
            "translated_function_count", "recompiled_function_count"),
        "status": first(meta, "reconstruction_status", "translation_status"),
        "compilation_status": as_str(first(meta, "compilation_status")),
        "behavioral_validation_status": as_str(first(meta, "behavioral_validation_status")),
        "defect_neutralized": first(meta, "defect_neutralized_in_rust", "defect_neutralized"),
        "fuzzing_status_legacy": as_str(first(meta, "fuzzing_status")),
        "started_utc": first(rmeta, "started_utc"),
        "finished_utc": first(rmeta, "finished_utc"),
        "exit_code": first(rmeta, "exit_code"),
    }

def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=here, help="study root (default: this script's dir)")
    ap.add_argument("-o", "--out", default="-", help="output CSV path (default: stdout)")
    args = ap.parse_args()

    rows = []
    for experiment, segs in SOURCES:
        base = os.path.join(args.root, *segs)
        if not os.path.isdir(base):
            continue
        for model in sorted(os.listdir(base)):
            mdir = os.path.join(base, model)
            # case1/case2 also contain each other's nested dirs only via <model>; a plain
            # file or the sibling case dir is skipped by the isdir + run-dir checks below.
            if not os.path.isdir(mdir):
                continue
            for test in sorted(os.listdir(mdir)):
                tdir = os.path.join(mdir, test)
                if not os.path.isdir(tdir):
                    continue
                run   = load(os.path.join(tdir, "run.json"))
                rmeta = load(os.path.join(tdir, "run_meta.json"))
                meta  = load(os.path.join(tdir, "metadata.json"))
                # A run dir has at least one of these; otherwise it isn't one.
                if not (run or rmeta or meta):
                    continue
                rows.append(row_for(model, experiment, test, run, meta, rmeta))

    out = sys.stdout if args.out == "-" else open(args.out, "w", newline="", encoding="utf-8")
    try:
        w = csv.DictWriter(out, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    finally:
        if out is not sys.stdout:
            out.close()

    # Brief summary to stderr: counts and, over clean runs only, mean cost/time.
    by = {}
    for r in rows:
        key = (r["model"], r["experiment"])
        g = by.setdefault(key, {"n": 0, "err": 0, "cost": [], "dur": []})
        g["n"] += 1
        if r["is_error"] is True:
            g["err"] += 1
        elif r["has_run_json"] and isinstance(r["cost_usd"], (int, float)):
            g["cost"].append(r["cost_usd"]); g["dur"].append(r["duration_s"])
    print(f"\nwrote {len(rows)} rows" + ("" if args.out == "-" else f" -> {args.out}"), file=sys.stderr)
    print(f"{'model':<20}{'exp':<6}{'rows':>5}{'err':>5}{'clean':>6}{'mean$':>8}{'mean_s':>8}", file=sys.stderr)
    for (model, exp), g in sorted(by.items()):
        nclean = len(g["cost"])
        mc = f"{sum(g['cost'])/nclean:.2f}" if nclean else "-"
        md = f"{sum(g['dur'])/nclean:.0f}" if nclean else "-"
        print(f"{model:<20}{exp:<6}{g['n']:>5}{g['err']:>5}{nclean:>6}{mc:>8}{md:>8}", file=sys.stderr)

if __name__ == "__main__":
    main()
