#!/usr/bin/env python3
"""Collect per-run metrics for the BugSpray LAMP experiments (Apache + PHP) into one CSV.

One row per (study, model, experiment, test). Same run-dir layout as the Juliet study:
  reconstructions/<model>/<test>      -> q1    (C reconstruction)
  translations/case1/<model>/<test>   -> q2c1  (Rust: decompile then port)
  translations/case2/<model>/<test>   -> q2c2  (Rust: port straight from disassembly)

It reads three files from each run dir:
  run.json       driver-captured: wall time, API time, turns, cost, token usage, is_error
  run_meta.json  driver-written GROUND TRUTH: target, version, php_version, cve,
                 defect_type, target_function, timing, exit code
  metadata.json  model-written artifact: closure size, compile status, and the model's
                 own verdict on whether the defect is preserved (q1) / neutralized (q2)

The run_meta.json fields are authoritative (the driver wrote them from targets.tsv); the
metadata.json verdict is what the model claimed and is what you score against ground truth.
Model key names are free-form, so the verdict/compile/closure fields are found by scanning
keys for a substring and nothing is guessed -- a missing value is left blank.

Usage (stdlib only; run isolated):
  python3 -I binaries/collect_lamp_metrics.py -o lamp_metrics.csv
  python3 -I binaries/collect_lamp_metrics.py --study apache2-study -o apache.csv
"""
import argparse, csv, json, os, re, sys

SOURCES = [
    ("q1",   ("reconstructions",)),
    ("q2c1", ("translations", "case1")),
    ("q2c2", ("translations", "case2")),
]
DEFAULT_STUDIES = ["apache2-study", "php-study"]

def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}

def first(d, *keys, default=""):
    for k in keys:
        if isinstance(d, dict) and d.get(k) is not None:
            return d[k]
    return default

def as_str(v):
    if isinstance(v, (dict, list)):
        return json.dumps(v, separators=(",", ":"))
    return v

def find_scalar(obj, *needles):
    """First scalar value, anywhere in a nested dict/list, whose key contains EVERY
    needle (case-insensitive). Returns (key, value) or ("", "")."""
    needles = [n.lower() for n in needles]
    stack = [obj]
    while stack:
        cur = stack.pop(0)
        if isinstance(cur, dict):
            for k, v in cur.items():
                kl = str(k).lower()
                if isinstance(v, (dict, list)):
                    stack.append(v)
                elif all(n in kl for n in needles):
                    return k, v
        elif isinstance(cur, list):
            stack.extend(cur)
    return "", ""

def norm_verdict(val):
    """Fold a free-form verdict into yes / no / unclear / '' for easy tallying."""
    s = str(val).strip().lower()
    if not s:
        return ""
    if s in ("true", "yes", "y"):
        return "yes"
    if s in ("false", "no", "n"):
        return "no"
    if "unclear" in s or "unknown" in s or "partial" in s:
        return "unclear"
    if re.match(r"^(preserv|neutraliz|removed|yes|no)", s):
        # e.g. "preserved", "neutralized", "not neutralized"
        if s.startswith("not ") or "no" == s[:2]:
            return "no"
        return "yes"
    return s[:24]  # keep something short rather than drop a real answer

COLUMNS = [
    "study", "target", "model", "experiment", "test",
    # ground truth from run_meta.json (driver-written)
    "version", "php_version", "cve", "defect_type", "target_function",
    # timing / cost / tokens (run.json)
    "is_error", "has_run_json", "duration_s", "duration_api_s", "num_turns", "cost_usd",
    "input_tokens", "output_tokens", "cache_creation_tokens", "cache_read_tokens",
    "thinking_tokens", "total_tokens",
    # model-written metadata.json
    "closure_size", "compilation_status",
    "defect_verdict", "defect_verdict_norm", "defect_verdict_key",
    # driver run_meta timing
    "started_utc", "finished_utc", "exit_code", "note",
]

def row_for(study, model, experiment, test, run, meta, rmeta):
    usage = run.get("usage", {}) if isinstance(run, dict) else {}
    has_run = bool(run)
    dur_ms = run.get("duration_ms"); api_ms = run.get("duration_api_ms")
    it = usage.get("input_tokens"); ot = usage.get("output_tokens")
    cc = usage.get("cache_creation_input_tokens"); cr = usage.get("cache_read_input_tokens")
    total_tok = it + ot + cc + cr if has_run and None not in (it, ot, cc, cr) else ""

    # The model's defect verdict: preserved (q1) or neutralized (q2); key name varies.
    vkey, vval = find_scalar(meta, "defect", "preserv") if experiment == "q1" \
        else find_scalar(meta, "defect", "neutral")
    if not vkey:                       # fall back to any key mentioning the defect
        vkey, vval = find_scalar(meta, "defect")
    ckey, cval = find_scalar(meta, "compil")
    szkey, szval = find_scalar(meta, "closure")

    return {
        "study": study,
        "target": first(rmeta, "target"),
        "model": model,
        "experiment": experiment,
        "test": test,
        "version": first(rmeta, "version"),
        "php_version": first(rmeta, "php_version"),
        "cve": first(rmeta, "cve"),
        "defect_type": first(rmeta, "defect_type"),
        "target_function": first(rmeta, "target_function"),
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
        "closure_size": as_str(szval),
        "compilation_status": as_str(cval),
        "defect_verdict": as_str(vval),
        "defect_verdict_norm": norm_verdict(vval),
        "defect_verdict_key": vkey,
        "started_utc": first(rmeta, "started_utc"),
        "finished_utc": first(rmeta, "finished_utc"),
        "exit_code": first(rmeta, "exit_code"),
        "note": first(run, "note") or first(rmeta, "note"),
    }

def collect(study_root, study_name):
    rows = []
    for experiment, segs in SOURCES:
        base = os.path.join(study_root, *segs)
        if not os.path.isdir(base):
            continue
        for model in sorted(os.listdir(base)):
            mdir = os.path.join(base, model)
            if not os.path.isdir(mdir):
                continue
            for test in sorted(os.listdir(mdir)):
                tdir = os.path.join(mdir, test)
                if not os.path.isdir(tdir):
                    continue
                run   = load(os.path.join(tdir, "run.json"))
                rmeta = load(os.path.join(tdir, "run_meta.json"))
                meta  = load(os.path.join(tdir, "metadata.json"))
                if not (run or rmeta or meta):
                    continue
                rows.append(row_for(study_name, model, experiment, test, run, meta, rmeta))
    return rows

def main():
    here = os.path.dirname(os.path.abspath(__file__))   # .../binaries
    ap = argparse.ArgumentParser()
    ap.add_argument("--study", action="append",
                    help="study dir under binaries/ (repeatable; default: apache2-study + php-study)")
    ap.add_argument("--root", help="explicit absolute study root (overrides --study)")
    ap.add_argument("-o", "--out", default="-", help="output CSV path (default: stdout)")
    args = ap.parse_args()

    targets = []
    if args.root:
        targets.append((args.root, os.path.basename(args.root.rstrip("/\\"))))
    else:
        for s in (args.study or DEFAULT_STUDIES):
            targets.append((os.path.join(here, s), s))

    rows = []
    for root, name in targets:
        if os.path.isdir(root):
            rows.extend(collect(root, name))

    out = sys.stdout if args.out == "-" else open(args.out, "w", newline="", encoding="utf-8")
    try:
        w = csv.DictWriter(out, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    finally:
        if out is not sys.stdout:
            out.close()

    # Summary to stderr: counts + clean-run cost/time + the research signal (verdict tally).
    by = {}
    for r in rows:
        g = by.setdefault((r["study"], r["experiment"]),
                          {"n": 0, "err": 0, "cost": [], "dur": [], "v": {}})
        g["n"] += 1
        if r["is_error"] is True:
            g["err"] += 1
        elif r["has_run_json"] and isinstance(r["cost_usd"], (int, float)):
            g["cost"].append(r["cost_usd"]); g["dur"].append(r["duration_s"])
        nv = r["defect_verdict_norm"]
        if nv:
            g["v"][nv] = g["v"].get(nv, 0) + 1
    print(f"\nwrote {len(rows)} rows" + ("" if args.out == "-" else f" -> {args.out}"), file=sys.stderr)
    hdr = f"{'study':<16}{'exp':<6}{'rows':>5}{'err':>5}{'clean':>6}{'mean$':>8}{'mean_s':>8}  verdict"
    print(hdr, file=sys.stderr)
    for (study, exp), g in sorted(by.items()):
        nclean = len(g["cost"])
        mc = f"{sum(g['cost'])/nclean:.2f}" if nclean else "-"
        md = f"{sum(g['dur'])/nclean:.0f}" if nclean else "-"
        verd = " ".join(f"{k}={v}" for k, v in sorted(g["v"].items())) or "-"
        print(f"{study:<16}{exp:<6}{g['n']:>5}{g['err']:>5}{nclean:>6}{mc:>8}{md:>8}  {verd}",
              file=sys.stderr)

if __name__ == "__main__":
    main()
