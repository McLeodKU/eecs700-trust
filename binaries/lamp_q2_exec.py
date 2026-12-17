#!/usr/bin/env python3
"""BugSpray Q2 (LAMP: Apache + PHP) execution analysis.

Unlike the Juliet ports, the LAMP Q2 Rust ports are function SLICES wrapped in a
fixed, benign self-test `main` (hardcoded sample inputs; they read no stdin/argv),
and there is no runnable "original" program to diff against (the C side is a slice).
So this is a Rust-side "does it run + how fast" check, which is exactly the
runtime/"fuzzing" signal we want here:

  compile       cargo build --release of the port          (ok / fail / missing)
  runs_clean    the self-test harness exits 0, no panic     (the "it runs -> pass")
  run_ms_*      median/min/stdev wall time over --reps runs  (startup-dominated; a
                ceiling on what micro-timing shows, not a throughput benchmark)
  tests_*       `cargo test --release` pass/total           (bonus functional signal)

Ground truth (version/cve/defect_type/target_function) comes from run_meta.json and
the LLM generation metrics (gen time/cost/tokens) from run.json, so one row carries
the full per-case picture and the rollup averages them per (study, experiment).

MEANT TO RUN INSIDE the localhost/juliet-study container (it has cargo + python3),
with the repo mounted and the working dir at binaries/. The lamp-q2-analyze.sh
wrapper launches it that way. Stdlib only; run with `python3 -I`.

Usage:
  python3 -I lamp_q2_exec.py [--reps N] [--timeout S] [--no-tests]
        [--study apache2-study|php-study ...] [--model NAME ...]
        [--exp case1|case2 ...] [--filter SUBSTR] [--out-dir DIR]
"""
import argparse, csv, json, os, re, statistics, subprocess, sys
from time import perf_counter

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

def crate_name(proj):
    """Prefer the [[bin]] name, else [package] name, from Cargo.toml."""
    pkg = binname = None
    section = None
    try:
        with open(os.path.join(proj, "Cargo.toml"), encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s.startswith("["):
                    section = s
                    continue
                m = re.match(r'name\s*=\s*"([^"]+)"', s)
                if m:
                    if section == "[[bin]]":
                        binname = m.group(1)
                    elif section == "[package]":
                        pkg = m.group(1)
    except OSError:
        pass
    return binname or pkg

def release_bin(proj):
    """Path to the built release binary, by crate name or by scanning."""
    rel = os.path.join(proj, "target", "release")
    name = crate_name(proj)
    if name:
        p = os.path.join(rel, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    if os.path.isdir(rel):
        for f in sorted(os.listdir(rel)):
            p = os.path.join(rel, f)
            if "." in f:                      # skip .d / .json / dirs
                continue
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p
    return None

def cargo(args_list, timeout):
    try:
        r = subprocess.run(["cargo", *args_list], capture_output=True, timeout=timeout)
        return r.returncode, (r.stdout or b""), (r.stderr or b"")
    except subprocess.TimeoutExpired:
        return None, b"", b"TIMEOUT"
    except OSError as e:
        return None, b"", str(e).encode()

def run_once(binpath, timeout, capture):
    try:
        r = subprocess.run(
            [binpath], stdin=subprocess.DEVNULL,
            stdout=(subprocess.PIPE if capture else subprocess.DEVNULL),
            stderr=(subprocess.PIPE if capture else subprocess.DEVNULL),
            timeout=timeout)
        return r.returncode, (r.stdout or b""), (r.stderr or b"")
    except subprocess.TimeoutExpired:
        return None, b"", b"TIMEOUT"
    except OSError as e:
        return None, b"", str(e).encode()

def timed(binpath, reps, timeout):
    xs = []
    for _ in range(reps):
        t = perf_counter()
        run_once(binpath, timeout, capture=False)
        xs.append((perf_counter() - t) * 1000.0)
    if not xs:
        return {}
    return {"median": round(statistics.median(xs), 3), "min": round(min(xs), 3),
            "stdev": round(statistics.pstdev(xs), 3) if len(xs) > 1 else 0.0}

TEST_RE = re.compile(rb"test result:\s*\w+\.\s*(\d+)\s+passed;\s*(\d+)\s+failed")

def parse_tests(out, err):
    """Sum passed/failed across cargo test's result lines."""
    passed = failed = 0
    seen = False
    for blob in (out, err):
        for m in TEST_RE.finditer(blob):
            seen = True
            passed += int(m.group(1)); failed += int(m.group(2))
    return (passed, failed, seen)

COLUMNS = ["study", "model", "experiment", "test", "version", "cve",
           "defect_type", "target_function", "compile", "runs_clean", "panicked",
           "run_ms_median", "run_ms_min", "run_ms_stdev",
           "tests_passed", "tests_total", "tests_result",
           "gen_duration_s", "gen_cost_usd", "gen_total_tokens"]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=50, help="timing repetitions (default 50)")
    ap.add_argument("--timeout", type=float, default=10.0, help="per-run seconds (default 10)")
    ap.add_argument("--no-tests", action="store_true", help="skip cargo test")
    ap.add_argument("--study", action="append", help="study dir(s); default: apache2-study + php-study")
    ap.add_argument("--model", action="append", help="model dir(s); default: all present")
    ap.add_argument("--exp", action="append", choices=["case1", "case2"], help="default: both")
    ap.add_argument("--filter", default="", help="only test_ids containing this substring")
    ap.add_argument("--out-dir", default="lamp_reports/q2", help="output dir")
    args = ap.parse_args()

    if not os.path.isdir("apache2-study") and not os.path.isdir("php-study"):
        sys.exit("run this from binaries/ (apache2-study/ and php-study/ not found)")

    studies = args.study or DEFAULT_STUDIES
    exps = args.exp or ["case1", "case2"]
    os.makedirs(args.out_dir, exist_ok=True)
    out_path = os.path.join(args.out_dir, "exec_summary.csv")

    rows = []
    rollup = {}
    for study in studies:
        for exp in exps:
            base = os.path.join(study, "translations", exp)
            if not os.path.isdir(base):
                continue
            models = args.model or sorted(
                d for d in os.listdir(base) if os.path.isdir(os.path.join(base, d)))
            for model in models:
                mdir = os.path.join(base, model)
                if not os.path.isdir(mdir):
                    continue
                for test in sorted(os.listdir(mdir)):
                    if args.filter and args.filter not in test:
                        continue
                    tdir = os.path.join(mdir, test)
                    proj = os.path.join(tdir, "claude")
                    if not os.path.isdir(tdir):
                        continue
                    print(f"[{study}/{exp}/{model}] {test}", file=sys.stderr)

                    rmeta = load(os.path.join(tdir, "run_meta.json"))
                    run = load(os.path.join(tdir, "run.json"))
                    row = {c: "" for c in COLUMNS}
                    row.update(study=study, model=model, experiment=exp, test=test,
                               version=first(rmeta, "version"), cve=first(rmeta, "cve"),
                               defect_type=first(rmeta, "defect_type"),
                               target_function=first(rmeta, "target_function"))
                    if run:
                        u = run.get("usage", {})
                        dms = run.get("duration_ms")
                        row["gen_duration_s"] = round(dms / 1000, 1) if isinstance(dms, (int, float)) else ""
                        row["gen_cost_usd"] = run.get("total_cost_usd", "")
                        toks = [u.get(k) for k in ("input_tokens", "output_tokens",
                                "cache_creation_input_tokens", "cache_read_input_tokens")]
                        row["gen_total_tokens"] = sum(toks) if all(isinstance(t, int) for t in toks) else ""

                    toml = os.path.abspath(os.path.join(proj, "Cargo.toml"))
                    if not os.path.isfile(toml):
                        row["compile"] = "missing"
                        rows.append(row); continue

                    rc, _o, e = cargo(["build", "--release", "--quiet", "--manifest-path", toml], 300)
                    if rc != 0:
                        last = e.decode("utf-8", "replace").strip().splitlines()
                        row["compile"] = ("fail: " + (last[-1] if last else f"rc={rc}"))[:60]
                        rows.append(row); continue
                    row["compile"] = "ok"

                    binp = release_bin(proj)
                    if not binp:
                        row["compile"] = "ok-but-no-binary"
                        rows.append(row); continue

                    rc, _out, err = run_once(binp, args.timeout, capture=True)
                    panicked = (rc == 101) or (b"panicked" in err)
                    row["panicked"] = "yes" if panicked else "no"
                    row["runs_clean"] = "yes" if (rc == 0 and not panicked) else "no"
                    t = timed(binp, args.reps, args.timeout)
                    row["run_ms_median"] = t.get("median", "")
                    row["run_ms_min"] = t.get("min", "")
                    row["run_ms_stdev"] = t.get("stdev", "")

                    if not args.no_tests:
                        trc, tout, terr = cargo(["test", "--release", "--quiet",
                                                 "--manifest-path", toml], args.timeout + 120)
                        passed, failed, seen = parse_tests(tout, terr)
                        if seen:
                            row["tests_passed"] = passed
                            row["tests_total"] = passed + failed
                            row["tests_result"] = "pass" if (trc == 0 and failed == 0) else "fail"
                        else:
                            row["tests_result"] = "none"

                    rows.append(row)
                    g = rollup.setdefault((study, exp),
                        {"n": 0, "built": 0, "clean": 0, "rt": [], "cost": [], "tok": []})
                    g["n"] += 1
                    if row["compile"] == "ok": g["built"] += 1
                    if row["runs_clean"] == "yes": g["clean"] += 1
                    if isinstance(row["run_ms_median"], (int, float)): g["rt"].append(row["run_ms_median"])
                    if isinstance(row["gen_cost_usd"], (int, float)): g["cost"].append(row["gen_cost_usd"])
                    if isinstance(row["gen_total_tokens"], (int, float)): g["tok"].append(row["gen_total_tokens"])

    with open(out_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS); w.writeheader(); w.writerows(rows)

    def mean(xs): return round(sum(xs) / len(xs), 3) if xs else "-"
    print(f"\nwrote {len(rows)} rows -> {out_path}", file=sys.stderr)
    hdr = (f"{'study':<15}{'exp':<7}{'cases':>6}{'built':>7}{'runs_clean':>12}"
           f"{'run_ms_avg':>12}{'gen$avg':>9}{'gentok_avg':>12}")
    print("\n" + hdr, file=sys.stderr)
    for (study, exp), g in sorted(rollup.items()):
        print(f"{study:<15}{exp:<7}{g['n']:>6}{str(g['built'])+'/'+str(g['n']):>7}"
              f"{str(g['clean'])+'/'+str(g['n']):>12}{mean(g['rt']):>12}"
              f"{mean(g['cost']):>9}{mean(g['tok']):>12}", file=sys.stderr)

if __name__ == "__main__":
    main()
