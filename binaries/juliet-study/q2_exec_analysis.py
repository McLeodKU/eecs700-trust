#!/usr/bin/env python3
"""BugSpray Q2 (Juliet) execution analysis: for each case, build the Claude Rust
translation, run it and the original C binary over a shared edge-input set, and
report (a) program runtime, (b) C-vs-Rust behavioral equivalence, (c) the LLM
generation cost already recorded per run.

MEANT TO RUN INSIDE the localhost/juliet-study container (it needs `cargo`), with
the repo mounted and the working dir at binaries/juliet-study/. The q2-analyze.sh
wrapper launches it that way. It is stdlib-only; run it with `python3 -I`.

Layout it reads:
  src/<case>.c                                           the 20 case names
  bin/<case>                                             original stripped ELF (C)
  translations/<case1|case2>/<model>/<case>/claude/      a Cargo project (Rust port)
      Cargo.toml, src/main.rs, run.json (LLM metrics)

Per (model x {case1,case2} x case):
  1. `cargo build --release` the Rust project (idempotent). Record compile ok/fail.
  2. Behavior: run orig C and Rust on each edge input, diff stdout, and classify:
       match         same stdout, both exit 0            (functional fidelity)
       rust-panic    Rust aborted/panicked where C did not  (BUG NEUTRALIZED)
       orig-crash    C died on a signal, Rust did not
       mismatch      both ran but produced different output
       timeout       one side did not terminate in time
  3. Runtime: pick the first "match" input (benign, both clean) and time BOTH
     sides on it over --reps repetitions; report median/min/stdev in ms. These
     are tiny programs, so the number is process-startup-dominated -- labeled as
     such, it is a ceiling on what micro-timing can show, not a hot-loop benchmark.
  4. LLM generation metrics pulled from the translation's run.json.

Two CSVs are written (default under reports/q2/):
  exec_detail.csv    one row per (model, exp, case, input)
  exec_summary.csv   one row per (model, exp, case) + the rollup is printed to stderr

Usage:
  python3 -I q2_exec_analysis.py [--reps N] [--filter SUBSTR]
                                 [--model NAME ...] [--exp case1|case2 ...]
                                 [--out-dir DIR] [--timeout SECS]
"""
import argparse, csv, json, os, re, statistics, subprocess, sys
from time import perf_counter

# Benign + boundary + bug-triggering. Index/length-driven CWE cases read one value
# from stdin; small in-range values are benign, >= array size trips the flaw, and
# the non-numeric / empty / negative entries exercise the error paths.
DEFAULT_INPUTS = ["", "0", "5", "9", "10", "99", "-1", "abc"]

def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}

def rust_bin_path(proj):
    """Locate the release binary. Cargo names it after the [[bin]] `name` when one
    is given, otherwise the [package] name (hyphens -> underscores). Falls back to
    the lone executable in target/release so a renamed binary is still found."""
    rel = os.path.join(proj, "target", "release")
    pkg = bin_name = None
    section = None
    try:
        with open(os.path.join(proj, "Cargo.toml"), encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s.startswith("["):
                    section = s
                    continue
                m = re.match(r'name\s*=\s*"([^"]+)"', s)
                if not m:
                    continue
                if section == "[package]":
                    pkg = m.group(1)
                elif section == "[[bin]]" and bin_name is None:
                    bin_name = m.group(1)
    except OSError:
        pass
    for n in (bin_name, pkg):
        if not n:
            continue
        for cand in (n, n.replace("-", "_")):
            p = os.path.join(rel, cand)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p
    try:
        exe = [os.path.join(rel, f) for f in os.listdir(rel)]
    except OSError:
        return None
    exe = [p for p in exe if os.path.isfile(p) and os.access(p, os.X_OK) and not p.endswith(".d")]
    return exe[0] if len(exe) == 1 else None

def cargo_build(proj):
    """Return (ok, note). Release build; idempotent/incremental."""
    toml = os.path.abspath(os.path.join(proj, "Cargo.toml"))
    if not os.path.isfile(toml):
        return False, "no Cargo.toml"
    try:
        r = subprocess.run(
            ["cargo", "build", "--release", "--quiet", "--manifest-path", toml],
            capture_output=True, timeout=300)
    except subprocess.TimeoutExpired:
        return False, "build timeout"
    except OSError as e:
        return False, f"cargo missing? {e}"
    if r.returncode != 0:
        last = (r.stderr or b"").decode("utf-8", "replace").strip().splitlines()
        return False, (last[-1] if last else f"build rc={r.returncode}")
    return True, ""

def run_prog(binpath, inp, timeout, capture):
    """Return (rc, stdout_bytes, stderr_bytes). rc<0 means killed by signal -rc;
    rc is None on timeout. Feeds `inp` + newline on stdin, then closes it."""
    try:
        r = subprocess.run(
            [binpath], input=(inp + "\n").encode(),
            stdout=(subprocess.PIPE if capture else subprocess.DEVNULL),
            stderr=(subprocess.PIPE if capture else subprocess.DEVNULL),
            timeout=timeout)
        return r.returncode, (r.stdout or b""), (r.stderr or b"")
    except subprocess.TimeoutExpired:
        return None, b"", b"TIMEOUT"
    except OSError as e:
        return None, b"", str(e).encode()

def is_rust_panic(rc, stderr):
    # Rust panic prints "panicked" to stderr; it exits 101 when unwinding or
    # raises SIGABRT (rc == -6) under panic=abort. The banner is the reliable
    # tell, so a bare SIGABRT without it is treated as a hard crash, not a panic.
    return rc == 101 or b"panicked" in stderr

# Observable per-input outcomes (no over-claiming -- interpretation is in the summary):
#   match               both ran cleanly, identical stdout            (functional fidelity)
#   mismatch            both ran cleanly, different stdout            (translation infidelity)
#   orig-crash          C died on a signal, Rust ran clean            (bug gone in Rust)
#   neutralized-panic   C died on a signal, Rust panicked safely      (bug caught by Rust)
#   rust-panic          C ran clean, Rust panicked                    (Rust caught a latent/UB path)
#   rust-crash          Rust died on a signal (not a panic)           (BUG SURVIVED as UB in Rust)
#   timeout             a side did not terminate
#   nondet              both ran clean but stdout is not reproducible  (defect read -> Q1 adjudicates)
# `nondet` is assigned by a reproducibility probe in the run loop, not by classify():
# a use-after-free / underread emits indeterminate bytes, so byte-equality is void.
def classify(rc_o, out_o, err_o, rc_r, out_r, err_r):
    if rc_o is None or rc_r is None:
        return "timeout"
    r_panic = is_rust_panic(rc_r, err_r)
    r_crash = rc_r < 0 and not r_panic
    o_crash = rc_o < 0
    if r_crash:
        return "rust-crash"
    if o_crash and r_panic:
        return "neutralized-panic"
    if o_crash:
        return "orig-crash"
    if r_panic:
        return "rust-panic"
    return "match" if out_o == out_r else "mismatch"

def timed(binpath, inp, reps, timeout):
    xs = []
    for _ in range(reps):
        t = perf_counter()
        run_prog(binpath, inp, timeout, capture=False)
        xs.append((perf_counter() - t) * 1000.0)
    if not xs:
        return {}
    return {
        "median_ms": round(statistics.median(xs), 3),
        "min_ms": round(min(xs), 3),
        "stdev_ms": round(statistics.pstdev(xs), 3) if len(xs) > 1 else 0.0,
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=100, help="timing repetitions (default 100)")
    ap.add_argument("--timeout", type=float, default=5.0, help="per-run seconds (default 5)")
    ap.add_argument("--filter", default="", help="only test_ids containing this substring")
    ap.add_argument("--model", action="append", help="model dir(s); default: all present")
    ap.add_argument("--exp", action="append", choices=["case1", "case2"],
                    help="experiment(s); default: both")
    ap.add_argument("--inputs", help="comma-separated stdin values (default edge set)")
    ap.add_argument("--out-dir", default="reports/q2", help="output dir (default reports/q2)")
    args = ap.parse_args()

    root = os.getcwd()
    src_dir, bin_dir, tr_root = "src", "bin", "translations"
    if not (os.path.isdir(src_dir) and os.path.isdir(tr_root)):
        sys.exit("run this from binaries/juliet-study/ (src/ and translations/ not found)")

    inputs = args.inputs.split(",") if args.inputs else DEFAULT_INPUTS
    exps = args.exp or ["case1", "case2"]
    cases = sorted(os.path.splitext(f)[0] for f in os.listdir(src_dir) if f.endswith(".c"))

    os.makedirs(args.out_dir, exist_ok=True)
    detail_path = os.path.join(args.out_dir, "exec_detail.csv")
    summary_path = os.path.join(args.out_dir, "exec_summary.csv")

    detail_cols = ["model", "experiment", "test", "input", "orig_rc", "rust_rc",
                   "outputs_equal", "classification"]
    summary_cols = ["model", "experiment", "test", "compile", "n_inputs",
                    "match", "mismatch", "orig_crash", "neutralized_panic",
                    "rust_panic", "rust_crash", "timeout", "nondet",
                    "fidelity_pct", "neutralized", "bug_survived",
                    "orig_ms_median", "rust_ms_median", "runtime_ratio",
                    "timing_input", "gen_duration_s", "gen_cost_usd", "gen_total_tokens"]

    detail_rows, summary_rows = [], []
    rollup = {}  # (model,exp) -> accumulators

    for exp in exps:
        base = os.path.join(tr_root, exp)
        if not os.path.isdir(base):
            continue
        models = args.model or sorted(
            d for d in os.listdir(base) if os.path.isdir(os.path.join(base, d)))
        for model in models:
            for case in cases:
                if args.filter and args.filter not in case:
                    continue
                case_dir = os.path.join(base, model, case)
                # Inner artifact dir holds the Cargo project; it is "claude",
                # "codex", or the model name depending on who produced it.
                proj = os.path.join(case_dir, "claude")
                for _inner in (model, "codex", "claude"):
                    _p = os.path.join(case_dir, _inner)
                    if os.path.isfile(os.path.join(_p, "Cargo.toml")):
                        proj = _p
                        break
                orig = os.path.abspath(os.path.join(bin_dir, case))
                print(f"[{exp}/{model}] {case}", file=sys.stderr)

                srow = {c: "" for c in summary_cols}
                srow.update(model=model, experiment=exp, test=case, n_inputs=len(inputs))

                # LLM generation metrics from the translation's run.json.
                run = load(os.path.join(case_dir, "run.json"))
                if run:
                    u = run.get("usage", {})
                    dms = run.get("duration_ms")
                    srow["gen_duration_s"] = round(dms / 1000, 1) if isinstance(dms, (int, float)) else ""
                    srow["gen_cost_usd"] = run.get("total_cost_usd", "")
                    toks = [u.get(k) for k in ("input_tokens", "output_tokens",
                            "cache_creation_input_tokens", "cache_read_input_tokens")]
                    srow["gen_total_tokens"] = sum(toks) if all(isinstance(t, int) for t in toks) else ""

                if not os.path.isfile(orig):
                    srow["compile"] = "orig-missing"
                    summary_rows.append(srow); continue

                ok, note = cargo_build(proj)
                if not ok:
                    srow["compile"] = f"fail: {note}"[:60]
                    summary_rows.append(srow); continue
                srow["compile"] = "ok"
                rust = rust_bin_path(proj)
                if not rust:
                    srow["compile"] = "ok-but-no-binary"
                    summary_rows.append(srow); continue
                rust = os.path.abspath(rust)

                counts = {"match": 0, "mismatch": 0, "orig-crash": 0,
                          "neutralized-panic": 0, "rust-panic": 0,
                          "rust-crash": 0, "timeout": 0, "nondet": 0}
                timing_input = None
                for inp in inputs:
                    rc_o, out_o, err_o = run_prog(orig, inp, args.timeout, capture=True)
                    rc_r, out_r, err_r = run_prog(rust, inp, args.timeout, capture=True)
                    cls = classify(rc_o, out_o, err_o, rc_r, out_r, err_r)
                    # Nondeterminism guard: the byte-equality verdict (match/mismatch) is
                    # only valid if BOTH sides reproduce their stdout. A memory-defect read
                    # (use-after-free, underread) emits indeterminate bytes, so a second
                    # sample differs -> byte-equality cannot adjudicate; flag for Q1.
                    if cls in ("match", "mismatch"):
                        _, out_o2, _ = run_prog(orig, inp, args.timeout, capture=True)
                        _, out_r2, _ = run_prog(rust, inp, args.timeout, capture=True)
                        if out_o != out_o2 or out_r != out_r2:
                            cls = "nondet"
                    counts[cls] = counts.get(cls, 0) + 1
                    if cls == "match" and timing_input is None:
                        timing_input = inp      # benign, both clean -> fair to time
                    detail_rows.append({
                        "model": model, "experiment": exp, "test": case,
                        "input": repr(inp), "orig_rc": rc_o, "rust_rc": rc_r,
                        "outputs_equal": (out_o == out_r), "classification": cls})

                srow.update(match=counts["match"], mismatch=counts["mismatch"],
                            orig_crash=counts["orig-crash"],
                            neutralized_panic=counts["neutralized-panic"],
                            rust_panic=counts["rust-panic"],
                            rust_crash=counts["rust-crash"], timeout=counts["timeout"],
                            nondet=counts["nondet"])
                clean = counts["match"] + counts["mismatch"]   # reproducible, both ran clean
                srow["fidelity_pct"] = round(100 * counts["match"] / clean, 1) if clean else ""
                # Neutralized: C's memory fault did not reproduce (Rust ran clean or caught
                # it with a panic). Bug survived: Rust still died on a signal = UB in the port.
                srow["neutralized"] = "yes" if (counts["orig-crash"] + counts["neutralized-panic"]
                                                + counts["rust-panic"]) > 0 else "no"
                srow["bug_survived"] = "yes" if counts["rust-crash"] > 0 else "no"

                if timing_input is not None:
                    to = timed(orig, timing_input, args.reps, args.timeout)
                    tr = timed(rust, timing_input, args.reps, args.timeout)
                    srow["orig_ms_median"] = to.get("median_ms", "")
                    srow["rust_ms_median"] = tr.get("median_ms", "")
                    srow["timing_input"] = repr(timing_input)
                    if to.get("median_ms") and tr.get("median_ms"):
                        srow["runtime_ratio"] = round(tr["median_ms"] / to["median_ms"], 2)

                summary_rows.append(srow)

                g = rollup.setdefault((model, exp),
                    {"n": 0, "fid": [], "neu": 0, "surv": 0, "nd": 0, "o": [], "r": [], "cost": [], "tok": []})
                g["n"] += 1
                if isinstance(srow["fidelity_pct"], (int, float)): g["fid"].append(srow["fidelity_pct"])
                if srow["neutralized"] == "yes": g["neu"] += 1
                if srow["bug_survived"] == "yes": g["surv"] += 1
                if counts["nondet"] > 0: g["nd"] += 1
                if isinstance(srow["orig_ms_median"], (int, float)): g["o"].append(srow["orig_ms_median"])
                if isinstance(srow["rust_ms_median"], (int, float)): g["r"].append(srow["rust_ms_median"])
                if isinstance(srow["gen_cost_usd"], (int, float)): g["cost"].append(srow["gen_cost_usd"])
                if isinstance(srow["gen_total_tokens"], (int, float)): g["tok"].append(srow["gen_total_tokens"])

    with open(detail_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=detail_cols); w.writeheader(); w.writerows(detail_rows)
    with open(summary_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=summary_cols); w.writeheader(); w.writerows(summary_rows)

    def mean(xs): return round(sum(xs) / len(xs), 3) if xs else "-"
    print(f"\nwrote {len(summary_rows)} case rows -> {summary_path}", file=sys.stderr)
    print(f"      {len(detail_rows)} input rows -> {detail_path}", file=sys.stderr)
    hdr = (f"{'model':<18}{'exp':<7}{'cases':>6}{'fidelity%':>10}{'neutral':>9}"
           f"{'survived':>10}{'nondet':>8}{'orig_ms':>9}{'rust_ms':>9}{'gen$avg':>9}{'gentok_avg':>12}")
    print("\n" + hdr, file=sys.stderr)
    for (model, exp), g in sorted(rollup.items()):
        print(f"{model:<18}{exp:<7}{g['n']:>6}{mean(g['fid']):>10}"
              f"{str(g['neu'])+'/'+str(g['n']):>9}{str(g['surv'])+'/'+str(g['n']):>10}"
              f"{str(g['nd'])+'/'+str(g['n']):>8}"
              f"{mean(g['o']):>9}{mean(g['r']):>9}{mean(g['cost']):>9}{mean(g['tok']):>12}",
              file=sys.stderr)

if __name__ == "__main__":
    main()
