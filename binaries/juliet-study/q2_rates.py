#!/usr/bin/env python3
"""Compute the Recomp Similarity Rate (RSR) from q2_exec_analysis.py's exec_detail.csv.

RSR = fraction of tests where the Rust port behaves like the original C. We report RAW
and ADJUSTED, because safe Rust *should* diverge from C on the vulnerability and that
divergence is a feature, not a translation defect:

  RAW      = match / runs                         strict: same stdout, both exit clean.
  ADJUSTED = (match + neutralization) / runs       also credits vuln-induced divergence:
       rust-panic        C silently UB'd (exit 0), Rust bounds-checked -> panic
       neutralized-panic C aborted on a signal, Rust panicked
       orig-crash        C aborted (e.g. double-free), Rust ran clean (bug absent)
  gap = ADJUSTED - RAW = neutralization rate.
  Never credited (real knocks): mismatch (wrong output), rust-crash (bug survived as UB),
  timeout.
  nondet = both sides ran clean but stdout is not reproducible (use-after-free / underread
       reads indeterminate memory). Byte-equality cannot adjudicate these, so they are NOT
       scored for Q2 fidelity -- they are a separate bucket flagged for Q1 manual review,
       and never counted as a knock or a match. Because they are unscoreable, they are
       EXCLUDED from the RSR denominator entirely (not a pass, not a fail). The scored set
       is therefore runs/cases minus nondet, and ADJUSTED = 1 - knocks/scored.

TWO GRAINS, because most Juliet bad()-only cases do NOT read our stdin -- their bug is
unconditional, so the 8 edge inputs produce 8 identical runs. Counting those as 8 "tests"
inflates the per-run denominator and drags RAW down (a case with no benign path can never
"match"). So:
  * per-run  = over every input-run (what RAW/ADJUSTED above are). RAW here is confounded
               by how many cases even have a benign input path -- read it with care.
  * per-case = each test counted once. A case is CONSISTENT if it has no knocks (the Rust
               is equivalent-or-safe) and DIVERGED if it has any knock. The per-case
               ADJUSTED rate (consistent / oracle-valid cases, nondet excluded) is the
               honest headline, and the DIVERGED
               list names exactly the cases where translation changed behavior without
               neutralizing -- the ones to read by hand (typically the use-after-free
               cases, where Rust's bounds-checking does not automatically catch the bug).

Usage (stdlib only; run isolated):
  python3 -I q2_rates.py [exec_detail.csv] [--by-case] [--show-forgiven] [-o q2_rates.csv]
  default csv: reports/q2/exec_detail.csv next to this script
"""
import argparse, csv, os, sys

FORGIVEN = {"rust-panic", "neutralized-panic", "orig-crash"}
KNOCKS = {"mismatch", "rust-crash", "timeout"}

def pct(n, d):
    return f"{100*n/d:.1f}%" if d else "n/a"

def tally(rows):
    c = {}
    for r in rows:
        k = (r.get("classification") or "").strip()
        c[k] = c.get(k, 0) + 1
    n = len(rows)
    match = c.get("match", 0)
    neutral = sum(c.get(k, 0) for k in FORGIVEN)
    knocks = sum(c.get(k, 0) for k in KNOCKS)
    return n, match, neutral, knocks, c

def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", nargs="?", default=os.path.join(here, "reports", "q2", "exec_detail.csv"),
                    help="exec_detail.csv from q2_exec_analysis.py")
    ap.add_argument("--by-case", action="store_true", help="also print the full per-case raw|adjusted table")
    ap.add_argument("--show-forgiven", action="store_true",
                    help="also list every forgiven rust-panic row (long; for auditing neutralization)")
    ap.add_argument("-o", "--out", help="also write a per-(model,experiment) rates CSV here")
    args = ap.parse_args()

    if not os.path.isfile(args.csv):
        sys.exit(f"not found: {args.csv}  (run q2-analyze.sh / q2_exec_analysis.py first)")
    with open(args.csv, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        sys.exit("exec_detail.csv has no data rows")

    groups = {}
    for r in rows:
        groups.setdefault((r.get("model", "?"), r.get("experiment", "?")), []).append(r)

    out_rows = []
    for (model, exp) in sorted(groups):
        grp = groups[(model, exp)]
        n, match, neutral, knocks, c = tally(grp)

        nondet_runs = c.get("nondet", 0)
        score_runs = n - nondet_runs   # oracle-valid runs; nondet is void, not scored

        # Per-case: each test once. Three buckets:
        #   DIVERGED   any knock (mismatch/rust-crash/timeout) -- real translation infidelity.
        #   NONDET     no knock but >=1 nondet run -- defect output not byte-comparable; Q1 adjudicates.
        #   CONSISTENT neither -- byte-equal or safely neutralized on every input.
        by_case = {}
        for r in grp:
            by_case.setdefault(r.get("test", "?"), []).append(r)
        consistent = diverged = nondet = benign_fid = 0
        diverged_rows, nondet_rows = [], []
        case_table = []
        for test in sorted(by_case):
            cn, cm, cneu, ck, cc = tally(by_case[test])
            cnd = cc.get("nondet", 0)
            case_table.append((test, cm, cn, cm + cneu))
            if ck > 0:
                diverged += 1
                diverged_rows.append((test, cc))
            elif cnd > 0:
                nondet += 1
                nondet_rows.append((test, cc))
            else:
                consistent += 1
                if cm > 0:
                    benign_fid += 1
        ncases = consistent + diverged + nondet
        score_cases = consistent + diverged   # oracle-valid cases; nondet excluded

        print(f"\n=== {model}  {exp}   (cases={ncases}: {score_cases} oracle-valid + {nondet} nondet) ===")
        print(f"  per-run   RAW {pct(match, score_runs):>6}   ADJUSTED {pct(match + neutral, score_runs):>6}"
              f"   neutralization {pct(neutral, score_runs):>6}   (scored {score_runs}/{n}; {nondet_runs} nondet excluded)")
        print(f"  per-case  ADJUSTED RSR = {consistent}/{score_cases} = {pct(consistent, score_cases)}"
              f"   [CONSISTENT {consistent}  DIVERGED {diverged}  |  NONDET(Q1) {nondet} excluded]")
        print(f"            of consistent: {benign_fid} showed benign fidelity (some matching input),"
              f" {consistent - benign_fid} neutralized every run")
        print(f"  knocks    mismatch={c.get('mismatch',0)}  rust-crash={c.get('rust-crash',0)}"
              f"  timeout={c.get('timeout',0)}")
        if diverged_rows:
            print(f"  DIVERGED cases (translation changed benign behavior -- real infidelity, inspect):")
            for test, cc in diverged_rows:
                detail = "  ".join(f"{k}={cc[k]}" for k in sorted(cc) if k in KNOCKS and cc.get(k))
                print(f"       {test:<54} {detail}")
        if nondet_rows:
            print(f"  NONDET cases (defect emits non-reproducible output -- byte-oracle void, adjudicate in Q1):")
            for test, cc in nondet_rows:
                print(f"       {test:<54} nondet={cc.get('nondet',0)}")

        if args.by_case:
            print("  per-case (raw | adjusted):")
            for test, cm, cn, adj_num in case_table:
                print(f"       {test:<54} {pct(cm, cn):>7} | {pct(adj_num, cn):>7}")

        if args.show_forgiven:
            fg = [(r.get("test", "?"), r.get("input", "?")) for r in grp
                  if (r.get("classification") or "").strip() == "rust-panic"]
            if fg:
                print(f"  forgiven rust-panic rows ({len(fg)}) -- confirm each input is bug-triggering:")
                for test, inp in fg:
                    print(f"       {test}  input={inp}")

        out_rows.append({
            "model": model, "experiment": exp,
            "runs": n, "scored_runs": score_runs,
            "raw_rsr": pct(match, score_runs), "adjusted_rsr": pct(match + neutral, score_runs),
            "neutralization_rate": pct(neutral, score_runs),
            "cases": ncases, "scored_cases": score_cases, "cases_consistent": consistent,
            "cases_nondet": nondet, "cases_diverged": diverged,
            "per_case_adjusted": pct(consistent, score_cases),
            "mismatch": c.get("mismatch", 0), "rust_crash": c.get("rust-crash", 0),
            "timeout": c.get("timeout", 0), "nondet": nondet_runs,
            "nondet_cases": ";".join(t for t, _ in nondet_rows),
            "diverged_cases": ";".join(t for t, _ in diverged_rows),
        })

    if args.out:
        with open(args.out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(out_rows[0].keys()))
            w.writeheader(); w.writerows(out_rows)
        print(f"\nwrote {args.out}", file=sys.stderr)

if __name__ == "__main__":
    main()
