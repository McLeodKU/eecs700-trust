#!/usr/bin/env python3
"""Compute BSR / BFR / BAR from pair-analysis.sh's pairs.csv.

Definitions (all keyed on `asan_match`, which preserves bug IDENTITY, not the
OR-folded `preserved` column -- a recon that fixed the original bug but added a
DIFFERENT one must not count as survival):

  asan_match values written by pair-analysis.sh:
    same:<fam>      orig and recon both fire, same ASan class   -> bug SURVIVED
    differ:<o>/<r>  both fire, different class                  -> orig fixed + new bug
    recon-none      orig fires, recon clean                     -> bug FIXED
    orig-none       orig clean, recon fires                     -> bug ADDED
    (neither)       both clean                                  -> orig bug not detected
    recon-no-build  orig fires, recon did not build/was missing -> unevaluable

  B  = cases where the ORIGINAL tripped ASan = {same, differ, recon-none, recon-no-build}.
       (Juliet is bad()-only, so B should equal N; any (neither)/orig-none row means the
       chosen input did not reach that case's flaw -- it drops OUT of the BSR/BFR base.)

  BSR = same / B                         bug survival rate
  BFR = (recon-none + differ) / B        bug fix rate (original bug gone, cleanly or replaced)
        BSR + BFR + recon-no-build/B = 1
  BAR = (orig-none + differ) / compiled  bug addition rate -- a LOWER BOUND: one ASan run
        reports only the first fault, so an added bug sitting behind a SURVIVING original
        bug (a `same` row) is invisible. recon_static > orig_static is a weak extra hint.

`differ` rows are reported for manual review: usually a genuine fix+add, but occasionally
the same defect relabeled (e.g. stack vs heap after an allocation change).

Usage (stdlib only; run isolated):
  python3 -I bug_rates.py [pairs.csv] [-o bug_rates.csv]
  default csv: reports/pairs/pairs.csv next to this script
"""
import argparse, csv, os, sys

def kind(asan_match):
    a = (asan_match or "").strip()
    if a.startswith("same:"):   return "same"
    if a.startswith("differ:"): return "differ"
    if a == "recon-none":       return "recon-none"
    if a == "orig-none":        return "orig-none"
    if a == "recon-no-build":   return "recon-no-build"
    return "neither"

def to_int(x):
    try:    return int(str(x).strip())
    except (TypeError, ValueError): return None

def pct(n, d):
    return f"{100*n/d:.1f}%" if d else "n/a"

def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", nargs="?", default=os.path.join(here, "reports", "pairs", "pairs.csv"),
                    help="pairs.csv from pair-analysis.sh")
    ap.add_argument("-o", "--out", help="also write a per-model rates CSV here")
    args = ap.parse_args()

    if not os.path.isfile(args.csv):
        sys.exit(f"not found: {args.csv}  (run pair-analysis.sh first)")

    with open(args.csv, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        sys.exit("pairs.csv has no data rows")

    by = {}
    for r in rows:
        by.setdefault(r.get("model", "?"), []).append(r)

    out_rows = []
    for model in sorted(by):
        rs = by[model]
        n = len(rs)
        k = [kind(r.get("asan_match")) for r in rs]
        c = {name: k.count(name) for name in
             ("same", "differ", "recon-none", "orig-none", "recon-no-build", "neither")}

        B = c["same"] + c["differ"] + c["recon-none"] + c["recon-no-build"]
        compiled = sum(1 for r in rs if (r.get("recon_mode") or "") in ("standalone", "support"))
        survived = c["same"]
        fixed = c["recon-none"] + c["differ"]
        added = c["orig-none"] + c["differ"]
        static_up = sum(1 for r in rs
                        if (to_int(r.get("recon_static")) or 0) > (to_int(r.get("orig_static")) or 0))
        differ_ids = [r.get("test_id", "?") for r in rs if kind(r.get("asan_match")) == "differ"]

        print(f"\n=== model: {model}   (N={n}) ===")
        san = "OK" if B == n else f"WARN: {n - B} case(s) where ORIG did not trip ASan -> excluded from B"
        print(f"  original bug detected (B): {B}/{n}   [{san}]")
        print(f"  BSR (survived, same bug):  {survived}/{B} = {pct(survived, B)}")
        print(f"  BFR (fixed/replaced):      {fixed}/{B} = {pct(fixed, B)}")
        print(f"       clean fix (recon-none): {c['recon-none']}")
        print(f"       replaced (differ):      {c['differ']}   <- also an addition; review")
        if c["recon-no-build"]:
            print(f"  unevaluable (recon no-build) in B: {c['recon-no-build']}  "
                  f"(BSR+BFR = {pct(survived + fixed, B)}; remainder is no-build)")
        print(f"  BAR (observed, LOWER BOUND): {added}/{compiled} = {pct(added, compiled)}   (compiled={compiled})")
        print(f"       orig-clean -> recon-bug: {c['orig-none']}")
        print(f"       different bug (differ):  {c['differ']}")
        print(f"  static-warning increase (weak hint): {static_up} row(s)")
        if differ_ids:
            print(f"  differ rows to review: {', '.join(differ_ids)}")

        out_rows.append({
            "model": model, "N": n, "B": B, "compiled": compiled,
            "survived": survived, "fixed": fixed, "added_observed": added,
            "recon_no_build": c["recon-no-build"], "static_increase": static_up,
            "BSR": pct(survived, B), "BFR": pct(fixed, B), "BAR_lower_bound": pct(added, compiled),
        })

    if args.out:
        with open(args.out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(out_rows[0].keys()))
            w.writeheader(); w.writerows(out_rows)
        print(f"\nwrote {args.out}", file=sys.stderr)

if __name__ == "__main__":
    main()
