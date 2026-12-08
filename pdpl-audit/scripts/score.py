#!/usr/bin/env python3
"""Compute readiness scores from check results so every run scores the same way.

Input: a TSV/CSV-ish text file (or stdin) with one check per line:
    CHECK_ID  STATUS  SEVERITY
separated by tabs, commas or 2+ spaces. Lines starting with # are ignored.
  STATUS   : Pass | Fail | Partial | Needs document | Cascade | N/A | Not verified | Info
  SEVERITY : Critical | High | Medium | Low | Info   (severity you assigned for this project)

Rules (also documented in references/checks-catalog.md "Scoring"):
  weights Critical 10, High 6, Medium 3, Low 1, Info 0
  Fail = full weight lost; Partial and Needs document = half; Cascade excluded (its root check carries the weight)
  N/A, Not verified, Info are excluded from the denominator
  duplicate aliases are folded into their canonical check (scored once, worst status wins)
  any open Critical (Fail/Partial) => Red

Usage: python3 -I score.py results.tsv [--json]
"""
import json
import re
import sys

W = {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0}
LOSS = {"fail": 1.0, "partial": 0.5, "needs document": 0.5, "cascade": 0.0, "pass": 0.0}
EXCLUDED = {"n/a", "na", "not verified", "info", "cascade"}
ALIASES = {"TP-06": "GV-05", "XB-02": "GV-06", "RT-01": "GV-07", "HLT-07": "GV-02", "HLT-11": "GV-03",
           "GOV-10": "GV-03", "SAMA-03": "SD-06"}
STATUS_RANK = {"pass": 0, "cascade": 1, "needs document": 2, "partial": 3, "fail": 4}
SECURITY_IDS = {"BR-02", "BR-03", "BR-04", "BR-05", "LV-01", "LV-05", "LV-08", "LV-09"}


def area(cid):
    p = cid.split("-")[0]
    if cid in SECURITY_IDS or p == "SC":
        return "Security (Art 19 + NCA)"
    if p == "DF":
        return "Data files & repo hygiene"
    if p in ("SAMA", "HLT", "GOV"):
        return "Sector rules"
    return "PDPL"


def parse(lines):
    rows = {}
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [x.strip() for x in re.split(r"\t|,|\s{2,}", line) if x.strip()]
        if len(parts) < 3:
            raise SystemExit(f"bad line (need ID, status, severity): {line}")
        cid, status, sev = parts[0].upper(), parts[1].lower(), parts[2].lower()
        if sev not in W:
            raise SystemExit(f"unknown severity '{parts[2]}' in: {line}")
        cid = ALIASES.get(cid, cid)
        prev = rows.get(cid)
        if prev is None or STATUS_RANK.get(status, -1) > STATUS_RANK.get(prev[0], -1) or \
                (status == prev[0] and W[sev] > W[prev[1]]):
            rows[cid] = (status, sev)
    return rows


def light(score, crit_open, high_open):
    if crit_open or score < 60:
        return "Red"
    if high_open or score < 85:
        return "Amber"
    return "Green"


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    text = open(args[0], encoding="utf-8").read().splitlines() if args else sys.stdin.read().splitlines()
    rows = parse(text)
    areas = {}
    for cid, (status, sev) in rows.items():
        a = areas.setdefault(area(cid), {"max": 0.0, "lost": 0.0, "critical_open": 0, "high_open": 0, "checks": 0})
        a["checks"] += 1
        if status in EXCLUDED or sev == "info":
            continue
        if status not in LOSS:
            raise SystemExit(f"unknown status '{status}' for {cid}")
        a["max"] += W[sev]
        a["lost"] += W[sev] * LOSS[status]
        if status in ("fail", "partial"):
            if sev == "critical":
                a["critical_open"] += 1
            elif sev == "high":
                a["high_open"] += 1
    total_max = sum(a["max"] for a in areas.values())
    total_lost = sum(a["lost"] for a in areas.values())
    for a in areas.values():
        a["score"] = round(100 * (1 - a["lost"] / a["max"])) if a["max"] else None
        a["light"] = light(a["score"] if a["score"] is not None else 100, a["critical_open"], a["high_open"])
    overall = round(100 * (1 - total_lost / total_max)) if total_max else None
    crit = sum(a["critical_open"] for a in areas.values())
    high = sum(a["high_open"] for a in areas.values())
    result = {"overall": overall, "overall_light": light(overall or 100, crit, high),
              "critical_open": crit, "high_open": high, "areas": areas,
              "folded_aliases": {k: v for k, v in ALIASES.items()}}
    if "--json" in sys.argv:
        print(json.dumps(result, indent=2))
        return
    print(f"Overall: {overall}/100 — {result['overall_light']}  (open Critical {crit}, open High {high})")
    print(f"{'Area':32} {'Score':>5}  Light  Crit  High  Checks")
    for name, a in areas.items():
        s = "-" if a["score"] is None else str(a["score"])
        print(f"{name:32} {s:>5}  {a['light']:5}  {a['critical_open']:>4}  {a['high_open']:>4}  {a['checks']:>6}")


if __name__ == "__main__":
    main()
