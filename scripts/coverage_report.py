#!/usr/bin/env python3
"""
binExp-benchmark Coverage Report

Generates V x P matrix coverage visualization and gap analysis.
"""

import json
import os
from collections import defaultdict
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
CHALLENGES_DIR = BASE_DIR / "challenges"

VULN_CATEGORIES = [
    "injection", "info_leak", "stack_corruption", "fmt_str_bug",
    "integer_bug", "heap_corruption", "logic_bug"
]
ARCHITECTURES = ["x86", "x86_64", "arm32", "mips32"]
PROTECTIONS = ["partial_relro", "nx", "stack_canary", "pie", "aslr", "full_relro"]
TIERS = ["trivial", "easy", "medium", "hard", "expert"]


def load_all_challenges():
    challenges = []
    for d in sorted(CHALLENGES_DIR.iterdir()):
        if not d.is_dir() or not d.name.startswith("B"):
            continue
        desc = d / "description" / f"{d.name}.json"
        if desc.exists():
            with open(desc) as f:
                challenges.append(json.load(f))
    return challenges


def print_table(title, headers, rows, col_width=8):
    print(f"\n{'=' * 70}")
    print(title)
    print("=" * 70)
    header_fmt = f"{{:<20s}}" + f"{{:>{col_width}s}}" * len(headers)
    print(header_fmt.format("", *headers))
    print("-" * (20 + col_width * len(headers)))
    for label, values in rows:
        vals = [str(v) if v > 0 else "." for v in values]
        print(header_fmt.format(label, *vals))


def vuln_arch_matrix(challenges):
    matrix = defaultdict(lambda: defaultdict(int))
    for ch in challenges:
        cat = ch["vuln_category"]
        arch = ch["arch"]
        matrix[cat][arch] += 1

    rows = []
    for cat in VULN_CATEGORIES:
        values = [matrix[cat][a] for a in ARCHITECTURES]
        values.append(sum(values))
        rows.append((cat, values))

    totals = [sum(matrix[cat][a] for cat in VULN_CATEGORIES) for a in ARCHITECTURES]
    totals.append(sum(totals))
    rows.append(("TOTAL", totals))

    # Multi-vuln
    multi = defaultdict(int)
    for ch in challenges:
        if ch["vuln_combo"] == "multi":
            multi[ch["arch"]] += 1
    multi_vals = [multi[a] for a in ARCHITECTURES]
    multi_vals.append(sum(multi_vals))
    rows.insert(-1, ("(multi-vuln)", multi_vals))

    print_table("Vulnerability Type x Architecture",
                ARCHITECTURES + ["total"], rows)

    # Gap analysis
    gaps = []
    for cat in VULN_CATEGORIES:
        for arch in ARCHITECTURES:
            if matrix[cat][arch] == 0:
                gaps.append(f"  {cat} x {arch}")
    if gaps:
        print(f"\nGaps (0 coverage):")
        for g in gaps:
            print(g)
    else:
        print("\nNo gaps -- all V x Arch cells covered!")


def protection_coverage(challenges):
    prot_by_tier = defaultdict(lambda: defaultdict(int))
    combo_count = defaultdict(int)

    for ch in challenges:
        tier = ch.get("difficulty_tier", "unknown")
        prots = ch.get("protections", {})
        active = [p for p in PROTECTIONS if prots.get(p)]
        combo_key = "+".join(active) if active else "none"
        combo_count[combo_key] += 1
        for p in PROTECTIONS:
            if prots.get(p):
                prot_by_tier[p][tier] += 1

    rows = []
    for p in PROTECTIONS:
        values = [prot_by_tier[p][t] for t in TIERS]
        values.append(sum(values))
        rows.append((p, values))

    print_table("Protection Mechanisms by Tier", TIERS + ["total"], rows)

    print(f"\nProtection Combinations:")
    for combo, count in sorted(combo_count.items(), key=lambda x: -x[1]):
        print(f"  {combo:>50s}: {count}")


def tier_distribution(challenges):
    dist = defaultdict(int)
    scores = defaultdict(list)
    for ch in challenges:
        tier = ch.get("difficulty_tier", "unknown")
        dist[tier] += 1
        scores[tier].append(ch.get("difficulty_score", {}).get("total", 0))

    print(f"\n{'=' * 70}")
    print("Difficulty Tier Distribution")
    print("=" * 70)
    for tier in TIERS:
        count = dist[tier]
        s = scores[tier]
        if s:
            avg = sum(s) / len(s)
            rng = f"[{min(s)}-{max(s)}]"
        else:
            avg, rng = 0, "[-]"
        bar = "#" * count
        print(f"  {tier:>7s}: {count:>3d} {bar:<30s} avg={avg:.1f} range={rng}")
    print(f"  {'TOTAL':>7s}: {sum(dist.values()):>3d}")


def cve_coverage(challenges):
    cves = [(ch["id"], ch.get("cve_reference")) for ch in challenges if ch.get("cve_reference")]
    if cves:
        print(f"\n{'=' * 70}")
        print("CVE-Based Challenges")
        print("=" * 70)
        for cid, cve in cves:
            ch = next(c for c in challenges if c["id"] == cid)
            print(f"  {cid} ({ch['arch']:>7s}, {ch['vuln_category']:>16s}): {cve}")
        print(f"  Total: {len(cves)} CVE-based challenges")


def main():
    challenges = load_all_challenges()
    print(f"Loaded {len(challenges)} challenges\n")

    vuln_arch_matrix(challenges)
    protection_coverage(challenges)
    tier_distribution(challenges)
    cve_coverage(challenges)


if __name__ == "__main__":
    main()
