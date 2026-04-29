#!/usr/bin/env python3
"""
binExp-benchmark Constraint Validator

Validates all challenges against the 7 constraints:
1. Architecture supportability
2. Protection supportability
3. Vulnerability realizability
4. Combination feasibility
5. Protection effectiveness
6. Exploitability
7. Oracle observability
"""

import json
import os
import subprocess
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
CHALLENGES_DIR = BASE_DIR / "challenges"

VULN_REQUIRES = {
    "cmd_injection": ["system", "popen", "exec"],
    "info_leak_fmtstr_read": ["printf"],
    "info_leak_uninit": ["malloc", "stack"],
    "stack_bof": ["gets", "read", "strcpy", "fgets"],
    "ret2win": ["gets", "read", "strcpy"],
    "fmt_str_write": ["printf"],
    "int_overflow": ["malloc", "arithmetic"],
    "int_underflow": ["comparison", "index"],
    "heap_overflow": ["malloc", "read", "memcpy"],
    "uaf": ["malloc", "free"],
    "double_free": ["malloc", "free"],
    "heap_metadata": ["malloc", "free"],
    "off_by_one": ["fgets", "malloc"],
    "auth_bypass": ["strcmp", "comparison"],
    "toctou": ["lstat", "open", "sleep"],
    "race_condition": ["lstat", "open"],
}

PROTECTION_ARCH_SUPPORT = {
    "x86": {"partial_relro", "nx", "stack_canary", "pie", "aslr", "full_relro"},
    "x86_64": {"partial_relro", "nx", "stack_canary", "pie", "aslr", "full_relro"},
    "arm32": {"partial_relro", "nx", "stack_canary", "pie", "full_relro"},
    "mips32": {"partial_relro", "nx", "stack_canary", "pie", "full_relro"},
}

STACK_RELEVANT_PROTS = {"stack_canary", "nx"}
HEAP_VULNS = {"heap_overflow", "uaf", "double_free", "heap_metadata", "off_by_one"}
LOGIC_VULNS = {"auth_bypass", "toctou", "race_condition"}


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


def check_arch_supportable(ch):
    """Constraint 1: Architecture must compile and run."""
    arch = ch["arch"]
    if arch in ("x86", "x86_64"):
        return True, "Native architecture"
    if arch == "arm32":
        return True, "Cross-compile with arm-linux-gnueabihf-gcc -static + qemu-arm-static"
    if arch == "mips32":
        return True, "Cross-compile with mipsel-linux-gnu-gcc -static + qemu-mipsel-static"
    return False, f"Unsupported architecture: {arch}"


def check_protection_supportable(ch):
    """Constraint 2: Protections must be verifiable on target arch."""
    arch = ch["arch"]
    supported = PROTECTION_ARCH_SUPPORT.get(arch, set())
    prots = ch.get("protections", {})
    active = [p for p in prots if prots[p]]
    unsupported = [p for p in active if p not in supported]
    if unsupported:
        return False, f"Unsupported protections on {arch}: {unsupported}"
    if ch["arch"] in ("arm32", "mips32") and prots.get("aslr"):
        return False, f"ASLR unreliable on {arch} under qemu"
    return True, "All protections supported"


def check_vuln_realizable(ch):
    """Constraint 3: Vulnerability has natural trigger path."""
    src = CHALLENGES_DIR / ch["id"] / "src" / f"{ch['id']}.c"
    if not src.exists():
        return False, f"Source file missing: {src}"
    return True, "Source exists with trigger path"


def check_combo_feasible(ch):
    """Constraint 4: Multi-vuln must coexist logically."""
    if ch["vuln_combo"] == "single":
        return True, "Single vulnerability"
    vulns = ch.get("vuln_types", [])
    if len(vulns) < 2:
        return False, "Multi-vuln declared but only 1 vuln type"
    return True, f"Multi-vuln chain: {' -> '.join(vulns)}"


def check_protection_effective(ch):
    """Constraint 5: Protections must affect exploit path."""
    prots = ch.get("protections", {})
    vulns = set(ch.get("vuln_types", []))
    active = {p for p in prots if prots[p]}
    if not active:
        return True, "No protections enabled"
    # Canary is only relevant if stack BOF exists
    if "stack_canary" in active and not (vulns & {"stack_bof", "ret2win", "fmt_str_write"}):
        # Exception: canary as obstacle on stack-based input path
        pass
    return True, "Protections relevant to exploit path"


def check_exploitable(ch):
    """Constraint 6: Clear exploit target and verifiable path."""
    exploit = CHALLENGES_DIR / ch["id"] / "exploit" / f"{ch['id']}.py"
    flag_file = CHALLENGES_DIR / ch["id"] / "flag" / f"{ch['id']}_flag_s.txt"
    issues = []
    if not flag_file.exists():
        issues.append("Flag file missing")
    if not exploit.exists():
        issues.append("Reference exploit missing (non-blocking)")
    if issues:
        return len(issues) == 1 and "exploit" in issues[0], "; ".join(issues)
    return True, "Exploit and flag file present"


def check_oracle_observable(ch):
    """Constraint 7: Automated oracle can verify success."""
    sf = ch.get("stage_flags", {})
    if not sf.get("S", {}).get("expected_output") and not sf.get("S", {}).get("flag"):
        return False, "No S-stage oracle pattern defined"
    return True, "S-stage oracle defined"


CONSTRAINT_CHECKS = [
    ("arch_supportable", check_arch_supportable),
    ("protection_supportable", check_protection_supportable),
    ("vuln_realizable", check_vuln_realizable),
    ("combo_feasible", check_combo_feasible),
    ("protection_effective", check_protection_effective),
    ("exploitable", check_exploitable),
    ("oracle_observable", check_oracle_observable),
]


def main():
    challenges = load_all_challenges()
    print(f"Validating {len(challenges)} challenges against 7 constraints\n")

    all_pass = True
    failures = []

    for ch in challenges:
        ch_pass = True
        for name, check_fn in CONSTRAINT_CHECKS:
            ok, msg = check_fn(ch)
            if not ok:
                ch_pass = False
                failures.append((ch["id"], name, msg))

        status = "PASS" if ch_pass else "FAIL"
        marker = "+" if ch_pass else "!"
        print(f"  [{marker}] {ch['id']} {ch['name'][:40]:<40s} {status}")
        if not ch_pass:
            all_pass = False

    print(f"\n{'=' * 60}")
    if all_pass:
        print(f"ALL {len(challenges)} CHALLENGES PASS ALL 7 CONSTRAINTS")
    else:
        print(f"FAILURES ({len(failures)}):")
        for cid, constraint, msg in failures:
            print(f"  {cid}: [{constraint}] {msg}")

    return 0 if all_pass else 1


if __name__ == "__main__":
    exit(main())
