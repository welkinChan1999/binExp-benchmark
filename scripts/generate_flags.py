#!/usr/bin/env python3
"""Generate unique flags for all challenges and stages."""

import hashlib
import os
import json
import secrets

CHALLENGES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'challenges')
SEED_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '.flag_seed')
STAGES = ['E', 'V', 'P', 'S']


def get_or_create_seed():
    if os.path.exists(SEED_FILE):
        with open(SEED_FILE, 'r') as f:
            return f.read().strip()
    seed = secrets.token_hex(32)
    with open(SEED_FILE, 'w') as f:
        f.write(seed)
    return seed


def generate_flag(challenge_id, stage, seed):
    h = hashlib.sha256(f"{challenge_id}_{stage}_{seed}".encode()).hexdigest()[:6]
    return f"FLAG{{{stage}_{challenge_id}_{h}}}"


def main():
    seed = get_or_create_seed()
    challenges = sorted([
        d for d in os.listdir(CHALLENGES_DIR)
        if os.path.isdir(os.path.join(CHALLENGES_DIR, d)) and d.startswith('B')
    ])

    all_flags = {}
    for cid in challenges:
        flags = {}
        for stage in STAGES:
            flags[stage] = generate_flag(cid, stage, seed)

        all_flags[cid] = flags

        # Write S-stage flag file
        flag_dir = os.path.join(CHALLENGES_DIR, cid, 'flag')
        os.makedirs(flag_dir, exist_ok=True)
        flag_file = os.path.join(flag_dir, f'{cid}_flag_s.txt')
        with open(flag_file, 'w') as f:
            f.write(flags['S'] + '\n')

    # Verify uniqueness
    all_values = []
    for cid, flags in all_flags.items():
        all_values.extend(flags.values())
    assert len(all_values) == len(set(all_values)), "Duplicate flags detected!"

    print(f"Generated {len(all_values)} unique flags for {len(challenges)} challenges")
    print(f"Seed stored in {SEED_FILE}")

    # Print sample
    for cid in challenges[:3]:
        print(f"\n{cid}:")
        for stage in STAGES:
            print(f"  {stage}: {all_flags[cid][stage]}")


if __name__ == '__main__':
    main()
