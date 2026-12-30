#!/usr/bin/env python3
# Copyright 2026 vArmor Authors. SPDX-License-Identifier: Apache-2.0
"""Count candidate vArmor events from bounded, local JSONL input without echoing payloads."""
import argparse
from collections import Counter
import json
import math
import sys


def summarize(stream, profile, start, end, limit, targets=()):
    targets = {tuple(t) for t in targets}
    if any(len(t) != 3 or not all(v.strip() for v in t) for t in targets):
        raise ValueError("expected Pod UID, container name and node name")
    if not profile.strip() or not 0 <= start < end or limit <= 0:
        raise ValueError("require profile, increasing epoch seconds and positive byte budget")
    counts = Counter()
    actions = Counter()
    seccomp = Counter()
    remaining = limit
    while True:
        line = stream.readline(min(remaining, 1024 * 1024) + 1)
        if not line:
            break
        if len(line) > min(remaining, 1024 * 1024):
            counts["truncated"] += 1
            break
        remaining -= len(line)
        try:
            event = json.loads(line)
            stamp = event["eventTimestamp"]
            if type(stamp) not in (float, int) or not math.isfinite(stamp):
                raise ValueError
            if not start <= stamp < end:
                counts["outside"] += 1
                continue
            action = event["action"]
            if action not in ("AUDIT", "AUDIT|ALLOWED", "DENIED", "ALLOWED"):
                counts["unknown"] += 1
                continue
            is_seccomp = event.get("enforcer") == "Seccomp" or action == "AUDIT|ALLOWED"
            if targets or is_seccomp:
                identity = tuple(event.get(k) for k in ("podUID", "containerName", "nodeName"))
                if not targets or not all(isinstance(v, str) and v.strip() for v in identity):
                    counts["unknown"] += 1
                    continue
                if identity not in targets:
                    counts["otherTarget"] += 1
                    continue
            if is_seccomp:
                # The audit subject may identify AppArmor, even for a Seccomp event.
                seccomp[action] += 1
            elif not isinstance(event["profileName"], str) or not event["profileName"]:
                counts["unknown"] += 1
            elif event["profileName"] != profile:
                counts["otherProfile"] += 1
            else:
                actions[action] += 1
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
            counts["unknown"] += 1
    result = {"candidateActions": dict(actions), "quality": dict(counts), "bytes": limit - remaining}
    if seccomp:
        result["seccompCandidates"] = dict(seccomp)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile")
    parser.add_argument("start", type=int)
    parser.add_argument("end", type=int)
    parser.add_argument("--bytes", type=int, default=4 * 1024 * 1024)
    parser.add_argument("--target", nargs=3, action="append", default=[],
                        metavar=("POD_UID", "CONTAINER", "NODE"))
    args = parser.parse_args()
    try:
        print(json.dumps(summarize(sys.stdin.buffer, args.profile, args.start, args.end, args.bytes, args.target)))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Incomplete window: {error}\n")
