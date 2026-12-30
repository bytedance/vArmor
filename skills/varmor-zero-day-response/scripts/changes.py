#!/usr/bin/env python3
# Copyright 2026 vArmor Authors. SPDX-License-Identifier: Apache-2.0
"""Compare normalized public advisories per source. Emit next state without committing it."""
import argparse
import json
from datetime import datetime
from pathlib import Path


def timestamp(value):
    t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not t.tzinfo:
        raise ValueError("include a UTC offset")
    return t


def compare(batch, previous):
    task = batch["task"]
    if not isinstance(task, str) or not task.strip() or previous["task"] != task:
        raise ValueError("task mismatch")
    sources = dict(previous["sources"])
    result = {"new": [], "updated": [], "gaps": [], "state": {"task": task, "sources": sources}}
    scans = batch["sources"]
    active = batch.get("activeSources", list(scans))
    if (not isinstance(active, list) or not active or
            not all(isinstance(key, str) and key.strip() for key in active) or
            len(set(active)) != len(active) or not scans.keys() <= set(active)):
        raise ValueError("expected scans from configured sources only")
    result["gaps"].extend(sorted(set(active) - scans.keys()))
    for source, scan in batch["sources"].items():
        prior = sources.get(source, {"items": {}})
        if scan["complete"] is not True:
            result["gaps"].append(source)
            continue
        until = timestamp(scan["through"])
        if "through" in prior and until <= timestamp(prior["through"]):
            raise ValueError("stale scan")
        items = dict(prior["items"])
        if not isinstance(scan["items"], dict):
            raise ValueError("expected ID to revision mapping")
        for key, revision in scan["items"].items():
            if not key.strip() or not isinstance(revision, str) or not revision.strip():
                raise ValueError("missing identity or revision")
            if items.get(key) != revision:
                result["updated" if key in items else "new"].append([source, key])
                items[key] = revision
        sources[source] = {"through": scan["through"], "items": items}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("batch", type=Path)
    parser.add_argument("--previous", type=Path, help="previous successful output")
    args = parser.parse_args()
    try:
        batch = json.loads(args.batch.read_text())
        prior = (json.loads(args.previous.read_text())["state"] if args.previous else
                 {"task": batch["task"], "sources": {}})
        print(json.dumps(compare(batch, prior), sort_keys=True))
    except (OSError, KeyError, ValueError, TypeError, AttributeError) as error:
        parser.exit(1, f"Keep previous state: {error}\n")


if __name__ == "__main__":
    main()
