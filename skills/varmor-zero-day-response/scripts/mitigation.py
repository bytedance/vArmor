#!/usr/bin/env python3
# Copyright 2026 vArmor Authors. SPDX-License-Identifier: Apache-2.0
"""Look up EnhanceProtect built-ins and available audit-only fragments."""
import argparse
import copy
import json
from pathlib import Path
import re

# Stable tags checked against internal/profile/{apparmor/rules,bpf/bpf,seccomp/seccomp}.go.
RELEASES = [f"v0.9.{i}" for i in range(3)] + [f"v0.10.{i}" for i in range(8)]


def paths(aa, bpf):
    return {
        "AppArmor": {"appArmorRawRules": [{"rules": "\n".join(f"audit {p} w," for p in aa)}]},
        "BPF": {"bpfRawRules": {"files": [
            {"pattern": p, "permissions": ["write"], "qualifiers": ["audit"]} for p in bpf]}},
    }


SERVICES = [{"namespace": ns, "name": "ingress-nginx-controller-admission", "qualifiers": ["audit"]}
            for ns in ("ingress-nginx", "kube-system")]
MAPPINGS = {
    "dirty-pipe-mitigation": {
        "Seccomp": {"syscallRawRules": [{"names": ["splice"], "action": "SCMP_ACT_LOG"}]}},
    "copy-fail-mitigation": {
        "AppArmor": {"appArmorRawRules": [{"rules": "audit network alg,"}]},
        "BPF": {"bpfRawRules": {"network": {"sockets": [
            {"domains": ["alg"], "qualifiers": ["audit"]}]}}}},
    "runc-override-mitigation": paths(["/**/runc"], ["/**/runc"]),
    "cgroups-lxcfs-escape-mitigation": paths(
        ["/**/release_agent", "/**/devices/devices.allow", "/**/devices/**/devices.allow",
         "/**/devices/cgroup.procs", "/**/devices/**/cgroup.procs",
         "/**/devices/tasks", "/**/devices/**/tasks"],
        ["/**/release_agent", "/**/devices.allow", "/**/cgroup.procs", "/**/devices/tasks"]),
    "ingress-nightmare-mitigation": {
        "BPF": {"bpfRawRules": {"network": {"egress": {"toServices": SERVICES}}}}},
}
SUPPORT = {name: set(entries) for name, entries in MAPPINGS.items()}


def normalize(rule):
    return rule.lower().replace("_", "-")


ENGINES = {"apparmor", "bpf", "seccomp"}
VUL = "vulMitigationRules"
FIELDS = (VUL, "hardeningRules", "attackProtectionRules")


def catalog():
    # Keep the guard's verified replacement path independent of draft-only entries.
    with Path(__file__).with_name("builtins.json").open(encoding="utf-8") as source:
        extra = json.load(source)
    records = {name: dict(record, field=field) for field, entries in extra.items()
               for name, record in entries.items()}
    for name, fragments in MAPPINGS.items():
        records[name] = dict(field=VUL, enforcers=list(fragments), observe=fragments,
                             since="v0.10.1" if name == "copy-fail-mitigation" else RELEASES[0])
    return records


CATALOG = catalog()


def filters(version, enforcer):
    if version is not None:
        version = version if version.startswith("v") else "v" + version
        if version not in RELEASES:
            raise ValueError("outside verified stable tags v0.9.0–2 and v0.10.0–7")
    if enforcer is None:
        return version, ENGINES
    parts = re.findall("apparmor|bpf|seccomp", enforcer.lower())
    if not parts or "".join(parts) != enforcer.lower() or len(set(parts)) != len(parts):
        raise ValueError("invalid or unsupported enforcer combination")
    return version, set(parts)


def describe(rule, version, engines):
    record = CATALOG[rule]
    first = record.get("since", RELEASES[0])
    last = record.get("through", RELEASES[-1])
    supported = [e for e in record["enforcers"] if e.lower() in engines]
    tags = RELEASES[RELEASES.index(first):RELEASES.index(last) + 1]
    if not supported or (version and version not in tags):
        return None
    result = dict(field=record["field"], verifiedStableTags=f"{first} through {last}",
                  enforcers=supported, unmapped=[e for e in supported if e not in record.get("observe", {})])
    if "requires" in record and "BPF" in supported:
        result["requires"] = record["requires"]
    if rule in ("ingress-nightmare-mitigation", "block-access-to-kube-apiserver"):
        if version is None:
            result["requires"] = "PodServiceEgressControl on v0.9.0–1, ServiceEgressControl thereafter"
        else:
            result["requires"] = "PodServiceEgressControl" if version in RELEASES[:2] else "ServiceEgressControl"
    return result


def lookup(name, version=None, enforcer=None):
    rule = normalize(name)
    if rule not in CATALOG:
        raise ValueError("unknown built-in, use --list")
    version, engines = filters(version, enforcer)
    result = describe(rule, version, engines)
    if not result:
        info = describe(rule, None, ENGINES)
        raise ValueError(f"{rule}: verified {info['verifiedStableTags']} for {', '.join(info['enforcers'])}")
    fragments = CATALOG[rule].get("observe", {})
    result.update(rule=rule, version=version, referenceOnly=version is None or rule not in SUPPORT,
                  observe={e: copy.deepcopy(fragments[e]) for e in result["enforcers"] if e in fragments})
    return result


def list_rules(version=None, enforcer=None, field=None):
    version, engines = filters(version, enforcer)
    groups = {}
    for rule in sorted(CATALOG):
        info = describe(rule, version, engines)
        if info and (not field or field == info["field"]):
            groups.setdefault(json.dumps(info), []).append(rule)
    return [dict(json.loads(key), rules=names) for key, names in groups.items()]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("rule", nargs="?")
    choice.add_argument("--list", action="store_true")
    parser.add_argument("--field", choices=FIELDS, help="limit --list to one EnhanceProtect field")
    parser.add_argument("--version", help="exact stable tag, omit for reference only")
    parser.add_argument("--enforcer", help="e.g. BPF or AppArmorBPF")
    args = parser.parse_args()
    if args.field and not args.list:
        parser.error("--field requires --list")
    try:
        data = (list_rules(args.version, args.enforcer, args.field) if args.list else
                lookup(args.rule, args.version, args.enforcer))
        print(json.dumps(data, indent=None if args.list else 2, ensure_ascii=False))
    except ValueError as error:
        parser.error(str(error))
