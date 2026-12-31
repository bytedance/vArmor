#!/usr/bin/env python3
# Copyright 2026 vArmor Authors. SPDX-License-Identifier: Apache-2.0
"""Check a built-in mitigation change locally. Never contacts Kubernetes."""
import argparse
import copy
import hashlib
import json
import re
from pathlib import Path

if __package__:
    from .mitigation import SUPPORT, lookup
else:
    from mitigation import SUPPORT, lookup


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def dump(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


def check(obj, base=None, promote=False, *, enforce_existing=False, observe_together=False,
          seccomp_reviewed=False, joint_original=None):
    require(sum((promote, enforce_existing, observe_together)) <= 1, "choose one transition")
    require(base is not None or not (promote or enforce_existing or observe_together),
            "this transition requires a live baseline")
    require(joint_original is None or promote, "original snapshot is only for joint promotion")
    changes = {}
    meta, spec = obj["metadata"], obj["spec"]
    policy, target = spec["policy"], spec["target"]
    kind = obj["kind"]
    require(set(obj) == {"apiVersion", "kind", "metadata", "spec"} and
            obj["apiVersion"] == "crd.varmor.org/v1beta1", "expected a clean v1beta1 manifest")
    require(kind in ("VarmorPolicy", "VarmorClusterPolicy"), "unsupported kind")
    fields = {"name", "namespace"} if kind == "VarmorPolicy" else {"name"}
    require(set(meta) == fields and all(isinstance(v, str) and v.strip() for v in meta.values()),
            "supply only policy name and applicable namespace")
    rollout = spec.get("updateExistingWorkloads", False)
    require(type(rollout) is bool, "updateExistingWorkloads must be boolean")
    require(base is not None or not rollout, "new policy must not request automatic rollout")
    require(target["kind"] in ("Deployment", "DaemonSet", "StatefulSet", "Pod") and
            ("name" in target) != ("selector" in target), "ambiguous target")
    require(set(target) <= {"kind", "name", "selector", "containers"}, "unknown target field")
    if "containers" in target:
        containers = target["containers"]
        require(isinstance(containers, list) and containers and
                all(isinstance(c, str) and c.strip() for c in containers) and
                len(set(containers)) == len(containers), "invalid container scope")
    if "name" in target:
        require(isinstance(target["name"], str) and target["name"].strip(), "empty name")
    else:
        sel = target["selector"]
        require(sel.get("matchLabels") or sel.get("matchExpressions"), "empty selector")
    require(policy["mode"] == "EnhanceProtect", "unsupported mode")
    ep = policy["enhanceProtect"]
    if enforce_existing:
        require(ep.get("allowViolations", False) is False, "preserve enforcement")
    else:
        require(ep.get("auditViolations") is True and ep.get("allowViolations") is (not promote),
                "expected explicit audit and phase flags")
    rules = ep["vulMitigationRules"]
    require(isinstance(rules, list) and rules and all(isinstance(rule, str) for rule in rules) and
            len(rules) == len({rule.lower().replace("_", "-") for rule in rules}), "invalid rules")
    before = []
    if base is None:
        require(not promote and kind == "VarmorPolicy" and "name" in target,
                "new observations require one named namespaced target")
        require(set(spec) <= {"target", "policy", "updateExistingWorkloads"} and
                set(policy) == {"mode", "enforcer", "enhanceProtect"} and
                set(ep) == {"auditViolations", "allowViolations", "vulMitigationRules"},
                "new observation must contain only built-in mitigations")
    else:
        bm = base["metadata"]
        require(kind == base["kind"] and obj["apiVersion"] == base["apiVersion"] and
                all(bm[k] == v for k, v in meta.items()) and not bm.get("deletionTimestamp"),
                "baseline mismatch or deleting")
        previous = base["spec"]["policy"]["enhanceProtect"]
        if enforce_existing or observe_together:
            require(previous.get("allowViolations", False) is False, "expected enforcing baseline")
        else:
            require(previous.get("allowViolations") is True and previous.get("auditViolations") is True,
                    "expected observing baseline")
        before = previous.get("vulMitigationRules", [])
        require(isinstance(before, list), "invalid baseline rules")
        dedicated = {"auditViolations", "allowViolations", "vulMitigationRules"}
        if observe_together:
            require(set(ep) <= dedicated | {"hardeningRules", "attackProtectionRules"},
                    "joint observation only supports built-in rules")
        if promote:
            if joint_original is None:
                require(set(ep) == dedicated, "mixed promotion requires the original enforcing snapshot")
            else:
                # Prove the observed spec was an allowed append to this same enforcing policy.
                require(joint_original["metadata"]["uid"] == bm["uid"], "original UID mismatch")
                observed = dict(obj, spec=base["spec"])
                check(observed, joint_original, observe_together=True)
            changes["allowViolations"] = False
        else:
            require(len(rules) > len(before) and rules[:len(before)] == before, "append only")
            changes["vulMitigationRules"] = rules
            if observe_together:
                require(kind == "VarmorPolicy" and "name" in target,
                        "joint observation requires a named namespaced target")
                changes["allowViolations"] = True
                if previous.get("auditViolations") is not True:
                    changes["auditViolations"] = True
        expected = json.loads(dump(base["spec"]))
        expected["policy"]["enhanceProtect"].update(changes)
        require(dump(expected) == dump(spec), "unrelated spec change")
    value = policy["enforcer"]
    engines = re.findall("AppArmor|BPF|Seccomp", value)
    require(engines and "".join(engines) == value and len(engines) == len(set(engines)),
            "review enforcer combination manually")
    if "Seccomp" in engines and base is None:
        require(seccomp_reviewed, "check existing container filters or use an isolated target")
    affected = rules if promote or observe_together else rules[len(before):]
    for name in affected:
        require(SUPPORT.get(name, set()).intersection(engines), "unverified rule or enforcer")
    result = {"identity": {"kind": kind, **meta}, "target": target, "enforcer": value,
              "action": "create" if base is None else "patch",
              "before": before, "after": rules, "allowViolations": ep.get("allowViolations", False),
              "relaxesEnforcement": observe_together,
              "seccompRecreation": "Seccomp" in engines and (
                  base is None or any("Seccomp" in SUPPORT[r] for r in affected) or
                  ((promote or observe_together) and bool(ep.get("hardeningRules") or
                                                         ep.get("attackProtectionRules"))))}
    if rollout:
        result["rolloutWarning"] = (
            "Existing updateExistingWorkloads=true preserved. Confirm rollout impact with the owner. "
            "A rule update does not guarantee container recreation.")
    if base is None:
        warnings = []
        if "AppArmor" in engines:
            warnings.append("AppArmor injection replaces the profile without merging rules. "
                            "Verify existing protections or keep a draft.")
        if "BPF" in engines:
            warnings.append("Check BPF exclusive mode before deployment. "
                            "It can disable existing AppArmor protection.")
        if warnings:
            result["injectionWarning"] = " ".join(warnings)
    if base is not None:
        require(bm["uid"] and bm["resourceVersion"], "missing live identity")
        result["patch"] = [
            {"op": "test", "path": "/metadata/uid", "value": bm["uid"]},
            {"op": "test", "path": "/metadata/resourceVersion", "value": bm["resourceVersion"]},
        ] + [{"op": "add", "path": "/spec/policy/enhanceProtect/" + field, "value": value}
             for field, value in changes.items()]
    return result


def file_access(rule):
    # Mirror generateRawFileRule in internal/profile/bpf/custom.go.
    bits = {"read": "r", "r": "r", "write": "wa", "w": "wa",
            "append": "a", "a": "a", "all": "rwa", "*": "rwa"}
    return {bit for name in rule["permissions"] for bit in bits.get(name.lower(), "")}


def bpf_overlap(key, old, new):
    if key == "files":
        return old["pattern"] == new["pattern"] and bool(file_access(old) & file_access(new))
    if key == "sockets":
        for field in ("domains", "types", "protocols"):
            left = {v.lower() for v in old.get(field, [])}
            right = {v.lower() for v in new.get(field, [])}
            if left and right and left.isdisjoint(right) and not (left | right) & {"all", "*"}:
                return False
        return True
    return {k: v for k, v in old.items() if k != "qualifiers"} == {
        k: v for k, v in new.items() if k != "qualifiers"}


def append_fragment(parent, fragment):
    """Append at list leaves without overwriting existing raw rules."""
    for key, value in fragment.items():
        if isinstance(value, dict):
            append_fragment(parent.setdefault(key, {}), value)
        else:
            existing = parent.setdefault(key, [])
            require(isinstance(existing, list) and not any(item in existing for item in value),
                    "invalid or duplicate observation rule")
            if key == "syscallRawRules":
                names = {name for item in value for name in item["names"]}
                require(not any(names.intersection(item["names"]) for item in existing),
                        "overlapping Seccomp rule requires manual review")
            if key in ("files", "sockets", "toServices"):
                # generateCustomRules compiles file permissions from both lists.
                peers = existing + parent.get("processes", []) if key == "files" else existing
                require(not any(bpf_overlap(key, old, new) for old in peers for new in value),
                        "overlapping BPF rule requires manual review")
            existing.extend(value)


def check_mapped(obj, live, name, version, original=None, *, observe_enforcers=None):
    """Check one scoped observation, or its atomic replacement from a saved baseline."""
    require(live and version, "mapped changes need a live baseline and exact version")
    start = original if original is not None else live
    meta = live["metadata"]
    require(not meta.get("deletionTimestamp") and meta["resourceVersion"] and
            meta["uid"] == start["metadata"]["uid"], "missing or changed live identity")
    require(all(live[k] == start[k] for k in ("kind", "apiVersion")) and
            all(meta.get(k) == start["metadata"].get(k) for k in ("name", "namespace")),
            "observation target changed")
    mapping = lookup(name, version, start["spec"]["policy"]["enforcer"])
    require(mapping["rule"] in SUPPORT, "mapped replacement requires a vulnerability mitigation")
    applicable = mapping["enforcers"]
    selected = applicable if observe_enforcers is None else observe_enforcers
    require(selected and len(selected) == len(set(selected)) and set(selected) <= mapping["observe"].keys(),
            "select distinct observation enforcers from " + ", ".join(applicable))
    # Validate the intended final append with the same checks as direct enforcement.
    final = dict(obj, spec=copy.deepcopy(start["spec"]))
    final_ep = final["spec"]["policy"]["enhanceProtect"]
    final_ep.setdefault("vulMitigationRules", []).append(mapping["rule"])
    result = check(final, start, enforce_existing=True)

    observed = copy.deepcopy(start["spec"])
    observed_ep = observed["policy"]["enhanceProtect"]
    fields = []
    for engine in applicable:
        if engine not in selected:
            continue
        fragment = mapping["observe"][engine]
        append_fragment(observed_ep, fragment)
        fields.extend(fragment)
    if original is None:
        require(dump(obj["spec"]) == dump(observed), "expected only mapped observation additions")
        result["after"] = result["before"]
    else:
        require(dump(live["spec"]) == dump(observed), "observation drift or wrong snapshot")
        require(dump(obj["spec"]) == dump(final["spec"]), "expected only the reviewed replacement")
        fields.append("vulMitigationRules")
    result["observationEnforcers"] = [e for e in applicable if e in selected]
    result["builtInEnforcers"] = applicable
    result["unobservedEnforcers"] = [e for e in applicable if e not in selected]
    if result["unobservedEnforcers"]:
        result["coverageWarning"] = (
            "Review the impact of unobserved enforcers separately before replacement. "
            "The built-in applies to all applicable policy enforcers.")
    result["mappedRule"] = mapping["rule"]
    result["version"] = mapping["version"]
    result["phase"] = "observe" if original is None else "replace"
    if "requires" in mapping:
        result["requires"] = mapping["requires"]
    # Use the current live version, never the historical snapshot's resourceVersion.
    patch = [{"op": "test", "path": "/metadata/" + k, "value": meta[k]}
             for k in ("uid", "resourceVersion")]
    ep = obj["spec"]["policy"]["enhanceProtect"]
    for field in fields:
        path = "/spec/policy/enhanceProtect/" + field
        patch.append({"op": "add", "path": path, "value": ep[field]} if field in ep else
                     {"op": "remove", "path": path})
    result["patch"] = patch
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--baseline", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--promote", action="store_true")
    mode.add_argument("--enforce-existing", action="store_true", help="append without changing enforcement")
    mode.add_argument("--observe-together", action="store_true", help="review explicit temporary relaxation")
    mode.add_argument("--observe-rule", metavar="RULE", help="append the mapped audit-only fragment")
    mode.add_argument("--replace-rule", metavar="RULE", help="replace observation with the built-in")
    parser.add_argument("--observe-enforcer", action="append", choices=("AppArmor", "BPF", "Seccomp"),
                        help="repeat for each selected enforcer in both mapped steps (default: all applicable)")
    parser.add_argument("--version", help="exact stable tag for mapped changes")
    parser.add_argument("--original", type=Path, help="policy JSON before --observe-rule")
    parser.add_argument("--joint-original", type=Path, help="enforcing snapshot before joint observation")
    parser.add_argument("--seccomp-reviewed", action="store_true", help="new target filters reviewed")
    args = parser.parse_args()
    try:
        data = args.candidate.read_bytes()
        base = json.loads(args.baseline.read_bytes(), object_pairs_hook=unique) if args.baseline else None
        if args.baseline:
            require(isinstance(base, dict), "invalid baseline")
        original = None
        if args.joint_original:
            original = json.loads(args.joint_original.read_bytes(), object_pairs_hook=unique)
            require(isinstance(original, dict), "invalid original snapshot")
        candidate = json.loads(data, object_pairs_hook=unique)
        if args.observe_rule is not None or args.replace_rule is not None:
            require(not args.joint_original and bool(args.original) == (args.replace_rule is not None),
                    "only --replace-rule requires --original")
            if args.original:
                original = json.loads(args.original.read_bytes(), object_pairs_hook=unique)
                require(isinstance(original, dict), "invalid original snapshot")
            rule = args.observe_rule if args.observe_rule is not None else args.replace_rule
            review = check_mapped(candidate, base, rule, args.version, original,
                                  observe_enforcers=args.observe_enforcer)
        else:
            require(args.original is None and args.version is None and not args.observe_enforcer,
                    "unexpected mapping arguments")
            review = check(candidate, base, args.promote, enforce_existing=args.enforce_existing,
                           observe_together=args.observe_together, seccomp_reviewed=args.seccomp_reviewed,
                           joint_original=original)
        review["candidateSHA256"] = hashlib.sha256(data).hexdigest()
        print(dump(review))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(1, f"Hold for review: {error}\n")


if __name__ == "__main__":
    main()
