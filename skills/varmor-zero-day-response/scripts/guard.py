#!/usr/bin/env python3
# Copyright 2026 vArmor Authors. SPDX-License-Identifier: Apache-2.0
"""Check a built-in mitigation change locally. Never contacts Kubernetes."""
import argparse
import hashlib
import json
import re
from pathlib import Path

SUPPORT = {
    "dirty-pipe-mitigation": {"Seccomp"},
    "copy-fail-mitigation": {"AppArmor", "BPF"},
    "runc-override-mitigation": {"AppArmor", "BPF"},
    "cgroups-lxcfs-escape-mitigation": {"AppArmor", "BPF"},
    "ingress-nightmare-mitigation": {"BPF"},
}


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
    require(spec.get("updateExistingWorkloads", False) is False, "rollout risk")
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--baseline", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--promote", action="store_true")
    mode.add_argument("--enforce-existing", action="store_true", help="append without changing enforcement")
    mode.add_argument("--observe-together", action="store_true", help="review explicit temporary relaxation")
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
        review = check(json.loads(data, object_pairs_hook=unique), base, args.promote,
                       enforce_existing=args.enforce_existing, observe_together=args.observe_together,
                       seccomp_reviewed=args.seccomp_reviewed, joint_original=original)
        review["candidateSHA256"] = hashlib.sha256(data).hexdigest()
        print(dump(review))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(1, f"Hold for review: {error}\n")


if __name__ == "__main__":
    main()
