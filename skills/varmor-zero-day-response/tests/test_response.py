# Copyright 2026 vArmor Authors. SPDX-License-Identifier: Apache-2.0
"""Offline behavior and distribution checks."""
import copy
import io
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import changes, guard, mitigation, window


def candidate():
    return {
        "apiVersion": "crd.varmor.org/v1beta1", "kind": "VarmorPolicy",
        "metadata": {"name": "observe", "namespace": "shop"},
        "spec": {
            "target": {"kind": "Deployment", "name": "canary", "containers": ["app"]},
            "updateExistingWorkloads": False,
            "policy": {"enforcer": "BPF", "mode": "EnhanceProtect", "enhanceProtect": {
                "auditViolations": True, "allowViolations": True,
                "vulMitigationRules": ["copy-fail-mitigation"]}},
        },
    }


class MappingTest(unittest.TestCase):
    def test_catalog_filters_and_retired_names(self):
        for version, counts in [("0.9.0", [4, 63, 27]), ("0.9.2", [4, 63, 31]),
                                ("0.10.0", [4, 63, 34]), ("0.10.7", [5, 63, 34])]:
            for field, count in zip(mitigation.FIELDS, counts):
                groups = mitigation.list_rules(version, field=field)
                self.assertEqual(sum(len(g["rules"]) for g in groups), count)
                for group in groups:
                    for name in group["rules"]:
                        item = mitigation.lookup(name, version)
                        self.assertEqual(item["field"], field)
                        self.assertEqual(item["referenceOnly"], field != mitigation.VUL)
                        self.assertEqual(set(item["observe"]) | set(item["unmapped"]), set(item["enforcers"]))
        retired = "disallow-access-k8s-sensitive-files"
        self.assertIn("v0.9.2", mitigation.lookup(retired)["verifiedStableTags"])
        with self.assertRaises(ValueError):
            mitigation.lookup(retired, "0.10.0")
        with self.assertRaises(ValueError):
            mitigation.list_rules("0.10.8")

    def test_partial_observation_and_enforcer_selection(self):
        cap = mitigation.lookup("disable-cap-sys-admin", "0.10.7")
        self.assertEqual(cap["unmapped"], ["BPF"])
        self.assertIn("audit capability sys_admin,", cap["observe"]["AppArmor"]["appArmorRawRules"][0]["rules"])
        self.assertEqual(mitigation.lookup("disallow-create-user-ns")["enforcers"], ["Seccomp"])
        self.assertEqual(mitigation.lookup("copy-fail-mitigation", "0.10.7", "BPF")["enforcers"], ["BPF"])
        self.assertEqual(len(mitigation.SUPPORT), 5)
        with self.assertRaises(ValueError):
            mitigation.lookup("disable-shell", "0.10.7", "Seccomp")

    def test_release_boundaries(self):
        rule = "COPY_FAIL_MITIGATION"
        for version in ("v0.10.0", "0.10.1-beta.1", "0.10.8", "main", "0.9.1"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                mitigation.lookup(rule, version)
        for version in ("0.10.1", "v0.10.7"):
            result = mitigation.lookup(rule, version, "AppArmorBPF")
            self.assertEqual(set(result["observe"]), {"AppArmor", "BPF"})
        with self.assertRaises(ValueError):
            mitigation.lookup(rule, "0.10.7", "Seccomp")
        with self.assertRaises(ValueError):
            mitigation.lookup("missing")
        ingress = "ingress-nightmare-mitigation"
        self.assertEqual(mitigation.lookup(ingress, "0.9.1")["requires"], "PodServiceEgressControl")
        self.assertEqual(mitigation.lookup(ingress, "0.9.2")["requires"], "ServiceEgressControl")

    def test_preserve_custom_rules_and_replace(self):
        for rule, engines in mitigation.SUPPORT.items():
            for engine in sorted(engines):
                with self.subTest(rule=rule, engine=engine):
                    base = candidate()
                    base["spec"]["policy"]["enforcer"] = engine
                    original = {"hardeningRules": ["prior"], "auditViolations": False}
                    if engine == "BPF":
                        original["bpfRawRules"] = {"files": [
                            {"pattern": "/example", "permissions": ["read"], "qualifiers": ["deny"]}]}
                    elif engine == "AppArmor":
                        original["appArmorRawRules"] = [{"rules": "deny /example r,"}]
                    else:
                        original["syscallRawRules"] = [{"names": ["mount"], "action": "SCMP_ACT_ERRNO"}]
                    base["spec"]["policy"]["enhanceProtect"] = original
                    final = copy.deepcopy(base)
                    final["spec"]["policy"]["enhanceProtect"]["vulMitigationRules"] = [rule]
                    candidate_obj = copy.deepcopy(base)
                    ep = candidate_obj["spec"]["policy"]["enhanceProtect"]
                    raw = mitigation.lookup(rule, "0.10.7", engine)["observe"][engine]
                    guard.append_fragment(ep, raw)
                    base["metadata"].update(uid="id", resourceVersion="7")
                    result = guard.check_mapped(candidate_obj, base, rule, "0.10.7")
                    self.assertFalse(result["relaxesEnforcement"])
                    self.assertEqual(result["seccompRecreation"], engine == "Seccomp")
                    self.assertEqual(result["patch"][-1]["path"].split("/")[-1], next(iter(raw)))
                    candidate_obj["metadata"].update(uid="id", resourceVersion="9")
                    result = guard.check_mapped(final, candidate_obj, rule, "0.10.7", base)
                    self.assertEqual(result["patch"][1]["value"], "9")
                    restored = copy.deepcopy(ep)
                    for op in result["patch"][2:]:
                        key = op["path"].split("/")[-1]
                        if op["op"] == "remove":
                            del restored[key]
                        else:
                            restored[key] = op["value"]
                    self.assertEqual(restored, final["spec"]["policy"]["enhanceProtect"])
                    ep["allowViolations"] = True
                    with self.assertRaises(ValueError):
                        guard.check_mapped(final, candidate_obj, rule, "0.10.7", base)

    def test_combined_change_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            base = candidate()
            base["metadata"].update(uid="id", resourceVersion="4")
            base["spec"]["policy"].update(enforcer="AppArmorBPF", enhanceProtect={})
            (folder / "original").write_text(json.dumps(base))
            obj = candidate()
            obj["spec"]["policy"].update(enforcer="AppArmorBPF", enhanceProtect={})
            ep = obj["spec"]["policy"]["enhanceProtect"]
            rule = "copy-fail-mitigation"
            mapping = mitigation.lookup(rule, "v0.10.1", "AppArmorBPF")["observe"]
            ep.update(mapping["AppArmor"])
            ep.update(mapping["BPF"])
            (folder / "candidate").write_text(json.dumps(obj))
            cmd = [sys.executable, ROOT / "scripts/guard.py", "candidate", "--version", "v0.10.1"]
            review = json.loads(subprocess.check_output(
                cmd + ["--baseline", "original", "--observe-rule", rule], cwd=folder))
            self.assertEqual([op["op"] for op in review["patch"]], ["test", "test", "add", "add"])
            live = dict(obj, metadata=dict(base["metadata"], resourceVersion="5"))
            (folder / "live").write_text(json.dumps(live))
            obj["spec"]["policy"]["enhanceProtect"] = {"vulMitigationRules": [rule]}
            (folder / "candidate").write_text(json.dumps(obj))
            cmd += ["--baseline", "live", "--replace-rule", rule]
            self.assertNotEqual(subprocess.run(cmd, cwd=folder, capture_output=True).returncode, 0)
            review = json.loads(subprocess.check_output(cmd + ["--original", "original"], cwd=folder))
            self.assertEqual([op["op"] for op in review["patch"][2:]], ["remove", "remove", "add"])
            self.assertEqual(review["patch"][1]["value"], "5")

    def test_select_observation_enforcers_cli(self):
        rule = "copy-fail-mitigation"
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            base = candidate()
            original_ep = {"appArmorRawRules": [{"rules": "deny /example w,"}]}
            base["spec"]["policy"].update(enforcer="AppArmorBPFSeccomp", enhanceProtect=original_ep)
            original = dict(base, metadata=dict(base["metadata"], uid="id", resourceVersion="4"))
            (folder / "original").write_text(json.dumps(original))
            cmd = [sys.executable, ROOT / "scripts/guard.py", "candidate", "--version", "0.10.7"]
            observe = cmd + ["--baseline", "original", "--observe-rule", rule]
            replace = cmd + ["--baseline", "live", "--replace-rule", rule, "--original", "original"]
            raw = mitigation.lookup(rule)["observe"]
            for selected in (["BPF"], ["AppArmor"], ["BPF", "AppArmor"]):
                with self.subTest(selected=selected):
                    flags = [arg for e in selected for arg in ("--observe-enforcer", e)]
                    obj = copy.deepcopy(base)
                    for engine in selected:
                        guard.append_fragment(obj["spec"]["policy"]["enhanceProtect"], raw[engine])
                    (folder / "candidate").write_text(json.dumps(obj))
                    review = json.loads(subprocess.check_output(observe + flags, cwd=folder))
                    self.assertEqual(set(review["observationEnforcers"]), set(selected))
                    self.assertEqual(review["builtInEnforcers"], ["AppArmor", "BPF"])
                    self.assertEqual(set(review["unobservedEnforcers"]), set(raw) - set(selected))
                    self.assertEqual("coverageWarning" in review, len(selected) == 1)
                    self.assertFalse(review["seccompRecreation"])
                    paths = {op["path"] for op in review["patch"][2:]}
                    self.assertEqual(paths, {"/spec/policy/enhanceProtect/" + k for e in selected for k in raw[e]})
                    live = dict(obj, metadata=dict(original["metadata"], resourceVersion="5"))
                    (folder / "live").write_text(json.dumps(live))
                    final = copy.deepcopy(base)
                    final["spec"]["policy"]["enhanceProtect"]["vulMitigationRules"] = [rule]
                    (folder / "candidate").write_text(json.dumps(final))
                    swap = json.loads(subprocess.check_output(replace + flags, cwd=folder))
                    self.assertEqual(swap["unobservedEnforcers"], review["unobservedEnforcers"])
                    self.assertEqual({op["path"] for op in swap["patch"][2:-1]}, paths)
                    self.assertEqual(swap["patch"][-1]["value"], [rule])
                    if selected == ["BPF"]:
                        for wrong in ([], ["AppArmor"], ["BPF", "BPF"], ["Seccomp"]):
                            args = [arg for e in wrong for arg in ("--observe-enforcer", e)]
                            proc = subprocess.run(replace + args, cwd=folder, capture_output=True)
                            self.assertNotEqual(proc.returncode, 0)

    def test_bpf_file_permissions_overlap(self):
        rule = "runc-override-mitigation"
        raw = mitigation.lookup(rule, "0.10.7", "BPF")["observe"]["BPF"]["bpfRawRules"]
        for permissions in (["w"], ["W"], ["read", "write"], ["a"], ["append"], ["*"], ["ALL"]):
            with self.subTest(permissions=permissions):
                base = candidate()
                old = {"pattern": "/**/runc", "permissions": permissions, "qualifiers": ["deny"]}
                base["spec"]["policy"]["enhanceProtect"] = {"bpfRawRules": {"files": [old]}}
                obj = copy.deepcopy(base)
                obj["spec"]["policy"]["enhanceProtect"]["bpfRawRules"]["files"].extend(raw["files"])
                base["metadata"].update(uid="id", resourceVersion="7")
                with self.assertRaisesRegex(ValueError, "overlapping BPF"):
                    guard.check_mapped(obj, base, rule, "0.10.7")
        existing = {"files": [{"pattern": "/**/runc", "permissions": ["r"], "qualifiers": ["deny"]}]}
        guard.append_fragment(existing, raw)
        self.assertEqual(len(existing["files"]), 2)

    def test_bpf_cross_list_overlap(self):
        raw = mitigation.lookup("runc-override-mitigation", "0.10.7", "BPF")["observe"]["BPF"]
        for permissions in (["w"], ["x", "append"], ["all"]):
            with self.subTest(permissions=permissions):
                base = candidate()
                old = {"pattern": "/**/runc", "permissions": permissions, "qualifiers": ["deny"]}
                ep = {"bpfRawRules": {"processes": [old]}}
                base["spec"]["policy"]["enhanceProtect"] = ep
                obj = copy.deepcopy(base)
                obj["spec"]["policy"]["enhanceProtect"]["bpfRawRules"].update(raw["bpfRawRules"])
                base["metadata"].update(uid="id", resourceVersion="7")
                with self.assertRaisesRegex(ValueError, "overlapping BPF"):
                    guard.check_mapped(obj, base, "runc-override-mitigation", "0.10.7")

        existing = {"processes": [{"pattern": "/**/runc", "permissions": ["x"], "qualifiers": ["deny"]}]}
        guard.append_fragment(existing, raw["bpfRawRules"])
        self.assertEqual(existing["files"], raw["bpfRawRules"]["files"])
        self.assertEqual(len(existing["processes"]), 1)

    def test_bpf_socket_overlap(self):
        raw = mitigation.lookup("copy-fail-mitigation", "0.10.7", "BPF")["observe"]["BPF"]
        for domains in (["ALG"], ["inet", "alg"], ["all"], ["*"]):
            existing = {"sockets": [{"domains": domains, "qualifiers": ["deny"]}]}
            with self.assertRaisesRegex(ValueError, "overlapping BPF"):
                guard.append_fragment(existing, raw["bpfRawRules"]["network"])
        guard.append_fragment({"sockets": [{"domains": ["inet"]}]}, raw["bpfRawRules"]["network"])

    def test_no_unscoped_ptrace_grant(self):
        result = mitigation.lookup("disallow-access-procfs-root", "0.10.7", "AppArmor")
        self.assertEqual(result["unmapped"], ["AppArmor"])
        self.assertEqual(result["observe"], {})

    def test_reject_overlap_and_switch_changes(self):
        with self.assertRaises(ValueError):
            guard.append_fragment({"sockets": [{"domains": ["alg"], "qualifiers": ["deny"]}]},
                                  {"sockets": [{"domains": ["alg"], "qualifiers": ["audit"]}]})

        base = candidate()
        base["spec"]["policy"]["enforcer"] = "Seccomp"
        base["spec"]["policy"]["enhanceProtect"] = {}
        obj = copy.deepcopy(base)
        base["metadata"].update(uid="uid", resourceVersion="2")
        rule = "dirty-pipe-mitigation"
        obj["spec"]["policy"]["enhanceProtect"] = mitigation.lookup(rule)["observe"]["Seccomp"]
        review = guard.check_mapped(obj, base, rule, "0.10.7")
        self.assertEqual(review["patch"][-1]["value"][0]["action"], "SCMP_ACT_LOG")
        obj["spec"]["policy"]["enhanceProtect"]["auditViolations"] = True
        with self.assertRaises(ValueError):
            guard.check_mapped(obj, base, rule, "0.10.7")
        with self.assertRaises(ValueError):
            guard.append_fragment({"syscallRawRules": [{"names": ["splice"], "action": "SCMP_ACT_ERRNO"}]},
                                  mitigation.lookup(rule)["observe"]["Seccomp"])


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.obj = candidate()
        self.base = copy.deepcopy(self.obj)
        self.base["metadata"].update(uid="id", resourceVersion="7")
        self.ep = self.obj["spec"]["policy"]["enhanceProtect"]

    def test_create_append_and_promote(self):
        self.assertEqual(guard.check(self.obj)["action"], "create")
        self.ep["vulMitigationRules"].append("runc-override-mitigation")
        patch = guard.check(self.obj, self.base)["patch"]
        self.assertEqual([p["value"] for p in patch[:2]], ["id", "7"])
        self.assertEqual(patch[-1]["value"], self.ep["vulMitigationRules"])
        self.ep["allowViolations"] = False
        with self.assertRaises(ValueError):
            guard.check(self.obj, self.base, True)
        self.ep["vulMitigationRules"].pop()
        promotion = guard.check(self.obj, self.base, True)["patch"][-1]
        self.assertEqual(promotion["path"], "/spec/policy/enhanceProtect/allowViolations")
        self.assertIs(promotion["value"], False)

    def test_new_bpf_injection_warning(self):
        for engine in ("BPF", "BPFSeccomp"):
            with self.subTest(engine=engine):
                self.obj["spec"]["policy"]["enforcer"] = engine
                review = guard.check(self.obj, seccomp_reviewed=True)
                self.assertIn("BPF", review["injectionWarning"])
                self.assertNotIn("AppArmor injection", review["injectionWarning"])
                self.assertFalse(review["relaxesEnforcement"])
        self.obj["spec"]["policy"]["enforcer"] = "BPF"
        self.ep["vulMitigationRules"].append("runc-override-mitigation")
        self.assertNotIn("injectionWarning", guard.check(self.obj, self.base))

    def test_new_apparmor_injection_warning(self):
        for engine in ("AppArmor", "AppArmorSeccomp", "AppArmorBPF", "AppArmorBPFSeccomp"):
            with self.subTest(engine=engine):
                self.obj["spec"]["policy"]["enforcer"] = engine
                warning = guard.check(self.obj, seccomp_reviewed=True)["injectionWarning"]
                self.assertIn("AppArmor injection", warning)
                self.assertEqual("BPF" in warning, "BPF" in engine)
        self.obj["spec"]["policy"]["enforcer"] = "AppArmor"
        self.base["spec"]["policy"]["enforcer"] = "AppArmor"
        self.ep["vulMitigationRules"].append("runc-override-mitigation")
        self.assertNotIn("injectionWarning", guard.check(self.obj, self.base))

    def test_scope_and_mode(self):
        for field, value in [("container", "app"), ("containers", []),
                             ("selector", {}), ("name", ""), ("kind", "Service")]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                obj = candidate()
                obj["spec"]["target"][field] = value
                guard.check(obj)
        for field, value in [("allowViolations", False), ("auditViolations", 1),
                             ("vulMitigationRules", ["dirty-pipe-mitigation"]),
                             ("vulMitigationRules", ["unknown"]), ("privileged", True)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                obj = candidate()
                obj["spec"]["policy"]["enhanceProtect"][field] = value
                guard.check(obj)

    def test_rollout_setting_is_preserved_only_on_update(self):
        self.obj["spec"]["updateExistingWorkloads"] = True
        with self.assertRaises(ValueError):
            guard.check(self.obj)
        self.base["spec"]["updateExistingWorkloads"] = True
        self.ep["vulMitigationRules"].append("runc-override-mitigation")
        review = guard.check(self.obj, self.base)
        self.assertIn("rolloutWarning", review)
        self.assertEqual([op["path"] for op in review["patch"] if op["op"] != "test"],
                         ["/spec/policy/enhanceProtect/vulMitigationRules"])
        self.obj["spec"]["updateExistingWorkloads"] = False
        with self.assertRaises(ValueError):
            guard.check(self.obj, self.base)
        del self.obj["spec"]["updateExistingWorkloads"]
        with self.assertRaises(ValueError):
            guard.check(self.obj, self.base)
        del self.base["spec"]["updateExistingWorkloads"]
        self.assertNotIn("rolloutWarning", guard.check(self.obj, self.base))
        for obj in (self.base, self.obj):
            obj["spec"]["updateExistingWorkloads"] = "true"
        with self.assertRaises(ValueError):
            guard.check(self.obj, self.base)

    def test_drift_and_existing_enforcement(self):
        self.ep["vulMitigationRules"].append("runc-override-mitigation")
        for path, value in [("updateExistingWorkloads", True), ("target", {"kind": "Pod", "name": "x"})]:
            obj = copy.deepcopy(self.obj)
            obj["spec"][path] = value
            with self.assertRaises(ValueError):
                guard.check(obj, self.base)
        self.base["spec"]["policy"]["enhanceProtect"]["allowViolations"] = False
        with self.assertRaises(ValueError):
            guard.check(self.obj, self.base)

    def test_cluster_scope_and_aliases(self):
        for item in (self.base, self.obj):
            item["kind"] = "VarmorClusterPolicy"
            del item["metadata"]["namespace"]
            item["spec"]["policy"]["enforcer"] = "SeccompBPF"
        with self.assertRaises(ValueError):
            guard.check(self.obj)
        self.ep["vulMitigationRules"].append("dirty-pipe-mitigation")
        review = guard.check(self.obj, self.base)
        self.assertEqual(review["identity"], {"kind": "VarmorClusterPolicy", "name": "observe"})
        self.base["spec"]["policy"]["enhanceProtect"]["vulMitigationRules"] = ["COPY_FAIL_MITIGATION"]
        self.ep["vulMitigationRules"] = ["COPY_FAIL_MITIGATION", "copy-fail-mitigation"]
        with self.assertRaises(ValueError):
            guard.check(self.obj, self.base)

    def test_enforcing_append_or_explicit_joint_observation(self):
        old = self.base["spec"]["policy"]["enhanceProtect"]
        del old["allowViolations"], old["auditViolations"]
        self.ep["vulMitigationRules"].append("runc-override-mitigation")
        with self.assertRaises(ValueError):
            guard.check(self.obj, self.base)
        review = guard.check(self.obj, self.base, observe_together=True)
        self.assertTrue(review["relaxesEnforcement"])
        self.assertEqual([op["value"] for op in review["patch"][2:]],
                         [self.ep["vulMitigationRules"], True, True])
        with self.assertRaises(ValueError):
            guard.check(self.obj, self.base, enforce_existing=True)
        del self.ep["allowViolations"], self.ep["auditViolations"]
        review = guard.check(self.obj, self.base, enforce_existing=True)
        self.assertFalse(review["allowViolations"])
        self.assertEqual(len(review["patch"]), 3)
        self.ep.update(auditViolations=True, allowViolations=True)
        old["hardeningRules"] = self.ep["hardeningRules"] = ["example"]
        self.assertTrue(guard.check(self.obj, self.base, observe_together=True)["relaxesEnforcement"])
        observed = copy.deepcopy(self.base)
        observed["metadata"]["resourceVersion"] = "8"
        observed["spec"] = copy.deepcopy(self.obj["spec"])
        self.ep["allowViolations"] = False
        promoted = guard.check(self.obj, observed, True, joint_original=self.base)
        self.assertEqual(promoted["patch"][-1]["value"], False)
        self.assertEqual(len(promoted["patch"]), 3)
        old["hardeningRules"] = ["changed"]
        with self.assertRaises(ValueError):
            guard.check(self.obj, observed, True, joint_original=self.base)

    def test_no_joint_observation_of_raw_rules(self):
        old = self.base["spec"]["policy"]["enhanceProtect"]
        old["allowViolations"] = False
        old["bpfRawRules"] = self.ep["bpfRawRules"] = {}
        self.ep["vulMitigationRules"].append("runc-override-mitigation")
        with self.assertRaises(ValueError):
            guard.check(self.obj, self.base, observe_together=True)

    def test_seccomp_recreation(self):
        self.obj["spec"]["policy"]["enforcer"] = "BPFSeccomp"
        with self.assertRaises(ValueError):
            guard.check(self.obj)
        self.assertTrue(guard.check(self.obj, seccomp_reviewed=True)["seccompRecreation"])
        self.base["spec"]["policy"]["enforcer"] = "BPFSeccomp"
        self.ep["vulMitigationRules"].append("runc-override-mitigation")
        self.assertFalse(guard.check(self.obj, self.base)["seccompRecreation"])
        self.ep["vulMitigationRules"].append("dirty-pipe-mitigation")
        self.assertTrue(guard.check(self.obj, self.base)["seccompRecreation"])
        self.base["spec"] = copy.deepcopy(self.obj["spec"])
        self.ep["allowViolations"] = False
        self.assertTrue(guard.check(self.obj, self.base, True)["seccompRecreation"])

    def test_no_promotion_of_unrelated_rules(self):
        self.ep.update(allowViolations=False, hardeningRules=["disallow-write-core-pattern"])
        self.base["spec"]["policy"]["enhanceProtect"]["hardeningRules"] = self.ep["hardeningRules"]
        with self.assertRaises(ValueError):
            guard.check(self.obj, self.base, True)


class EvidenceTest(unittest.TestCase):
    def test_revisions_and_incomplete_sources(self):
        batch = {"task": "orders", "sources": {"one": {"through": "2026-01-01T00:00:00Z",
                 "items": {"a": "1"}, "complete": True}}}
        first = changes.compare(batch, {"task": "orders", "sources": {}})
        self.assertEqual(first["new"], [["one", "a"]])
        last = first["state"]
        with self.assertRaises(ValueError):
            changes.compare(batch, last)
        with self.assertRaises(ValueError):
            changes.compare(batch, {"task": "different", "sources": {}})
        batch["sources"]["one"].update(through="2026-01-02T00:00:00Z", complete=False)
        partial = changes.compare(batch, last)
        self.assertEqual(partial["gaps"], ["one"])
        self.assertEqual(partial["state"], last)
        batch["sources"]["one"]["complete"] = True
        self.assertEqual(changes.compare(batch, last)["updated"], [])
        batch["sources"]["one"]["items"]["a"] = "withdrawn"
        self.assertEqual(changes.compare(batch, last)["updated"], [["one", "a"]])

    def test_retired_and_missing_sources(self):
        old = {"task": "t", "sources": {"retired": {"items": {}}, "missing": {"items": {}}}}
        batch = {"task": "t", "activeSources": ["missing", "failed"],
                 "sources": {"failed": {"complete": False}}}
        result = changes.compare(batch, old)
        self.assertEqual(result["gaps"], ["missing", "failed"])
        self.assertEqual(result["state"], old)
        batch["activeSources"] = ["failed"]
        self.assertEqual(changes.compare(batch, old)["gaps"], ["failed"])
        batch["activeSources"] = ["missing"]
        with self.assertRaises(ValueError):
            changes.compare(batch, old)

    def test_seccomp_identity(self):
        event = dict(enforcer="Seccomp", profileName="cri-containerd.apparmor.d",
                     eventTimestamp=10, action="AUDIT|ALLOWED", podUID="a",
                     containerName="app", nodeName="node")
        variants = [{}, {"profileName": ""}, {"podUID": "b"}, {"containerName": "sidecar"},
                    {"nodeName": "elsewhere"}, {"nodeName": ""}, {"profileName": "vp", "podUID": ""}]
        data = b"".join(json.dumps(dict(event, **v)).encode() + b"\n" for v in variants)
        result = window.summarize(io.BytesIO(data), "vp", 10, 12, len(data), [("a", "app", "node")])
        self.assertEqual(result["seccompCandidates"], {"AUDIT|ALLOWED": 2})
        self.assertEqual(result["quality"], {"otherTarget": 3, "unknown": 2})
        self.assertEqual(window.summarize(io.BytesIO(data), "vp", 10, 12, len(data))["quality"],
                         {"unknown": len(variants)})

    def test_window_boundaries_and_missing_evidence(self):
        data = b'bad\n' + b''.join(json.dumps(dict(profileName=p, eventTimestamp=t,
                    action="AUDIT")).encode() + b'\n'
                    for p, t in [("x", 10), ("y", 11), ("x", 12), ("x", None)])
        result = window.summarize(io.BytesIO(data), "x", 10, 12, len(data))
        self.assertEqual(result["candidateActions"], {"AUDIT": 1})
        self.assertEqual(result["quality"], {"outside": 1, "unknown": 2, "otherProfile": 1})
        self.assertIn("truncated", window.summarize(io.BytesIO(data), "x", 10, 12, 5)["quality"])


class DistributionTest(unittest.TestCase):
    def test_source_catalog(self):
        sources = json.loads((ROOT / "references/sources.json").read_text())
        self.assertIsInstance(sources, list)
        ids = set()
        for entry in sources:
            self.assertTrue(entry["id"].strip() and entry["scope"].strip())
            self.assertNotIn(entry["id"], ids)
            ids.add(entry["id"])
            url = urlsplit(entry["url"])
            self.assertEqual(url.scheme, "https")
            self.assertTrue(url.hostname)
            self.assertIsNone(url.username)

    def test_scheduled_example_and_empty_review(self):
        example = (ROOT / "references/schedule.md").read_text().split("~~~json")[1].split("~~~")[0]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "batch.json"
            path.write_text(example)
            result = json.loads(subprocess.check_output([sys.executable, ROOT / "scripts/changes.py", path]))
            self.assertEqual(result["gaps"], ["containerd"])
            self.assertNotIn("containerd", result["state"]["sources"])
            self.assertEqual(result["new"], [["kubernetes", "notice-1"]])
        output = subprocess.check_output([sys.executable, ROOT / "scripts/window.py", "orders", "1", "2"],
                                         input=b"")
        self.assertEqual(json.loads(output), {"candidateActions": {}, "quality": {}, "bytes": 0})

    def test_shared_install_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            shared = project / "deep/shared/location/skills"
            shared.mkdir(parents=True)
            for name in (".agents", ".claude"):
                (project / name).mkdir()
                (project / name / "skills").symlink_to(shared, target_is_directory=True)
            for _ in range(2):
                subprocess.run([sys.executable, ROOT / "install.py", "--project", project], check=True)
                self.assertEqual((shared / ROOT.name).resolve(strict=True), ROOT)

    def test_installed_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            archive = folder / "runtime.zip"
            subprocess.run([sys.executable, ROOT / "package.py", "--output", archive], check=True)
            with zipfile.ZipFile(archive) as src:
                src.extractall(folder)
            skill = folder / ROOT.name
            self.assertFalse((skill / "tests").exists())
            catalog = "references/sources.json"
            self.assertEqual((skill / catalog).read_bytes(), (ROOT / catalog).read_bytes())
            # Follow local links in the unpacked skill, including optional stages.
            pending = [skill / "SKILL.md"]
            visited = set()
            while pending:
                page = pending.pop()
                if page in visited:
                    continue
                visited.add(page)
                for link in re.findall(r"\]\(([^)]+\.md)\)", page.read_text()):
                    if "://" not in link:
                        target = (page.parent / link).resolve()
                        self.assertTrue(target.is_relative_to(skill.resolve()) and target.is_file(), link)
                        pending.append(target)
            self.assertEqual({p.name for p in visited}, {"SKILL.md"} |
                             {p.name for p in (ROOT / "references").glob("*.md")})
            subprocess.run([sys.executable, skill / "install.py", "--project", folder], check=True)
            linked = folder / ".agents/skills" / ROOT.name
            self.assertEqual(linked.resolve(), skill.resolve())
            output = subprocess.check_output([sys.executable, linked / "scripts/mitigation.py",
                                              "copy-fail-mitigation", "--version", "v0.10.7",
                                              "--enforcer", "BPF"])
            sockets = json.loads(output)["observe"]["BPF"]["bpfRawRules"]["network"]["sockets"]
            self.assertEqual(sockets, [{"domains": ["alg"], "qualifiers": ["audit"]}])
            manifest = folder / "candidate.json"
            manifest.write_text(json.dumps(candidate()))
            command = [sys.executable, linked / "scripts/guard.py", manifest]
            output = subprocess.check_output(command)
            self.assertEqual(json.loads(output)["action"], "create")
            manifest.write_text('{"kind":"x","kind":"y"}')
            self.assertIn(b"duplicate", subprocess.run(command, capture_output=True).stderr)
