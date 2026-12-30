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
from scripts import changes, guard, window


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
            manifest = folder / "candidate.json"
            manifest.write_text(json.dumps(candidate()))
            command = [sys.executable, linked / "scripts/guard.py", manifest]
            output = subprocess.check_output(command)
            self.assertEqual(json.loads(output)["action"], "create")
            manifest.write_text('{"kind":"x","kind":"y"}')
            self.assertIn(b"duplicate", subprocess.run(command, capture_output=True).stderr)
