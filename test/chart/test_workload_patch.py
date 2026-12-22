# Copyright 2026 vArmor Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import subprocess
import unittest
from pathlib import Path

import yaml


CHART = Path(__file__).resolve().parents[2] / "manifests/varmor"


class WorkloadPatchTest(unittest.TestCase):
    def render(self, *options):
        output = subprocess.check_output(
            ["helm", "template", "varmor", str(CHART), "-n", "demo", *options],
            text=True,
        )
        return {(doc["kind"], doc["metadata"]["name"]): doc
                for doc in yaml.safe_load_all(output) if doc}

    def test_manager_identity(self):
        for settings, account, created in [
            ([], "varmor-manager", True),
            (["name=custom-manager"], "custom-manager", True),
            (["create=false", "name=custom-manager"], "custom-manager", False),
            (["create=false"], "default", False),
        ]:
            with self.subTest(settings=settings):
                args = [arg for setting in settings
                        for arg in ("--set", "manager.serviceAccount." + setting)]
                docs = self.render(*args)
                spec = docs["Deployment", "varmor-manager"]["spec"]["template"]["spec"]
                self.assertEqual(account, spec["serviceAccountName"])
                self.assertEqual(created, ("ServiceAccount", account) in docs)
                for kind in ("RoleBinding", "ClusterRoleBinding"):
                    self.assertEqual(
                        [{"kind": "ServiceAccount", "name": account, "namespace": "demo"}],
                        docs[kind, "varmor-manager"]["subjects"],
                    )
                env = {item["name"]: item for item in spec["containers"][0]["env"]}
                for key, field in [("POD_NAMESPACE", "metadata.namespace"),
                                   ("VARMOR_MANAGER_SERVICE_ACCOUNT", "spec.serviceAccountName")]:
                    self.assertNotIn("value", env[key])
                    self.assertEqual(field, env[key]["valueFrom"]["fieldRef"]["fieldPath"])

    def test_patch_permissions(self):
        static = CHART.parents[1] / "config/k8s-resource/rbac/manager-clusterrole.yaml"
        for role in [self.render()["ClusterRole", "varmor-manager"],
                     yaml.safe_load(static.read_text())]:
            resources = {resource for rule in role["rules"]
                         if "apps" in rule["apiGroups"] and "patch" in rule["verbs"]
                         for resource in rule["resources"]}
            self.assertEqual(resources, {"deployments", "statefulsets", "daemonsets"})
            for rule in role["rules"]:
                if "apps" in rule["apiGroups"] and "patch" in rule["verbs"]:
                    self.assertIn("update", rule["verbs"])
