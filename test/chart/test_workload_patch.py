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
        for settings, namespace, workload in [
            ([], "demo", "varmor-manager"),
            (["manager.serviceAccount.name=custom-manager"], "demo", "varmor-manager"),
            (["manager.serviceAccount.create=false", "manager.serviceAccount.name=default"],
             "demo", "varmor-manager"),
            (["manager.name=control", "manager.serviceAccount.name=varmor-agent",
              "forceNamespace.enabled=true", "forceNamespace.namespace=security"],
             "security", "varmor-control"),
        ]:
            with self.subTest(settings=settings):
                args = [arg for setting in settings for arg in ("--set", setting)]
                docs = self.render(*args)
                account = "varmor-manager"
                self.assertEqual(namespace, docs["ServiceAccount", account]["metadata"]["namespace"])
                for kind, name in [("Deployment", workload), ("Job", "varmor-pre-delete-cleanup")]:
                    obj = docs[kind, name]
                    self.assertEqual(namespace, obj["metadata"]["namespace"])
                    self.assertEqual(account, obj["spec"]["template"]["spec"]["serviceAccountName"])
                for kind in ("RoleBinding", "ClusterRoleBinding"):
                    self.assertEqual(
                        [{"kind": "ServiceAccount", "name": account, "namespace": namespace}],
                        docs[kind, workload]["subjects"],
                    )
                spec = docs["Deployment", workload]["spec"]["template"]["spec"]
                env = {item["name"]: item for item in spec["containers"][0]["env"]}
                self.assertNotIn("VARMOR_MANAGER_SERVICE_ACCOUNT", env)
                self.assertNotIn("VARMOR_AGENT_SERVICE_ACCOUNT", env)
                namespace_env = env["POD_NAMESPACE"]
                self.assertNotIn("value", namespace_env)
                self.assertEqual("metadata.namespace", namespace_env["valueFrom"]["fieldRef"]["fieldPath"])

    def test_service_account_annotations(self):
        docs = self.render("--set", "manager.serviceAccount.annotations.role=control",
                           "--set", "agent.serviceAccount.annotations.role=node")
        for account, role in [("varmor-manager", "control"), ("varmor-agent", "node")]:
            self.assertEqual({"role": role}, docs["ServiceAccount", account]["metadata"]["annotations"])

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
