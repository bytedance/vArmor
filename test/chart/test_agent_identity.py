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


class AgentIdentityTest(unittest.TestCase):
    def test_chart_wires_dedicated_account(self):
        for options, namespace, account in [
            ([], "demo", "varmor-agent"),
            (["--set", "agent.serviceAccount.create=false"], "demo", "varmor-agent"),
            (["--set", "agent.serviceAccount.name=custom-agent",
              "--set", "forceNamespace.enabled=true,forceNamespace.namespace=security"],
             "security", "custom-agent"),
            (["--set-string", "agent.serviceAccount.name=123"], "demo", "123"),
        ]:
            with self.subTest(options=options):
                output = subprocess.check_output(
                    ["helm", "template", "varmor", str(CHART), "-n", "demo", *options],
                    text=True,
                )
                docs = {(doc["kind"], doc["metadata"]["name"]): doc
                        for doc in yaml.safe_load_all(output) if doc}
                self.assertEqual(namespace, docs["ServiceAccount", account]["metadata"]["namespace"])
                self.assertEqual(
                    [{"kind": "ServiceAccount", "name": account, "namespace": namespace}],
                    docs["ClusterRoleBinding", "varmor-agent"]["subjects"],
                )
                agent = docs["DaemonSet", "varmor-agent"]["spec"]["template"]["spec"]
                self.assertEqual(account, agent["serviceAccountName"])
                volume = next(v for v in agent["volumes"] if v["name"] == "bound-token")
                token = volume["projected"]["sources"][0]["serviceAccountToken"]
                self.assertEqual("varmor-manager", token["audience"])
                manager = docs["Deployment", "varmor-manager"]
                self.assertEqual(namespace, manager["metadata"]["namespace"])
                env = {e["name"]: e for e in manager["spec"]["template"]["spec"]["containers"][0]["env"]}
                self.assertEqual(account, env["VARMOR_AGENT_SERVICE_ACCOUNT"]["value"])

    def test_rejects_shared_accounts(self):
        for settings in [
            "agent.serviceAccount.name=default",
            "agent.serviceAccount.name=varmor-manager",
            "manager.serviceAccount.create=false,manager.serviceAccount.name=varmor-agent",
        ]:
            with self.subTest(settings=settings):
                result = subprocess.run(
                    ["helm", "template", "varmor", str(CHART), "--set", settings],
                    capture_output=True, text=True,
                )
                self.assertNotEqual(0, result.returncode)
                self.assertIn("dedicated account", result.stderr)
