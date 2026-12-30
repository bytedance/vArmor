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
        for settings, namespace, workload in [
            ([], "demo", "varmor-agent"),
            (["agent.serviceAccount.name=custom-agent"], "demo", "varmor-agent"),
            (["agent.serviceAccount.create=false", "agent.serviceAccount.name=default"],
             "demo", "varmor-agent"),
            (["agent.name=node", "agent.serviceAccount.name=varmor-manager",
              "forceNamespace.enabled=true", "forceNamespace.namespace=security"],
             "security", "varmor-node"),
        ]:
            with self.subTest(settings=settings):
                options = [arg for setting in settings for arg in ("--set", setting)]
                output = subprocess.check_output(
                    ["helm", "template", "varmor", str(CHART), "-n", "demo", *options],
                    text=True,
                )
                docs = {(doc["kind"], doc["metadata"]["name"]): doc
                        for doc in yaml.safe_load_all(output) if doc}
                account = "varmor-agent"
                self.assertEqual(namespace, docs["ServiceAccount", account]["metadata"]["namespace"])
                self.assertEqual(
                    [{"kind": "ServiceAccount", "name": account, "namespace": namespace}],
                    docs["ClusterRoleBinding", workload]["subjects"],
                )
                agent = docs["DaemonSet", workload]
                self.assertEqual(namespace, agent["metadata"]["namespace"])
                spec = agent["spec"]["template"]["spec"]
                self.assertEqual(account, spec["serviceAccountName"])
                volume = next(v for v in spec["volumes"] if v["name"] == "bound-token")
                token = volume["projected"]["sources"][0]["serviceAccountToken"]
                self.assertEqual("varmor-manager", token["audience"])
