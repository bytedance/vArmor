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


class NetworkProxyGateTest(unittest.TestCase):
    def test_flags_and_secret_permissions(self):
        cases = [
            ("defaults", [], True),
            ("enabled", ["--set", "networkProxyEnforcer.enabled=true"], True),
            ("disabled", ["--set", "networkProxyEnforcer.enabled=false"], False),
            ("missing section", ["--set", "networkProxyEnforcer=null"], True),
        ]
        for name, options, enabled in cases:
            with self.subTest(name=name):
                output = subprocess.check_output(
                    ["helm", "template", "varmor", str(CHART), "-n", "varmor", *options],
                    text=True,
                )
                docs = {
                    (doc["kind"], doc["metadata"]["name"]): doc
                    for doc in yaml.safe_load_all(output) if doc
                }
                flag = "--enableNetworkProxyEnforcer=" + str(enabled).lower()
                for key in [("Deployment", "varmor-manager"), ("DaemonSet", "varmor-agent")]:
                    args = docs[key]["spec"]["template"]["spec"]["containers"][0]["args"]
                    gate_args = [arg for arg in args if arg.startswith("--enableNetworkProxyEnforcer")]
                    self.assertEqual(gate_args, [flag], key)

                for kind, expected in [
                    ("ClusterRole", {"get", "create", "update", "delete"} if enabled else set()),
                    ("Role", {"get", "list", "watch", "create", "update", "patch", "delete"}),
                ]:
                    rules = docs[kind, "varmor-manager"]["rules"]
                    verbs = {
                        verb for rule in rules if "secrets" in rule["resources"]
                        for verb in rule["verbs"]
                    }
                    self.assertEqual(verbs, expected, kind)


if __name__ == "__main__":
    unittest.main()
