# Workload patch regression tests

Use a disposable local Kubernetes API server with RBAC, mutating admission and Pod-level resources enabled, for example Kubernetes 1.34 with etcd. The API server must be able to reach a TLS listener on the test process's loopback interface. No worker node is required. Do not use a shared cluster.

The suite requires permission to create test namespaces and workloads, configure a temporary mutating webhook restricted to a generated namespace, create a namespaced role and binding, and impersonate a test ServiceAccount. Set the kubeconfig explicitly. Run from the repository root.

```bash
export VARMOR_TEST_KUBECONFIG=/path/to/disposable/kubeconfig
go test -race -count=1 -tags workloadintegration -run 'APIServer' ./internal/policy ./internal/webhooks
python3 -B -m unittest discover -s test/chart
```

The policy test writes all three workload kinds using an unstructured client. It checks Pod CPU limits, concurrent image changes, stale resource versions, no-op writes, proxy takeover and cleanup, and deletion followed by same-name recreation. It also blocks the first Deployment patch while the VP and VCP controllers each process deletion and same-name recreation. These cases use fake policy and ArmorProfile storage and verify all three patches and the final Seccomp profile on the API server. The admission test uses the real handler with a deliberately stale policy cache. An ordinary update injects Seccomp and the manager's cleanup remains effective.

The MITM admission test covers Deployment, StatefulSet and DaemonSet. It checks CREATE with MITM enabled and with `unconfined`, then changes the cached policy while sending metadata-only updates to a workload with a plain proxy. It repeats each transition and submits each stored template as a server-side Pod dry run to catch dangling mounts. It also persists `unconfined`, removes the annotation and reads the workload back to verify proxy ownership and MITM settings. A dry run checks restoration under Pod CPU and memory limits.

The chart tests require Helm and PyYAML. They check the fixed ServiceAccounts, RBAC subjects, pre-delete Job and namespace injection even when workloads are renamed or obsolete account settings are supplied. They also check that both the rendered and static roles retain `update` alongside `patch`. Run `go test ./cmd/varmor -run TestServiceAccountUsernames` to verify namespace handling, missing configuration and external kubeconfigs.

To verify a running installation, run the following checks as a user allowed to impersonate the manager. Replace the namespace in the username with the installation namespace. Expect three approvals and a denial for Pods.

```bash
manager=system:serviceaccount:varmor:varmor-manager
for resource in deployments.apps statefulsets.apps daemonsets.apps pods; do
  kubectl auth can-i patch "$resource" -n default --as="$manager"
done
```

The BPF exclusive mode test applies the webhook patch to Pods with legacy AppArmor annotations and submits them for server-side dry runs. Restoring either conflicting annotation must cause validation to fail. A matching `unconfined` annotation must remain valid.

These checks cover stored templates and admission. Verify Pod replacement, enforcement and application certificate trust separately on a cluster with worker nodes.
