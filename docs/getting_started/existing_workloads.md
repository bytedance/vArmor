# Updating existing workloads

English | [简体中文](existing_workloads.zh_CN.md)

## When the controller writes

Creating or deleting a VarmorPolicy or VarmorClusterPolicy can change existing Deployments, StatefulSets and DaemonSets. This requires both `restartExistWorkloads.enabled=true` (the Helm default) and `spec.updateExistingWorkloads: true` on the policy. Deletion uses the setting saved in the ArmorProfile. Editing a policy, including enabling MITM, does not trigger a scan of existing workloads.

The controller compares two copies of the same Pod template and submits a Strategic Merge Patch with the workload's resource version. This preserves unrelated fields unknown to the manager's Kubernetes client, such as Pod-level resource limits. After a conflict it reads the workload again and recomputes the patch only if the UID and selection still match and deletion has not started. A failed patch never falls back to a full update.

A changed template and its `controller.varmor.org/restartedAt` annotation are written together. An unchanged template produces no write. Server defaults on a rebuilt proxy can still cause a difference. Each workload's update strategy controls when Pods are replaced.

## What cleanup removes

**Keep the original application manifest. Deleting a policy removes managed settings without restoring overwritten values.** Reapply the manifest if you need the previous configuration.

- The controller clears managed container AppArmor and Seccomp profiles. Pod-level settings and runtime defaults may then take effect.
- In BPF exclusive mode, the controller sets AppArmor to `Unconfined` only on containers receiving BPF protection. It records the field or legacy annotation it changed in `bpf-exclusive.varmor.org/<container>`. Cleanup removes the marked override if unchanged. It preserves later edits and unmarked `Unconfined` settings, including those from older versions or admission.
- NetworkProxy uses the Pod network namespace. The controller applies other profiles to application containers before appending the proxy. MITM changes CA settings only on selected application containers.

The controller takes over the following entries when injecting the corresponding feature. Avoid these names in application containers, volumes and StatefulSet volume claim templates.

| Feature | Reserved entries |
| --- | --- |
| NetworkProxy | Init container `varmor-network-proxy-init`, sidecar `varmor-network-proxy`, volume `varmor-network-proxy-config` |
| Node audit socket | Volume `varmor-network-proxy-audit-als` (omitted for microVMs) |
| MITM | Volumes `varmor-network-proxy-mitm-tls` and `varmor-network-proxy-mitm-ca-bundle`, read-only mount at `/etc/varmor/ca-bundle` |
| MITM trust | `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `CURL_CA_BUNDLE` |

MITM replaces existing variables in place, including `valueFrom`, with `/etc/varmor/ca-bundle/ca-certificates.crt`. Check that your application still trusts the certificates it needs. Cleanup requires evidence of the proxy, CA volume and matching mount. It removes only literal values still pointing to this file, including identical pre-existing values. Resolve any historical duplicate variable names before rollout.

The controller skips the entire workload and logs a conflict if another mount or device would gain access to a reserved volume or lose its backing volume. Resolve the reference and verify the template manually. Asynchronous failures have no automatic catch-up.

## Admission and upgrades

1. Update the manager ClusterRole first. Verify `patch` on the three workload types and keep `update` during the rollback window.
2. Use a **dedicated** manager ServiceAccount. Helm trusts the account it creates by default. For an existing dedicated account set `manager.serviceAccount.create=false`, `manager.serviceAccount.name=<name>` and `manager.serviceAccount.dedicated=true`. Set `dedicated=false` for a shared account. For static deployments supply the manager namespace in `POD_NAMESPACE` and the dedicated account name in `VARMOR_MANAGER_SERVICE_ACCOUNT`. Missing identity, the default account and an external kubeconfig disable the exception.
3. Wait for all manager replicas to upgrade, then verify policy creation and deletion. A replica with a stale policy cache could otherwise undo cleanup. The webhook skips mutation for **all** main-resource UPDATEs by that exact identity on these three `apps/v1` resources. Restrict use and impersonation of that account.

Other requests retain the existing admission behavior. For example, when the policy exists first, admission may keep an application's own CA variables. Check MITM trust in both creation orders. Pod and custom resource admission are unchanged.

Before rolling back to a manager that writes full objects, consider disabling `restartExistWorkloads.enabled` if workloads use newer fields. Check and apply missed changes manually. Rollback cannot recover lost fields.
