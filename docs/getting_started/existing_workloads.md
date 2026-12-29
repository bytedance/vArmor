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

When injecting MITM, the controller replaces existing variables in place, including `valueFrom`, with `/etc/varmor/ca-bundle/ca-certificates.crt`. Check that your application still trusts the certificates it needs. Cleanup requires evidence of the proxy, CA volume and matching mount. It removes only literal values still pointing to this file, including identical pre-existing values. Resolve any historical duplicate variable names before rollout.

The controller skips the entire workload and logs a conflict if another mount or device would gain access to a reserved volume or lose its backing volume. Resolve the reference and verify the template manually. Asynchronous failures have no automatic catch-up.

## Admission and upgrades

1. Before upgrading, give all manager replicas the same **dedicated ServiceAccount**. The webhook skips mutation for **all** UPDATEs from that identity on the three `apps/v1` main resources, even when automatic workload updates are disabled. Any other client using or impersonating that account gets the same exemption. Migrate shared accounts before rollout.
2. Helm creates `varmor-manager` by default. Set `manager.serviceAccount.name=custom-manager` to change the account name. Add `manager.serviceAccount.create=false` if that account already exists. This leaves the Deployment name unchanged. Omitting the name with `create=false` grants the manager's RBAC permissions to the namespace's `default` account.
3. Update the manager ClusterRole first. Verify `patch` on the three workload types and keep `update` for older managers. Certificate rotation also uses `update` on the manager Deployment.
4. Wait for all replicas to upgrade before testing policy creation and deletion. An old replica with a stale policy cache could otherwise undo cleanup.

The chart reads the manager Pod's namespace and account through the Downward API. For static deployments, map `metadata.namespace` to `POD_NAMESPACE` and `spec.serviceAccountName` to `VARMOR_MANAGER_SERVICE_ACCOUNT` via `env[].valueFrom.fieldRef.fieldPath`. Missing identity, the ServiceAccount named `default` or an external kubeconfig disables the exemption. A dedicated account in the `default` namespace is eligible.

On CREATE and UPDATE of these three workloads, the webhook applies AppArmor, BPF or Seccomp alongside NetworkProxy only to targeted application containers. It skips the injected `varmor-network-proxy` sidecar even when another webhook changes the object and the API server calls vArmor again during the same CREATE request.

For custom workloads, the webhook checks each Pod template returned by the adapter independently. A container name alone does not identify an injected proxy. This check also applies when MITM is disabled.

### Switching NetworkProxy MITM on and off

When a matching workload is created or updated, the webhook uses its current policy cache. Even an update to top-level metadata alone can change the Pod template and trigger a rollout. Editing the policy alone does not trigger this update.

- Enabling MITM adds the TLS volume and mount for the proxy and a separate public CA bundle for targeted applications. The webhook preserves existing trust variables, including `valueFrom`, and skips applications already using the CA mount path for another volume. Verify application trust in both creation orders.
- When switching modes on an existing proxy, the webhook preserves the proxy’s CPU or memory settings if the Pod sets a request or limit for that resource. Check that the budget is sufficient for MITM.
- Disabling MITM keeps the proxy. The webhook removes its MITM volumes and mounts and removes trust variables on mounted applications only if they still point directly to the injected CA file. Identical pre-existing values cannot be distinguished.
- Set `pod.networkproxy.security.beta.varmor.org: unconfined` on the Pod template to pause NetworkProxy changes. The injected proxy stays in place.
- Remove that annotation to resume management. On an update to a matching Deployment, StatefulSet or DaemonSet, the webhook verifies the retained proxy against the current profile, restores `localhost/<profile>` and applies the current MITM settings. This also applies if you remove the profile annotation directly.
- If the marker stays absent, check that a targeted application and the proxy init container are present. Verify the Envoy bootstrap argument, the read-only `/etc/envoy` mount and the profile Secret’s projected configuration files. Resolve any conflicting volume references, update the workload again and check the stored template.
- If a renamed application no longer matches `target.containers` while another target remains, the webhook removes the former target’s injected CA mount and matching trust variables. It preserves custom trust values.

Before rolling back to a manager that writes full objects, consider disabling `restartExistWorkloads.enabled` if workloads use newer fields. Check and apply missed changes manually. Rollback cannot recover lost fields.
