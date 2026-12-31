---
sidebar_position: 2
sidebar_label: Workload Adapters
description: Register a custom workload adapter and follow a policy from admission through cleanup.
---

# Extending vArmor to Support Custom Workloads

This walkthrough is for platform developers adding support for a new Kind. If your cluster already supports the Kind you want to target, see [Writing Policies](../policies_and_rules/writing_policies.md#target-a-registered-custom-kind).

This walkthrough uses `Widget`, a namespaced example CRD with API group `widgets.example.com` and plural resource `widgets`.

## Prerequisites

Provide the Widget CRD and its version conversion, and an operator that copies the full Pod template into a Deployment with the same name. The vArmor chart does not supply these components or the Widget adapter. Build the adapter into the Manager image as shown below.

## Implement and register the adapter

The example CRD serves two versions of the same resource. Its conversion maps `spec.podTemplate` in `v1alpha1` to `spec.template` in `v1` (the storage version), and back. Preserve the full template in both directions, including `metadata.annotations` and `spec.containers[].securityContext`. Both version schemas must retain these fields, and the operator must copy them when building the child Deployment.

| Served API version | Pod template field | JSON Pointer |
| --- | --- | --- |
| `widgets.example.com/v1alpha1` | `spec.podTemplate` | `/spec/podTemplate` |
| `widgets.example.com/v1` | `spec.template` | `/spec/template` |

Implement `pkg/workload.Adapter` once and register an instance for each version you want vArmor to handle directly. vArmor dispatches on the group, version, and Kind that Kubernetes sends to the webhook. The webhook uses `matchPolicy: Equivalent`: when no rule matches the requested version directly, Kubernetes can convert the object to an equivalent version that does match. This example registers both versions so each request reaches the adapter for its own template layout. Use the exact plural from the CRD for `GVR()` and a unique `Name()` for each instance.

The manager rejects conflicting adapter registrations at startup. Use these identity rules:

- Each adapter must have a unique group, version, and Kind combination. Its `GVR()` group and version must match `GVK()`.
- A bare Kind can belong to only one API group, because `spec.target.kind` has no group field. All versions of that Kind must use the same plural resource, and each group/resource pair can identify only one Kind.
- Custom adapters cannot claim the core or `apps` API groups or the built-in Kinds `Pod`, `Deployment`, `StatefulSet`, and `DaemonSet`. Use a DNS subdomain for the API group and a DNS label for the resource plural.

Versions sharing a webhook entry must agree on their default `failurePolicy`, `timeoutSeconds`, and `matchConditions` before overrides apply. An unset failure policy counts as `Ignore`; an inherited timeout differs from any fixed timeout. Match conditions are compared by name and expression, regardless of order. Admission operations can differ by version and default to `CREATE` and `UPDATE`.

```go
package widget

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/bytedance/vArmor/pkg/workload"
)

const group = "widgets.example.com"

type adapter struct {
	version string
	field   string
}

func (a adapter) Name() string { return "widget-" + a.version }

func (a adapter) GVK() schema.GroupVersionKind {
	return schema.GroupVersionKind{Group: group, Version: a.version, Kind: "Widget"}
}

func (a adapter) GVR() schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: group, Version: a.version, Resource: "widgets"}
}

func (a adapter) DefaultWebhookOptions() workload.WebhookOptions {
	return workload.WebhookOptions{}
}

func (a adapter) PodTemplates(obj *unstructured.Unstructured) ([]workload.PodTemplateRef, error) {
	raw, found, err := unstructured.NestedMap(obj.Object, "spec", a.field)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	var template corev1.PodTemplateSpec
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &template); err != nil {
		return nil, fmt.Errorf("decode Widget Pod template: %w", err)
	}
	return []workload.PodTemplateRef{{Path: "/spec/" + a.field, Template: &template}}, nil
}

func init() {
	workload.Register(adapter{version: "v1alpha1", field: "podTemplate"})
	workload.Register(adapter{version: "v1", field: "template"})
}
```

For a CRD with multiple templates, return one decoded copy per template with distinct, non-overlapping [JSON Pointers](https://www.rfc-editor.org/rfc/rfc6901). Escape `~` as `~0` and `/` as `~1` in any dynamic path segment. Return no refs when there is no template to mutate and an error when a template is malformed. vArmor builds the admission patch; the adapter does not modify the incoming object or implement enforcement.

If there is nothing to inject, vArmor leaves the object unchanged. If template extraction or patch building fails, the manager logs the error and skips that patch. `failurePolicy: Fail` does not turn a skipped patch into a rejection. Verify the returned fields as well as the success of the request.

If you place this package in `pkg/workload/adapters/widget`, blank-import it in the `cmd/varmor` package so that its `init()` runs in the Manager build:

```go
import _ "github.com/bytedance/vArmor/pkg/workload/adapters/widget"
```

On a fresh clone, run `git submodule update --init --recursive` from the repository root before building the image. The Dockerfile runs `make build-ebpf`, which requires the `vArmor-ebpf` submodule.

Build the vArmor image with that import, for example with `make docker-build-varmor-amd64-dev` for an amd64 test cluster (use the arm64 equivalent when needed). Make the image available to the cluster and configure the chart's Manager image to use it. Compile the same adapters into the image used by every Manager replica.

## Configure the webhook and write a policy

### Configure the webhook

Use `widgets.example.com/widgets` as the Helm key: it combines the API group and plural resource from `GVR()`. The override applies to the webhook entry shared by both versions. See [Configure Mutating Webhook Entries](../../getting_started/installation.md#configure-mutating-webhook-entries) for defaults and override rules.

```yaml
manager:
  workloadAdapterConfig:
    widgets.example.com/widgets:
      failurePolicy: Fail
      timeoutSeconds: 12
```

Install the Widget CRD and operator, then deploy the adapter-enabled Manager with these values using the `manifests/varmor` chart from the same source revision as your Manager build. If you install directly from that chart directory, set `image.registry`, `image.namespace` (if different from `varmor`), `manager.image.tag`, and `agent.image.tag` so the cluster can pull both images. The source chart leaves the registry empty and defaults to the placeholder tag `v0.0.0`.

Inspect `kubectl get mutatingwebhookconfiguration varmor-resource-mutating-webhook-cfg -o yaml`: `mutate-widgets.widgets.example.com.varmor.org` should include rules for both `v1alpha1` and `v1`, with `failurePolicy: Fail` and `timeoutSeconds: 12`. If a generated name would exceed the Kubernetes length limit, vArmor shortens the group portion and adds a stable hash. The override key stays the same.

### Write the policy

Use `spec.target.kind: Widget`, the bare Kind from `GVK()`. Neither the policy Kind nor the Helm key contains the API version or the adapter name.

Create the `demo` namespace if needed and use a `VarmorPolicy` in the same namespace as the Widget. This demonstration uses an `AlwaysAllow` Seccomp profile to make injection visible without adding a restrictive rule. Save the policy as `widget-policy.yaml`, apply it before creating or editing the Widget, and wait for the profile to be ready:

```yaml
apiVersion: crd.varmor.org/v1beta1
kind: VarmorPolicy
metadata:
  name: widget-seccomp
  namespace: demo
spec:
  target:
    kind: Widget
    name: demo-widget
    containers: [worker]
  policy:
    enforcer: Seccomp
    mode: AlwaysAllow
```

```bash
kubectl apply -f widget-policy.yaml
kubectl -n demo wait --for=jsonpath='{.status.ready}'=true varmorpolicy/widget-seccomp --timeout=120s
```

To select by label instead, replace `spec.target.name` with the following `selector`. The two fields are mutually exclusive. The selector matches the **parent Widget's** labels. `containers` selects regular containers by name within the Pod template, so the example injects Seccomp into `worker` and leaves `helper` alone.

```yaml
selector:
  matchLabels:
    app.kubernetes.io/instance: demo-widget
```

Save the following as `widget-v1.yaml`. Put the default opt-in label `sandbox.varmor.org/enable: "true"` on the **parent object**; the webhook uses it to decide which admissions to receive. The template label below identifies its Pods for inspection.

```yaml
apiVersion: widgets.example.com/v1
kind: Widget
metadata:
  name: demo-widget
  namespace: demo
  labels:
    sandbox.varmor.org/enable: "true"
    app.kubernetes.io/instance: demo-widget
spec:
  template:
    metadata:
      labels:
        app.kubernetes.io/instance: demo-widget
    spec:
      containers:
        - name: worker
          image: busybox:1.36
          command: ["sleep", "3600"]
        - name: helper
          image: busybox:1.36
          command: ["sleep", "3600"]
```

## Verify conversion and roll out changes

### Preview both versions

Copy `widget-v1.yaml` to `widget-v1alpha1.yaml`, change `apiVersion` to `widgets.example.com/v1alpha1`, and rename `spec.template` to `spec.podTemplate`. With the policy ready, dry-run both manifests and check the returned templates for the injected settings.

To verify that each request reaches its own adapter, first confirm that the live webhook entry has a CREATE rule for each version. Injected fields in the returned object can also result from equivalent-version matching.

```bash
kubectl create --dry-run=server -f widget-v1.yaml -o yaml
kubectl create --dry-run=server -f widget-v1alpha1.yaml -o yaml
```

### Roll out through `v1alpha1`

Create the Widget through `v1alpha1` and read it back through `v1` to check that the injection survived conversion into the storage template. Wait for the operator to create the Deployment and complete its rollout before inspecting its template and Pods:

```bash
kubectl create -f widget-v1alpha1.yaml
kubectl -n demo get widgets.v1.widgets.example.com demo-widget -o yaml
kubectl -n demo wait --for=create deployment/demo-widget --timeout=120s
kubectl -n demo rollout status deployment/demo-widget --timeout=120s
kubectl -n demo get deployment demo-widget -o yaml
kubectl -n demo get pods -l app.kubernetes.io/instance=demo-widget -o yaml
```

If your `kubectl` does not support `--for=create`, wait for `kubectl -n demo get deployment demo-widget` to succeed before checking the rollout.

In the dry-run responses, stored Widget, child template, and new Pods, check for `container.seccomp.security.beta.varmor.org/worker: localhost/varmor-demo-widget-seccomp` and `worker.securityContext.seccompProfile` with `type: Localhost` and `localhostProfile: varmor-demo-widget-seccomp`. `helper` should have no vArmor Seccomp injection. Check the Pod owner references if the label could match other Pods.

### Update an existing Widget

Edit the **parent Widget** (for example, change the `worker` image). Wait for the new child template, then follow the operator's rollout procedure and inspect the replacement Pods.

`updateExistingWorkloads` applies only to **Deployment, StatefulSet, and DaemonSet** policy targets. Creating or deleting a policy that targets `Widget` does not patch the Widget or trigger a rollout of its child Deployment. When you edit the parent Widget, vArmor can still mutate its Pod template at admission if it matches a policy.

## Remove injected settings before deleting the policy

These steps show how to remove the example's Seccomp injection. Keep the policy and its profile in place until no live or future Pods from this Widget reference them:

1. **Stop reinjection.** With the default selector, run `kubectl -n demo label widgets.widgets.example.com demo-widget sandbox.varmor.org/enable-` and confirm the label is gone. For a custom selector, remove its matching label instead. Submit label removal separately: the [webhook object selector](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#matching-requests-objectselector) checks the old **or** new object on UPDATE.

   If there is no label selector, set `enabled: false` for `widgets.example.com/widgets` and verify that the entry is gone before editing the template. This affects all Widget versions and objects using the entry.

2. **Restore the template.** In a new Widget update, restore the original `worker.securityContext.seccompProfile` (or remove it if it was absent) and remove the injected `container.seccomp.security.beta.varmor.org/worker` annotation. You may also remove the parent's `webhook.varmor.org/mutatedAt` marker; it does not enforce the policy. Preserve unrelated settings. If the operator merges templates, make sure it removes these fields from the child template too. Check that no other policy adds them back.
3. **Verify and delete the policy.** Wait for the operator to replace the old Pods. Check the parent, child template, replacement Pods, and any retained templates the operator can reuse for references to `varmor-demo-widget-seccomp`. Once those references are gone, run `kubectl -n demo delete varmorpolicy widget-seccomp`.
