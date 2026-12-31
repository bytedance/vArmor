---
sidebar_position: 2
sidebar_label: 工作负载适配器
description: 注册自定义工作负载适配器，了解从准入到清理的完整策略流程。
---

# 扩展 vArmor 以支持自定义工作负载

本文面向需要添加新 Kind 支持的平台开发者。如果集群已支持要保护的 Kind，请参阅[编写策略](../policies_and_rules/writing_policies.md#target-a-registered-custom-kind)。

本文使用命名空间级别的示例 CRD `Widget`，其 API 组为 `widgets.example.com`，资源复数名为 `widgets`。

## 前置条件 {#prerequisites}

准备 Widget CRD、版本转换逻辑，以及会把完整 Pod 模板复制到同名 Deployment 的 Operator。vArmor Chart 不提供这些组件或 Widget 适配器。请按下文步骤将适配器编译到 Manager 镜像中。

## 实现并注册适配器 {#implement-and-register-the-adapter}

示例 CRD 对同一资源提供两个 API 版本。转换逻辑将 `v1alpha1` 的 `spec.podTemplate` 映射到 `v1`（存储版本）的 `spec.template`，反向转换亦然。两个方向都应保留完整模板，包括 `metadata.annotations` 和 `spec.containers[].securityContext`。两个版本的 schema 都必须保留这些字段，Operator 创建子 Deployment 时也必须复制它们。

| 提供的 API 版本 | Pod 模板字段 | JSON Pointer |
| --- | --- | --- |
| `widgets.example.com/v1alpha1` | `spec.podTemplate` | `/spec/podTemplate` |
| `widgets.example.com/v1` | `spec.template` | `/spec/template` |

实现一次 `pkg/workload.Adapter`，然后为每个需要 vArmor 直接处理的 API 版本各注册一个实例。vArmor 根据 Kubernetes 发送给 Webhook 的 API 组、版本和 Kind 分派请求。Webhook 使用 `matchPolicy: Equivalent`：如果没有规则直接匹配请求的版本，Kubernetes 可以将对象转换为有匹配规则的等效版本。本例注册两个版本，让各版本的请求分别交给处理其模板结构的适配器。`GVR()` 必须使用 CRD 中的资源复数名，每个实例的 `Name()` 必须唯一。

Manager 会在启动时拒绝有冲突的适配器注册。请遵循以下规则：

- 每个适配器的 API 组、版本和 Kind 组合必须唯一。`GVR()` 的 API 组和版本必须与 `GVK()` 一致。
- `spec.target.kind` 不包含 API 组，因此同名 Kind 只能属于一个 API 组。该 Kind 的所有版本必须使用同一个资源复数名，每个 API 组和资源复数名的组合也只能对应一个 Kind。
- 自定义适配器不能使用 core 或 `apps` API 组，也不能使用内置 Kind `Pod`、`Deployment`、`StatefulSet` 和 `DaemonSet`。API 组必须是 DNS 子域名，资源复数名必须是 DNS 标签。

共用一个 Webhook 条目的各个版本必须在应用覆盖配置前采用相同的默认 `failurePolicy`、`timeoutSeconds` 和 `matchConditions`。未设置的失败策略视为 `Ignore`；继承的超时与任何固定超时都不同。匹配条件按名称和表达式比较，顺序无关。准入操作可以因版本而异，默认为 `CREATE` 和 `UPDATE`。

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

如果 CRD 包含多个模板，为每个模板返回一份解码后的副本，并提供互不重叠且唯一的 [JSON Pointer](https://www.rfc-editor.org/rfc/rfc6901)。动态路径片段中的 `~` 和 `/` 分别转义为 `~0` 和 `~1`。没有可修改的模板时返回空结果；模板格式错误时返回错误。准入补丁由 vArmor 生成，适配器不修改传入的对象，也不实现防护逻辑。

没有需要注入的内容时，vArmor 不会修改对象。如果提取模板或生成补丁失败，Manager 会记录错误并跳过该补丁。`failurePolicy: Fail` 不会因为补丁被跳过而拒绝请求。除了确认请求成功，还要检查返回的字段。

如果将此包放在 `pkg/workload/adapters/widget`，请在 `cmd/varmor` 中使用空白导入，让 Manager 构建包含这个包并运行其 `init()`：

```go
import _ "github.com/bytedance/vArmor/pkg/workload/adapters/widget"
```

如果是刚克隆的仓库，请在构建镜像前从仓库根目录运行 `git submodule update --init --recursive`。Dockerfile 会运行 `make build-ebpf`，此步骤依赖 `vArmor-ebpf` 子模块。

加入导入后构建 vArmor 镜像。例如，amd64 测试集群可使用 `make docker-build-varmor-amd64-dev`，arm64 集群可使用对应目标。让集群能够拉取该镜像，并配置 Helm Chart 使用它作为 Manager 镜像。所有 Manager 副本的镜像都应包含同一组适配器。

## 配置 Webhook 并编写策略 {#configure-the-webhook-and-write-a-policy}

### 配置 Webhook {#configure-the-webhook}

Helm 配置键 `widgets.example.com/widgets` 由 `GVR()` 的 API 组和资源复数名组成。覆盖设置适用于两个版本共用的 Webhook 条目。默认值和覆盖规则见[配置变更 Webhook 条目](../../getting_started/installation.md#configure-mutating-webhook-entries)。

```yaml
manager:
  workloadAdapterConfig:
    widgets.example.com/widgets:
      failurePolicy: Fail
      timeoutSeconds: 12
```

安装 Widget CRD 和 Operator，再使用与 Manager 构建采用同一源码版本的 `manifests/varmor` Chart，按以上配置部署包含适配器的 Manager。如果直接从该 Chart 目录安装，请配置 `image.registry`、`image.namespace`（如果不是 `varmor`）、`manager.image.tag` 和 `agent.image.tag`，确保集群能拉取两个镜像。源码中的 Chart 默认不设置镜像仓库地址，并使用占位标签 `v0.0.0`。

执行 `kubectl get mutatingwebhookconfiguration varmor-resource-mutating-webhook-cfg -o yaml`，确认 `mutate-widgets.widgets.example.com.varmor.org` 条目包含 `v1alpha1` 和 `v1` 的规则，并设置了 `failurePolicy: Fail` 和 `timeoutSeconds: 12`。如果生成的名称超过 Kubernetes 长度上限，vArmor 会缩短名称中的 API 组部分并附加固定的哈希值。覆盖设置的键不变。

### 编写策略 {#write-the-policy}

使用 `spec.target.kind: Widget`，即 `GVK()` 中的 Kind。策略中的 Kind 和 Helm 配置键都不包含 API 版本或适配器名称。

如果 `demo` 命名空间尚不存在，请先创建它，并在 Widget 所在的同一命名空间中使用 `VarmorPolicy`。示例采用 `AlwaysAllow` Seccomp profile，可观察注入结果而不添加限制性规则。将策略保存为 `widget-policy.yaml`，在创建或编辑 Widget 前应用该策略，并等待 profile 就绪：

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

如需按标签选择，请用以下 `selector` 替换 `spec.target.name`。两个字段互斥。选择器匹配的是**父 Widget 的标签**。`containers` 按名称选择 Pod 模板中的普通容器，因此示例只会给 `worker` 注入 Seccomp，不会修改 `helper`。

```yaml
selector:
  matchLabels:
    app.kubernetes.io/instance: demo-widget
```

将以下内容保存为 `widget-v1.yaml`。默认的启用标签 `sandbox.varmor.org/enable: "true"` 应加在**父对象**上；Webhook 通过它筛选准入请求。模板里的标签则用于识别后续创建的 Pod。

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

## 验证版本转换并滚动发布 {#verify-conversion-and-roll-out-changes}

### 预览两个版本 {#preview-both-versions}

将 `widget-v1.yaml` 复制为 `widget-v1alpha1.yaml`，把 `apiVersion` 改为 `widgets.example.com/v1alpha1`，并将 `spec.template` 改为 `spec.podTemplate`。策略就绪后，分别对两份清单执行服务端 dry run，检查返回的模板是否包含注入字段。

要验证两个请求分别由对应版本的适配器处理，请先确认集群中的 Webhook 条目为两个版本都配置了 CREATE 规则。仅凭返回对象中的注入字段无法区分直接匹配与等效版本匹配。

```bash
kubectl create --dry-run=server -f widget-v1.yaml -o yaml
kubectl create --dry-run=server -f widget-v1alpha1.yaml -o yaml
```

### 通过 `v1alpha1` 发布 {#roll-out-through-v1alpha1}

通过 `v1alpha1` 创建 Widget，再通过 `v1` 读取，确认注入字段在转换为存储模板时仍然保留。等待 Operator 创建 Deployment 并完成滚动发布，再检查其模板和 Pod：

```bash
kubectl create -f widget-v1alpha1.yaml
kubectl -n demo get widgets.v1.widgets.example.com demo-widget -o yaml
kubectl -n demo wait --for=create deployment/demo-widget --timeout=120s
kubectl -n demo rollout status deployment/demo-widget --timeout=120s
kubectl -n demo get deployment demo-widget -o yaml
kubectl -n demo get pods -l app.kubernetes.io/instance=demo-widget -o yaml
```

如果本地的 `kubectl` 不支持 `--for=create`，请等 `kubectl -n demo get deployment demo-widget` 成功后再检查滚动发布。

检查 dry run 的响应、已存储的 Widget、子资源模板和新 Pod：应有注解 `container.seccomp.security.beta.varmor.org/worker: localhost/varmor-demo-widget-seccomp`，且 `worker.securityContext.seccompProfile` 应包含 `type: Localhost` 和 `localhostProfile: varmor-demo-widget-seccomp`。`helper` 不应有 vArmor 注入的 Seccomp 配置。如果标签可能匹配其他 Pod，请检查 Pod 的 `ownerReferences`。

### 更新已有 Widget {#update-an-existing-widget}

编辑**父 Widget**（例如修改 `worker` 镜像）。等子资源出现新模板后，按 Operator 的发布流程更新并检查替换后的 Pod。

`updateExistingWorkloads` 仅适用于以 **Deployment、StatefulSet 或 DaemonSet** 为目标的策略。创建或删除以 `Widget` 为目标的策略不会修改 Widget，也不会触发其子 Deployment 的发布。编辑父 Widget 时，如果它匹配某条策略，vArmor 仍可在准入阶段修改其 Pod 模板。

## 删除策略前清理注入设置 {#remove-injected-settings-before-deleting-the-policy}

以下步骤用于移除本例注入的 Seccomp 设置。保留策略及其 profile，直到此 Widget 现有和后续创建的 Pod 都不再引用它们：

1. **停止重新注入。** 使用默认选择器时，执行 `kubectl -n demo label widgets.widgets.example.com demo-widget sandbox.varmor.org/enable-`，并确认标签已删除。如果使用了其他选择器，删除对应的标签。请单独提交标签变更：[Webhook 对象选择器](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#matching-requests-objectselector)会在处理 UPDATE 时检查新**或**旧对象是否匹配。

   如果没有标签选择器，将 `widgets.example.com/widgets` 的 `enabled` 设为 `false`，确认条目已移除后再编辑模板。这会影响使用该条目的所有 Widget 版本和对象。

2. **恢复模板。** 再次更新 Widget，恢复 `worker.securityContext.seccompProfile` 的原始值（如果原来没有则删除），并删除注入的 `container.seccomp.security.beta.varmor.org/worker` 注解。也可以删除父对象的 `webhook.varmor.org/mutatedAt` 标记；它不负责执行策略。保留无关设置。如果 Operator 合并模板，也要确保它从子资源模板中移除了这些字段。确认没有其他策略重新注入这些设置。
3. **验证并删除策略。** 等待 Operator 替换旧 Pod。检查父对象、子资源模板、替换后的 Pod 及 Operator 可能复用的旧模板，确认它们不再引用 `varmor-demo-widget-seccomp`。清除引用后，执行 `kubectl -n demo delete varmorpolicy widget-seccomp`。
