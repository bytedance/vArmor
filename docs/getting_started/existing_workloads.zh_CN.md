# 更新存量工作负载

[English](existing_workloads.md) | 简体中文

## 什么时候更新

创建或删除 VarmorPolicy、VarmorClusterPolicy 时，控制器可以修改已有的 Deployment、StatefulSet 和 DaemonSet。需要同时开启 Helm 的 `restartExistWorkloads.enabled`（默认开启）和策略的 `spec.updateExistingWorkloads`。删除时使用 ArmorProfile 保存的设置。普通策略更新不会扫描存量工作负载，动态启用 MITM 也一样。

控制器比较同一份 Pod 模板快照的修改前后差异，用工作负载自身的资源版本提交 Strategic Merge Patch。这样能保留旧版客户端不认识的无关字段，例如 Pod 级 CPU 限制。发生冲突后，控制器重新读取对象，确认 UID 未变、仍然匹配且未进入删除流程，再重新计算补丁。写入失败时不会回退到整对象更新。

模板变化和 `controller.varmor.org/restartedAt` 注解在同一次请求中提交。模板没有变化时不写入。重新构造代理时，服务端补充的默认值仍可能产生额外差异。Pod 何时替换由工作负载自身的更新策略决定。

## 删除策略会清理什么

**请保留业务源清单。删除策略时只清理受管配置，不恢复被覆盖的原值。** 如需恢复，请重新应用源清单。

- 控制器清理受管的容器级 AppArmor 和 Seccomp profile。此后 Pod 级设置或运行时默认值可能生效。
- 开启 BPF 独占模式时，控制器只为实际启用 BPF 的容器设置 AppArmor `Unconfined`，用 `bpf-exclusive.varmor.org/<容器名>` 记录修改的是字段还是旧版注解。清理时只移除有标记且仍为独占值的配置。业务后续修改的值和无标记的 `Unconfined` 会保留，包括旧版本或准入阶段写入的值。
- NetworkProxy 作用于 Pod 共享的网络命名空间。控制器先为业务容器配置其他 profile，再追加代理。MITM 只修改目标业务容器的 CA 配置。

控制器注入对应功能时会接管下列保留项。业务容器、卷和 StatefulSet 的卷申领模板应避开保留名称。

| 功能 | 保留项 |
| --- | --- |
| NetworkProxy | init 容器 `varmor-network-proxy-init`、sidecar `varmor-network-proxy`、卷 `varmor-network-proxy-config` |
| 节点审计 socket | 卷 `varmor-network-proxy-audit-als`，microVM 不新增此卷 |
| MITM | 卷 `varmor-network-proxy-mitm-tls`、`varmor-network-proxy-mitm-ca-bundle`，只读挂载路径 `/etc/varmor/ca-bundle` |
| MITM 证书信任 | `SSL_CERT_FILE`、`REQUESTS_CA_BUNDLE`、`NODE_EXTRA_CA_CERTS`、`CURL_CA_BUNDLE` |

控制器注入 MITM 时会原位覆盖已有变量，包括 `valueFrom`，统一指向 `/etc/varmor/ca-bundle/ca-certificates.crt`。请确认应用仍信任所需证书。清理时，控制器先核对代理注解、CA 卷和对应挂载，再删除仍直接指向该路径的变量。业务预先配置的相同值也会被删除。升级前请自行处理历史重复变量名。

如果其他挂载或设备会意外获得保留卷的访问权限，或清理会留下悬空引用，控制器会跳过整个工作负载并记录冲突。请解除引用并手动核对模板。异步更新失败后不会自动补做。

## 准入与升级

1. 升级前，确保所有 manager 副本使用同一个**专用 ServiceAccount**。即使关闭存量工作负载自动更新，Webhook 也会跳过该身份对三种 `apps/v1` 主资源的**所有 UPDATE** 变异。其他使用或模拟该身份的客户端也会获得豁免。若当前共用账号，请先迁移到专用账号。
2. Helm 默认创建 `varmor-manager` 账号。设置 `manager.serviceAccount.name=custom-manager` 可自定义账号名。若该账号已存在，再设置 `manager.serviceAccount.create=false`。这两项设置不会改变 Deployment 名称。若设置 `create=false` 却省略账号名，Helm 会将 manager 的 RBAC 权限授予该命名空间的 `default` 账号。
3. 先升级 manager ClusterRole，验证对三种工作负载的 `patch` 权限，并为旧版 manager 保留 `update`。证书轮换时，manager 也需要 `update` 自身 Deployment 的权限。
4. 等所有副本升级后，再验证策略创建和删除。旧副本可能因策略缓存滞后而重新注入。

Helm 通过 Downward API 读取 manager Pod 的命名空间和账号名。静态部署时，请通过 `env[].valueFrom.fieldRef.fieldPath` 将 `metadata.namespace` 和 `spec.serviceAccountName` 分别注入 `POD_NAMESPACE` 和 `VARMOR_MANAGER_SERVICE_ACCOUNT`。身份缺失、账号名为 `default` 或使用外部 kubeconfig 时不启用豁免。`default` 命名空间中的专用账号仍可获得豁免。

创建或更新这三种工作负载时，如果策略同时使用 NetworkProxy 和 AppArmor、BPF 或 Seccomp，Webhook 只为目标业务容器应用相应的 profile。即使其他 Webhook 修改了对象，导致 API Server 在同一次 CREATE 请求中再次调用 vArmor，vArmor 也会跳过已注入的 `varmor-network-proxy` 代理容器。

对于自定义工作负载，Webhook 会逐一检查适配器返回的 Pod 模板，跳过已注入的代理。仅凭容器同名无法判定它是代理。未开启 MITM 时也会执行这项检查。

### 开启和关闭 NetworkProxy MITM

创建或更新匹配的工作负载时，Webhook 按当前缓存的策略处理。即使只修改顶层 metadata，也可能改变 Pod 模板并触发滚动更新。单独编辑策略不会触发这次更新。

- 开启 MITM 时，Webhook 为代理添加 TLS 卷和挂载，为目标业务容器单独挂载公开的 CA 证书包。Webhook 保留已有的证书信任变量，包括 `valueFrom`。如果其他卷已占用 CA 挂载路径，则跳过该容器的 CA 注入。请分别验证两种创建顺序下的应用证书信任。
- 已有代理切换模式时，如果 Pod 级别设置了 CPU 或内存的请求量或上限，Webhook 会保留代理对应资源的原配置。请确认资源预算足以运行 MITM。
- 关闭 MITM 时，Webhook 保留代理，移除 MITM 专用卷和挂载。对于挂载了 CA 的业务容器，只删除仍直接指向注入文件的证书信任变量。业务预先配置的相同值无法区分，也会被删除。
- 在 Pod 模板上设置 `pod.networkproxy.security.beta.varmor.org: unconfined` 可暂停 NetworkProxy 模板变更。已注入的代理会保留。
- 删除该注解即可恢复托管。更新匹配策略的 Deployment、StatefulSet 或 DaemonSet 时，Webhook 会核对已有代理是否属于当前 Profile，确认后补回 `localhost/<profile>` 并同步当前 MITM 配置。直接删除 Profile 注解也会触发相同流程。
- 如果注解没有恢复，请确认目标业务容器和代理 init 容器仍然存在，检查 Envoy 启动参数、`/etc/envoy` 只读挂载和 Profile Secret 投影的配置文件。解决卷引用冲突后再次更新，并检查实际保存的模板。
- 如果业务容器改名后不再匹配 `target.containers`，但仍有其他目标容器，Webhook 会移除该容器原有的 CA 挂载和仍指向注入文件的信任变量，保留自定义信任配置。

如果工作负载使用了新字段，回退到整对象写入的旧 manager 前，可先关闭 `restartExistWorkloads.enabled`。期间遗漏的操作需要手动核对和补做。回退无法找回已经丢失的字段。
