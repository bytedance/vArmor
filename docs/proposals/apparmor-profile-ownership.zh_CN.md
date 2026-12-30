# Agent 侧 AppArmor Profile 树校验

## 安全边界

每个 ArmorProfile（AP）只能定义一个与 AP 同名的根和该根下的完整子树。此约束覆盖原生规则、`customProfile` 和 include 引入的对象。允许子 Profile、hat、路径子项和跨域引用。规则授权、执行挂接范围由受信任的策略管理员负责。

前提是 Manager 独占 AP 写权限，节点上的 parser、配置、include 和策略目录受信任，vArmor 独占生成的根名。[当前命名模板](../../internal/profile/profile.go)可能把 `a/b-c` 与 `a-b/c` 映射为同一个根。升级前须检查重名。树校验无法判断同名对象的历史归属。

## 编译与提交

[Agent](../../internal/agent/agent.go) 重新读取 AP，核对 AP 名与 `spec.profile.name`，在节点上展开磁盘设备模板。Manager 无法预知各节点的 include 和 ABI。单独列举名称再编译可能得到不同对象，因而使用[同一份 parser 补丁](../../cmd/varmor/profile-bundle.patch)，在序列化时同时输出对象身份和实际载荷。

1. [编译器](../../pkg/lsm/apparmor/compiler.go)通过 stdin 调用一次 `apparmor_parser -KQ -j0 --profile-bundle`，complain 模式追加 `-C`。启动时用三级子树探测协议和完整名称。缺少补丁或探测失败时 Agent 拒绝启动。
2. [AAB1](../../pkg/lsm/apparmor/bundle.go) 以四字节魔数 `AAB1` 开始。每条记录依次包含小端 uint32 载荷长度、以 NUL 结尾的命名空间和名称、原始内核载荷。零长度标记结束。要求 parser 成功退出、每项命名空间为空、名称唯一、父项先出现、根名完全匹配且无尾随数据。
3. [Store](../../pkg/lsm/apparmor/apparmor.go) 校验完整集合后暂存源文件，向 securityfs 的 `.replace` 一次写入原始载荷。多对象要求内核支持 `set_load`。编译限时 30 秒，渲染文本和原始载荷各限 16 MiB。短写不能拆分重试。
4. 内核接受后才 rename 发布源文件。校验失败保留旧源文件和已加载版本，节点上报失败，其他 enforcer 独立处理。冷启动没有旧版本可保留。内核更新和文件发布不能构成同一事务，首次发布失败可能留下缺文件的根，下次成功同步可恢复。

## 删除、重启与行为建模

- API 返回 NotFound 后，若存在同名本地普通文件，仅向 `.remove` 提交经过校验的根名和 NUL。禁止通过解析旧文件选择目标。重试前复查同键 AP，只重试 AppArmor 操作。
- [默认 Helm 配置](../../manifests/varmor/values.yaml)将宿主机 `/var/run/varmor/apparmor.d` 挂到 `/etc/apparmor.d`。同节点 Pod 重建复用目录，拒绝更新后仍可删除旧根。节点重启可能清空运行时目录，Agent 从现存 AP 恢复。退出默认保留策略，`unloadAllAaProfiles` 只处理 informer 快照中使用 AppArmor 且有源文件的 AP。
- 容器目录无法代表所有宿主机策略，因此不做全局差集清理。离线错过的删除、真正丢失的源文件、升级前加载的异常根和更新中省略的[旧子项](https://codebrowser.dev/linux/linux/security/apparmor/policy.c.html#973)都可能残留。回滚前先检查新版已拒绝的 AP，旧 Agent 可能重新加载这些内容。
- 建模完成且成功应用 Manager 的 AlwaysAllow 模板后，[清理逻辑](../../pkg/lsm/apparmor/learning.go)只考虑该 enforce 根下 complain 模式的直接 `null-*` 子项。对照 apparmorfs 目录排除显式子树，再检查宿主机所有线程的标签，保留仍被引用的子树。需要完整的 hostPID 和 procfs 视图，检查与卸载之间存在时间窗口。
- 有占用或读取失败时一分钟后复查一次，先核对 AP 的 UID、generation 和完成状态。清理失败不改变策略加载结果。大量已完成 AP 同时恢复时应关注重复扫描线程的成本。

## 维护和验证

[Makefile](../../Makefile) 每次构建解析一次官方 `apparmor-3.1`，各架构共用同一 SHA，可用 `APPARMOR_COMMIT` 指定已验证版本。[镜像构建](../../cmd/varmor/Dockerfile)记录 `/varmor/apparmor.commit`，对比同一提交的原版 `-S` 与补丁版原始载荷。[测试专用读取器](../../pkg/lsm/apparmor/wire_test.go)独立核对载荷身份。生产路径只解包 AAB1。

| 已验证的上游快照 | 升级注意事项 |
| --- | --- |
| [3.1.7 维护分支](https://gitlab.com/apparmor/apparmor/-/commit/f88f187c6e1c08a42e4d6325237d599ada4060b7) | 正式标签从 v3.1.7 开始验收。报告 3.1.6 的修复后快照与正式 v3.1.6 不同。 |
| [4.0.3](https://gitlab.com/apparmor/apparmor/-/commit/46796237f4f7ad048662c7fbb0fc84859830dc2a)、[4.1.8](https://gitlab.com/apparmor/apparmor/-/commit/83bfdd2236e453a05714d5a31de28e5b098c4c3f) | v4.1.0 和 v4.1.1 的原版输出曾出现不稳定，升级时复核同版对照。 |
| [5.0.2](https://gitlab.com/apparmor/apparmor/-/commit/58aebeb91c136c12a9559a51fadafb82e52501cf) | 比较原始记录时关闭原版输出压缩。 |

切换版本时复核上游遍历、名称序列化及压缩行为。按[本地开发指南](../guides/development.zh_CN.md)构建私有 parser，运行 `make test`、`make vet` 和竞态测试。构建开发镜像后执行 `make test-apparmor-image`。在有 MAC_ADMIN、aa-exec 和完整宿主机进程视图的独立节点，使用配套 parser 运行 [内核回归](../../pkg/lsm/apparmor/kernel_integration_test.go)，验证应用、拒绝更新、重建、删除、在用学习项保护及释放后的清理。发布前另做滚动升级和回滚演练。
