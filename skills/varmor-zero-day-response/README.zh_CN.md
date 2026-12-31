# vArmor 漏洞应急响应助手

[English](README.md) · [简体中文](README.zh_CN.md)

从已披露的漏洞或一段业务描述开始，评估容器受到的影响和 vArmor 能提供的防护。没有集群权限也可以获取完整的通用报告。本 Skill 独立运行，不需要安装旧版生成器或其他 Skill。

## 安装

在解压后的本目录或仓库的 skills/varmor-zero-day-response 下运行以下命令。安装器创建本地符号链接，请保留源目录。已有同名安装不会被覆盖。

~~~sh
python3 install.py --tool codex
python3 install.py --tool claude --project /path/to/project
~~~

也可以将整个目录放进宿主的技能目录。辅助脚本只使用 Python 3.9+ 标准库。公开检索和调度依赖宿主能力，实时核查需要获准的 kubectl 上下文。脚本本身不连接集群。

## 按需开始

- **近期情报**　“用 $varmor-zero-day-response 查看最近一周与 containerd 相关的上游公告，先给我摘要。”
- **离线研判**　“结合这份公告和脱敏策略，评估对订单服务的影响。列出未覆盖的情况，不连接集群。”
- **实际核查**　“仅在 staging 上下文的 shop 命名空间只读核对 orders 策略。访问业务 Pod 前先问我。”
- **定时任务**　“每天上海时间 9 点检查 Kubernetes 和 runc 公告，按上次进度去重，报告重要变化和来源故障。只使用公开资料，把摘要保存在指定任务目录。”
- **复评**　“结合观察记录和已脱敏审计导出，判断是否存在业务冲突，说明证据缺口，先不切换拦截。”

## 自定义情报源

[内置清单](references/sources.json)按需读取。可直接增删条目，或另存一份 JSON 数组并告诉助手“本次补充读取 ./my-sources.json”或“只使用这份清单”。单次查询也可以直接提供公告网址。定时任务要能访问指定文件。

~~~json
[{"id":"vendor-news","url":"https://example.org/advisories","scope":"业务依赖组件的安全公告"}]
~~~

将示例网址换成实际公告页。每个来源使用唯一、稳定的 `id` 记录进度，`scope` 说明适用范围。不要在网址中放入凭据。清单供助手选择检索入口，实际访问取决于宿主工具和权限。

## 查询内置规则对应的自定义观察规则

在 Skill 目录运行以下命令。只输入规则名即可查看各 Enforcer 的片段，指定版本和 Enforcer 可筛选结果。

~~~sh
python3 scripts/mitigation.py --list --field vulMitigationRules
python3 scripts/mitigation.py disable-shell --version v0.10.7 --enforcer BPF
python3 scripts/mitigation.py copy-fail-mitigation
python3 scripts/mitigation.py copy-fail-mitigation --version v0.10.7 --enforcer BPF
~~~

单条查询返回策略字段、已核对的正式版范围、适用 Enforcer 和可用观察片段。用 `--list` 按组列出全部名称，也可按版本、Enforcer 或字段过滤。v0.10.7 有 102 个名称（含别名），其中加固 63、攻击防护 34、漏洞缓解 5。已核对 v0.9.0–v0.9.2 和 v0.10.0–v0.10.7。

`unmapped` 列出缺少观察片段的 Enforcer。`referenceOnly` 为真时仅供起草，包括未指定版本、加固和攻击防护。攻击防护片段假设未设置可执行文件 targets。仅漏洞缓解支持脚本校验替换。IngressNightmare 还需核实服务出口控制开关及实际 Service。

观察和替换两步可用相同的 `--observe-enforcer BPF` 只观察 BPF，多选时重复该参数，省略时校验全部适用片段。正式内置规则仍作用于策略中所有适用的 Enforcer，切换前需单独评估 `unobservedEnforcers`。只把选中片段的列表项追加到 spec.policy.enhanceProtect 对应位置。助手会优先保留原有拦截，单独观察新规则。复评通过并再次获批后，用正式内置规则替换本次临时规则。已有规则重叠或观察期间配置变化时先重新核查。

## 变更边界

Skill 提供操作指导和辅助检查。实际权限由宿主工具和集群访问控制决定。报告会区分理论覆盖、实际注入和运行证据。服务端预检需要对应写权限。每次策略变更均需通过预检并获得单独批准。业务负载由用户管理。

- 同一目标命中的策略不会自动合并。可在独立测试目标上观察，或向生效的 EnhanceProtect 策略追加支持的内置缓解规则，沿用原有观察或拦截模式。直接拦截前需确认跳过观察的业务风险。
- 如需一起观察，须单独确认临时放宽的规则、时长和恢复安排。助手仅对按名称指定目标且仅含内置规则的命名空间策略执行这类切换。转为拦截前重新复评和审批。
- 直接注入 AppArmor 会替换目标容器的 Profile 引用，原有自定义规则不会自动合并。即使关闭 BPF 独占模式也要检查。BPF 独占模式还可能在观察时关闭已有 AppArmor 防护。无法确认是否保留时，先交付草稿或选择隔离目标。
- 合并观察出现冲突、取消或到期未决定下一步时，助手会提示负责人[恢复原规则和开关](references/deploy.md)。转为拦截会保留新增规则，不能用于回滚。定时任务不会自动恢复。
- AppArmor/BPF 的默认防护也可能随观察开关变化。Seccomp 新注入可能替换原过滤器。过滤器变更时，部署前另行确认重建安排，部署后由用户重建受影响的容器并验证。未完成时不判定生效。

定时任务需要宿主能访问 Skill 和约定材料。任务文件本身不会启动调度。定时复评只出报告，不自动变更策略。可结合当前对话和工作目录中的相关材料，是否留存、保存在哪里由你决定。不留存时按约定时间范围重新检索，跨次可能有重复。旧记录不能代替当前授权或实际生效证据。

参阅 [Skill 入口](SKILL.md) 和[定时任务指南](references/schedule.md)。
