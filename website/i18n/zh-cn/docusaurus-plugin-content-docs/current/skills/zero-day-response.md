---
slug: /guides/skills/zero-day-response
sidebar_position: 4
description: 评估容器漏洞公告，核查工作负载风险并验证 vArmor 缓解策略。
---

# 漏洞应急响应

按照 [Skills 概览](index.md) 安装完整的 `varmor-zero-day-response` 目录。助手可以研判尚无 CVE 编号的公告、汇总近期情报或核查已有防护。它可以独立运行，无需安装[原版漏洞策略生成器](../guides/policy_tools/vuln_policy_generator.md)。

## 从一份公告开始

> 结合这份公告和脱敏策略，判断订单服务可能受到什么影响，列出适用条件和待核实事项。不要连接集群。

获准只读访问后，助手可以核查相关版本、Enforcer 和已有策略。查看业务负载需要用户同意。防护覆盖不明确时，报告会列出缺失的证据。确认存在缺口后，助手会推荐最小变更并说明潜在业务影响。

## 定期获取报告

> 每个工作日上海时间上午 9 点检查 Kubernetes 和 containerd 公告。只使用公开资料，报告相关变化和来源故障。

定时运行依赖宿主的调度能力和对约定材料的访问权限。定时任务不会自动部署策略。对于支持的内置规则，交互式部署需要通过服务端预检并获得明确批准。观察复评后，是否切换到拦截仍由用户单独决定。业务工作负载的滚动更新由用户负责。

详见[安装和使用说明](https://github.com/bytedance/vArmor/blob/main/skills/varmor-zero-day-response/README.zh_CN.md)。
