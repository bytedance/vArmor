---
slug: /guides/skills/zero-day-response
sidebar_position: 4
description: Assess container vulnerability advisories and verify vArmor mitigations.
---

# Zero-Day Response

Install the complete `varmor-zero-day-response` directory using the [Skills overview](index.md). This skill can assess a specific notice without a CVE, summarize recent disclosures or review existing protection. It works independently of the [original policy generator](../guides/policy_tools/vuln_policy_generator.md).

## Start with an advisory

> Review this advisory and my redacted policy for the orders service. Explain which conditions apply and what remains unknown. Do not connect to the cluster.

With read access, the assistant can check relevant versions, Enforcers and policies. Workload inspection requires permission. When coverage is uncertain, the report identifies missing evidence. When a gap is confirmed, the assistant recommends a scoped change and explains potential business impact.

## Schedule a report

> Every weekday at 09:00 Asia/Shanghai, check Kubernetes and containerd advisories. Report relevant changes and source failures. Use public sources only.

Scheduling depends on the agent host and access to agreed records. Scheduled runs do not deploy. For supported built-in mitigations, interactive changes require a successful server preview and explicit approval. Switching from observation to enforcement requires another decision after review. Workload rollout remains under your control.

See the [installation and usage guide](https://github.com/bytedance/vArmor/blob/main/skills/varmor-zero-day-response/README.md).
