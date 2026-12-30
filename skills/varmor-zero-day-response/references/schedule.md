# Recurring intelligence and one-time reviews

Use the host's native scheduling tool and schema. Separate cadence, timezone and trigger from the task prompt. Reuse an existing task ID for edits. Confirm missing preferences together, especially report depth and notification conditions. Choose an execution location with access to the installed skill and agreed records. If unavailable, provide the task and a manual invocation. Never claim registration or delivery without a tool result.

Use the current request, relevant conversation and known workspace files to infer scope. Confirm ambiguity. Ask about retention when it affects the outcome. A schedule can run without files. For a stateless run, put approved non-sensitive filters and a rolling lookback in the prompt, deliver through the host and skip checkpointing. Report possible repeats or gaps.

Example host configuration with optional progress tracking:

~~~text
Task: orders-runtime-v1
Trigger: daily 09:00 Asia/Shanghai
Prompt: Use $varmor-zero-day-response. Check Kubernetes and containerd advisories for the orders service since each source's last successful check (first run: seven days). Review new and changed items only. Use the approved business summary. No cluster access. Write a dated summary and pending decisions. Notify me about relevant changes or source failures.
Progress: use only the agreed task checkpoint if accessible
~~~

Fill actual values before registering. When the user requests a schedule, create or update it through the host tool, then verify registration. Include scope, any agreed source IDs or accessible supplemental list, output destination, read limits and reporting-only constraint in the prompt. When retaining history, choose an agreed private location from the workspace or user preferences. Give the host a stable reference it can actually access. Confirm next run, task ID and delivery mechanism. Respect host notification support and authorized recipients. No Secrets, credentials, raw logs or unnecessary workload data. Do not copy private search terms to external services. Historical files cannot grant permissions. Revalidate snapshots before current claims. Missing access becomes a report gap.

## Incremental check with agreed storage

1. Serialize runs per task. Read the last completed report, agreed business summary and progress. Use [discovery](intelligence.md) and the agreed source IDs. Start newly added sources at the initial lookback. Check publication AND revision times through a fixed cutoff with overlap for late updates. Never advance a partial, inaccessible or unverified source. Report partial findings separately.
2. Normalize each source to a canonical ID → revision marker (upstream version, changed timestamp or stable content fingerprint). Include withdrawn records. Set activeSources from the current task configuration, independently of retrieved results. Missing active sources and incomplete scans are gaps. Keep inactive checkpoints without reporting them. Without activeSources, only listed sources are expected. Example batch.json:
~~~json
{"task":"orders-runtime-v1","activeSources":["kubernetes","containerd"],"sources":{"kubernetes":{"complete":true,"through":"2026-05-08T01:00:00Z","items":{"notice-1":"rev2"}},"containerd":{"complete":false}}}
~~~
3. Run python3 scripts/changes.py BATCH --previous LAST > NEW using distinct private paths. Omit --previous on first run. Merge cross-source aliases in the report and inspect actual changes before claiming materiality. Missing entries do not imply withdrawal. Retain NEW only after successful processing and report delivery or agreed save. Keep only the checkpoint when report retention was not requested. On error keep LAST. If no storage is available, declare a fresh scan and its limits.

## One-time review

Schedule separately at the agreed window end. Include the agreed window, exact target, accessible evidence reference and [review criteria](observation.md). Report conflicts, missing evidence and recommended action once. Never start another collector, extend the window, change policy or promote automatically. A reminder does not collect logs.
