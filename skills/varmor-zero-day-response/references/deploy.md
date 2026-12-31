# Interactive policy changes

For restoration after observation, follow the owner handoff below. Never deploy from a scheduled run. Require a supported candidate, verified scope and resolved conflicts. A preview does not authorize deployment.

Global observation of built-ins requires both auditViolations and allowViolations set to true. Seccomp built-ins otherwise normally use ERRNO, not an audit-only fallback. Raw syscall actions are independent. Review baseline changes even on a new policy. For example, BPF promotion may also start denying RuntimeDefault baseline violations. Check those operations too. Do not use an overlapping policy to isolate observation.

## Confirm the chosen path

- Independent observation keeps global flags unchanged. Review the mapped additions, original snapshot and prerequisites. Require separate preview and approval for observation and replacement. Before replacement, assess each entry in unobservedEnforcers against the effective profile and business operations. Obtain additional evidence or explicit acceptance of direct enforcement for those gaps. If unresolved, defer replacement. Use --replace-rule with the original observation selection, never --promote. For cancellation or conflicts, reverse only the verified raw-rule additions using the recovery checks below. Recheck Seccomp recreation at each change.
- Direct enforcement on an already enforcing policy requires explicit acceptance of skipping observation, business checks, stop criteria and a recovery plan. Keep the old flags. Monitor readiness, failures and expected operations after rollout.
- For joint observation, obtain separate consent to temporarily suspend the identified protections, including affected defaults. Confirm who will restore them and when. Require the original policy JSON (including UID) for recovery and later comparison. Use an agreed private snapshot or have the owner supply it. If unavailable, use an isolated target. No unattended switch or automatic restoration.
- To promote a globally observing policy, require sufficient [review evidence](observation.md) and fresh approval. Set allowViolations false and auditViolations true. Review baseline effects. Do not promise Seccomp denial logs.
- For any Seccomp combination, check whether the effective filter changes. Use seccompRecreation from the guard as a hint. When injecting or changing a filter (including promotion), confirm affected workloads, disruption, timing and owner-led recreation separately **before writing**. If unconfirmed, stop at preview. A combination with only BPF changes need not restart for an unchanged Seccomp filter.

Require a successful [preflight](preflight.md) for this exact change. Before writing show exact context, namespace/scope, target, affected rules and baseline, candidate path/hash, patch, recovery plan and window. Obtain explicit user approval for that change. Recheck identity, target overlap, live baseline and guard output including hash and patch equality. Any drift requires renewed review. Repeat only the approved command without --dry-run=server. Never force, delete or restart.

## After the approved change

For Seccomp changes wait for the new Profile on the relevant nodes. Have the owner roll the affected controller or recreate standalone Pods. Verify new container IDs/start times after the update, effective Localhost reference and readiness. A policy Ready flag, a process restart or updateExistingWorkloads alone is insufficient. Until verified report pending rollout, never start the window or claim enforcement.

Verify [actual injection and loading](environment.md) on intended targets. For enforcement, report rollout and runtime status and stop. For observation, ask the workload owner to exercise representative operations or handle required Pod recreation. Pending injection is not an observation window. Start timing only when protection mode and evidence collection are verified. For Seccomp observation, first confirm the [event route](observation.md) with a target event on each affected node. If unverified, report insufficient evidence and defer timing. Agree a window covering startup, requests, retries, probes, scheduled jobs and relevant dependencies. Offer manual review or a [one-time scheduled report](schedule.md).

Include the following in the handoff. Save it only if requested or agreed:

- Context and namespace, policy kind/name/UID, resourceVersion, applied observation spec digest, reviewed diff and original policy. For temporary changes give the owner the restore steps immediately after writing, even if rollout stalls.
- Profile, Enforcer, target container, node and Pod identities with verification times.
- UTC start inclusive and end exclusive, expected scenarios, approved audit location, coverage and gaps.

At the end of the window use [observation review](observation.md). Never promote on a timer.

## Restore after observation

On conflict, cancellation or expiry without a new decision, recommend restoration and alert the owner. Scheduled runs only report. The owner or an explicitly authorized interactive harness handles recovery. No guard flag is needed. --promote keeps the new rules.

1. Compare the original snapshot, approved observation diff and current policy. Verify context, scope, UID, target and applied observation spec. Stop for manual reconciliation on drift or missing evidence.
2. For independent observation remove only the appended raw entries and any newly created empty parents. For joint observation reverse only changes to vulMitigationRules, allowViolations and auditViolations. Restore exact prior values and order, removing fields originally absent. Never replace the whole object. Include JSON Patch tests for the UID and current resourceVersion.
3. Show the recovery diff, obtain permission for server dry-run and require a successful preview. Confirm any Seccomp recreation plan and obtain explicit approval for the exact patch. On a failed test, re-read and reassess.
4. After application verify the original spec, loaded Profile and effective protection. If the Seccomp filter changed, repeat the owner-led recreation and fresh-container checks above. Report pending recovery until verified.
