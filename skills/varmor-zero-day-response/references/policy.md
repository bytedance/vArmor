# Coverage and candidate review

Compare the requested release with the installation. Use the versioned Markdown pages selected through the entry point and any supplied schema. Only for unresolved fields or behavior, inspect the specific type in apis/varmor/v1beta1 or the relevant generator under internal/profile at the [matching tag](https://github.com/bytedance/vArmor/tags). Mark unverifiable support as unknown.

## Observe a new rule independently

Prefer built-ins for enforcement. On an existing enforcing EnhanceProtect policy, first try an equivalent audit-only custom rule in the same policy. Preserve the global flags, generated baseline and every existing rule. Use the offline lookup from the skill directory:

~~~sh
python3 scripts/mitigation.py --list --field vulMitigationRules
python3 scripts/mitigation.py disable-shell --version v0.10.7 --enforcer BPF
python3 scripts/mitigation.py copy-fail-mitigation --version v0.10.7 --enforcer BPF
~~~

Use the actual version and full Enforcer combination. Without a version, output is reference only. Without an Enforcer, results are alternatives. Query by name first. Use --list with --field hardeningRules, attackProtectionRules or vulMitigationRules for discovery. Results group aliases by shared metadata. Check requires and unmapped. Missing fragments mean incomplete observation. Keep referenceOnly results as drafts. Only vulMitigationRules support guarded replacement. Attack protection fragments assume no executable targets and built-ins belong in attackProtectionRules[].rules.

Choose the smallest set of applicable Enforcers that can answer the business question with reliable evidence and minimal impact. Keep the policy enforcer unchanged. For Copy Fail, BPF alone may suffice to observe AF_ALG use. Check BPF loading and audit delivery first. The final built-in can also affect AppArmor.

Append only the list items under each selected observe entry to the corresponding spec.policy.enhanceProtect path. Never paste the wrapper or replace existing lists. Verify matching scope including targets, paths, permissions, syscall arguments and any required feature gate. For IngressNightmare verify the actual admission Service, endpoints and egress clients.

AppArmor audit rules can grant access. Compare against the effective baseline and preserve peer restrictions. For example, an unscoped ptrace read grant could widen the default profile.

Custom AppArmor text, BPF qualifiers and Seccomp actions can differ per rule. Verify overlaps, duplicate matches, shared BPF ptrace mode and Seccomp argument merging. Existing denials can mask audit hits. Matching coverage does not prove blocking is safe. When no built-in fits, suggest separately controlled custom observation and enforcement drafts.

## If another policy matches

The injector selects one matching policy, checking cluster policies first. A second overlapping policy cannot independently observe new built-ins alongside the original enforcement. Verify actual ownership. If independent observation is unsuitable, offer these alternatives:

- Test on an isolated, non-overlapping target to preserve production enforcement.
- Append to the effective EnhanceProtect policy in its current mode. If enforcing, explain immediate business impact and ask whether to skip observation. If observing, evaluate all relevant rules together.
- Temporarily observe together only by explicit choice. Identify existing restrictions that would stop blocking, agree a short window, owner and recovery plan. Raw rules can still block. If the trade-off is unclear, keep the existing policy unchanged.

Distinguish the generated baseline from selected built-ins and raw rules. In EnhanceProtect, AppArmor/BPF normally include RuntimeDefault-based restrictions unless enhanceProtect.privileged is true. Observation switches can change that baseline too. Seccomp RuntimeDefault selects the runtime filter, whereas EnhanceProtect generates a default-ALLOW filter. Check only protection directly affected by the proposal.

## Candidate

1. Use the [evidence chain](environment.md) only for actual exposure or enforcement claims. For each variant and target, retain proven coverage. Unknown ownership, load or injection warrants conditional fragments and missing checks. For confirmed gaps check VP/VCP overlap, mode, BPF exclusivity, Enforcer support, duplicate/conflicting rules, baseline changes and rollout impact. Explain residual risk and expected failures for startup, probes, jobs and dependencies. Unresolved conflicts stop deployment.
2. Prefer supported built-ins. For custom drafts verify exact versioned schema and generated action. AppArmor raw syntax needs terminating commas, BPF raw qualifiers and Seccomp raw actions need individual review. Global observation flags do not rewrite every raw rule. Keep spec.policy.mode and target scope unchanged. Disclose any relaxation separately.
3. Provide minimal YAML, before/after diff, validation scenarios and a recovery plan. Omitted or empty containers covers all regular containers, excluding init and ephemeral containers. Example for an isolated, previously unprotected test target only, after checking other policies and baseline effects:

~~~yaml
apiVersion: crd.varmor.org/v1beta1
kind: VarmorPolicy
metadata:
  name: orders-observe
  namespace: staging
spec:
  target: {kind: Deployment, name: orders-canary, containers: [app]}
  updateExistingWorkloads: false
  policy:
    enforcer: BPF
    mode: EnhanceProtect
    enhanceProtect:
      auditViolations: true
      allowViolations: true
      vulMitigationRules: [copy-fail-mitigation]
~~~

Stop at the requested recommendation or draft. Only for a requested check or rollout, continue to [preflight](preflight.md).
