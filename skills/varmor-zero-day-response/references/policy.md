# Coverage and candidate review

Compare the requested release with the installation. Use the versioned Markdown pages selected through the entry point and any supplied schema. Only for unresolved fields or behavior, inspect the specific type in apis/varmor/v1beta1 or the relevant generator under internal/profile at the [matching tag](https://github.com/bytedance/vArmor/tags). Mark unverifiable support as unknown.

Repository examples to verify per version, under spec.policy.enhanceProtect.vulMitigationRules:

| Rule | Enforcer and normal operations to check |
| --- | --- |
| copy-fail-mitigation | AppArmor or BPF, AF_ALG users |
| dirty-pipe-mitigation | Seccomp, splice-based I/O |
| runc-override-mitigation | AppArmor or BPF, writes to matching runc paths |
| cgroups-lxcfs-escape-mitigation | AppArmor or BPF, cgroup management |
| ingress-nightmare-mitigation | BPF on egress clients, requires service egress control and matching admission Service name and namespace (ingress-nginx or kube-system) |

## If another policy matches

The injector selects one matching policy, checking cluster policies first. A second overlapping policy cannot independently observe new built-ins alongside the original enforcement. Verify actual ownership. Offer the user these choices before drafting a change:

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
