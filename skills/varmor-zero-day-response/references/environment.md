# Progressive evidence checks

Use provided inventories, redacted YAML and business descriptions first. Note their dates and limitations. Stop if unaffected, the question is answered or permission ends. Check vendor fixes including backports before declaring exposure. No material or access means a conditional report with missing checks.

Stay with supplied evidence for offline reviews. Only if a missing fact could change the decision and the user authorizes cluster reads, consult [scoped queries](queries.md).

## Evidence chain

- Check only relevant component releases and nodes. Use approved installation metadata for manager/agent versions and flags, scoped agent startup evidence for node LSM support, and actual runtime settings. Kernel version alone does not prove Enforcer support. Separate mixed node pools.
- Compare VarmorPolicy (same namespace) and VarmorClusterPolicy (cluster scope). Check target kind, exact name or full selector including expressions, container filter and workload identity. Cluster policy takes precedence on overlap in current code. Verify actual owner, never assume matching policies merge.
- Follow status.profileName to ArmorProfile in the VP namespace or vArmor installation namespace for VCP. Inspect readiness, conditions, currentNumberLoaded vs desiredNumberLoaded and specific node evidence. Correlate the latest generation, condition times and compiled content. Status may lag updates. Equal totals, especially zero, cannot prove active injection.
- Only with workload permission, check the named controller template first, then matching Pod samples and owner references. Compare actual container securityContext AppArmor/Seccomp profiles and legacy annotations, or container.bpf.security.beta.varmor.org/CONTAINER with localhost/PROFILE. Check privileged/unconfined exceptions, Pod age and selected node. Do not expose env values or full specs. For changed Seccomp filters, running containers require recreation. Before new Seccomp injection check the effective per-container filter, including Pod inheritance and runtime defaults. An omitted field alone proves nothing.
- Report per target and node: affected / unaffected / uncertain, policy declared, matched, injected, loaded and enforcing vs observing. Samples do not generalize. Save only agreed summaries with timestamp, scope, versions and gaps.
