# Review existing evidence

Use supplied redacted excerpts or authorized scoped audit exports. Official agent violations usually go to /var/log/varmor/violations.log on nodes. Agent stdout alone is insufficient. Account for rotation, missing nodes, clock skew, replaced Pods and log routing. Do not enter containers or request raw logs be retained. For Seccomp observation, an active BehaviorModeling audit subscriber on the same node can divert events away from violations.log, even for unrelated workloads. Before timing, verify a known target Seccomp event reaches the chosen source on each affected node. Check the route throughout the interval and after rescheduling. If delivery or continuity is unverified, mark the affected interval insufficient for promotion. Never infer zero hits from a silent channel.

Optional bounded local triage of existing JSONL (epoch seconds):

~~~sh
python3 scripts/window.py "$PROFILE" "$START" "$END" --target "$POD_UID" "$CONTAINER" "$NODE" < "$EXPORT"
~~~

Repeat --target for each verified Pod UID, container name and node tuple active in this interval. Split windows if membership changes. Seccomp profileName may be the AppArmor subject. Inspect seccompCandidates separately from candidateActions, including when the latter is empty. Without a verified identity Seccomp events are unknown. A matching identity alone cannot prove which rule fired. Check syscall and action. Truncated or unknown records need investigation. Correlate relevant samples by eventTimestamp, nodeName, podUID, containerName, enforcer, policy identity when available, operation and candidate rule. Check attribution against the original snapshot and live scope. AUDIT and Seccomp AUDIT|ALLOWED can indicate observation. DENIED means blocked. An observed event need not be normal business activity.

For independent observation, compare temporary matches with the built-in on each selected Enforcer. Report unobservedEnforcers as evidence gaps. Do not extrapolate BPF observations to AppArmor or assume configuration proves runtime coverage. Verify existing rules still block and the observed action is attributable. On conflict or cancellation recommend removing only the temporary additions.

For joint observation, flag the deadline and owner. On conflict, cancellation or expiry without an approved next step, recommend [restoring the original policy](deploy.md). Never silently extend, restore or promote.

Report actual interval, policy drift, collection and scenario coverage, attributable operations and remaining uncertainty.

- Confirmed legitimate hits or unexpected denials: identify the rule and business effect, return to candidate review.
- Missing evidence, drift, unknown attribution or incomplete exercises: recommend targeted checks or a user-approved extension. Silence alone is inconclusive.
- Sufficient coverage and no evident conflict: recommend enforcement with residual risks. Stop at the report unless the user separately requests [deployment](deploy.md).
