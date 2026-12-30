# Candidate checks

Start with local checks. A draft or review request alone does not authorize a server request. Scheduled runs may assess supplied drafts offline only.

Before new injection, check each selected Enforcer independently, including combinations:

- AppArmor injection replaces the container's profile reference with vArmor's Localhost profile even during observation, regardless of BPF settings. Existing rules are not merged. Compare the effective protections with the proposed profile, especially for custom Localhost profiles. If Unconfined skips injection, do not claim coverage.
- For BPF, verify the effective manager setting --bpfExclusiveMode. When enabled, BPF injection sets AppArmor to Unconfined even during observation. When disabled, skip only this BPF-specific check.

For direct AppArmor or exclusive BPF injection, check each targeted container using supplied or authorized evidence, including Pod inheritance, legacy annotations and runtime defaults. Missing fields do not prove absence. If protection would be lost or preservation is uncertain, stop at a draft or evaluate a separate isolated test target. A policy dry-run cannot verify Pod injection.

Use a private temporary directory and clean JSON candidate (valid YAML). Render YAML for review from that same object. For updates use live policy JSON as baseline, copying its entire spec and only identity metadata into the candidate. If helper execution is unavailable, deliver drafts only. Run from the skill directory:

~~~sh
python3 scripts/guard.py "$CANDIDATE" --baseline "$BASE" > "$REVIEW"
~~~

Use a new review path and check exit status. Default is a new named VP observation (omit --baseline) or append to an observing policy. For existing policies choose at most one option:

| Flag | Reviewed change |
| --- | --- |
| --enforce-existing | Append built-ins without changing existing enforcement or audit flags |
| --observe-together | Append and temporarily relax enforcement on a named-target VP with built-ins only |
| --promote | Switch observed mitigations to enforcement without changing rules. After joint observation add --joint-original FILE with the original enforcing policy JSON. Required for mixed built-ins to verify UID and unchanged prior rules |

For new Seccomp injection, including combined Enforcers, first check [effective filters](environment.md). Localhost injection can replace RuntimeDefault or a custom filter. A policy preview cannot detect that. Add --seccomp-reviewed only after verifying no protection loss or confirming an isolated test target with the user. Otherwise stop at a draft. No general third-party inventory is needed.

The guard checks structure, never approval or runtime state. relaxesEnforcement describes only a policy switch to joint observation. Address any injectionWarning separately. On rejection or unsupported changes provide manual review guidance. Do not bypass the check.

Before preview, match the reviewed identity and target to the authorized context and object. For authorized server preview use exactly one command below with explicit context. For VP include -n with the reviewed namespace, for VCP omit it and use varmorclusterpolicy. For updates extract only the reviewed patch array into PATCH (e.g. jq -e '.patch' on REVIEW). Never apply the clean candidate as a replacement.

~~~sh
kubectl --context "$CTX" -n "$NS" create --dry-run=server -f "$CANDIDATE" -o json
kubectl --context "$CTX" -n "$NS" patch varmorpolicy "$NAME" --type=json --patch-file "$PATCH" --dry-run=server -o json
~~~

Dry-run needs corresponding write permission. Report skipped, failed or admitted. If skipped, stop at review. If rejected or unexpectedly mutated, revise and repeat. Admission cannot prove protection. Stop here for a preview-only request. Open [deployment](deploy.md) only if the user wants a real change.
