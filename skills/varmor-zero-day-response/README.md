# vArmor Zero-Day Response

[English](README.md) · [简体中文](README.zh_CN.md)

Assess disclosed Kubernetes and container vulnerabilities, including advisories without CVEs. Start with a digest, an individual advisory, redacted manifests or an observation record. General reports need no cluster access. This standalone skill requires no other skills.

## Install

Run from this directory. Keep it in place as the installer creates a symlink and refuses to overwrite unrelated installations. Alternatively copy the full directory into your host's skills directory.

~~~sh
python3 install.py --tool codex
python3 install.py --tool claude --project /path/to/project
~~~

Helpers use only Python 3.9+ standard libraries and never connect to the cluster. Live checks require an authorized kubectl context. Discovery and scheduling use host tools.

## Try it

- “Use $varmor-zero-day-response to summarize recent containerd advisories for our order service.”
- “Review this notice and redacted policy offline. Which conditions remain unverified?”
- “Check only the orders policy in the shop namespace of staging. Ask before reading workloads.”
- “Every weekday at 09:00 Asia/Shanghai, report new or revised Kubernetes notices and source failures. Use public information only.”
- “Review this observation record and redacted audit export for business conflicts. Do not change enforcement.”

## Customize sources

Edit [sources.json](references/sources.json) or provide a separate JSON array and ask the assistant to add it or use it exclusively. A one-off request can include a URL. Scheduled runs need access to any referenced file.

~~~json
[{"id":"vendor-news","url":"https://example.org/advisories","scope":"Vendor security notices"}]
~~~

Replace the example URL with a real advisory page. Use a unique, stable ID for progress and describe relevance in scope. Keep credentials out of URLs. The assistant selects relevant sources using available host tools.

## Map built-ins to independent observation rules

~~~sh
python3 scripts/mitigation.py --list --field vulMitigationRules
python3 scripts/mitigation.py disable-shell --version v0.10.7 --enforcer BPF
python3 scripts/mitigation.py copy-fail-mitigation
python3 scripts/mitigation.py copy-fail-mitigation --version v0.10.7 --enforcer BPF
~~~

Query a name for the field, verified stable range, applicable Enforcers and available observation fragments. Use `--list` for grouped results, optionally filtering by version, Enforcer or field. At v0.10.7 there are 102 names including aliases (63 hardening, 34 attack protection, 5 vulnerability mitigation). Checks cover v0.9.0–v0.9.2 and v0.10.0–v0.10.7.

`unmapped` lists Enforcers missing fragments. Keep `referenceOnly` results as drafts, including unversioned queries, hardening and attack protection. Attack protection assumes no executable targets. Only vulnerability mitigations support guarded replacement. Verify service egress prerequisites for IngressNightmare.

Use the same `--observe-enforcer BPF` in both mapped steps for BPF-only observation. Repeat for multiple Enforcers or omit for all applicable ones. The built-in still applies to all applicable policy Enforcers. Review `unobservedEnforcers` separately before replacement. Append only the selected observe entries under spec.policy.enhanceProtect. Keep existing enforcement and global switches. After evidence review and separate approval replace only these temporary entries with the built-in. Reassess overlaps and drift before writing.

## Limits

The skill provides guidance and local checks. Host tools and cluster access controls enforce permissions. Server preview needs corresponding write permissions. Interactive changes require preview and separate approval. Overlapping policies do not merge. Observe on an isolated target or append built-ins to the effective EnhanceProtect policy, keeping its current mode. Confirm the business risk before direct enforcement. Joint observation can relax existing rules and AppArmor/BPF defaults. It needs separate consent, a recovery plan and a named-target VP using only built-ins. Review again before promotion.

Direct AppArmor injection replaces the profile reference without merging existing rules, even with BPF exclusivity off. BPF exclusive mode can also disable AppArmor during observation. Keep a draft or use an isolated target if protection is at risk or uncertain. For conflicts, cancellation or expiry without a decision, see [owner-led recovery](references/deploy.md). Promotion retains the added rules. Scheduled tasks never roll back automatically.

New Seccomp injection may replace an existing filter. Confirm owner-led recreation separately before deploying a changed filter. Verify fresh containers after rollout before claiming protection or starting observation.

Schedules require a host with access to the skill and agreed records. A task file alone does not schedule runs. Scheduled reviews never deploy. Retention is optional. Use relevant conversation or workspace context. Without checkpoints, repeat the agreed lookback and disclose possible duplicates. Prior evidence cannot grant access or prove current protection.

See the [entry point](SKILL.md) and [scheduling guide](references/schedule.md). In a source checkout run python3 -m unittest discover -s tests and python3 package.py (add --full for development files).
