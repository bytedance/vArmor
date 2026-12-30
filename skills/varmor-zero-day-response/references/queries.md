# Authorized read-only queries

Confirm authorized context, namespace, target and purpose. Use a trusted, least-privilege identity. Start with named GETs. Suggested budget per investigation: 12 sequential requests, 5 objects per list, 3 sampled Pods total, 10 seconds per request and 1 MiB per response. Bound output before processing (e.g. read at most 1,048,577 bytes from raw GET stdout and reject over 1 MiB). Mark failed or truncated responses incomplete. A client cap does not bound server work. Respect tighter limits. Stop on large responses, timeout, denial or exhausted budget. Do not widen or retry across contexts. No watches, full Pod inventories, exec, node shells, debug Pods or Secret retrieval.

## Narrow the search

1. Start with the authorized namespace and a named policy, workload or Pod. Check the relevant policy and Profile first if they can answer the question. Do not enumerate namespaces to find a target.
2. If node or runtime version matters and the node is known, check just that node. With workload permission, use the controller selector inside the namespace. Add a field selector for the known node when relevant. Never infer a workload's node from namespace alone.
3. If the node is unknown, use a named Pod or a bounded sample from the controller selector. Read spec.nodeName, check owner references and follow only those nodes that matter. If no narrow selector is available, ask for a name or report the gap.
4. Only if needed and authorized, inspect a named container's logs for a bounded time and size. For agent diagnostics identify the agent Pod on the same node in its authorized namespace. Pod stdout cannot substitute for vArmor violation records. Omit sensitive lines from output.

## Examples

Use trusted, nonempty identifiers. Skip irrelevant requests. For the sample below replace the example selector with the actual URL-encoded controller selector and validate the node name before interpolation.

~~~sh
kubectl --context "$CTX" --request-timeout=10s get node "$NODE" -o jsonpath='{.status.nodeInfo.kernelVersion} {.status.nodeInfo.containerRuntimeVersion}'
kubectl --context "$CTX" --request-timeout=10s -n "$NS" get varmorpolicy "$VP" -o jsonpath='{.spec} {.status}'
kubectl --context "$CTX" --request-timeout=10s get varmorclusterpolicy "$VCP" -o jsonpath='{.spec} {.status}'
kubectl --context "$CTX" --request-timeout=10s -n "$AP_NS" get armorprofile "$PROFILE" -o jsonpath='{.status}'
kubectl --context "$CTX" --request-timeout=10s -n "$NS" logs "$POD" -c "$CONTAINER" --since=10m --tail=100 --limit-bytes=65536
~~~

For Pod sampling, run this Bash block together. On nonzero exit, report an incomplete check. Only a successful response with empty samples and no continuation means no matches.

~~~bash
set -o pipefail
sample=$(
  kubectl --context "$CTX" --request-timeout=10s get --raw "/api/v1/namespaces/${NS}/pods?labelSelector=app%3Dorders&fieldSelector=spec.nodeName%3D${NODE}&limit=3" |
    jq -e 'select(.items | type == "array") |
      {more: ((.metadata.continue // "") != ""), samples: [.items[] | [.metadata.name, .spec.nodeName]]}'
) && printf '%s\n' "$sample"
~~~

For discovery within scope, use one API page with a positive limit. For example, use kubectl get --raw with /apis/crd.varmor.org/v1beta1/namespaces/NS/varmorpolicies?limit=5 or /apis/crd.varmor.org/v1beta1/varmorclusterpolicies?limit=5. For Pods always keep the namespace and label filter when sampling. Omit the entire fieldSelector parameter if the node is unknown. Validate names, URL-encode selectors and quote paths. A continuation token means incomplete coverage. Client filters and --chunk-size alone do not cap totals.
