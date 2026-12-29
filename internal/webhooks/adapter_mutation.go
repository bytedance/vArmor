// Copyright 2026 vArmor Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package webhooks

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/go-logr/logr"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	labels "k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
	varmorpolicy "github.com/bytedance/vArmor/internal/policy"
	"github.com/bytedance/vArmor/internal/policycacher"
	varmortypes "github.com/bytedance/vArmor/internal/types"
	"github.com/bytedance/vArmor/pkg/workload"
)

// matchAndPatchCustom handles custom resources through the adapter registry.
// It decodes as unstructured (the manager has no typed model for downstream
// CRDs) and records every terminal dispatch outcome in the adapter-dispatch
// metric. Processing failures follow the same fail-open convention as the
// built-in kinds: the error is logged and counted, then the handler returns
// nil so resourceMutation keeps walking the remaining matching policies and
// the object is admitted unmutated rather than denied. A request whose full
// GVK no adapter serves passes through unmutated and is deliberately not
// counted, since no adapter was dispatched.
func (ws *WebhookServer) matchAndPatchCustom(
	request *admissionv1.AdmissionRequest,
	entry policycacher.PolicyEntry,
	logger logr.Logger,
	apName string,
	policyIdentity varmorpolicy.AuditPolicyIdentity,
) *admissionv1.AdmissionResponse {
	target := entry.Target
	// Routing on the full GVK (including version) lets per-version adapters
	// of one Kind be selected independently. A miss means this exact
	// group/version/kind is unknown to this binary.
	a, ok := ws.registry.LookupGVK(schema.GroupVersionKind{Group: request.Kind.Group, Version: request.Kind.Version, Kind: request.Kind.Kind})
	if !ok {
		return nil
	}
	// A name-targeted policy evaluated against a different object of the same
	// Kind is a real dispatch attempt that selects nothing; count it like the
	// label-selector non-selection path below.
	if target.Name != "" && target.Name != request.Name {
		ws.recordAdapterDispatch(a.Name(), dispatchResultNotSelected)
		return nil
	}

	obj, err := deserializeCustomWorkload(request, a)
	if err != nil {
		logger.Error(err, "deserializeCustomWorkload()")
		ws.recordAdapterDispatch(a.Name(), dispatchResultDecodeError)
		return nil
	}

	matched := target.Name != "" && target.Name == obj.GetName()
	if target.Selector != nil {
		selector, err := metav1.LabelSelectorAsSelector(target.Selector)
		if err != nil {
			// Policies are admitted without parsing the selector, so a
			// malformed one can still reach this path. Keep the fail-open
			// convention but make the failure visible: log it and count it
			// like every other terminal dispatch outcome.
			logger.Error(err, "metav1.LabelSelectorAsSelector()")
			ws.recordAdapterDispatch(a.Name(), dispatchResultSelectorError)
			return nil
		}
		matched = selector.Matches(labels.Set(obj.GetLabels()))
	}
	if !matched {
		ws.recordAdapterDispatch(a.Name(), dispatchResultNotSelected)
		return nil
	}

	logger.Info("mutating resource", "resource kind", request.Kind.Kind, "resource namespace", request.Namespace, "resource name", request.Name, "profile", apName)
	patch, err := buildCustomPatch(obj, a, entry.Enforcer, entry.Mode, target, entry.ProxyConfig, apName, policyIdentity, ws.bpfExclusiveMode, varmorconfig.AppArmorGA)
	if err != nil {
		logger.Error(err, "buildCustomPatch()")
		ws.recordAdapterDispatch(a.Name(), dispatchResultTemplateExtractError)
		return nil
	}
	// An empty patch means the selected object produced no injection op
	// (e.g. every targeted container opted out); count it separately from a
	// real mutation.
	result := dispatchResultPatched
	if patch == "" {
		result = dispatchResultPatchSkippedUnconfined
	}
	ws.recordAdapterDispatch(a.Name(), result)
	logger.V(2).Info("mutating resource", "json patch", patch)
	return successResponse(request.UID, []byte(patch))
}

// deserializeCustomWorkload decodes a custom resource as unstructured — the
// manager has no typed model for downstream CRDs — and verifies the in-payload
// GVK matches both the admission request and the adapter selected for that
// GVK. A mismatch is returned as an error; the caller logs it, records the
// decode_error dispatch result and fails open (returns nil) rather than
// mutating the wrong object shape.
func deserializeCustomWorkload(request *admissionv1.AdmissionRequest, a workload.Adapter) (*unstructured.Unstructured, error) {
	obj := &unstructured.Unstructured{}
	if err := json.Unmarshal(request.Object.Raw, obj); err != nil {
		return nil, err
	}
	expected := schema.GroupVersionKind{Group: request.Kind.Group, Version: request.Kind.Version, Kind: request.Kind.Kind}
	if obj.GetObjectKind().GroupVersionKind() != expected || expected != a.GVK() {
		return nil, fmt.Errorf("object identity does not match admission request or adapter")
	}
	return obj, nil
}

// buildCustomPatch renders the JSON Patch for a custom resource. Each template
// that injects contributes its own metadata priming plus the shared
// buildPodTemplatePatch ops; errors are logged, counted and failed open by the
// caller.
func buildCustomPatch(obj *unstructured.Unstructured, adapter workload.Adapter, enforcer string,
	mode varmor.VarmorPolicyMode, target varmor.Target, networkProxyConfig *varmor.NetworkProxyConfig,
	profileName string, id varmorpolicy.AuditPolicyIdentity, bpfExclusiveMode bool, appArmorGA bool) (patch string, err error) {
	e := varmortypes.GetEnforcerType(enforcer)

	refs, err := adapter.PodTemplates(obj)
	if err != nil {
		return "", err
	}
	// Objects without templates need no injection or mutation metadata.
	if len(refs) == 0 {
		return "", nil
	}

	// Accumulate ops only for templates that produce them: their metadata
	// priming followed by the injection. No template ops means nothing to
	// mutate, so no metadata-only patch is emitted.
	var templateOps string
	for index, ref := range refs {
		if ref.Template == nil {
			return "", fmt.Errorf("template at %q is nil", ref.Path)
		}
		for _, previous := range refs[:index] {
			if previous.Path == ref.Path || strings.HasPrefix(ref.Path, previous.Path+"/") || strings.HasPrefix(previous.Path, ref.Path+"/") {
				return "", fmt.Errorf("overlapping template paths %q and %q", previous.Path, ref.Path)
			}
		}
		template, err := templateAtPointer(obj.Object, ref.Path)
		if err != nil {
			return "", err
		}

		tpl := mutationTemplate{PodTemplateRef: ref, raw: template}
		skipProxySidecar := shouldSkipProxySidecar(ref.Template, e, profileName)
		injection := buildPodTemplatePatch(tpl, skipProxySidecar, e, mode, target, networkProxyConfig, profileName, id, bpfExclusiveMode, appArmorGA)
		if injection == "" {
			continue
		}

		templateOps += primeTemplateMetadataPatch(template, ref.Path) + injection
	}

	if templateOps == "" {
		return "", nil
	}

	// Object-level ops, emitted once; finalizePatch's mutatedAt replaces an
	// annotation in this map.
	var objectOps string
	if _, ok := obj.Object["metadata"].(map[string]interface{}); !ok {
		objectOps += `{"op": "add", "path": "/metadata", "value": {}},`
	}
	if obj.GetAnnotations() == nil {
		objectOps += `{"op": "add", "path": "/metadata/annotations", "value": {}},`
	}

	return finalizePatch(objectOps + templateOps), nil
}

// primeTemplateMetadataPatch ensures a template's metadata and annotations
// objects exist, since child ops cannot traverse a missing node. Type assertion
// (not key presence) also replaces null or wrongly-typed nodes with an empty
// map. An empty path is a root Pod, covered by the object-level ops.
func primeTemplateMetadataPatch(template map[string]interface{}, path string) string {
	if path == "" {
		return ""
	}

	var priming string
	metadata, hasMetadata := template["metadata"].(map[string]interface{})
	if !hasMetadata {
		priming += fmt.Sprintf(`{"op": "add", "path": %s, "value": {}},`, jsonString(path+"/metadata"))
	}
	// A nil metadata map reads safely, so both parent ops are emitted.
	if _, ok := metadata["annotations"].(map[string]interface{}); !ok {
		priming += fmt.Sprintf(`{"op": "add", "path": %s, "value": {}},`, jsonString(path+"/metadata/annotations"))
	}
	return priming
}
