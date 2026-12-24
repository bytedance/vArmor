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
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	"github.com/bytedance/vArmor/internal/config"
)

func TestBPFExclusive_PolicyAdmission(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, varmor.AddToScheme(scheme))
	ws := WebhookServer{deserializer: serializer.NewCodecFactory(scheme).UniversalDeserializer(), log: logr.Discard()}
	for _, kind := range []string{"VarmorPolicy", "VarmorClusterPolicy"} {
		policy := func(enforcer string) runtime.RawExtension {
			raw := fmt.Sprintf(`{
				"apiVersion": %q, "kind": %q, "metadata": {"name":"demo"},
				"spec": {
					"target": {"kind":"Pod","name":"demo"},
					"policy": {"mode":"AlwaysAllow","enforcer":%q}
				}
			}`, varmor.SchemeGroupVersion.String(), kind, enforcer)
			return runtime.RawExtension{Raw: []byte(raw)}
		}
		// Existing policies must be able to recover by dropping BPF.
		ws.bpfExclusiveMode = true
		fix := &admissionv1.AdmissionRequest{Kind: metav1.GroupVersionKind{Kind: kind}, Operation: admissionv1.Update,
			OldObject: policy("AppArmorBPF"), Object: policy("AppArmor")}
		require.True(t, ws.policyValidation(fix).Allowed)
		for _, op := range []admissionv1.Operation{admissionv1.Create, admissionv1.Update} {
			for _, tc := range []struct {
				enforcer string
				conflict bool
			}{
				{"BPF", false}, {"AppArmor", false}, {"BPFSeccomp", false}, {"BPFNetworkProxy", false},
				{"AppArmorBPF", true}, {"bPfApPaRmOr", true}, {"AppArmorBPFSeccomp", true},
				{"AppArmorBPFNetworkProxy", true}, {"NetworkProxySeccompBPFAppArmor", true},
			} {
				t.Run(kind+"/"+string(op)+"/"+tc.enforcer, func(t *testing.T) {
					req := &admissionv1.AdmissionRequest{UID: "test", Kind: metav1.GroupVersionKind{Kind: kind}, Operation: op, Object: policy(tc.enforcer)}
					if op == admissionv1.Update {
						req.OldObject = policy("BPF")
					}
					for _, exclusive := range []bool{false, true} {
						ws.bpfExclusiveMode = exclusive
						got := ws.policyValidation(req)
						require.Equal(t, req.UID, got.UID)
						require.Equal(t, !(exclusive && tc.conflict), got.Allowed, "%+v", got.Result)
						if !got.Allowed {
							require.Contains(t, got.Result.Message, "BPF exclusive mode")
						}
					}
				})
			}
		}
	}
}

const legacyAppArmor = "container.apparmor.security.beta.kubernetes.io/"

func mutateExclusivePod(t *testing.T, pod *corev1.Pod, exclusive bool) *corev1.Pod {
	t.Helper()
	ws := managerTestServer("Pod", pod.Namespace)
	ws.bpfExclusiveMode = exclusive
	key := pod.Namespace + "/test"
	ws.policyCacher.PolicyEnforcer[key] = "BPFSeccomp"
	ws.policyCacher.PolicyTargets[key] = varmor.Target{Kind: "Pod", Name: pod.Name, Containers: []string{"app", "optout"}}
	raw, err := json.Marshal(pod)
	require.NoError(t, err)
	r := ws.resourceMutation(&admissionv1.AdmissionRequest{
		Kind: metav1.GroupVersionKind{Kind: "Pod", Version: "v1"}, Name: pod.Name, Namespace: pod.Namespace,
		Operation: admissionv1.Create, Object: runtime.RawExtension{Raw: raw},
	})
	require.True(t, r.Allowed)
	var got corev1.Pod
	require.NoError(t, json.Unmarshal(applyNativePatch(t, pod, string(r.Patch)), &got))
	return &got
}

func exclusivePod(ns string) *corev1.Pod {
	return &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{Name: "demo", Namespace: ns, Annotations: map[string]string{
			legacyAppArmor + "app": "runtime/default", legacyAppArmor + "other": "runtime/default",
			legacyAppArmor + "optout": "runtime/default", "container.bpf.security.beta.varmor.org/optout": "unconfined",
		}},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "demo:1"}, {Name: "other", Image: "demo:1"}, {Name: "optout", Image: "demo:1"}}},
	}
}

func TestBPFExclusive_LegacyAppArmor(t *testing.T) {
	prev := config.AppArmorGA
	t.Cleanup(func() { config.AppArmorGA = prev })
	for _, tc := range []struct {
		name, value   string
		ga, exclusive bool
		want          string
	}{
		{"runtime", "runtime/default", true, true, ""},
		{"local", "localhost/custom", true, true, ""},
		{"matching", "unconfined", true, true, "unconfined"},
		{"missing", "", true, true, ""},
		{"legacy", "localhost/custom", false, true, "unconfined"},
		{"disabled", "runtime/default", true, false, "runtime/default"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config.AppArmorGA = tc.ga
			pod := exclusivePod("default")
			key := legacyAppArmor + "app"
			if tc.value == "" {
				delete(pod.Annotations, key)
			} else {
				pod.Annotations[key] = tc.value
			}
			for range 2 {
				pod = mutateExclusivePod(t, pod, tc.exclusive)
				if tc.want == "" {
					require.NotContains(t, pod.Annotations, key)
				} else {
					require.Equal(t, tc.want, pod.Annotations[key])
				}
				require.Equal(t, "runtime/default", pod.Annotations[legacyAppArmor+"other"])
				require.Equal(t, "runtime/default", pod.Annotations[legacyAppArmor+"optout"])
				require.Equal(t, "unconfined", pod.Annotations["container.bpf.security.beta.varmor.org/optout"])
				require.Nil(t, pod.Spec.Containers[1].SecurityContext)
				require.NotNil(t, pod.Spec.Containers[2].SecurityContext)
				require.Nil(t, pod.Spec.Containers[2].SecurityContext.AppArmorProfile)
				sc := pod.Spec.Containers[0].SecurityContext
				require.NotNil(t, sc)
				require.NotNil(t, sc.SeccompProfile)
				if tc.ga && tc.exclusive {
					require.Equal(t, &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeUnconfined}, sc.AppArmorProfile)
				} else {
					require.Nil(t, sc.AppArmorProfile)
				}
				require.NotContains(t, pod.Annotations, "bpf-exclusive.varmor.org/app")
			}
		})
	}
}

// The informer can deliver a policy stored before exclusive mode was enabled.
func TestBPFExclusive_ConflictingCachedPolicy(t *testing.T) {
	ws := managerTestServer("Pod", "default")
	ws.bpfExclusiveMode = true
	ws.policyCacher.ClusterPolicyTargets = map[string]varmor.Target{"invalid": {Kind: "Pod", Name: "demo"}}
	ws.policyCacher.ClusterPolicyEnforcer = map[string]string{"invalid": "AppArmorBPF"}
	raw, err := json.Marshal(exclusivePod("default"))
	require.NoError(t, err)
	req := &admissionv1.AdmissionRequest{
		Kind: metav1.GroupVersionKind{Kind: "Pod", Version: "v1"}, Name: "demo", Namespace: "default",
		Operation: admissionv1.Create, Object: runtime.RawExtension{Raw: raw},
	}
	r := ws.resourceMutation(req)
	require.True(t, r.Allowed)
	require.Contains(t, string(r.Patch), "container.seccomp")
	require.NotContains(t, string(r.Patch), "container.bpf")
	require.NotContains(t, string(r.Patch), "apparmor")
	ws.policyCacher.PolicyEnforcer["default/test"] = "bpfAppArmor"
	require.Empty(t, ws.resourceMutation(req).Patch)
}

func TestBPFExclusive_AdapterUpdate(t *testing.T) {
	prev := config.AppArmorGA
	config.AppArmorGA = true
	t.Cleanup(func() { config.AppArmorGA = prev })
	ws := managerTestServer(multiTemplateGVK.Kind, "default")
	ws.registry = testRegistry(t)
	ws.bpfExclusiveMode = true
	ws.policyCacher.PolicyTargets["default/test"] = varmor.Target{Kind: multiTemplateGVK.Kind, Name: "cr"}
	ws.policyCacher.PolicyEnforcer["default/test"] = "BPF"
	obj := multiTemplateObject(t, true)
	key := legacyAppArmor + "c"
	for group, value := range map[string]string{"a": "runtime/default", "b": "unconfined"} {
		require.NoError(t, unstructured.SetNestedField(obj.Object, value, "spec", "groups", group, "metadata", "annotations", key))
	}
	raw, err := json.Marshal(obj)
	require.NoError(t, err)
	resp := ws.resourceMutation(&admissionv1.AdmissionRequest{
		Kind:      metav1.GroupVersionKind{Group: multiTemplateGVK.Group, Version: multiTemplateGVK.Version, Kind: multiTemplateGVK.Kind},
		Operation: admissionv1.Update, Name: "cr", Namespace: "default", Object: runtime.RawExtension{Raw: raw},
	})
	require.True(t, resp.Allowed)
	got := applyAdapterPatch(t, obj, string(resp.Patch))
	refs, err := newMultiTemplateFake().PodTemplates(got)
	require.NoError(t, err)
	require.NotContains(t, refs[0].Template.Annotations, key)
	require.Equal(t, "unconfined", refs[1].Template.Annotations[key])
	for _, ref := range refs {
		sc := ref.Template.Spec.Containers[0].SecurityContext
		require.NotNil(t, sc)
		require.Equal(t, &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeUnconfined}, sc.AppArmorProfile)
	}
}

func TestBPFExclusive_DeletingConflictingPolicy(t *testing.T) {
	ws := WebhookServer{bpfExclusiveMode: true}
	for _, kind := range []string{"VarmorPolicy", "VarmorClusterPolicy"} {
		t.Run(kind, func(t *testing.T) {
			now := metav1.Now()
			meta := metav1.ObjectMeta{Name: "demo", DeletionTimestamp: &now, Finalizers: []string{"foregroundDeletion"}}
			spec := varmor.VarmorPolicySpec{Target: varmor.Target{Kind: "Pod", Name: "demo"}, Policy: varmor.Policy{Enforcer: "AppArmorBPF", Mode: varmor.AlwaysAllowMode}}
			policy := func(metadata metav1.ObjectMeta, spec varmor.VarmorPolicySpec) any {
				if kind == "VarmorPolicy" {
					return &varmor.VarmorPolicy{ObjectMeta: metadata, Spec: spec}
				}
				return &varmor.VarmorClusterPolicy{ObjectMeta: metadata, Spec: spec}
			}
			req := &admissionv1.AdmissionRequest{Kind: metav1.GroupVersionKind{Kind: kind}, Operation: admissionv1.Update}
			old := policy(meta, spec)
			require.False(t, ws.validatePolicy(req, old, old, logr.Discard()).Allowed)
			meta.Finalizers = nil
			require.True(t, ws.validatePolicy(req, policy(meta, spec), old, logr.Discard()).Allowed)
			spec.Policy.Mode = varmor.RuntimeDefaultMode
			require.False(t, ws.validatePolicy(req, policy(meta, spec), old, logr.Discard()).Allowed)
		})
	}
}
