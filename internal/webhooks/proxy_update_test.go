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
	"testing"

	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admission/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
	varmorpolicy "github.com/bytedance/vArmor/internal/policy"
)

func TestResourceMutation_ExistingProxySidecar(t *testing.T) {
	for _, kind := range []string{"Deployment", "StatefulSet", "DaemonSet"} {
		for _, tc := range []struct {
			enforcer string
			ga       bool
		}{{"AppArmor", false}, {"AppArmor", true}, {"BPF", true}, {"Seccomp", true}} {
			t.Run(fmt.Sprintf("%s/%s/GA=%t", kind, tc.enforcer, tc.ga), func(t *testing.T) {
				previous := varmorconfig.AppArmorGA
				varmorconfig.AppArmorGA = tc.ga
				t.Cleanup(func() { varmorconfig.AppArmorGA = previous })
				ws := managerTestServer(kind, "business")
				ws.policyCacher.PolicyEnforcer["business/test"] = tc.enforcer + "NetworkProxy"
				if kind == "StatefulSet" {
					ws.policyCacher.PolicyTargets["business/test"] = varmor.Target{Kind: kind, Selector: &metav1.LabelSelector{}}
				}
				req := &admissionv1.AdmissionRequest{
					Name: "demo", Namespace: "business", Operation: admissionv1.Create,
					Kind:     metav1.GroupVersionKind{Group: "apps", Version: "v1", Kind: kind},
					Resource: metav1.GroupVersionResource{Group: "apps", Version: "v1", Resource: strings.ToLower(kind) + "s"},
					Object:   runtime.RawExtension{Raw: []byte(fmt.Sprintf(`{"apiVersion":"apps/v1","kind":"%s","metadata":{"name":"demo"},"spec":{"template":{"metadata":{},"spec":{"containers":[{"name":"app","image":"demo:1"}]}}}}`, kind))},
				}
				create := ws.resourceMutation(req)
				require.True(t, create.Allowed)
				before := applyNativePatch(t, json.RawMessage(req.Object.Raw), string(create.Patch))
				require.Contains(t, string(before), `"name":"varmor-network-proxy"`)

				// Another webhook may change metadata and trigger a second CREATE
				// admission. Both that call and a later UPDATE must leave the
				// already-injected template intact.
				req.Object.Raw = applyNativePatch(t, json.RawMessage(before), `[{"op":"add","path":"/metadata/annotations/example","value":"updated"}]`)
				var oldObj map[string]any
				require.NoError(t, json.Unmarshal(before, &oldObj))
				for _, op := range []admissionv1.Operation{admissionv1.Create, admissionv1.Update} {
					t.Run(string(op), func(t *testing.T) {
						next := req.DeepCopy()
						next.Operation = op
						if op == admissionv1.Update {
							next.OldObject.Raw = before
						}
						response := ws.resourceMutation(next)
						require.True(t, response.Allowed)
						require.Contains(t, string(response.Patch), "container."+strings.ToLower(tc.enforcer)+".security.beta.")
						require.Contains(t, string(response.Patch), "~1app")
						require.NotContains(t, string(response.Patch), "~1varmor-network-proxy")
						after := applyNativePatch(t, json.RawMessage(next.Object.Raw), string(response.Patch))
						var newObj map[string]any
						require.NoError(t, json.Unmarshal(after, &newObj))
						require.Equal(t, oldObj["spec"], newObj["spec"])
					})
				}
			})
		}
	}
}

func TestResourceMutation_RetainedProxyAfterOptOut(t *testing.T) {
	prev := varmorconfig.AppArmorGA
	varmorconfig.AppArmorGA = true
	t.Cleanup(func() { varmorconfig.AppArmorGA = prev })
	for _, enforcer := range []string{"Seccomp", "AppArmor", "BPF"} {
		for _, mitm := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/MITM=%t", enforcer, mitm), func(t *testing.T) {
				ws := managerTestServer("Deployment", "business")
				const key = "business/test"
				ws.policyCacher.PolicyEnforcer[key] = enforcer + "NetworkProxy"
				ws.policyCacher.PolicyMode = map[string]varmor.VarmorPolicyMode{key: varmor.EnhanceProtectMode}
				if mitm {
					ws.policyCacher.PolicyProxyConfig = map[string]*varmor.NetworkProxyConfig{key: mitmConfig()}
				}
				req := &admissionv1.AdmissionRequest{
					Name: "demo", Namespace: "business", Operation: admissionv1.Create,
					Kind:     metav1.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"},
					Resource: metav1.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"},
					Object:   runtime.RawExtension{Raw: []byte(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo"},"spec":{"template":{"metadata":{},"spec":{"containers":[{"name":"app","image":"demo:1"}]}}}}`)},
				}
				create := ws.resourceMutation(req)
				require.True(t, create.Allowed)
				original := applyNativePatch(t, json.RawMessage(req.Object.Raw), string(create.Patch))
				var d appsv1.Deployment
				require.NoError(t, json.Unmarshal(original, &d))
				require.Len(t, d.Spec.Template.Spec.Containers, 2)
				require.Equal(t, sidecarName, d.Spec.Template.Spec.Containers[1].Name)
				require.Equal(t, mitm, len(d.Spec.Template.Spec.Containers[0].VolumeMounts) > 0)
				managed := d.Spec.Template.DeepCopy()
				d.Spec.Template.Annotations[proxyMarker] = "unconfined"
				req.Operation = admissionv1.Update
				req.OldObject.Raw = original
				// Repeat each update with the admitted object as the next input.
				// Restoring the marker must leave all application profiles intact
				// without applying them to the retained proxy.
				checkUpdates := func(want *corev1.PodTemplateSpec) {
					t.Helper()
					raw, err := json.Marshal(&d)
					require.NoError(t, err)
					req.Object.Raw = raw
					for range 2 {
						response := ws.resourceMutation(req)
						require.True(t, response.Allowed)
						patch := string(response.Patch)
						require.Contains(t, patch, "container."+strings.ToLower(enforcer)+".security.beta.varmor.org~1app")
						updated := applyNativePatch(t, json.RawMessage(req.Object.Raw), patch)
						var got appsv1.Deployment
						require.NoError(t, json.Unmarshal(updated, &got))
						require.Equal(t, *want, got.Spec.Template)
						req.OldObject.Raw, req.Object.Raw = updated, updated
					}
				}
				checkUpdates(&d.Spec.Template)
				delete(d.Spec.Template.Annotations, proxyMarker)
				checkUpdates(managed)
			})
		}
	}
}

func TestBuildNativePatch_ProxyLookalike(t *testing.T) {
	req := &admissionv1.AdmissionRequest{
		Operation: admissionv1.Update,
		Resource:  metav1.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"},
	}
	for name, change := range map[string]func(*appsv1.Deployment){
		"other profile": func(d *appsv1.Deployment) {
			d.Spec.Template.Spec.Volumes[0].Secret.SecretName = "other"
		},
		"other mount path": func(d *appsv1.Deployment) {
			d.Spec.Template.Spec.Containers[1].VolumeMounts[0].MountPath = "/other"
		},
		"unrelated command": func(d *appsv1.Deployment) {
			d.Spec.Template.Spec.Containers[1].Args = []string{"serve"}
		},
		"other projected files": func(d *appsv1.Deployment) {
			d.Spec.Template.Spec.Volumes[0].Secret.Items = []corev1.KeyToPath{{Key: "app.yaml", Path: "app.yaml"}}
		},
		"subpath expression": func(d *appsv1.Deployment) {
			d.Spec.Template.Spec.Containers[1].VolumeMounts[0].SubPathExpr = "$(CONFIG)"
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := mutateProxy(t, plainDeployment(), nil)
			d.Spec.Template.Annotations[proxyMarker] = "unconfined"
			change(d)
			checkApplication := func() {
				t.Helper()
				raw, err := json.Marshal(d)
				require.NoError(t, err)
				req.Object.Raw = raw
				patch, err := buildNativePatch(d, req, "SeccompNetworkProxy", varmor.EnhanceProtectMode,
					varmor.Target{Kind: "Deployment"}, nil, "profile", varmorpolicy.AuditPolicyIdentity{}, false, true)
				require.NoError(t, err)
				require.Contains(t, patch, "container.seccomp.security.beta.varmor.org~1varmor-network-proxy")
				require.NotContains(t, patch, proxyMarker)
			}
			checkApplication()
			delete(d.Spec.Template.Annotations, proxyMarker)
			checkApplication()
			d.Spec.Template.Annotations[proxyMarker] = "localhost/profile"
			checkApplication()
		})
	}
}

func TestBuildNativePatch_SkipProxyWithoutTakingOwnership(t *testing.T) {
	for _, tc := range []struct {
		name, marker string
		op           admissionv1.Operation
	}{
		{"reinvoked create without marker", "", admissionv1.Create},
		{"owned by another policy", "localhost/other", admissionv1.Update},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := mutateProxy(t, plainDeployment(), nil)
			d.Spec.Template.Annotations = nil
			if tc.marker != "" {
				d.Spec.Template.Annotations = map[string]string{proxyMarker: tc.marker}
				d.Spec.Template.Spec.Volumes[0].Secret.SecretName = "other"
			}
			req := &admissionv1.AdmissionRequest{
				Operation: tc.op,
				Resource:  metav1.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"},
			}
			raw, err := json.Marshal(d)
			require.NoError(t, err)
			req.Object.Raw = raw
			patch, err := buildNativePatch(d, req, "SeccompNetworkProxy", varmor.EnhanceProtectMode,
				varmor.Target{Kind: "Deployment"}, mitmConfig(), "profile", varmorpolicy.AuditPolicyIdentity{}, false, true)
			require.NoError(t, err)
			var got appsv1.Deployment
			require.NoError(t, json.Unmarshal(applyNativePatch(t, d, patch), &got))
			require.Equal(t, tc.marker, got.Spec.Template.Annotations[proxyMarker])
			require.NotNil(t, got.Spec.Template.Spec.Containers[0].SecurityContext.SeccompProfile)
			require.Equal(t, d.Spec.Template.Spec.Containers[1], got.Spec.Template.Spec.Containers[1])
			require.Equal(t, d.Spec.Template.Spec.Volumes, got.Spec.Template.Spec.Volumes)
		})
	}
}

func TestResourceMutation_ProxySkipBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, kind, enforcer, marker string
		op                           admissionv1.Operation
	}{
		{"pod create", "Pod", "SeccompNetworkProxy", "localhost/varmor-business-test", admissionv1.Create},
		{"standalone create", "Deployment", "Seccomp", "localhost/varmor-business-test", admissionv1.Create},
		{"unmanaged create", "Deployment", "SeccompNetworkProxy", "unconfined", admissionv1.Create},
		{"pod", "Pod", "SeccompNetworkProxy", "localhost/varmor-business-test", admissionv1.Update},
		{"standalone", "Deployment", "Seccomp", "localhost/varmor-business-test", admissionv1.Update},
		{"unmanaged", "Deployment", "SeccompNetworkProxy", "unconfined", admissionv1.Update},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := managerTestServer(tc.kind, "business")
			ws.policyCacher.PolicyEnforcer["business/test"] = tc.enforcer
			template := fmt.Sprintf(`"metadata":{"name":"demo","annotations":{"pod.networkproxy.security.beta.varmor.org":%q}},"spec":{"containers":[{"name":"app"},{"name":"varmor-network-proxy"}]}`, tc.marker)
			raw := `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo"},"spec":{"template":{` + template + `}}}`
			if tc.kind == "Pod" {
				raw = `{"apiVersion":"v1","kind":"Pod",` + template + `}`
			}
			req := &admissionv1.AdmissionRequest{
				Name: "demo", Namespace: "business", Operation: tc.op,
				Kind: metav1.GroupVersionKind{Kind: tc.kind}, Object: runtime.RawExtension{Raw: []byte(raw)},
				Resource: metav1.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"},
			}
			if tc.kind == "Pod" {
				req.Resource = metav1.GroupVersionResource{Version: "v1", Resource: "pods"}
			}
			require.Contains(t, string(ws.resourceMutation(req).Patch), "container.seccomp.security.beta.varmor.org~1varmor-network-proxy")
		})
	}
}

func TestResourceMutation_CustomProxySidecar(t *testing.T) {
	for _, tc := range []struct {
		enforcer string
		ga       bool
		mitm     bool
	}{
		{"Seccomp", true, false},
		{"BPF", true, true},
		{"AppArmor", true, true},
		{"AppArmor", false, false},
	} {
		t.Run(fmt.Sprintf("%s/GA=%t", tc.enforcer, tc.ga), func(t *testing.T) {
			previous := varmorconfig.AppArmorGA
			varmorconfig.AppArmorGA = tc.ga
			t.Cleanup(func() { varmorconfig.AppArmorGA = previous })

			ws := managerTestServer(multiTemplateGVK.Kind, "business")
			ws.registry = testRegistry(t)
			ws.bpfExclusiveMode = tc.enforcer == "BPF"
			const key = "business/test"
			ws.policyCacher.PolicyTargets[key] = varmor.Target{Kind: multiTemplateGVK.Kind, Name: "cr"}
			ws.policyCacher.PolicyEnforcer[key] = tc.enforcer + "NetworkProxy"
			if tc.mitm {
				ws.policyCacher.PolicyProxyConfig = map[string]*varmor.NetworkProxyConfig{key: mitmConfig()}
			}

			obj := multiTemplateObjectWithNames(t, "web", "logger")
			raw, err := json.Marshal(obj)
			require.NoError(t, err)
			req := &admissionv1.AdmissionRequest{
				Name: "cr", Namespace: "business", Operation: admissionv1.Create,
				Kind:     metav1.GroupVersionKind(multiTemplateGVK),
				Resource: metav1.GroupVersionResource(multiTemplateGVR),
				Object:   runtime.RawExtension{Raw: raw},
			}
			create := ws.resourceMutation(req)
			require.True(t, create.Allowed)
			injected := applyAdapterPatch(t, obj, string(create.Patch))
			refs, err := newMultiTemplateFake().PodTemplates(injected)
			require.NoError(t, err)
			for _, ref := range refs {
				require.Len(t, ref.Template.Spec.Containers, 2)
				require.Equal(t, sidecarName, ref.Template.Spec.Containers[1].Name)
			}

			// The same template can return during CREATE reinvocation or a later UPDATE.
			before, err := json.Marshal(injected)
			require.NoError(t, err)
			injected.SetLabels(map[string]string{"example": "changed"})
			req.Object.Raw, err = json.Marshal(injected)
			require.NoError(t, err)
			for _, op := range []admissionv1.Operation{admissionv1.Create, admissionv1.Update} {
				t.Run(string(op), func(t *testing.T) {
					next := req.DeepCopy()
					next.Operation = op
					if op == admissionv1.Update {
						next.OldObject.Raw = before
					}
					resp := ws.resourceMutation(next)
					require.True(t, resp.Allowed)
					require.Contains(t, string(resp.Patch), "~1web")
					require.Contains(t, string(resp.Patch), "~1logger")
					require.NotContains(t, string(resp.Patch), "~1"+sidecarName)
					after := applyAdapterPatch(t, injected, string(resp.Patch))
					require.Equal(t, injected.Object["spec"], after.Object["spec"])
				})
			}
		})
	}
}

func TestBuildCustomPatch_ProxyIdentityPerTemplate(t *testing.T) {
	obj := multiTemplateObjectWithNames(t, "web", sidecarName)
	patchFor := func(enforcer string) string {
		t.Helper()
		patch, err := buildCustomPatch(obj, newMultiTemplateFake(), enforcer, varmor.EnhanceProtectMode,
			varmor.Target{Kind: multiTemplateGVK.Kind}, nil, "profile", varmorpolicy.AuditPolicyIdentity{}, false, true)
		require.NoError(t, err)
		return patch
	}
	// Only group a receives a proxy. Group b has a same-named application.
	obj = applyAdapterPatch(t, obj, patchFor("NetworkProxy"))
	after := applyAdapterPatch(t, obj, patchFor("SeccompNetworkProxy"))
	refs, err := newMultiTemplateFake().PodTemplates(after)
	require.NoError(t, err)
	require.Len(t, refs, 2)
	require.Len(t, refs[0].Template.Spec.Containers, 2)
	require.Len(t, refs[1].Template.Spec.Containers, 1)
	require.NotNil(t, refs[0].Template.Spec.Containers[1].SecurityContext)
	require.Nil(t, refs[0].Template.Spec.Containers[1].SecurityContext.SeccompProfile)
	require.NotNil(t, refs[1].Template.Spec.Containers[0].SecurityContext)
	require.NotNil(t, refs[1].Template.Spec.Containers[0].SecurityContext.SeccompProfile)

	// Standalone enforcers still target every application container.
	require.Contains(t, patchFor("Seccomp"), "/spec/groups/a/metadata/annotations/container.seccomp.security.beta.varmor.org~1"+sidecarName)
}
