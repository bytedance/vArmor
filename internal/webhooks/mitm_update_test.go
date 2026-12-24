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
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admission/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	"github.com/bytedance/vArmor/internal/config"
	"github.com/bytedance/vArmor/internal/policy"
)

func mutateProxy(t *testing.T, d *appsv1.Deployment, cfg *varmor.NetworkProxyConfig, targets ...string) *appsv1.Deployment {
	t.Helper()
	target := varmor.Target{Kind: "Deployment", Containers: targets}
	patch, err := buildNativePatch(d, nil, "NetworkProxy", varmor.EnhanceProtectMode, target, cfg, "profile", policy.AuditPolicyIdentity{}, false, true)
	require.NoError(t, err)
	if patch == "" {
		return d.DeepCopy()
	}
	var got appsv1.Deployment
	require.NoError(t, json.Unmarshal(applyNativePatch(t, d, patch), &got))
	return &got
}

func mitmConfig() *varmor.NetworkProxyConfig {
	return &varmor.NetworkProxyConfig{MITM: &varmor.MITMConfig{Domains: []string{"example.test"}}}
}

func plainDeployment() *appsv1.Deployment {
	d := &appsv1.Deployment{}
	d.Spec.Template.Spec.Containers = []corev1.Container{{Name: "app", Image: "demo:1"}}
	return d
}

func TestNetworkProxyMITM_Transitions(t *testing.T) {
	for _, runtime := range []string{"runc", "kata"} {
		t.Run(runtime, func(t *testing.T) {
			d := plainDeployment()
			spec := &d.Spec.Template.Spec
			spec.RuntimeClassName = ptr.To(runtime)
			spec.Containers[0].Env = []corev1.EnvVar{
				{Name: "SSL_CERT_FILE", Value: "/custom"},
				{Name: "CURL_CA_BUNDLE", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"}}},
			}
			spec.Containers = append(spec.Containers, corev1.Container{Name: "other"})
			plain := mutateProxy(t, d, nil, "app", "new")
			if runtime == "kata" {
				require.Len(t, plain.Spec.Template.Spec.Volumes, 1)
			} else {
				require.Len(t, plain.Spec.Template.Spec.Volumes, 2)
			}
			on := mutateProxy(t, plain, mitmConfig(), "app", "new")
			got := on.Spec.Template.Spec
			require.Len(t, got.Volumes, len(plain.Spec.Template.Spec.Volumes)+2)
			require.Len(t, got.Containers, 3)
			require.Equal(t, plain.Spec.Template.Spec.InitContainers, got.InitContainers)
			require.Equal(t, spec.Containers[1], got.Containers[1])
			require.Len(t, got.Containers[0].Env, 4)
			require.Equal(t, spec.Containers[0].Env, got.Containers[0].Env[:2])
			require.Len(t, got.Containers[0].VolumeMounts, 1)
			require.Equal(t, "varmor-network-proxy-mitm-ca-bundle", got.Containers[0].VolumeMounts[0].Name)
			require.True(t, equality.Semantic.DeepEqual(policy.DefaultProxyResources(true), got.Containers[2].Resources))
			require.Contains(t, got.Containers[2].VolumeMounts, corev1.VolumeMount{Name: "varmor-network-proxy-mitm-tls", MountPath: config.MITMCertsMountDir, ReadOnly: true})
			require.Equal(t, on, mutateProxy(t, on, mitmConfig(), "app", "new"))
			off := mutateProxy(t, on, nil, "app", "new")
			require.True(t, equality.Semantic.DeepEqual(plain.Spec, off.Spec))
			require.Equal(t, off, mutateProxy(t, off, nil, "app", "new"))

			on.Spec.Template.Spec.Containers = append(got.Containers, corev1.Container{Name: "new"})
			updated := mutateProxy(t, on, mitmConfig(), "app", "new")
			require.Len(t, updated.Spec.Template.Spec.Containers[3].Env, 4)
			require.Len(t, updated.Spec.Template.Spec.Containers[3].VolumeMounts, 1)
			require.Equal(t, got.Volumes, updated.Spec.Template.Spec.Volumes)
		})
	}
}

func TestNetworkProxyMITM_OptOut(t *testing.T) {
	for _, d := range []*appsv1.Deployment{plainDeployment(), mutateProxy(t, plainDeployment(), nil)} {
		d.Spec.Template.ObjectMeta = metav1.ObjectMeta{Annotations: map[string]string{"pod.networkproxy.security.beta.varmor.org": "unconfined"}}
		require.Equal(t, d, mutateProxy(t, d, mitmConfig()))
	}
}

func proxyAdmissionPatch(t *testing.T, obj any, kind string, op admissionv1.Operation, cfg *varmor.NetworkProxyConfig, targets ...string) string {
	t.Helper()
	req := &admissionv1.AdmissionRequest{
		Operation: op,
		Resource:  metav1.GroupVersionResource{Group: "apps", Version: "v1", Resource: strings.ToLower(kind) + "s"},
	}
	raw, err := json.Marshal(obj)
	require.NoError(t, err)
	req.Object.Raw = raw
	patch, err := buildNativePatch(obj, req, "NetworkProxy", varmor.EnhanceProtectMode, varmor.Target{Kind: kind, Containers: targets},
		cfg, "profile", policy.AuditPolicyIdentity{}, false, true)
	require.NoError(t, err)
	return patch
}

func TestNetworkProxyMITM_Restore(t *testing.T) {
	for _, tc := range []struct {
		name     string
		from, to *varmor.NetworkProxyConfig
	}{
		{"plain", nil, nil}, {"MITM", mitmConfig(), mitmConfig()},
		{"enable", nil, mitmConfig()}, {"disable", mitmConfig(), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := mutateProxy(t, plainDeployment(), tc.from)
			want := mutateProxy(t, d, tc.to)
			// Directly removing the last annotation can also remove its parent map.
			d.Spec.Template.Annotations = nil
			require.Empty(t, proxyAdmissionPatch(t, d, "Deployment", admissionv1.Create, tc.to))
			require.Empty(t, proxyAdmissionPatch(t, d, "Deployment", admissionv1.Update, tc.to, "missing"))
			patch := proxyAdmissionPatch(t, d, "Deployment", admissionv1.Update, tc.to)
			var got appsv1.Deployment
			require.NoError(t, json.Unmarshal(applyNativePatch(t, d, patch), &got))
			require.Equal(t, want.Spec.Template, got.Spec.Template)
			require.Empty(t, proxyAdmissionPatch(t, &got, "Deployment", admissionv1.Update, tc.to))
		})
	}
}

func TestNetworkProxyMITM_RestoreConflicts(t *testing.T) {
	for name, change := range map[string]func(*corev1.PodTemplateSpec){
		"reserved name only": func(tpl *corev1.PodTemplateSpec) {
			tpl.Spec = corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}, {Name: sidecarName}}}
		},
		"other profile": func(tpl *corev1.PodTemplateSpec) { tpl.Spec.Volumes[0].Secret.SecretName = "other" },
		"empty marker":  func(tpl *corev1.PodTemplateSpec) { tpl.Annotations[proxyMarker] = "" },
		"missing proxy init": func(tpl *corev1.PodTemplateSpec) {
			tpl.Spec.InitContainers = []corev1.Container{{Name: "setup"}}
		},
		"wrong config projection": func(tpl *corev1.PodTemplateSpec) {
			tpl.Spec.Volumes[0].Secret.Items[0].Key = "other.yaml"
		},
		"whole Secret": func(tpl *corev1.PodTemplateSpec) {
			tpl.Spec.Volumes[0].Secret.Items = nil
		},
		"config subpath": func(tpl *corev1.PodTemplateSpec) {
			tpl.Spec.Containers[1].VolumeMounts[0].SubPath = "other"
		},
		"writable config mount": func(tpl *corev1.PodTemplateSpec) {
			tpl.Spec.Containers[1].VolumeMounts[0].ReadOnly = false
		},
		"shared config volume": func(tpl *corev1.PodTemplateSpec) {
			tpl.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: configVolumeName, MountPath: "/config"}}
		},
		"foreign TLS volume": func(tpl *corev1.PodTemplateSpec) {
			tpl.Spec.Volumes = append(tpl.Spec.Volumes, corev1.Volume{Name: tlsVolumeName, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
		},
		"TLS mount on app": func(tpl *corev1.PodTemplateSpec) {
			tpl.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: tlsVolumeName, MountPath: "/other"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := mutateProxy(t, plainDeployment(), nil)
			delete(d.Spec.Template.Annotations, proxyMarker)
			change(&d.Spec.Template)
			require.Empty(t, proxyAdmissionPatch(t, d, "Deployment", admissionv1.Update, mitmConfig()))
		})
	}
	// A claim can shadow the existing TLS volume even when disabling MITM.
	sts := &appsv1.StatefulSet{}
	sts.Spec.Template = mutateProxy(t, plainDeployment(), mitmConfig()).Spec.Template
	delete(sts.Spec.Template.Annotations, proxyMarker)
	sts.Spec.VolumeClaimTemplates = []corev1.PersistentVolumeClaim{{ObjectMeta: metav1.ObjectMeta{Name: tlsVolumeName}}}
	require.Empty(t, proxyAdmissionPatch(t, sts, "StatefulSet", admissionv1.Update, nil))
}

func TestNetworkProxyMITM_RestoreAfterTargetRename(t *testing.T) {
	d := plainDeployment()
	d.Spec.Template.Spec.Containers = append(d.Spec.Template.Spec.Containers, corev1.Container{Name: "second"})
	d = mutateProxy(t, d, mitmConfig(), "app", "second")
	d.Spec.Template.Annotations = nil
	app := &d.Spec.Template.Spec.Containers[0]
	app.Name = "renamed"
	app.Env[0].Value = "/custom"
	app.VolumeMounts = append(app.VolumeMounts, corev1.VolumeMount{Name: "data", MountPath: "/data"})
	d.Spec.Template.Spec.Volumes = append(d.Spec.Template.Spec.Volumes, corev1.Volume{Name: "data", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})

	patch := proxyAdmissionPatch(t, d, "Deployment", admissionv1.Update, mitmConfig(), "app", "second")
	var got appsv1.Deployment
	require.NoError(t, json.Unmarshal(applyNativePatch(t, d, patch), &got))
	require.Equal(t, "localhost/profile", got.Spec.Template.Annotations[proxyMarker])
	containers := got.Spec.Template.Spec.Containers
	require.Equal(t, app.VolumeMounts[1:], containers[0].VolumeMounts)
	require.Equal(t, app.Env[:1], containers[0].Env)
	require.Equal(t, d.Spec.Template.Spec.Containers[1:], containers[1:])
	require.Empty(t, proxyAdmissionPatch(t, &got, "Deployment", admissionv1.Update, mitmConfig(), "app", "second"))

	// Without the CA projection there is no evidence that the mount on
	// the non-target belongs to this profile.
	d.Spec.Template.Spec.Volumes = slices.DeleteFunc(d.Spec.Template.Spec.Volumes, func(v corev1.Volume) bool {
		return v.Name == caVolumeName
	})
	require.Empty(t, proxyAdmissionPatch(t, d, "Deployment", admissionv1.Update, mitmConfig(), "app", "second"))
}

func TestNetworkProxyMITM_RestorePreservesConfig(t *testing.T) {
	d := mutateProxy(t, plainDeployment(), nil)
	d.Spec.Template.Annotations = nil
	spec := &d.Spec.Template.Spec
	items := spec.Volumes[0].Secret.Items
	items[0], items[2] = items[2], items[0]
	items[0].Mode = ptr.To(int32(0440))
	spec.Containers[1].Image = "proxy:updated"
	spec.InitContainers = append([]corev1.Container{{Name: "setup"}}, spec.InitContainers...)
	patch := proxyAdmissionPatch(t, d, "Deployment", admissionv1.Update, nil)
	var got appsv1.Deployment
	require.NoError(t, json.Unmarshal(applyNativePatch(t, d, patch), &got))
	require.Equal(t, "localhost/profile", got.Spec.Template.Annotations[proxyMarker])
	require.Equal(t, *spec, got.Spec.Template.Spec)
}

func TestNetworkProxyMITM_ConflictingReferences(t *testing.T) {
	for name, change := range map[string]func(*corev1.PodSpec){
		"application TLS mount": func(s *corev1.PodSpec) {
			s.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: tlsVolumeName, MountPath: "/data"}}
		},
		"init TLS mount": func(s *corev1.PodSpec) {
			s.InitContainers = append(s.InitContainers, corev1.Container{Name: "setup", VolumeMounts: []corev1.VolumeMount{{Name: tlsVolumeName, MountPath: "/data"}}})
		},
		"business device": func(s *corev1.PodSpec) {
			s.Containers[0].VolumeDevices = []corev1.VolumeDevice{{Name: caVolumeName, DevicePath: "/dev/custom"}}
		},
		"foreign volume": func(s *corev1.PodSpec) {
			s.Volumes = append(s.Volumes, corev1.Volume{Name: caVolumeName, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
		},
		"wrong projection": func(s *corev1.PodSpec) {
			s.Volumes = append(s.Volumes, corev1.Volume{Name: caVolumeName, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "profile", Items: []corev1.KeyToPath{{Key: "mitm-leaf.key", Path: "ca-certificates.crt"}}}}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, d := range []*appsv1.Deployment{plainDeployment(), mutateProxy(t, plainDeployment(), nil)} {
				change(&d.Spec.Template.Spec)
				require.Equal(t, d, mutateProxy(t, d, mitmConfig()))
			}
		})
	}
}

func TestNetworkProxyMITM_PartialTemplate(t *testing.T) {
	plain := mutateProxy(t, plainDeployment(), nil)
	on := mutateProxy(t, plainDeployment(), mitmConfig())
	// Earlier admission could leave a StatefulSet with only the application
	// mount and trust variables. Both transitions must repair this state.
	broken := plain.DeepCopy()
	broken.Spec.Template.Spec.Containers[0] = on.Spec.Template.Spec.Containers[0]
	repaired := mutateProxy(t, broken, mitmConfig())
	require.Len(t, repaired.Spec.Template.Spec.Volumes, 4)
	require.Len(t, repaired.Spec.Template.Spec.Containers[0].VolumeMounts, 1)
	require.Len(t, repaired.Spec.Template.Spec.Containers[1].VolumeMounts, 3)
	require.True(t, equality.Semantic.DeepEqual(plain.Spec, mutateProxy(t, broken, nil).Spec))
	for _, i := range []int{2, 3} {
		partial := on.DeepCopy()
		volumes := partial.Spec.Template.Spec.Volumes
		partial.Spec.Template.Spec.Volumes = append(volumes[:i], volumes[i+1:]...)
		fixed := mutateProxy(t, partial, mitmConfig())
		require.ElementsMatch(t, on.Spec.Template.Spec.Volumes, fixed.Spec.Template.Spec.Volumes)
	}
}

func TestNetworkProxyMITM_PreserveBusinessFields(t *testing.T) {
	d := plainDeployment()
	s := &d.Spec.Template.Spec
	s.Volumes = []corev1.Volume{{Name: "app", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}
	s.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: "app", MountPath: config.MITMCABundleMountDir}}
	s.Containers = append(s.Containers, corev1.Container{Name: "second"})
	plain := mutateProxy(t, d, nil)
	proxy := &plain.Spec.Template.Spec.Containers[2]
	proxy.Resources.Limits[corev1.ResourceEphemeralStorage] = resource.MustParse("1Gi")
	proxy.Resources.Requests[corev1.ResourceMemory] = resource.MustParse("96Mi")
	proxy.Env = append(proxy.Env, corev1.EnvVar{Name: "EXTRA", Value: "keep"})
	cfg := mitmConfig()
	cfg.Resources = &varmor.ProxyResourceOverride{Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("75m")}}
	on := mutateProxy(t, plain, cfg)
	got := on.Spec.Template.Spec
	require.Equal(t, s.Containers[0], got.Containers[0])
	require.Len(t, got.Containers[1].Env, 4)
	require.Equal(t, proxy.Env, got.Containers[2].Env)
	require.True(t, got.Containers[2].Resources.Requests.Cpu().Equal(resource.MustParse("75m")))
	require.True(t, got.Containers[2].Resources.Requests.Memory().Equal(resource.MustParse("96Mi")))
	require.Equal(t, proxy.Resources.Limits[corev1.ResourceEphemeralStorage], got.Containers[2].Resources.Limits[corev1.ResourceEphemeralStorage])
	got.Containers[1].Env[1].Value = "/business"
	got.Containers[1].Env = append(got.Containers[1].Env, corev1.EnvVar{Name: "OTHER", Value: config.MITMCABundlePath})
	// Volume order and unrelated mounts are not owned by vArmor.
	got.Volumes[0], got.Volumes[4] = got.Volumes[4], got.Volumes[0]
	off := mutateProxy(t, on, nil)
	require.Equal(t, s.Containers[0], off.Spec.Template.Spec.Containers[0])
	require.Equal(t, []corev1.EnvVar{{Name: "REQUESTS_CA_BUNDLE", Value: "/business"}, {Name: "OTHER", Value: config.MITMCABundlePath}}, off.Spec.Template.Spec.Containers[1].Env)
	require.ElementsMatch(t, plain.Spec.Template.Spec.Volumes, off.Spec.Template.Spec.Volumes)
}

func TestNetworkProxyMITM_AdapterTemplates(t *testing.T) {
	obj := multiTemplateObjectWithNames(t, "app", "other")
	target := varmor.Target{Kind: multiTemplateGVK.Kind, Containers: []string{"app"}}
	for _, cfg := range []*varmor.NetworkProxyConfig{nil, mitmConfig(), nil} {
		patch, err := buildCustomPatch(obj, newMultiTemplateFake(), "NetworkProxy", varmor.EnhanceProtectMode, target, cfg, "profile", policy.AuditPolicyIdentity{}, false, true)
		require.NoError(t, err)
		require.NotContains(t, patch, "/spec/groups/b/")
		obj = applyAdapterPatch(t, obj, patch)
		vols, found, err := unstructured.NestedSlice(obj.Object, "spec", "groups", "a", "spec", "volumes")
		require.NoError(t, err)
		require.True(t, found)
		want := 2
		if cfg != nil {
			want = 4
		}
		require.Len(t, vols, want)
		again, err := buildCustomPatch(obj, newMultiTemplateFake(), "NetworkProxy", varmor.EnhanceProtectMode, target, cfg, "profile", policy.AuditPolicyIdentity{}, false, true)
		require.NoError(t, err)
		require.Empty(t, again)
	}
}

func TestNetworkProxyMITM_StatefulSetClaim(t *testing.T) {
	for _, d := range []*appsv1.Deployment{plainDeployment(), mutateProxy(t, plainDeployment(), nil)} {
		sts := &appsv1.StatefulSet{}
		sts.Spec.Template = d.Spec.Template
		sts.Spec.VolumeClaimTemplates = []corev1.PersistentVolumeClaim{{ObjectMeta: metav1.ObjectMeta{Name: caVolumeName}}}
		app := &sts.Spec.Template.Spec.Containers[0]
		app.VolumeMounts = []corev1.VolumeMount{{Name: caVolumeName, MountPath: config.MITMCABundleMountDir, ReadOnly: true}}
		app.Env = []corev1.EnvVar{{Name: "SSL_CERT_FILE", Value: config.MITMCABundlePath}}
		for _, cfg := range []*varmor.NetworkProxyConfig{nil, mitmConfig()} {
			patch, err := buildNativePatch(sts, nil, "NetworkProxy", varmor.EnhanceProtectMode, varmor.Target{Kind: "StatefulSet"}, cfg, "profile", policy.AuditPolicyIdentity{}, false, true)
			require.NoError(t, err)
			if cfg == nil && len(sts.Spec.Template.Spec.Containers) == 1 {
				// A fresh plain proxy does not need the CA volume.
				require.Contains(t, patch, configVolumeName)
				require.NotContains(t, patch, caVolumeName)
			} else {
				require.Empty(t, patch)
			}
		}
	}
}

func TestNetworkProxyMITM_RequiresManagedProxy(t *testing.T) {
	for name, change := range map[string]func(*corev1.PodTemplateSpec){
		"other policy":   func(tpl *corev1.PodTemplateSpec) { tpl.Annotations[proxyMarker] = "localhost/other" },
		"missing proxy":  func(tpl *corev1.PodTemplateSpec) { tpl.Spec.Containers = tpl.Spec.Containers[:1] },
		"foreign config": func(tpl *corev1.PodTemplateSpec) { tpl.Spec.Volumes[0].Secret.SecretName = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			for _, cfg := range []*varmor.NetworkProxyConfig{nil, mitmConfig()} {
				d := mutateProxy(t, plainDeployment(), cfg)
				change(&d.Spec.Template)
				require.Equal(t, d, mutateProxy(t, d, mitmConfig()))
				require.Equal(t, d, mutateProxy(t, d, nil))
			}
		})
	}
}

func TestNetworkProxyMITM_PodBudget(t *testing.T) {
	for _, field := range []string{"requests", "limits"} {
		t.Run(field, func(t *testing.T) {
			raw := map[string]any{"spec": map[string]any{"resources": map[string]any{
				field: map[string]any{"memory": "256Mi"},
			}}}
			patch := proxyResourcePatch("/proxy", raw, policy.DefaultProxyResources(false), mitmConfig(), true)
			require.NotContains(t, patch, "/memory")
			require.Contains(t, patch, "/requests/cpu")
			require.Contains(t, patch, "/limits/cpu")
		})
	}
}
