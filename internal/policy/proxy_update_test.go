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

package policy

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/strategicpatch"
	"k8s.io/utils/ptr"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
)

func mitmMutation(profile string) templateMutation {
	return func(tpl *corev1.PodTemplateSpec) error {
		var cfg *varmor.NetworkProxyConfig
		if profile != "" {
			cfg = &varmor.NetworkProxyConfig{MITM: &varmor.MITMConfig{Domains: []string{"example.test"}}}
		}
		return modifyPodTemplate("SeccompNetworkProxy", varmor.EnhanceProtectMode, varmor.Target{Containers: []string{"app"}}, cfg, tpl, profile, AuditPolicyIdentity{}, false)
	}
}

func TestWorkloadPatch_ProxyTakeover(t *testing.T) {
	raw := []byte(`{"spec":{"template":{"spec":{
 "containers":[{"name":"app","image":"demo:1","future":"business",
 "env":[{"name":"A","value":"1","extra":true},{"name":"SSL_CERT_FILE","valueFrom":{"secretKeyRef":{"name":"old","key":"ca"}}},{"name":"B","value":"$(A)"}],
 "volumeMounts":[{"name":"biz","mountPath":"/etc/varmor/ca-bundle","subPath":"old","future":"remove"},{"name":"biz","mountPath":"/work","extra":true}]},
 {"name":"varmor-network-proxy","image":"old","args":["old"],"future":"remove"},
 {"name":"logger","image":"demo:2","extra":true}],
 "initContainers":[{"name":"first","image":"demo:3"},{"name":"varmor-network-proxy-init","image":"old","future":"remove"},{"name":"last","image":"demo:4"}],
 "volumes":[{"name":"varmor-network-proxy-config","emptyDir":{},"future":"remove"},{"name":"biz","emptyDir":{},"extra":true}]
 }}}}`)
	apply := func(mutate templateMutation) corev1.PodSpec {
		var d appsv1.Deployment
		require.NoError(t, json.Unmarshal(raw, &d))
		patch, err := workloadPatch(&d.Spec.Template, "42", mutate)
		require.NoError(t, err)
		require.NotEmpty(t, patch)
		raw, err = strategicpatch.StrategicMergePatch(raw, patch, appsv1.Deployment{})
		require.NoError(t, err)
		require.NotContains(t, string(raw), "remove")
		require.Contains(t, string(raw), "business")
		require.Equal(t, 4, bytes.Count(raw, []byte(`"extra":true`)))
		var result appsv1.Deployment
		require.NoError(t, json.Unmarshal(raw, &result))
		return result.Spec.Template.Spec
	}
	spec := apply(mitmMutation("profile"))
	require.Len(t, spec.Containers, 3)
	require.Equal(t, "logger", spec.Containers[1].Name)
	require.Equal(t, proxyContainer.Name, spec.Containers[2].Name)
	require.Nil(t, spec.Containers[2].SecurityContext.SeccompProfile)
	require.Equal(t, "first", spec.InitContainers[0].Name)
	require.Equal(t, "last", spec.InitContainers[1].Name)
	require.Equal(t, proxyInitContainer.Name, spec.InitContainers[2].Name)
	app := spec.Containers[0]
	require.Len(t, app.Env, 6)
	require.Equal(t, mitmCABundleEnvVars[0], app.Env[1])
	require.Equal(t, "B", app.Env[2].Name)
	require.Equal(t, proxyMITMCABundleVolumeMount, app.VolumeMounts[0])
	require.Equal(t, "/work", app.VolumeMounts[1].MountPath)
	require.Nil(t, spec.Volumes[1].EmptyDir)
	require.Equal(t, "profile", spec.Volumes[1].Secret.SecretName)
	var after appsv1.Deployment
	require.NoError(t, json.Unmarshal(raw, &after))
	noop, err := workloadPatch(&after.Spec.Template, "43", mitmMutation("profile"))
	require.NoError(t, err)
	require.Nil(t, noop)
	spec = apply(mitmMutation(""))
	require.Len(t, spec.Containers, 2)
	require.Len(t, spec.InitContainers, 2)
	require.Len(t, spec.Volumes, 1)
	require.Len(t, spec.Containers[0].VolumeMounts, 1)
	require.Len(t, spec.Containers[0].Env, 2)
	require.Equal(t, "B", spec.Containers[0].Env[1].Name)
}

func TestWorkloadPatch_RejectProxyVolumeReferences(t *testing.T) {
	for _, name := range []string{proxyVolume.Name, proxyMITMTLSVolume.Name, proxyAuditALSVolume.Name, proxyMITMCABundleVolume.Name} {
		t.Run(name, func(t *testing.T) {
			tpl := &testDeployment().Spec.Template
			tpl.Spec.InitContainers = []corev1.Container{{Name: "setup", VolumeMounts: []corev1.VolumeMount{{Name: name, MountPath: "/work"}}}}
			original := tpl.DeepCopy()
			patch, err := workloadPatch(tpl, "31", mitmMutation("profile"))
			require.ErrorContains(t, err, name)
			require.Nil(t, patch)
			require.Equal(t, original, tpl)
			tpl.Spec.InitContainers = nil
			tpl.Spec.Containers[0].VolumeDevices = []corev1.VolumeDevice{{Name: name, DevicePath: "/dev/test"}}
			_, err = workloadPatch(tpl, "31", mitmMutation("profile"))
			require.ErrorContains(t, err, name)
		})
	}
}

func TestModifyPodTemplate_MITMCleanup(t *testing.T) {
	tpl := &testDeployment().Spec.Template
	require.NoError(t, mitmMutation("profile")(tpl))
	tpl.Spec.Containers[0].Env[0].Value = "/custom"
	tpl.Spec.Containers[0].Env[1] = corev1.EnvVar{Name: "REQUESTS_CA_BUNDLE", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"}}}
	require.NoError(t, mitmMutation("")(tpl))
	app := tpl.Spec.Containers[0]
	require.Len(t, app.Env, 2)
	require.Equal(t, "/custom", app.Env[0].Value)
	require.NotNil(t, app.Env[1].ValueFrom)
	require.Empty(t, app.VolumeMounts)
	// No MITM volume or mount: a CA variable alone proves no ownership.
	tpl.Spec.Containers[0].Env = append(app.Env, mitmCABundleEnvVars[2])
	tpl.Annotations[proxyAnnotation] = "localhost/profile"
	require.NoError(t, mitmMutation("")(tpl))
	require.Len(t, tpl.Spec.Containers[0].Env, 3)
}

func TestModifyPodTemplate_MicroVMKeepsUnmanagedVolumes(t *testing.T) {
	t.Cleanup(varmorconfig.SetDynamicConfigForTest(varmorconfig.DynamicConfig{MicroVMDetection: varmorconfig.MicroVMDetection{RuntimeClassNames: []string{"test-vm"}}}))
	tpl := &testDeployment().Spec.Template
	tpl.Spec.RuntimeClassName = ptr.To("test-vm")
	tpl.Spec.Volumes = []corev1.Volume{{Name: proxyAuditALSVolume.Name, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}}
	require.NoError(t, mitmMutation("profile")(tpl))
	for _, v := range tpl.Spec.Volumes {
		require.Nil(t, v.HostPath)
	}
	require.NoError(t, mitmMutation("")(tpl))
	require.Len(t, tpl.Spec.Volumes, 1)
	require.NotNil(t, tpl.Spec.Volumes[0].EmptyDir)
}
