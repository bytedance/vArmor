// Copyright 2024 vArmor Authors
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
	"testing"

	"gotest.tools/assert"
	coreV1 "k8s.io/api/core/v1"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
)

// ---- applyAuditToSidecar tests ----

func Test_applyAuditToSidecar(t *testing.T) {
	containers := []coreV1.Container{
		{Name: "app"},
		{
			Name: proxyContainer.Name,
			VolumeMounts: []coreV1.VolumeMount{
				{Name: "varmor-network-proxy-config"},
			},
		},
	}

	applyAuditToSidecar(containers, "varmor-testns-test", AuditPolicyIdentity{
		Kind:      "VarmorPolicy",
		Name:      "test",
		Namespace: "testns",
	}, varmorconfig.DefaultProxyUID, false)

	// Sidecar gains the ALS socket volumeMount. On runc it is mounted read-only:
	// Envoy only connects to the node agent's socket as a gRPC client. (a
	// micro-VM omits this mount entirely; the in-sidecar sink binds in its own rootfs.)
	assert.Equal(t, len(containers[1].VolumeMounts), 2)
	assert.Equal(t, containers[1].VolumeMounts[1].Name, varmorconfig.AuditNetworkProxyVolumeName)
	assert.Equal(t, containers[1].VolumeMounts[1].MountPath, varmorconfig.AuditNetworkProxySocketDir)
	assert.Assert(t, containers[1].VolumeMounts[1].ReadOnly)

	// Sidecar gains the three Downward API env vars (name / namespace / uid)
	// followed by the micro-VM audit sink env vars.
	assert.Equal(t, containers[1].Env[0].Name, "POD_NAME")
	assert.Assert(t, containers[1].Env[0].ValueFrom != nil)
	assert.Assert(t, containers[1].Env[0].ValueFrom.FieldRef != nil)
	assert.Equal(t, containers[1].Env[0].ValueFrom.FieldRef.FieldPath, "metadata.name")
	assert.Equal(t, containers[1].Env[1].Name, "POD_NAMESPACE")
	assert.Assert(t, containers[1].Env[1].ValueFrom != nil)
	assert.Assert(t, containers[1].Env[1].ValueFrom.FieldRef != nil)
	assert.Equal(t, containers[1].Env[1].ValueFrom.FieldRef.FieldPath, "metadata.namespace")
	assert.Equal(t, containers[1].Env[2].Name, "POD_UID")
	assert.Assert(t, containers[1].Env[2].ValueFrom != nil)
	assert.Assert(t, containers[1].Env[2].ValueFrom.FieldRef != nil)
	assert.Equal(t, containers[1].Env[2].ValueFrom.FieldRef.FieldPath, "metadata.uid")

	// Micro-VM audit sink env vars.
	envByName := map[string]coreV1.EnvVar{}
	for _, ev := range containers[1].Env {
		envByName[ev.Name] = ev
	}
	nodeName, ok := envByName["NODE_NAME"]
	assert.Assert(t, ok)
	assert.Assert(t, nodeName.ValueFrom != nil)
	assert.Assert(t, nodeName.ValueFrom.FieldRef != nil)
	assert.Equal(t, nodeName.ValueFrom.FieldRef.FieldPath, "spec.nodeName")
	assert.Equal(t, envByName["PROFILE_NAME"].Value, "varmor-testns-test")
	assert.Equal(t, envByName["POLICY_KIND"].Value, "VarmorPolicy")
	assert.Equal(t, envByName["POLICY_NAME"].Value, "test")
	assert.Equal(t, envByName["POLICY_NAMESPACE"].Value, "testns")
	assert.Equal(t, envByName["VARMOR_NAMESPACE"].Value, varmorconfig.Namespace)
	assert.Equal(t, envByName["VARMOR_ENVOY_UID"].Value, "1337")

	// App container must be untouched.
	assert.Equal(t, len(containers[0].VolumeMounts), 0)
	assert.Equal(t, len(containers[0].Env), 0)
}

// ---- applyAuditVolumes tests ----

func Test_applyAuditVolumes(t *testing.T) {
	volumes := []coreV1.Volume{
		{Name: "existing-vol"},
	}

	applyAuditVolumes(&volumes, false)

	assert.Equal(t, len(volumes), 2)
	assert.Equal(t, volumes[1].Name, varmorconfig.AuditNetworkProxyVolumeName)
	assert.Assert(t, volumes[1].HostPath != nil)
	assert.Equal(t, volumes[1].HostPath.Path, varmorconfig.AuditNetworkProxySocketDir)
	assert.Assert(t, volumes[1].HostPath.Type != nil)
	assert.Equal(t, *volumes[1].HostPath.Type, coreV1.HostPathDirectoryOrCreate)
}

func Test_applyAuditVolumes_DeepCopyIndependence(t *testing.T) {
	volumes1 := []coreV1.Volume{}
	volumes2 := []coreV1.Volume{}

	applyAuditVolumes(&volumes1, false)
	applyAuditVolumes(&volumes2, false)

	// Each call must append an independent volume value (no shared pointer
	// aliasing through the package-level template variable).
	assert.Assert(t, volumes1[0].HostPath != volumes2[0].HostPath)
	assert.Assert(t, volumes1[0].HostPath.Type != volumes2[0].HostPath.Type)
}

// ---- micro-VM-mode tests ----

// On a micro-VM the ALS socket cannot cross the VM boundary via a hostPath, so
// the sidecar gets no ALS volumeMount: the in-sidecar audit sink binds the
// socket in the container's own rootfs. The Downward API / sink env vars are
// still injected because the custom Envoy image stays runtime-agnostic.
func Test_applyAuditToSidecar_MicroVM(t *testing.T) {
	containers := []coreV1.Container{
		{Name: "app"},
		{
			Name: proxyContainer.Name,
			VolumeMounts: []coreV1.VolumeMount{
				{Name: "varmor-network-proxy-config"},
			},
		},
	}

	applyAuditToSidecar(containers, "varmor-testns-test", AuditPolicyIdentity{
		Kind: "VarmorPolicy", Name: "test", Namespace: "testns",
	}, varmorconfig.DefaultProxyUID, true)

	// No ALS socket volumeMount is added on a micro-VM.
	assert.Equal(t, len(containers[1].VolumeMounts), 1)
	assert.Equal(t, containers[1].VolumeMounts[0].Name, "varmor-network-proxy-config")

	// Env vars are still injected regardless of runtime.
	envByName := map[string]coreV1.EnvVar{}
	for _, ev := range containers[1].Env {
		envByName[ev.Name] = ev
	}
	assert.Equal(t, envByName["PROFILE_NAME"].Value, "varmor-testns-test")
	assert.Equal(t, envByName["VARMOR_ENVOY_UID"].Value, "1337")
}

// On a micro-VM no hostPath ALS volume is appended to the PodSpec.
func Test_applyAuditVolumes_MicroVM(t *testing.T) {
	volumes := []coreV1.Volume{
		{Name: "existing-vol"},
	}

	applyAuditVolumes(&volumes, true)

	assert.Equal(t, len(volumes), 1)
	assert.Equal(t, volumes[0].Name, "existing-vol")
}

// Cleanup removes the entire proxy. Identically named environment variables
// in application containers must survive, including repeated cleanup.
func TestModifyPodTemplate_AuditRoundTrip(t *testing.T) {
	tpl := &testDeployment().Spec.Template
	tpl.Spec.Containers[0].Env = []coreV1.EnvVar{{Name: "POD_NAME", Value: "business"}}
	tpl.Spec.Volumes = []coreV1.Volume{{Name: "data"}}
	prior := tpl.Spec.DeepCopy()
	for _, profile := range []string{"profile", "", ""} {
		err := modifyPodTemplate("NetworkProxy", varmor.EnhanceProtectMode, varmor.Target{}, nil, tpl, profile, AuditPolicyIdentity{}, false)
		assert.NilError(t, err)
		if profile != "" {
			assert.Equal(t, len(tpl.Spec.Containers), 2)
			assert.Equal(t, len(tpl.Spec.Volumes), 3)
			assert.Equal(t, tpl.Spec.Volumes[2].Name, varmorconfig.AuditNetworkProxyVolumeName)
		} else {
			assert.DeepEqual(t, tpl.Spec.Containers, prior.Containers)
			assert.DeepEqual(t, tpl.Spec.Volumes, prior.Volumes)
			assert.Equal(t, len(tpl.Spec.InitContainers), 0)
		}
	}
}
