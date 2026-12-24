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
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
)

const proxyAnnotation = "pod.networkproxy.security.beta.varmor.org"

// prepareProxy runs on a private copy before applying container profiles.
// Only claim optional volumes when enabling that feature or removing a
// previously injected volume. A plain proxy never owns application CA vars.
func prepareProxy(tpl *corev1.PodTemplateSpec, target varmor.Target, inject, mitm, microVM bool) error {
	old, managed := strings.CutPrefix(tpl.Annotations[proxyAnnotation], "localhost/")
	if !inject && !managed {
		return nil
	}
	spec := &tpl.Spec
	delete(tpl.Annotations, proxyAnnotation)
	reserved := func(c corev1.Container) bool {
		return c.Name == proxyContainer.Name || c.Name == proxyInitContainer.Name
	}
	spec.InitContainers = slices.DeleteFunc(spec.InitContainers, reserved)
	spec.Containers = slices.DeleteFunc(spec.Containers, reserved)
	claimed := map[string]bool{
		proxyVolume.Name:             true,
		proxyMITMCABundleVolume.Name: mitm,
		proxyMITMTLSVolume.Name:      mitm,
		proxyAuditALSVolume.Name:     inject && !microVM,
	}
	oldCA := false
	if managed {
		for _, v := range spec.Volumes {
			switch v.Name {
			case proxyMITMCABundleVolume.Name, proxyMITMTLSVolume.Name:
				if v.Secret != nil && v.Secret.SecretName == old {
					claimed[v.Name] = true
					if v.Name == proxyMITMCABundleVolume.Name {
						oldCA = true
					}
				}
			case proxyAuditALSVolume.Name:
				if v.HostPath != nil && v.HostPath.Path == proxyAuditALSVolume.HostPath.Path {
					claimed[v.Name] = true
				}
			}
		}
	}
	spec.Volumes = slices.DeleteFunc(spec.Volumes, func(v corev1.Volume) bool { return claimed[v.Name] })
	for i := range spec.Containers {
		c := &spec.Containers[i]
		wantCA := mitm && (len(target.Containers) == 0 || slices.Contains(target.Containers, c.Name))
		if oldCA && !wantCA {
			// A former target may no longer match. The old CA volume and matching
			// mount identify its injected trust settings, even on policy deletion.
			cleanupMITMTarget(c)
		}
		if err := checkProxyReferences(c, claimed, wantCA); err != nil {
			return err
		}
	}
	for i := range spec.InitContainers {
		if err := checkProxyReferences(&spec.InitContainers[i], claimed, false); err != nil {
			return err
		}
	}
	return nil
}

// The CA volume alone does not identify a target. Require its mount as well,
// and preserve values from a different trust configuration.
func cleanupMITMTarget(c *corev1.Container) {
	prior := len(c.VolumeMounts)
	c.VolumeMounts = slices.DeleteFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool {
		return m.Name == proxyMITMCABundleVolumeMount.Name && m.MountPath == proxyMITMCABundleVolumeMount.MountPath
	})
	if len(c.VolumeMounts) == prior {
		return
	}
	c.Env = slices.DeleteFunc(c.Env, IsMITMTrustEnv)
}

// IsMITMTrustEnv identifies a trust variable still pointing at the injected CA.
func IsMITMTrustEnv(v corev1.EnvVar) bool {
	return v.ValueFrom == nil && v.Value == varmorconfig.MITMCABundlePath &&
		slices.ContainsFunc(mitmCABundleEnvVars, func(want corev1.EnvVar) bool { return v.Name == want.Name })
}

// IsProxyConfigVolume checks the Envoy configuration files independently
// of projection order and file permissions. Projecting the entire Secret
// is not equivalent to projecting just these files.
func IsProxyConfigVolume(v corev1.Volume, profileName string) bool {
	want := proxyVolume.Secret.Items
	if v.Name != proxyVolume.Name || v.Secret == nil || v.Secret.SecretName != profileName || len(v.Secret.Items) != len(want) {
		return false
	}
	for _, file := range want {
		if !slices.ContainsFunc(v.Secret.Items, func(item corev1.KeyToPath) bool {
			return item.Key == file.Key && item.Path == file.Path
		}) {
			return false
		}
	}
	return true
}

// IsMITMVolume checks the Secret and its projected keys before admission
// reuses or removes a reserved volume. The API server defaults defaultMode.
func IsMITMVolume(v corev1.Volume, profileName string) bool {
	if v.Secret == nil || v.Secret.SecretName != profileName {
		return false
	}
	switch v.Name {
	case proxyMITMTLSVolume.Name:
		return slices.Equal(v.Secret.Items, proxyMITMTLSVolume.Secret.Items)
	case proxyMITMCABundleVolume.Name:
		return slices.Equal(v.Secret.Items, proxyMITMCABundleVolume.Secret.Items)
	}
	return false
}

// A volume name is shared by the whole pod. Never redirect an existing
// business mount to the proxy's credentials or host socket, or orphan it.
func checkProxyReferences(c *corev1.Container, claimed map[string]bool, wantCA bool) error {
	for _, m := range c.VolumeMounts {
		if wantCA && m.MountPath == proxyMITMCABundleVolumeMount.MountPath {
			continue
		}
		if claimed[m.Name] {
			return fmt.Errorf("container %q mounts reserved proxy volume %q at %q", c.Name, m.Name, m.MountPath)
		}
	}
	for _, d := range c.VolumeDevices {
		if claimed[d.Name] {
			return fmt.Errorf("container %q uses reserved proxy device %q", c.Name, d.Name)
		}
	}
	return nil
}

// A strategic merge of two items with the same key keeps unknown children.
// For a reserved item that we take over, delete the old entry and add the
// complete replacement in the same patch. Keep the generated order directives
// and the field-level diffs for all application containers.
func replaceProxyItems(delta []byte, before, after *corev1.PodTemplateSpec) ([]byte, error) {
	if !strings.HasPrefix(after.Annotations[proxyAnnotation], "localhost/") {
		return delta, nil
	}
	var patch map[string]any
	dec := json.NewDecoder(bytes.NewReader(delta))
	dec.UseNumber()
	if err := dec.Decode(&patch); err != nil {
		return nil, err
	}
	spec, _ := patch["spec"].(map[string]any)
	replaceMergedItem(spec, "initContainers", "name", proxyInitContainer.Name, before.Spec.InitContainers, after.Spec.InitContainers, func(c corev1.Container) string { return c.Name })
	replaceMergedItem(spec, "containers", "name", proxyContainer.Name, before.Spec.Containers, after.Spec.Containers, func(c corev1.Container) string { return c.Name })
	for _, name := range []string{proxyVolume.Name, proxyMITMTLSVolume.Name, proxyMITMCABundleVolume.Name, proxyAuditALSVolume.Name} {
		replaceMergedItem(spec, "volumes", "name", name, before.Spec.Volumes, after.Spec.Volumes, func(v corev1.Volume) string { return v.Name })
	}
	containers, _ := spec["containers"].([]any)
	for _, item := range containers {
		c, ok := item.(map[string]any)
		if !ok || c["volumeMounts"] == nil || c["name"] == proxyContainer.Name {
			continue
		}
		matches := func(container corev1.Container) bool { return container.Name == c["name"] }
		i, j := slices.IndexFunc(before.Spec.Containers, matches), slices.IndexFunc(after.Spec.Containers, matches)
		if i < 0 || j < 0 {
			continue
		}
		mounts := after.Spec.Containers[j].VolumeMounts
		if slices.ContainsFunc(mounts, func(m corev1.VolumeMount) bool {
			return m.Name == proxyMITMCABundleVolumeMount.Name && m.MountPath == proxyMITMCABundleVolumeMount.MountPath
		}) {
			replaceMergedItem(c, "volumeMounts", "mountPath", proxyMITMCABundleVolumeMount.MountPath, before.Spec.Containers[i].VolumeMounts, mounts, func(m corev1.VolumeMount) string { return m.MountPath })
		}
	}
	return json.Marshal(patch)
}

func replaceMergedItem[T any](parent map[string]any, field, key, value string, before, after []T, getKey func(T) string) {
	items, _ := parent[field].([]any)
	for i, item := range items {
		entry, ok := item.(map[string]any)
		if !ok || entry[key] != value || entry["$patch"] == "delete" {
			continue
		}
		matches := func(v T) bool { return getKey(v) == value }
		j := slices.IndexFunc(after, matches)
		if j >= 0 && slices.ContainsFunc(before, matches) {
			items[i] = after[j]
			parent[field] = append(items, map[string]any{key: value, "$patch": "delete"})
		}
		return
	}
}
