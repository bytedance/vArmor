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
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	"github.com/bytedance/vArmor/internal/config"
	"github.com/bytedance/vArmor/internal/policy"
)

const (
	proxyMarker      = "pod.networkproxy.security.beta.varmor.org"
	sidecarName      = "varmor-network-proxy"
	initName         = "varmor-network-proxy-init"
	configVolumeName = "varmor-network-proxy-config"
	tlsVolumeName    = "varmor-network-proxy-mitm-tls"
	caVolumeName     = "varmor-network-proxy-mitm-ca-bundle"
)

func proxyMITMEnabled(cfg *varmor.NetworkProxyConfig) bool {
	return cfg != nil && cfg.MITM != nil && len(cfg.MITM.Domains) > 0
}

func proxyMarkerPatch(path, profile string) string {
	return fmt.Sprintf(`{"op": "add", "path": "%s/metadata/annotations/%s", "value": "localhost/%s"},`, path, proxyMarker, profile)
}

// Plan the proxy and application trust changes together. A CA mount must
// never be emitted independently of the volume that backs it.
func buildNetworkProxyTemplatePatch(ref mutationTemplate, target varmor.Target, cfg *varmor.NetworkProxyConfig,
	profile string, id policy.AuditPolicyIdentity) string {
	tpl := ref.Template
	spec := &tpl.Spec
	marker, marked := tpl.Annotations[proxyMarker]
	if marked && marker != "localhost/"+profile {
		// This includes unconfined and proxies owned by another policy.
		return ""
	}
	enabled := proxyMITMEnabled(cfg)
	// Only take ownership when a targeted application is present. A marked
	// proxy may still need MITM cleanup after its last target disappears.
	if (!marked || enabled) && !policy.NetworkProxyTargetPresent(spec.Containers, target.Containers) {
		return ""
	}

	if marked || ref.restoreProxy {
		return buildNetworkProxyUpdatePatch(ref, cfg, profile, target)
	}
	var patch strings.Builder
	microVM := config.IsMicroVMPod(tpl.Labels, tpl.Annotations, spec.RuntimeClassName)
	if !canInjectProxy(spec, enabled, microVM) {
		return ""
	}
	if len(spec.InitContainers) == 0 {
		fmt.Fprintf(&patch, `{"op": "add", "path": "%s/spec/initContainers", "value": []},`, ref.Path)
	}
	if len(spec.Volumes) == 0 {
		fmt.Fprintf(&patch, `{"op": "add", "path": "%s/spec/volumes", "value": []},`, ref.Path)
	}
	patch.WriteString(buildNetworkProxyPatch(profile, id, ref.Path, cfg, microVM))
	if enabled {
		patch.WriteString(buildMITMTargetsPatch(ref, target))
	}
	return patch.String()
}

func isMITMTarget(name string, target varmor.Target) bool {
	return name != sidecarName && name != initName &&
		(len(target.Containers) == 0 || slices.Contains(target.Containers, name))
}

func buildMITMTargetsPatch(ref mutationTemplate, target varmor.Target) string {
	var patch strings.Builder
	for i, c := range ref.Template.Spec.Containers {
		if !isMITMTarget(c.Name, target) {
			continue
		}
		patch.WriteString(buildNetworkProxyMITMTargetPatch(ref.Path, c, i))
	}
	return patch.String()
}

func proxyVolumeReserved(name string, mitm, microVM bool) bool {
	return name == configVolumeName || !microVM && name == config.AuditNetworkProxyVolumeName ||
		mitm && (name == tlsVolumeName || name == caVolumeName)
}

// Never bind a pre-existing mount or device to a newly projected Secret.
func canInjectProxy(spec *corev1.PodSpec, mitm, microVM bool) bool {
	reserved := func(name string) bool { return proxyVolumeReserved(name, mitm, microVM) }
	for _, v := range spec.Volumes {
		if reserved(v.Name) {
			return false
		}
	}
	for _, group := range [][]corev1.Container{spec.InitContainers, spec.Containers} {
		for _, c := range group {
			if c.Name == sidecarName || c.Name == initName || referencesProxyVolume(&c, reserved) {
				return false
			}
		}
	}
	return true
}

func referencesProxyVolume(c *corev1.Container, reserved func(string) bool) bool {
	return slices.ContainsFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool { return reserved(m.Name) }) ||
		slices.ContainsFunc(c.VolumeDevices, func(d corev1.VolumeDevice) bool { return reserved(d.Name) })
}

// Each application may mount the public CA, and only the proxy may mount
// the leaf key. Refuse ambiguous references before adding or removing a
// backing volume. The returned index is -1 when no mount is present.
func mitmMount(c *corev1.Container, allowedVolume, path string) (int, bool) {
	for _, d := range c.VolumeDevices {
		if d.Name == tlsVolumeName || d.Name == caVolumeName {
			return -1, false
		}
	}
	index := -1
	for j, m := range c.VolumeMounts {
		if m.Name != tlsVolumeName && m.Name != caVolumeName {
			if allowedVolume == tlsVolumeName && m.MountPath == path {
				return -1, false
			}
			continue
		}
		if index >= 0 || m.Name != allowedVolume || m.MountPath != path || !m.ReadOnly || m.SubPath != "" || m.SubPathExpr != "" {
			return -1, false
		}
		index = j
	}
	return index, true
}

func removeMITMTrust(patch *strings.Builder, path string, c *corev1.Container, mount int) {
	fmt.Fprintf(patch, `{"op":"remove","path":"%s/volumeMounts/%d"},`, path, mount)
	// Descending indices keep subsequent operations valid.
	for k := len(c.Env) - 1; k >= 0; k-- {
		if policy.IsMITMTrustEnv(c.Env[k]) {
			fmt.Fprintf(patch, `{"op":"remove","path":"%s/env/%d"},`, path, k)
		}
	}
}

// proxySidecarIndex identifies a retained proxy even when the template
// annotation no longer records its owner. A reserved name alone is not enough.
func proxySidecarIndex(spec *corev1.PodSpec, profile string) int {
	index := slices.IndexFunc(spec.Containers, func(c corev1.Container) bool { return c.Name == sidecarName })
	if index < 0 {
		return -1
	}
	proxy := &spec.Containers[index]
	if !slices.Contains(proxy.Args, "/etc/envoy/bootstrap.yaml") {
		return -1
	}
	if !slices.ContainsFunc(proxy.VolumeMounts, func(m corev1.VolumeMount) bool {
		return m.Name == configVolumeName && m.MountPath == "/etc/envoy" && m.ReadOnly && m.SubPath == "" && m.SubPathExpr == ""
	}) {
		return -1
	}
	for _, v := range spec.Volumes {
		if policy.IsProxyConfigVolume(v, profile) {
			return index
		}
	}
	return -1
}

// Restoring the marker also transfers responsibility for later cleanup.
// Do not claim an incomplete proxy or a configuration volume shared with
// other containers.
func canRestoreProxy(spec *corev1.PodSpec, sidecar int) bool {
	configVolume := func(name string) bool { return name == configVolumeName }
	hasInit := false
	for i := range spec.InitContainers {
		c := &spec.InitContainers[i]
		if referencesProxyVolume(c, configVolume) {
			return false
		}
		hasInit = hasInit || c.Name == initName
	}
	for i := range spec.Containers {
		if i != sidecar && referencesProxyVolume(&spec.Containers[i], configVolume) {
			return false
		}
	}
	return hasInit
}

// Modify individual list entries so other webhooks' fields and fields
// unknown to this Kubernetes client survive the round trip.
func buildNetworkProxyUpdatePatch(ref mutationTemplate, cfg *varmor.NetworkProxyConfig, profile string, target varmor.Target) string {
	spec := &ref.Template.Spec
	enabled := proxyMITMEnabled(cfg)
	sidecar := proxySidecarIndex(spec, profile)
	if sidecar < 0 || ref.restoreProxy && !canRestoreProxy(spec, sidecar) {
		return ""
	}
	proxy := &spec.Containers[sidecar]
	tls, ca := -1, -1
	for i, v := range spec.Volumes {
		if v.Name != tlsVolumeName && v.Name != caVolumeName {
			continue
		}
		if !policy.IsMITMVolume(v, profile) {
			return ""
		}
		if v.Name == tlsVolumeName {
			tls = i
		} else {
			ca = i
		}
	}

	tlsMount, ok := mitmMount(proxy, tlsVolumeName, config.MITMCertsMountDir)
	if !ok {
		return ""
	}
	for i := range spec.InitContainers {
		if _, ok := mitmMount(&spec.InitContainers[i], "", ""); !ok {
			return ""
		}
	}

	var patch strings.Builder
	proxyPath := fmt.Sprintf("%s/spec/containers/%d", ref.Path, sidecar)
	for i := range spec.Containers {
		if i == sidecar {
			continue
		}
		c := &spec.Containers[i]
		mount, ok := mitmMount(c, caVolumeName, config.MITMCABundleMountDir)
		if !ok {
			return ""
		}
		// A renamed container can retain the injected CA even though it
		// no longer matches target.containers. Keep its custom trust values.
		if mount >= 0 && (!enabled || !isMITMTarget(c.Name, target)) {
			// Without the backing CA volume, a non-target reference is
			// ambiguous. Neither redirect it to a new Secret nor remove it.
			if enabled && ca < 0 {
				return ""
			}
			removeMITMTrust(&patch, fmt.Sprintf("%s/spec/containers/%d", ref.Path, i), c, mount)
		}
	}

	if enabled {
		patch.WriteString(buildMITMVolumePatch(ref.Path, profile, tls < 0, ca < 0))
		if tlsMount < 0 {
			fmt.Fprintf(&patch, `{"op":"add","path":"%s/volumeMounts/-","value":{"name":"%s","mountPath":"%s","readOnly":true}},`,
				proxyPath, tlsVolumeName, config.MITMCertsMountDir)
		}
		patch.WriteString(buildMITMTargetsPatch(ref, target))
	} else {
		if tlsMount >= 0 {
			fmt.Fprintf(&patch, `{"op":"remove","path":"%s/volumeMounts/%d"},`, proxyPath, tlsMount)
		}
		// Remove by descending index, after all references are gone.
		for i := len(spec.Volumes) - 1; i >= 0; i-- {
			if i == tls || i == ca {
				fmt.Fprintf(&patch, `{"op":"remove","path":"%s/spec/volumes/%d"},`, ref.Path, i)
			}
		}
	}
	if enabled != (tlsMount >= 0) {
		patch.WriteString(proxyResourcePatch(proxyPath, ref.raw, proxy.Resources, cfg, enabled))
	}
	// Restore even when the mode is unchanged, but only after all volume
	// and mount checks have succeeded.
	if ref.restoreProxy {
		patch.WriteString(proxyMarkerPatch(ref.Path, profile))
	}
	return patch.String()
}

// Switch tiers only for managed request/limit pairs. Keep manual tuning and
// extra resources (e.g. ephemeral storage) untouched.
func proxyResourcePatch(path string, template map[string]any, current corev1.ResourceRequirements, cfg *varmor.NetworkProxyConfig, enabled bool) string {
	var override *varmor.ProxyResourceOverride
	if cfg != nil {
		override = cfg.Resources
	}
	// Pod-level requests bound the sum of container requests. Preserve
	// each budgeted pair to avoid exceeding the shared budget.
	spec, _ := template["spec"].(map[string]any)
	resources, _ := spec["resources"].(map[string]any)
	requests, _ := resources["requests"].(map[string]any)
	limits, _ := resources["limits"].(map[string]any)
	old := policy.ResolveProxyResources(nil, !enabled)
	want := policy.ResolveProxyResources(override, enabled)
	var patch strings.Builder
	for _, name := range []corev1.ResourceName{corev1.ResourceCPU, corev1.ResourceMemory} {
		if requests[string(name)] != nil || limits[string(name)] != nil {
			continue
		}
		req, hasRequest := current.Requests[name]
		limit, hasLimit := current.Limits[name]
		if !hasRequest || !hasLimit {
			continue
		}
		newReq, newLimit := want.Requests[name], want.Limits[name]
		if (!req.Equal(old.Requests[name]) && !req.Equal(newReq)) ||
			(!limit.Equal(old.Limits[name]) && !limit.Equal(newLimit)) || newReq.Cmp(newLimit) > 0 {
			continue
		}
		if !req.Equal(newReq) {
			fmt.Fprintf(&patch, `{"op":"replace","path":"%s/resources/requests/%s","value":"%s"},`, path, name, newReq.String())
		}
		if !limit.Equal(newLimit) {
			fmt.Fprintf(&patch, `{"op":"replace","path":"%s/resources/limits/%s","value":"%s"},`, path, name, newLimit.String())
		}
	}
	return patch.String()
}
