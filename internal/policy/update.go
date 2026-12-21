// Copyright 2021-2023 vArmor Authors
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
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	coreV1 "k8s.io/api/core/v1"
	k8errors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
	varmortypes "github.com/bytedance/vArmor/internal/types"
	varmorutils "github.com/bytedance/vArmor/internal/utils"
	varmorinterface "github.com/bytedance/vArmor/pkg/client/clientset/versioned/typed/varmor/v1beta1"
)

// AuditNodeMetadataOverlay is the Envoy "--config-yaml" overlay that supplies
// the Pod identity in node.metadata. It is layered on top of the static
// bootstrap (-c /etc/envoy/bootstrap.yaml): Envoy proto-merges this node onto
// the bootstrap node, so id/cluster stay from the file and metadata is added
// here. The $(POD_*) references are expanded by the kubelet from the sidecar's
// Downward API env vars (POD_NAME / POD_NAMESPACE / POD_UID) before Envoy
// starts. The keys MUST match the node.metadata keys the audit agent reads
// (see internal/auditor). This replaces the unsupported "%ENV()%"-in-node.metadata
// approach: Envoy only expands that command operator in access-log format
// strings, never inside node.metadata at bootstrap load.
const AuditNodeMetadataOverlay = `node:
  metadata:
    pod_name: "$(POD_NAME)"
    pod_namespace: "$(POD_NAMESPACE)"
    pod_uid: "$(POD_UID)"`

var (
	// scriptTemplate builds the proxy-init shell script executed via "sh -c"
	// for the controller-managed injection path (Deployment/StatefulSet/
	// DaemonSet). It is kept logically identical to iptablesScript in
	// internal/webhooks/mutation.go: it asks the varmor-choose-backend helper
	// (shipped in the proxyinit image) which iptables backend is already in use
	// in the target Pod netns and drives all rules through that backend
	// (${IPT}/${IPT6}). Fresh netns -> nft (previous default); both backends
	// carry rules -> the helper prints CONFLICT and the script aborts.
	scriptTemplate = `set -ex
ENVOY_UID=%d
ENVOY_PORT=%d
ENVOY_ADMIN_PORT=%d
IPT=$(/usr/local/bin/varmor-choose-backend iptables-legacy iptables-nft)
IPT6=$(/usr/local/bin/varmor-choose-backend ip6tables-legacy ip6tables-nft)
if [ ${IPT} = CONFLICT ]; then echo varmor-proxy-init: both legacy and nft rules present in netns, refusing to inject; exit 1; fi
if [ ${IPT6} = CONFLICT ]; then echo varmor-proxy-init: both legacy and nft ipv6 rules present in netns, refusing to inject; exit 1; fi
${IPT} -t nat -N VARMOR_OUTPUT
${IPT} -t nat -N VARMOR_REDIRECT
${IPT} -t nat -A OUTPUT -p tcp -j VARMOR_OUTPUT
${IPT} -t nat -A VARMOR_OUTPUT -m owner --uid-owner ${ENVOY_UID} -j RETURN
${IPT} -t nat -A VARMOR_OUTPUT -d 127.0.0.0/8 -j RETURN
${IPT} -t nat -A VARMOR_OUTPUT -p tcp -j VARMOR_REDIRECT
${IPT} -t nat -A VARMOR_REDIRECT -p tcp -j REDIRECT --to-ports ${ENVOY_PORT}
${IPT} -t filter -A OUTPUT -p tcp --dport ${ENVOY_ADMIN_PORT} -m owner ! --uid-owner ${ENVOY_UID} -j DROP
${IPT6} -t nat -N VARMOR_OUTPUT
${IPT6} -t nat -N VARMOR_REDIRECT
${IPT6} -t nat -A OUTPUT -p tcp -j VARMOR_OUTPUT
${IPT6} -t nat -A VARMOR_OUTPUT -m owner --uid-owner ${ENVOY_UID} -j RETURN
${IPT6} -t nat -A VARMOR_OUTPUT -d ::1/128 -j RETURN
${IPT6} -t nat -A VARMOR_OUTPUT -p tcp -j VARMOR_REDIRECT
${IPT6} -t nat -A VARMOR_REDIRECT -p tcp -j REDIRECT --to-ports ${ENVOY_PORT}
${IPT6} -t filter -A OUTPUT -p tcp --dport ${ENVOY_ADMIN_PORT} -m owner ! --uid-owner ${ENVOY_UID} -j DROP`

	proxyInitContainer = coreV1.Container{
		Name:  "varmor-network-proxy-init",
		Image: varmorconfig.ProxyInitImage,
		SecurityContext: &coreV1.SecurityContext{
			// iptables initialization must not inherit the application's UID
			// or Pod-level non-root requirement.
			RunAsUser:    ptr.To(int64(0)),
			RunAsNonRoot: ptr.To(false),
			Capabilities: &coreV1.Capabilities{
				Add: []coreV1.Capability{"NET_ADMIN"},
			},
		},
		Resources: coreV1.ResourceRequirements{
			Requests: coreV1.ResourceList{
				coreV1.ResourceCPU:    resource.MustParse("10m"),
				coreV1.ResourceMemory: resource.MustParse("16Mi"),
			},
		},
		Command: []string{}, // Set Command with script
	}

	proxyContainer = coreV1.Container{
		Name:  "varmor-network-proxy",
		Image: varmorconfig.ProxyImage,
		// Start as root for entrypoint preparation, then drop to proxyUID
		// through VARMOR_ENVOY_UID. Override Pod-level non-root defaults.
		SecurityContext: &coreV1.SecurityContext{
			RunAsUser:    ptr.To(int64(0)),
			RunAsNonRoot: ptr.To(false),
		},
		// The "--config-yaml" overlay carries the Pod identity into
		// node.metadata. Its $(POD_*) references are expanded by the kubelet
		// from the sidecar's Downward API env vars before Envoy starts, then
		// Envoy merges the overlay node onto the static bootstrap node. This
		// replaces the unsupported "%ENV()%"-in-node.metadata approach (Envoy
		// only expands that operator in access-log format strings).
		Args: []string{"-c", "/etc/envoy/bootstrap.yaml", "--config-yaml", AuditNodeMetadataOverlay, "-l", "info"},
		ReadinessProbe: &coreV1.Probe{
			ProbeHandler: coreV1.ProbeHandler{
				TCPSocket: &coreV1.TCPSocketAction{
					Port: intstr.IntOrString{Type: intstr.Int, IntVal: 0}, // Set IntVal with ProxyPort
				},
			},
			InitialDelaySeconds: 2,
			PeriodSeconds:       5,
		},
		// Resources is set at runtime by ResolveProxyResources() based on
		// MITM status and user overrides — see modifyXxxAnnotationsAndEnv().
		VolumeMounts: []coreV1.VolumeMount{
			{
				Name:      "varmor-network-proxy-config",
				MountPath: "/etc/envoy",
				ReadOnly:  true,
			},
		},
	}

	proxyVolume = coreV1.Volume{
		Name: "varmor-network-proxy-config",
		VolumeSource: coreV1.VolumeSource{
			Secret: &coreV1.SecretVolumeSource{
				// Name set per-policy at runtime.
				// Items is explicit to avoid projecting MITM key material
				// (mitm-ca.key, mitm-leaf.key, etc.) into /etc/envoy/.
				Items: []coreV1.KeyToPath{
					{Key: "bootstrap.yaml", Path: "bootstrap.yaml"},
					{Key: "lds.yaml", Path: "lds.yaml"},
					{Key: "cds.yaml", Path: "cds.yaml"},
				},
			},
		},
	}

	// proxyMITMTLSVolume projects the per-policy MITM leaf cert, leaf key
	// and upstream CA bundle into the Envoy sidecar at /etc/envoy/tls.
	proxyMITMTLSVolume = coreV1.Volume{
		Name: "varmor-network-proxy-mitm-tls",
		VolumeSource: coreV1.VolumeSource{
			Secret: &coreV1.SecretVolumeSource{
				// Name set per-policy at runtime.
				Items: []coreV1.KeyToPath{
					{Key: "mitm-cert-sds.yaml", Path: "mitm-cert-sds.yaml"},
					{Key: "mitm-validation-sds.yaml", Path: "mitm-validation-sds.yaml"},
					{Key: "mitm-leaf.crt", Path: "leaf.crt"},
					{Key: "mitm-leaf.key", Path: "leaf.key"},
					{Key: "mitm-ca-bundle.crt", Path: "ca-bundle.crt"},
				},
			},
		},
	}

	// proxyMITMCABundleVolume projects the concatenated Mozilla + vArmor-CA
	// trust bundle into application containers at /etc/varmor/ca-bundle.
	proxyMITMCABundleVolume = coreV1.Volume{
		Name: "varmor-network-proxy-mitm-ca-bundle",
		VolumeSource: coreV1.VolumeSource{
			Secret: &coreV1.SecretVolumeSource{
				// Name set per-policy at runtime.
				Items: []coreV1.KeyToPath{
					{Key: "mitm-ca-bundle.crt", Path: "ca-certificates.crt"},
				},
			},
		},
	}

	// proxyMITMTLSVolumeMount is appended to the Envoy sidecar container
	// when MITM is enabled.
	proxyMITMTLSVolumeMount = coreV1.VolumeMount{
		Name:      "varmor-network-proxy-mitm-tls",
		MountPath: "/etc/envoy/tls",
		ReadOnly:  true,
	}

	// proxyMITMCABundleVolumeMount is injected into each target container
	// when MITM is enabled.
	proxyMITMCABundleVolumeMount = coreV1.VolumeMount{
		Name:      "varmor-network-proxy-mitm-ca-bundle",
		MountPath: varmorconfig.MITMCABundleMountDir,
		ReadOnly:  true,
	}

	// mitmCABundleEnvVars are injected into each target container so that
	// common TLS runtimes trust the vArmor MITM CA automatically.
	mitmCABundleEnvVars = []coreV1.EnvVar{
		{Name: "SSL_CERT_FILE", Value: varmorconfig.MITMCABundlePath},
		{Name: "REQUESTS_CA_BUNDLE", Value: varmorconfig.MITMCABundlePath},
		{Name: "NODE_EXTRA_CA_CERTS", Value: varmorconfig.MITMCABundlePath},
		{Name: "CURL_CA_BUNDLE", Value: varmorconfig.MITMCABundlePath},
	}

	// proxyAuditALSVolume projects the node-local ALS socket directory into
	// the Envoy sidecar as a hostPath volume so the sidecar can connect to
	// the agent's ALS server over the shared Unix domain socket. The leaf
	// socketDir (not the gate directory and not the socket file) is mounted
	// so the sidecar reconnects automatically after the agent recreates the
	// socket inode.
	hostPathDirectoryOrCreate = coreV1.HostPathDirectoryOrCreate
	proxyAuditALSVolume       = coreV1.Volume{
		Name: varmorconfig.AuditNetworkProxyVolumeName,
		VolumeSource: coreV1.VolumeSource{
			HostPath: &coreV1.HostPathVolumeSource{
				Path: varmorconfig.AuditNetworkProxySocketDir,
				Type: &hostPathDirectoryOrCreate,
			},
		},
	}

	// proxyAuditALSVolumeMount mounts the ALS socket directory into the Envoy
	// sidecar at the same absolute path the agent listens on, so the CDS
	// cluster pipe.path resolves identically on both sides. This mount is only
	// injected on runc (kata omits the hostPath volume entirely), where Envoy
	// merely connects to the node agent's socket as a gRPC client and never
	// writes to the directory, so it is mounted read-only. The kata in-sidecar
	// sink binds its socket in the container's own rootfs, needing no mount.
	proxyAuditALSVolumeMount = coreV1.VolumeMount{
		Name:      varmorconfig.AuditNetworkProxyVolumeName,
		MountPath: varmorconfig.AuditNetworkProxySocketDir,
		ReadOnly:  true,
	}

	// auditDownwardAPIEnvVars carry the Pod identity into the Envoy sidecar
	// via the Kubernetes Downward API. The kubelet expands the $(POD_*)
	// references in the sidecar's "--config-yaml" overlay (see
	// AuditNodeMetadataOverlay) from these env vars before Envoy starts, so
	// the agent can attribute ALS records to a precise Pod.
	auditDownwardAPIEnvVars = []coreV1.EnvVar{
		{
			Name: "POD_NAME",
			ValueFrom: &coreV1.EnvVarSource{
				FieldRef: &coreV1.ObjectFieldSelector{FieldPath: "metadata.name"},
			},
		},
		{
			Name: "POD_NAMESPACE",
			ValueFrom: &coreV1.EnvVarSource{
				FieldRef: &coreV1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
			},
		},
		{
			Name: "POD_UID",
			ValueFrom: &coreV1.EnvVarSource{
				FieldRef: &coreV1.ObjectFieldSelector{FieldPath: "metadata.uid"},
			},
		},
	}
)

// AuditPolicyIdentity carries the owning policy's Kind/Name/Namespace down the
// injection chain so the in-sidecar kata audit sink can attribute violation
// records to the policy. It mirrors auditor.PolicyIdentity but is kept local to
// the injection path to avoid importing the auditor package here.
type AuditPolicyIdentity struct {
	// Kind is "VarmorPolicy" or "VarmorClusterPolicy".
	Kind string
	// Name is the policy's metadata.name.
	Name string
	// Namespace is the policy's namespace for a namespaced VarmorPolicy, and an
	// empty string for a cluster-scoped VarmorClusterPolicy.
	Namespace string
}

// auditSinkNodeNameEnvVar carries the virtual node name into the Envoy sidecar
// via the Downward API. The in-sidecar kata audit sink reads NODE_NAME to
// attribute every violation record to the node hosting the kata Pod. On runc it
// is unused (the node-central agent supplies the node name), which keeps the
// sidecar env identical across runtimes (zero fork).
var auditSinkNodeNameEnvVar = coreV1.EnvVar{
	Name: "NODE_NAME",
	ValueFrom: &coreV1.EnvVarSource{
		FieldRef: &coreV1.ObjectFieldSelector{FieldPath: "spec.nodeName"},
	},
}

// auditSinkEnvNames enumerates the sink-only env var names so cleanup can strip
// them idempotently when the NetworkProxy enforcer is removed.
var auditSinkEnvNames = map[string]bool{
	"NODE_NAME":            true,
	"PROFILE_NAME":         true,
	"POLICY_KIND":          true,
	"POLICY_NAME":          true,
	"POLICY_NAMESPACE":     true,
	"VARMOR_NAMESPACE":     true,
	"VARMOR_ENVOY_UID":     true,
	"AUDIT_EVENT_METADATA": true,
}

// auditSinkEnvVars builds the env vars consumed by the in-sidecar kata audit
// sink. They are injected on every sidecar (runc and kata) so the custom Envoy
// image stays runtime-agnostic; on runc the entrypoint's connect(2) self-check
// succeeds and the sink is never started, so the values are simply unused.
//
//   - NODE_NAME (Downward API spec.nodeName): node attribution.
//   - PROFILE_NAME / POLICY_KIND / POLICY_NAME / POLICY_NAMESPACE: the policy
//     identity the sink seeds so violation records carry the owning policy.
//   - VARMOR_NAMESPACE: the namespace where vArmor itself is installed.
//   - VARMOR_ENVOY_UID: the uid the entrypoint drops to before exec-ing Envoy,
//     kept in sync with the iptables uid-owner RETURN exemption (proxyUID).
//   - AUDIT_EVENT_METADATA: the cluster metadata literal the manager carries,
//     so the sink produces records matching the node-central agent. Omitted
//     when the manager has no such metadata configured.
func auditSinkEnvVars(profileName string, id AuditPolicyIdentity, proxyUID int64) []coreV1.EnvVar {
	envs := []coreV1.EnvVar{
		*auditSinkNodeNameEnvVar.DeepCopy(),
		{Name: "PROFILE_NAME", Value: profileName},
		{Name: "POLICY_KIND", Value: id.Kind},
		{Name: "POLICY_NAME", Value: id.Name},
		{Name: "POLICY_NAMESPACE", Value: id.Namespace},
		{Name: "VARMOR_NAMESPACE", Value: varmorconfig.Namespace},
		{Name: "VARMOR_ENVOY_UID", Value: strconv.FormatInt(proxyUID, 10)},
	}
	if md := os.Getenv("AUDIT_EVENT_METADATA"); md != "" {
		envs = append(envs, coreV1.EnvVar{Name: "AUDIT_EVENT_METADATA", Value: md})
	}
	return envs
}

// cleanupAuditFromSidecar removes the ALS socket volumeMount, the Downward API
// env vars, and all in-sidecar audit sink env vars from the Envoy sidecar if
// present, keeping reconciliation idempotent when the NetworkProxy enforcer is
// removed.
func cleanupAuditFromSidecar(containers []coreV1.Container) {
	for i := range containers {
		if containers[i].Name != proxyContainer.Name {
			continue
		}
		filteredMounts := containers[i].VolumeMounts[:0]
		for _, vm := range containers[i].VolumeMounts {
			if vm.Name != proxyAuditALSVolumeMount.Name {
				filteredMounts = append(filteredMounts, vm)
			}
		}
		containers[i].VolumeMounts = filteredMounts

		auditEnvNames := map[string]bool{"POD_NAME": true, "POD_NAMESPACE": true, "POD_UID": true}
		filteredEnv := containers[i].Env[:0]
		for _, ev := range containers[i].Env {
			if !auditEnvNames[ev.Name] && !auditSinkEnvNames[ev.Name] {
				filteredEnv = append(filteredEnv, ev)
			}
		}
		containers[i].Env = filteredEnv
		break
	}
}

// cleanupAuditVolumes removes the ALS socket hostPath volume from a PodSpec.
func cleanupAuditVolumes(volumes *[]coreV1.Volume) {
	filtered := (*volumes)[:0]
	for _, v := range *volumes {
		if v.Name != proxyAuditALSVolume.Name {
			filtered = append(filtered, v)
		}
	}
	*volumes = filtered
}

// applyAuditToSidecar appends the Downward API Pod identity env vars and the
// audit sink env vars (node name, policy identity, drop-privilege uid and
// cluster metadata) to the Envoy sidecar container. On runc it also appends the
// shared ALS socket volumeMount so Envoy can connect to the node agent's socket;
// on a micro-VM (microVM == true) the volumeMount is omitted because no hostPath volume
// is injected and the in-sidecar sink binds the socket in the container's own
// writable rootfs. The env vars are injected in both cases (runc's entrypoint
// self-check succeeds and simply ignores the unused sink env vars).
func applyAuditToSidecar(containers []coreV1.Container, profileName string, id AuditPolicyIdentity, proxyUID int64, microVM bool) {
	for i := range containers {
		if containers[i].Name == proxyContainer.Name {
			if !microVM {
				containers[i].VolumeMounts = append(containers[i].VolumeMounts, proxyAuditALSVolumeMount)
			}
			for j := range auditDownwardAPIEnvVars {
				containers[i].Env = append(containers[i].Env, *auditDownwardAPIEnvVars[j].DeepCopy())
			}
			containers[i].Env = append(containers[i].Env, auditSinkEnvVars(profileName, id, proxyUID)...)
			break
		}
	}
}

// applyAuditVolumes appends the ALS socket hostPath volume to a PodSpec. It is a
// no-op on a micro-VM (microVM == true): serverless/micro-VM providers (e.g. Volcengine
// VCI) reject hostPath volumes at admission, so the Pod would never schedule.
// On kata the in-sidecar sink binds the socket in the container's own rootfs and
// needs no volume.
func applyAuditVolumes(volumes *[]coreV1.Volume, microVM bool) {
	if microVM {
		return
	}
	*volumes = append(*volumes, *proxyAuditALSVolume.DeepCopy())
}

// isMITMEnabled returns true when MITM TLS interception is configured on the
// NetworkProxy policy.
func isMITMEnabled(proxyConfig *varmor.NetworkProxyConfig) bool {
	return proxyConfig != nil && proxyConfig.MITM != nil && len(proxyConfig.MITM.Domains) > 0
}

// proxyResourceOverride extracts the Resources override from the
// NetworkProxyConfig, returning nil if the config is nil or no override
// is specified.
func proxyResourceOverride(proxyConfig *varmor.NetworkProxyConfig) *varmor.ProxyResourceOverride {
	if proxyConfig == nil {
		return nil
	}
	return proxyConfig.Resources
}

// cleanupMITMVolumes removes the two MITM-specific volumes from a PodSpec.
// It is called during the cleanup phase of each modify*AnnotationsAndEnv
// function to ensure idempotent reconciliation.
func cleanupMITMVolumes(volumes *[]coreV1.Volume) {
	mitmVolumeNames := map[string]bool{
		proxyMITMTLSVolume.Name:      true,
		proxyMITMCABundleVolume.Name: true,
	}
	filtered := (*volumes)[:0]
	for _, v := range *volumes {
		if !mitmVolumeNames[v.Name] {
			filtered = append(filtered, v)
		}
	}
	*volumes = filtered
}

// cleanupMITMFromSidecar removes the MITM TLS volumeMount from the Envoy
// sidecar container if present.
func cleanupMITMFromSidecar(containers []coreV1.Container) {
	for i := range containers {
		if containers[i].Name != proxyContainer.Name {
			continue
		}
		filtered := containers[i].VolumeMounts[:0]
		for _, vm := range containers[i].VolumeMounts {
			if vm.Name != proxyMITMTLSVolumeMount.Name {
				filtered = append(filtered, vm)
			}
		}
		containers[i].VolumeMounts = filtered
		break
	}
}

// cleanupMITMFromTargetContainers removes the MITM CA bundle volumeMount and
// the four TLS env vars from each target container. Non-target containers
// (determined by target.Containers) are left untouched.
func cleanupMITMFromTargetContainers(containers []coreV1.Container, target varmor.Target) {
	for i := range containers {
		if containers[i].Name == proxyContainer.Name || containers[i].Name == proxyInitContainer.Name {
			continue
		}
		if len(target.Containers) != 0 && !varmorutils.InStringArray(containers[i].Name, target.Containers) {
			continue
		}
		// Remove MITM volumeMount
		filtered := containers[i].VolumeMounts[:0]
		for _, vm := range containers[i].VolumeMounts {
			if vm.Name != proxyMITMCABundleVolumeMount.Name {
				filtered = append(filtered, vm)
			}
		}
		containers[i].VolumeMounts = filtered
		// Remove MITM env vars
		mitmEnvNames := map[string]bool{
			"SSL_CERT_FILE": true, "REQUESTS_CA_BUNDLE": true,
			"NODE_EXTRA_CA_CERTS": true, "CURL_CA_BUNDLE": true,
		}
		filteredEnv := containers[i].Env[:0]
		for _, ev := range containers[i].Env {
			if !mitmEnvNames[ev.Name] {
				filteredEnv = append(filteredEnv, ev)
			}
		}
		containers[i].Env = filteredEnv
	}
}

// applyMITMToSidecar appends the MITM TLS volumeMount to the Envoy sidecar
// container.
func applyMITMToSidecar(containers []coreV1.Container) {
	for i := range containers {
		if containers[i].Name == proxyContainer.Name {
			containers[i].VolumeMounts = append(containers[i].VolumeMounts, proxyMITMTLSVolumeMount)
			break
		}
	}
}

// applyMITMVolumes appends the two MITM volumes and sets their SecretName
// name to profileName.
func applyMITMVolumes(volumes *[]coreV1.Volume, profileName string) {
	tlsVol := proxyMITMTLSVolume.DeepCopy()
	tlsVol.Secret.SecretName = profileName
	*volumes = append(*volumes, *tlsVol)

	caVol := proxyMITMCABundleVolume.DeepCopy()
	caVol.Secret.SecretName = profileName
	*volumes = append(*volumes, *caVol)
}

// applyMITMToTargetContainers injects the CA bundle volumeMount and four
// TLS env vars into each target container.
func applyMITMToTargetContainers(containers []coreV1.Container, target varmor.Target) []coreV1.Container {
	for i := range containers {
		if containers[i].Name == proxyContainer.Name || containers[i].Name == proxyInitContainer.Name {
			continue
		}
		if len(target.Containers) != 0 && !varmorutils.InStringArray(containers[i].Name, target.Containers) {
			continue
		}
		containers[i].VolumeMounts = append(containers[i].VolumeMounts, proxyMITMCABundleVolumeMount)
		containers[i].Env = append(containers[i].Env, mitmCABundleEnvVars...)
	}
	return containers
}

// NetworkProxyTargetPresent reports whether any application container is
// selected by targetContainers. NetworkProxy is pod-scoped, so the list only
// gates whether the sidecar is injected; an empty list matches all, and the
// names vArmor injects never count. The admission webhook and the reconcile
// path must agree on this verdict; reconcile runs its cleanup pass first, so a
// template that stops matching also loses a previously injected sidecar.
func NetworkProxyTargetPresent(containers []coreV1.Container, targetContainers []string) bool {
	for _, c := range containers {
		if c.Name == proxyContainer.Name || c.Name == proxyInitContainer.Name {
			continue
		}
		if len(targetContainers) == 0 || varmorutils.InStringArray(c.Name, targetContainers) {
			return true
		}
	}
	return false
}

// preserveNilAnnotations returns a writable annotations map and restores nil on
// return when the map is still empty. Keep no-op mutations invisible to callers.
func preserveNilAnnotations(tpl *coreV1.PodTemplateSpec) (restore func()) {
	if tpl.Annotations != nil {
		return func() {}
	}
	tpl.Annotations = make(map[string]string)
	return func() {
		if len(tpl.Annotations) == 0 {
			tpl.Annotations = nil
		}
	}
}

const (
	legacyAppArmorPrefix = "container.apparmor.security.beta.kubernetes.io/"
	exclusivePrefix      = "bpf-exclusive.varmor.org/"
)

// Only mark settings we write. A pre-existing Unconfined setting belongs
// to the user, even when the same container also has a BPF annotation.
func applyBPFExclusive(annotations map[string]string, c *coreV1.Container) {
	if !varmorconfig.AppArmorGA {
		key := legacyAppArmorPrefix + c.Name
		if annotations[key] != "unconfined" {
			annotations[key] = "unconfined"
			annotations[exclusivePrefix+c.Name] = "annotation"
		}
		return
	}
	if c.SecurityContext == nil {
		c.SecurityContext = &coreV1.SecurityContext{}
	}
	if profile := c.SecurityContext.AppArmorProfile; profile == nil || profile.Type != coreV1.AppArmorProfileTypeUnconfined {
		c.SecurityContext.AppArmorProfile = &coreV1.AppArmorProfile{Type: coreV1.AppArmorProfileTypeUnconfined}
		annotations[exclusivePrefix+c.Name] = "field"
	}
}

// The cluster version and exclusive-mode flag may have changed since injection.
// Remove just the old override, never a subsequent user edit.
func cleanupBPFExclusive(tpl *coreV1.PodTemplateSpec) {
	for key, location := range tpl.Annotations {
		name, ok := strings.CutPrefix(key, exclusivePrefix)
		if !ok {
			continue
		}
		switch location {
		case "annotation":
			if tpl.Annotations[legacyAppArmorPrefix+name] == "unconfined" {
				delete(tpl.Annotations, legacyAppArmorPrefix+name)
			}
		case "field":
			for _, c := range tpl.Spec.Containers {
				if c.Name == name && c.SecurityContext != nil {
					if p := c.SecurityContext.AppArmorProfile; p != nil && p.Type == coreV1.AppArmorProfileTypeUnconfined {
						c.SecurityContext.AppArmorProfile = nil
					}
					break
				}
			}
		default:
			continue
		}
		delete(tpl.Annotations, key)
	}
}

func modifyPodTemplate(
	enforcer string,
	mode varmor.VarmorPolicyMode,
	target varmor.Target,
	proxyConfig *varmor.NetworkProxyConfig,
	tpl *coreV1.PodTemplateSpec,
	profileName string,
	id AuditPolicyIdentity,
	bpfExclusiveMode bool) error {

	e := varmortypes.GetEnforcerType(enforcer)

	// Clean up first
	for key, value := range tpl.Annotations {
		// NetworkProxy
		if key == "pod.networkproxy.security.beta.varmor.org" && value != "unconfined" {
			delete(tpl.Annotations, key)
			// Clean up the proxy init container
			for index, container := range tpl.Spec.InitContainers {
				if container.Name == proxyInitContainer.Name {
					tpl.Spec.InitContainers = append(tpl.Spec.InitContainers[:index], tpl.Spec.InitContainers[index+1:]...)
					break
				}
			}
			// Clean up the proxy container
			for index, container := range tpl.Spec.Containers {
				if container.Name == proxyContainer.Name {
					tpl.Spec.Containers = append(tpl.Spec.Containers[:index], tpl.Spec.Containers[index+1:]...)
					break
				}
			}
			// Clean up the proxy volume
			for index, volume := range tpl.Spec.Volumes {
				if volume.Name == proxyVolume.Name {
					tpl.Spec.Volumes = append(tpl.Spec.Volumes[:index], tpl.Spec.Volumes[index+1:]...)
					break
				}
			}
			// Clean up MITM volumes, sidecar mount, and target container mounts/env
			cleanupMITMVolumes(&tpl.Spec.Volumes)
			cleanupMITMFromSidecar(tpl.Spec.Containers)
			cleanupMITMFromTargetContainers(tpl.Spec.Containers, target)
			// Clean up audit ALS volume, sidecar mount and Downward API env (idempotent)
			cleanupAuditVolumes(&tpl.Spec.Volumes)
			cleanupAuditFromSidecar(tpl.Spec.Containers)
		}
		// BPF
		if strings.HasPrefix(key, "container.bpf.security.beta.varmor.org/") && value != "unconfined" {
			delete(tpl.Annotations, key)
		}
		// AppArmor
		if (e & varmortypes.AppArmor) != 0 {
			if !varmorconfig.AppArmorGA {
				// Below Kubernetes v1.30
				if name, ok := strings.CutPrefix(key, legacyAppArmorPrefix); ok && value != "unconfined" && tpl.Annotations[exclusivePrefix+name] != "annotation" {
					delete(tpl.Annotations, key)
				}
			} else {
				// Kubernetes v1.30 and above
				if strings.HasPrefix(key, "container.apparmor.security.beta.varmor.org/") && value != "unconfined" {
					delete(tpl.Annotations, key)
					parts := strings.Split(key, "/")
					if len(parts) != 2 {
						continue
					}
					// Clean up the apparmor settings from the SecurityContext
					for index, container := range tpl.Spec.Containers {
						if container.Name == parts[1] && tpl.Spec.Containers[index].SecurityContext != nil {
							tpl.Spec.Containers[index].SecurityContext.AppArmorProfile = nil
						}
					}
				}
			}
		}
		// Seccomp
		if (e & varmortypes.Seccomp) != 0 {
			if strings.HasPrefix(key, "container.seccomp.security.beta.varmor.org/") && value != "unconfined" {
				delete(tpl.Annotations, key)
				parts := strings.Split(key, "/")
				if len(parts) != 2 {
					continue
				}
				// Clean up the seccomp settings from the SecurityContext
				for index, container := range tpl.Spec.Containers {
					if container.Name == parts[1] && tpl.Spec.Containers[index].SecurityContext != nil {
						tpl.Spec.Containers[index].SecurityContext.SeccompProfile = nil
					}
				}
			}
		}
	}

	if e&varmortypes.BPF != 0 {
		cleanupBPFExclusive(tpl)
	}
	restoreAnnotations := preserveNilAnnotations(tpl)
	defer restoreAnnotations()

	if profileName == "" {
		return nil
	}

	// Configure application containers before appending the proxy sidecar.
	for index, container := range tpl.Spec.Containers {
		if len(target.Containers) != 0 && !varmorutils.InStringArray(container.Name, target.Containers) {
			continue
		}

		// BPF
		exclusive := false
		if (e & varmortypes.BPF) != 0 {
			key := fmt.Sprintf("container.bpf.security.beta.varmor.org/%s", container.Name)
			if value, ok := tpl.Annotations[key]; !ok || value != "unconfined" {
				tpl.Annotations[key] = fmt.Sprintf("localhost/%s", profileName)
				if bpfExclusiveMode {
					exclusive = true
					applyBPFExclusive(tpl.Annotations, &tpl.Spec.Containers[index])
				}
			}
		}
		// AppArmor
		if !exclusive && (e&varmortypes.AppArmor) != 0 {
			key := fmt.Sprintf("container.apparmor.security.beta.varmor.org/%s", container.Name)
			if value, ok := tpl.Annotations[key]; !ok || value != "unconfined" {
				if !varmorconfig.AppArmorGA {
					// Below Kubernetes v1.30
					key = fmt.Sprintf("container.apparmor.security.beta.kubernetes.io/%s", container.Name)
					if value, ok := tpl.Annotations[key]; !ok || value != "unconfined" {
						tpl.Annotations[key] = fmt.Sprintf("localhost/%s", profileName)
					}
				} else {
					// Kubernetes v1.30 and above
					if (container.SecurityContext != nil && container.SecurityContext.AppArmorProfile != nil && container.SecurityContext.AppArmorProfile.Type == "Unconfined") ||
						(tpl.Spec.SecurityContext != nil && tpl.Spec.SecurityContext.AppArmorProfile != nil && tpl.Spec.SecurityContext.AppArmorProfile.Type == "Unconfined") {
						// Do nothing
					} else {
						tpl.Annotations[key] = fmt.Sprintf("localhost/%s", profileName)
						if tpl.Spec.Containers[index].SecurityContext == nil {
							tpl.Spec.Containers[index].SecurityContext = &coreV1.SecurityContext{}
						}
						tpl.Spec.Containers[index].SecurityContext.AppArmorProfile = &coreV1.AppArmorProfile{
							Type:             "Localhost",
							LocalhostProfile: &profileName,
						}
					}
				}
			}
		}
		// Seccomp
		if (e & varmortypes.Seccomp) != 0 {
			key := fmt.Sprintf("container.seccomp.security.beta.varmor.org/%s", container.Name)
			if value, ok := tpl.Annotations[key]; ok && value == "unconfined" {
				continue
			}
			if (container.SecurityContext != nil && container.SecurityContext.Privileged != nil && *container.SecurityContext.Privileged) ||
				(container.SecurityContext != nil && container.SecurityContext.SeccompProfile != nil && container.SecurityContext.SeccompProfile.Type == "Unconfined") ||
				(tpl.Spec.SecurityContext != nil && tpl.Spec.SecurityContext.SeccompProfile != nil && tpl.Spec.SecurityContext.SeccompProfile.Type == "Unconfined") {
				continue
			}

			tpl.Annotations[key] = fmt.Sprintf("localhost/%s", profileName)
			if tpl.Spec.Containers[index].SecurityContext == nil {
				tpl.Spec.Containers[index].SecurityContext = &coreV1.SecurityContext{}
			}
			if mode == varmor.RuntimeDefaultMode {
				tpl.Spec.Containers[index].SecurityContext.SeccompProfile = &coreV1.SeccompProfile{
					Type: "RuntimeDefault",
				}
			} else {
				tpl.Spec.Containers[index].SecurityContext.SeccompProfile = &coreV1.SeccompProfile{
					Type:             "Localhost",
					LocalhostProfile: &profileName,
				}
			}
		}
	}

	// NetworkProxy
	if (e&varmortypes.NetworkProxy) != 0 && NetworkProxyTargetPresent(tpl.Spec.Containers, target.Containers) {
		if value, ok := tpl.Annotations["pod.networkproxy.security.beta.varmor.org"]; !ok || value != "unconfined" {
			proxyUID := varmorconfig.DefaultProxyUID
			proxyPort := varmorconfig.DefaultProxyPort
			proxyAdminPort := varmorconfig.DefaultProxyAdminPort

			if proxyConfig != nil {
				if proxyConfig.ProxyUID != nil {
					proxyUID = *proxyConfig.ProxyUID
				}
				if proxyConfig.ProxyPort != nil {
					proxyPort = *proxyConfig.ProxyPort
				}
				if proxyConfig.ProxyAdminPort != nil {
					proxyAdminPort = *proxyConfig.ProxyAdminPort
				}
			}

			tpl.Annotations["pod.networkproxy.security.beta.varmor.org"] = fmt.Sprintf("localhost/%s", profileName)
			// Add a init container
			script := fmt.Sprintf(scriptTemplate, proxyUID, proxyPort, proxyAdminPort)
			initContainer := proxyInitContainer.DeepCopy()
			initContainer.Command = []string{"sh", "-c", script}
			tpl.Spec.InitContainers = append(tpl.Spec.InitContainers, *initContainer)
			// Add a proxy sidecar container
			// Option B (kata): the sidecar always starts as root so the custom
			// Envoy image entrypoint can run its runtime self-check and, on kata,
			// bind the in-sidecar audit sink before dropping to the Envoy uid
			// (VARMOR_ENVOY_UID = proxyUID) and exec-ing Envoy. On runc this is
			// harmless: the entrypoint drops to proxyUID immediately.
			sidecar := proxyContainer.DeepCopy()
			sidecar.ReadinessProbe.TCPSocket.Port.IntVal = int32(proxyPort)
			sidecar.Resources = ResolveProxyResources(
				proxyResourceOverride(proxyConfig), isMITMEnabled(proxyConfig))
			tpl.Spec.Containers = append(tpl.Spec.Containers, *sidecar)
			// Add a volume
			volume := proxyVolume.DeepCopy()
			volume.Secret.SecretName = profileName
			tpl.Spec.Volumes = append(tpl.Spec.Volumes, *volume)

			// MITM: add TLS volumeMount to sidecar + extra volumes + target container injection
			if isMITMEnabled(proxyConfig) {
				applyMITMToSidecar(tpl.Spec.Containers)
				applyMITMVolumes(&tpl.Spec.Volumes, profileName)
				tpl.Spec.Containers = applyMITMToTargetContainers(tpl.Spec.Containers, target)
			}
			// Audit: add ALS socket hostPath volume + sidecar mount and
			// Downward API Pod identity env vars. NetworkProxy violations always
			// stream over gRPC ALS.
			microVM := varmorconfig.IsMicroVMPod(tpl.Labels, tpl.Annotations, tpl.Spec.RuntimeClassName)
			applyAuditToSidecar(tpl.Spec.Containers, profileName, id, proxyUID, microVM)
			applyAuditVolumes(&tpl.Spec.Volumes, microVM)
		}
	}

	return nil
}

func forceSetOwnerReference(ap *varmor.ArmorProfile, obj interface{}, clusterScope bool) {
	controller := true
	if clusterScope {
		vcp := obj.(*varmor.VarmorClusterPolicy)
		ap.OwnerReferences = []metav1.OwnerReference{
			{
				APIVersion: "crd.varmor.org/v1beta1",
				Kind:       "VarmorClusterPolicy",
				Name:       vcp.Name,
				UID:        vcp.UID,
				Controller: &controller,
			},
		}
	} else {
		vp := obj.(*varmor.VarmorPolicy)
		ap.OwnerReferences = []metav1.OwnerReference{
			{
				APIVersion: "crd.varmor.org/v1beta1",
				Kind:       "VarmorPolicy",
				Name:       vp.Name,
				UID:        vp.UID,
				Controller: &controller,
			},
		}
	}
}

func resetArmorProfileModelStatus(varmorInterface varmorinterface.CrdV1beta1Interface, namespace, name string) error {
	return retry.RetryOnConflict(retry.DefaultRetry,
		func() error {
			apm, err := varmorInterface.ArmorProfileModels(namespace).Get(context.Background(), name, metav1.GetOptions{})
			if err != nil {
				if k8errors.IsNotFound(err) {
					return nil
				}
				return err
			}
			apm.Status.CompletedNumber = 0
			apm.Status.Conditions = nil
			apm.Status.Ready = false
			_, err = varmorInterface.ArmorProfileModels(namespace).UpdateStatus(context.Background(), apm, metav1.UpdateOptions{})
			return err
		})
}

func policyOwnArmorProfile(obj interface{}, ap *varmor.ArmorProfile, clusterScope bool) bool {
	if clusterScope {
		vcp := obj.(*varmor.VarmorClusterPolicy)
		if len(ap.OwnerReferences) == 1 {
			return vcp.UID == ap.OwnerReferences[0].UID
		}
	} else {
		vp := obj.(*varmor.VarmorPolicy)
		if len(ap.OwnerReferences) == 1 {
			return vp.UID == ap.OwnerReferences[0].UID
		}
	}
	return false
}
