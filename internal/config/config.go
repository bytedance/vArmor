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

// Package config is used to store the configuration of vArmor
package config

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/version"
	rest "k8s.io/client-go/rest"
	clientcmd "k8s.io/client-go/tools/clientcmd"

	varmortypes "github.com/bytedance/vArmor/internal/types"
)

// NetworkProxyDisabledReason identifies the Ready condition owned by the policy controller.
const NetworkProxyDisabledReason = "NetworkProxyDisabled"

// NetworkProxyDisabledMessage is reported by admission and policy reconciliation.
const NetworkProxyDisabledMessage = "NetworkProxy enforcer is disabled in this installation"

// NetworkProxyPolicyDisabled reports whether the installation disables a policy's enforcer.
func NetworkProxyPolicyDisabled(enforcer string) bool {
	return !NetworkProxyEnforcerEnabled && varmortypes.GetEnforcerType(enforcer)&varmortypes.NetworkProxy != 0
}

var (
	// NetworkProxyEnforcerEnabled is set by flag parsing before controllers start.
	NetworkProxyEnforcerEnabled = true

	// ServerVersion cache APIServer version information
	ServerVersion = &version.Info{}

	// appArmorGA is true if the APIServer version is 1.30 and above
	AppArmorGA = false

	// Name is the name of Pod that the vArmor is running in
	Name = getPodName()

	// Namespace is the namespace of Pod that the vArmor is running in
	Namespace = getPodNamespace()

	// ManagerName is the deployment name of vArmor manager
	ManagerName = "varmor-manager"

	// AgentName is the daemonset name of vArmor agent
	AgentName = "varmor-agent"

	// AgentReadinessPort is the port of agent service
	AgentReadinessPort = getAgentReadinessPort()

	// AgentReadinessPath is the path for checking readness health of agent
	AgentReadinessPath = "/health/readiness"

	// ClassifierName is the deployment name of vArmor classifier
	ClassifierName = "varmor-classifier"

	// ClassifierServiceName is the name of classification service
	ClassifierServiceName = "varmor-classifier-svc"

	// ClassifierServicePort is the port of classification service
	ClassifierServicePort = getClassifierServicePort()

	// ClassifierPathClassifyPath is the path for classifing path
	ClassifierPathClassifyPath = "/api/v1/path"

	// StatusServiceName is the name of status service
	StatusServiceName = "varmor-status-svc"

	// StatusServicePort is the port of status service
	StatusServicePort = getStatusServicePort()

	// StatusSyncPath is the path for syncing status
	StatusSyncPath = "/apis/v1/status"

	// DataSyncPath is the path for syncing data
	DataSyncPath = "/apis/v1/data"

	// ArmorProfileModelPath is the path for exporting the complete ArmorProfileModel object
	ArmorProfileModelPath = "/namespaces/:namespace/armorprofilemodels/:name"

	// WebhookServiceName is the name of webhook service
	WebhookServiceName = "varmor-webhook-svc"

	// WebhookServicePort is the port of webhook service
	WebhookServicePort = getWebhookServicePort()

	// MetricsServicePort is the port of metrics service
	MetricsServicePort = getMetricsServicePort()

	// CertRenewalInterval is the renewal interval for rootCA
	CertRenewalInterval time.Duration = 12 * time.Hour

	// CertValidityDuration is the valid duration for a new cert
	CertValidityDuration time.Duration = 365 * 24 * time.Hour

	// CertCommonName is the Common Name of CA cert
	CertCommonName = "*.varmor.svc"

	// MutatingWebhookConfigurationName default resource mutating webhook configuration name
	MutatingWebhookConfigurationName = "varmor-resource-mutating-webhook-cfg"

	// MutatingWebhookConfigurationDebugName default resource mutating webhook configuration name for debug mode
	MutatingWebhookConfigurationDebugName = "varmor-resource-mutating-webhook-cfg-debug"

	// MutatingDeploymentWebhookName is the name of the apps/v1 Deployment resource mutating webhook.
	MutatingDeploymentWebhookName = "mutate-deployments.apps.varmor.org"

	// MutatingStatefulSetWebhookName is the name of the apps/v1 StatefulSet resource mutating webhook.
	MutatingStatefulSetWebhookName = "mutate-statefulsets.apps.varmor.org"

	// MutatingDaemonSetWebhookName is the name of the apps/v1 DaemonSet resource mutating webhook.
	MutatingDaemonSetWebhookName = "mutate-daemonsets.apps.varmor.org"

	// MutatingPodWebhookName is the name of pod resource mutating webhook
	MutatingPodWebhookName = "mutatepod.varmor.org"

	// MutatingWebhookServicePath is the path for mutation webhook
	MutatingWebhookServicePath = "/mutate"

	// ValidatingWebhookConfigurationName default policy validating webhook configuration name
	ValidatingWebhookConfigurationName = "varmor-policy-validating-webhook-cfg"

	// ValidatingWebhookConfigurationNameDebug default policy validating webhook configuration name for debug mode
	ValidatingWebhookConfigurationDebugName = "varmor-policy-validating-webhook-cfg-debug"

	// ValidatingWorkloadWebhookName is the name of policy validating webhook
	ValidatingPolicyWebhookName = "validatepolicy.varmor.org"

	// ValidatingWebhookServicePath is the path for validation webhook
	ValidatingWebhookServicePath = "/validate"

	// WebhookTimeout specifies the timeout seconds for the mutation webhook
	WebhookTimeout = 10

	// LivenessServicePath is the path for checking liveness health of the webhook server
	LivenessServicePath = "/health/liveness"

	// ReadinessServicePath is the path for checking readness health of the webhook server
	ReadinessServicePath = "/health/readiness"

	// PackagedAppArmorProfiles include the AppArmor feature ABI, abstractions, tunables and default profiles that come from the development environment and upstream
	PackagedAppArmorProfiles = "/varmor/apparmor.d"

	// AppArmorProfileDir is the path of AppArmor profiles for agent
	AppArmorProfileDir = "/etc/apparmor.d"

	// SeccompProfileDir is the path of Seccomp profiles in the host
	SeccompProfileDir = "/var/lib/kubelet/seccomp"

	// WebhookSelectorLabel is used for matching the admission requests
	WebhookSelectorLabel = map[string]string{}

	// AuditDataDirectory caches the audit data in the agent pod during modeling
	AuditDataDirectory = "/var/log/varmor/auditdata"

	// ArmorProfileModelDataDirectory saves the ArmorProfileModel objects in the manager pod
	ArmorProfileModelDataDirectory = "/var/log/varmor/apmdata"

	// AuditEventMetadata caches the cluster metadata that can be injected into the logs
	AuditEventMetadata = loadAuditEventMetadata()

	// RuntimeEndpoint is the socket address of the containerd
	RuntimeEndpoint string = "/run/containerd/containerd.sock"

	// DefaultProxyUID is the default UID which the proxy sidecar process runs as
	DefaultProxyUID int64 = 1337

	// DefaultProxyPort is the default listen port which the proxy sidecar process listens on
	DefaultProxyPort uint16 = 15001

	// DefaultProxyAdminPort is the default listen port which the proxy sidecar process listens on for admin requests
	DefaultProxyAdminPort uint16 = 15000

	// DefaultProxyInitImage is the default init image for the proxy sidecar process
	ProxyInitImage = os.Getenv("PROXY_INIT_IMAGE")

	// DefaultProxyImage is the default image for the proxy sidecar process
	ProxyImage = os.Getenv("PROXY_IMAGE")

	// MITMCertsMountDir is the in-sidecar directory into which the policy's
	// unified Secret projects the MITM leaf certificate and private key via
	// a projected Secret volume. The kubelet performs in-place Secret→file
	// sync, so updates are picked up by Envoy's watched_directory.
	MITMCertsMountDir = "/etc/envoy/tls"

	// MITMLeafCertPath is the PEM-encoded MITM leaf certificate file path
	// consumed by Envoy downstream_tls_context.tls_certificates.
	MITMLeafCertPath = "/etc/envoy/tls/leaf.crt"

	// MITMLeafKeyPath is the PEM-encoded MITM leaf private key file path
	// consumed by Envoy downstream_tls_context.tls_certificates.
	MITMLeafKeyPath = "/etc/envoy/tls/leaf.key"

	// MITMUpstreamTrustedCAPath is the PEM-encoded CA trust bundle file path
	// consumed by Envoy upstream_tls_context.validation_context for
	// verifying the real upstream server certificate during MITM
	// re-encryption. Populated by the policy's unified Secret projection
	// into the Envoy sidecar (same Secret as the leaf certificate).
	MITMUpstreamTrustedCAPath = "/etc/envoy/tls/ca-bundle.crt"

	// MITMCABundleMountDir is the in-application-container directory into
	// which the policy's unified Secret projects the concatenated CA trust
	// store. A vArmor-proprietary path is used to avoid colliding with the
	// target image's system CA location (which varies across distros:
	// Debian/Ubuntu /etc/ssl/certs/ca-certificates.crt, Alpine
	// /etc/ssl/cert.pem, RHEL /etc/pki/ca-trust/extracted/pem/...).
	MITMCABundleMountDir = "/etc/varmor/ca-bundle"

	// MITMCABundlePath is the concatenated Mozilla + vArmor-CA trust store
	// projected into the application container and referenced through the
	// SSL_CERT_FILE / REQUESTS_CA_BUNDLE / NODE_EXTRA_CA_CERTS /
	// CURL_CA_BUNDLE environment variables injected by the webhook. It is
	// NOT written to the system CA path so that the target image's own
	// system CA store remains untouched.
	MITMCABundlePath = "/etc/varmor/ca-bundle/ca-certificates.crt"

	// AuditNetworkProxySocketDir is the directory that holds the ALS Unix
	// domain socket. It is shared between the node-local agent (which owns
	// and listens on the socket) and every injected proxy sidecar on the
	// node (which connects to it as an Envoy gRPC ALS client). The agent
	// mounts the parent gate directory (/var/run/varmor/audit) while the sidecar
	// only mounts this leaf directory, so the socket path resolves to the
	// same absolute path on both sides. Mounting the directory (not the
	// socket file) lets the sidecar reconnect after the agent recreates the
	// socket inode on restart.
	AuditNetworkProxySocketDir = "/var/run/varmor/audit/als"

	// AuditNetworkProxySocketPath is the ALS Unix domain socket path as seen
	// inside the sidecar; it equals the Envoy CDS cluster pipe.path and the
	// agent's listen path.
	AuditNetworkProxySocketPath = "/var/run/varmor/audit/als/als.sock"

	// AuditNetworkProxyVolumeName is the name of the hostPath volume that
	// projects AuditNetworkProxySocketDir into the proxy sidecar.
	AuditNetworkProxyVolumeName = "varmor-network-proxy-audit-als"

	// AuditNetworkProxyALSBufferFlushInterval bounds how long the injected
	// sidecar's Envoy buffers gRPC access-log entries before flushing them to
	// the agent's ALS server (e.g. "1s"). It is read by the renderer and
	// emitted into each access_log common_config. An empty value omits the
	// field so Envoy applies its own default.
	AuditNetworkProxyALSBufferFlushInterval = os.Getenv("AUDIT_NETWORK_PROXY_ALS_BUFFER_FLUSH_INTERVAL")

	// AuditNetworkProxyALSBufferSizeBytes bounds the sidecar's in-memory
	// access-log buffer. Once exceeded Envoy flushes (or drops) rather than
	// growing without bound, so audit load can never back-pressure egress
	// forwarding. A zero value omits the field.
	AuditNetworkProxyALSBufferSizeBytes = getAuditNetworkProxyALSBufferSizeBytes()
)

// CreateClientConfig creates client config and applies rate limit QPS and burst
func CreateClientConfig(kubeconfig string, qps float64, burst int, log logr.Logger) (*rest.Config, error) {
	logger := log.WithName("CreateClientConfig")

	clientConfig, err := createClientConfig(kubeconfig, logger)
	if err != nil {
		return nil, err
	}

	if qps > math.MaxFloat32 {
		return nil, fmt.Errorf("client rate limit QPS must not be higher than %e", math.MaxFloat32)
	}

	if qps != 0 {
		clientConfig.QPS = float32(qps)
	}

	if burst != 0 {
		clientConfig.Burst = burst
	}

	return clientConfig, nil
}

// createClientConfig creates client config
func createClientConfig(kubeconfig string, log logr.Logger) (*rest.Config, error) {
	if kubeconfig == "" {
		log.Info("Using in-cluster configuration")
		return rest.InClusterConfig()
	}
	log.Info("Using specified kubeconfig", "kubeconfig", kubeconfig)
	return clientcmd.BuildConfigFromFlags("", kubeconfig)
}

func getPodName() string {
	name := os.Getenv("POD_NAME")
	if name == "" {
		name, _ = os.Hostname()
	}
	return name
}

func getPodNamespace() string {
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		return "varmor"
	}
	return ns
}

// getVarmorNamespace returns the namespace where the vArmor components are
// deployed, which is what varmorNamespace in the audit metadata must reflect.
//
// It cannot simply reuse getPodNamespace() (POD_NAMESPACE): that env var is
// context-dependent. In the agent-centralized (runc) path the auditor runs in
// the varmor-agent DaemonSet, so POD_NAMESPACE is the vArmor namespace and is
// correct. In the in-sidecar (kata/micro-VM) path the auditor runs inside the
// business Pod's sidecar, where POD_NAMESPACE is the workload namespace (e.g.
// "demo") injected via the Downward API - not the vArmor namespace. The
// manager therefore injects an explicit VARMOR_NAMESPACE env (its own
// component namespace) into the sidecar; we prefer it here and fall back to
// POD_NAMESPACE for the agent path where VARMOR_NAMESPACE is unset.
func getVarmorNamespace() string {
	if ns := os.Getenv("VARMOR_NAMESPACE"); ns != "" {
		return ns
	}
	return getPodNamespace()
}

func getAgentReadinessPort() int {
	readinessPort := os.Getenv("AGENT_READINESS_PORT")
	if readinessPort != "" {
		port, err := strconv.Atoi(readinessPort)
		if err == nil && port > 1024 && port <= 65535 {
			return port
		}
	}
	return 9580
}

func getClassifierServicePort() int {
	port := os.Getenv("CLASSIFIER_SERVICE_PORT")
	if port != "" {
		port, err := strconv.Atoi(port)
		if err == nil && port > 1024 && port <= 65535 {
			return port
		}
	}
	return 5000
}

func getStatusServicePort() int {
	port := os.Getenv("STATUS_SERVICE_PORT")
	if port != "" {
		port, err := strconv.Atoi(port)
		if err == nil && port > 1024 && port <= 65535 {
			return port
		}
	}
	return 8080
}

func getWebhookServicePort() int {
	port := os.Getenv("WEBHOOK_SERVICE_PORT")
	if port != "" {
		port, err := strconv.Atoi(port)
		if err == nil && port > 1024 && port <= 65535 {
			return port
		}
	}
	return 3443
}

func getMetricsServicePort() int {
	port := os.Getenv("METRICS_SERVICE_PORT")
	if port != "" {
		port, err := strconv.Atoi(port)
		if err == nil && port > 1024 && port <= 65535 {
			return port
		}
	}
	return 8081
}

func loadAuditEventMetadata() map[string]interface{} {
	metadata := make(map[string]interface{})
	s := os.Getenv("AUDIT_EVENT_METADATA")
	if s != "" {
		json.Unmarshal([]byte(s), &metadata)
	}
	// JSON null replaces the allocated map with nil.
	if metadata == nil {
		metadata = make(map[string]interface{})
	}
	metadata["varmorNamespace"] = getVarmorNamespace()
	return metadata
}

// getAuditNetworkProxyALSBufferSizeBytes reads the optional ALS buffer size
// (AUDIT_NETWORK_PROXY_ALS_BUFFER_SIZE_BYTES) wired from
// audit.networkProxy.envoyAlsBuffer.bufferSizeBytes. A missing, malformed or
// non-positive value yields 0, which makes the renderer omit the field and let
// Envoy apply its own default.
func getAuditNetworkProxyALSBufferSizeBytes() uint32 {
	s := os.Getenv("AUDIT_NETWORK_PROXY_ALS_BUFFER_SIZE_BYTES")
	if s == "" {
		return 0
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(v)
}
