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
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	"github.com/bytedance/vArmor/internal/config"
	"github.com/bytedance/vArmor/internal/policycacher"
)

func TestNetworkProxyGateAdmission(t *testing.T) {
	previous := config.NetworkProxyEnforcerEnabled
	config.NetworkProxyEnforcerEnabled = false
	t.Cleanup(func() { config.NetworkProxyEnforcerEnabled = previous })
	ws := WebhookServer{registry: testRegistry(t)}
	for _, kind := range []string{"VarmorPolicy", "VarmorClusterPolicy"} {
		policy := func(enforcer string) interface{} {
			spec := varmor.VarmorPolicySpec{Target: varmor.Target{Kind: "Pod", Name: "demo"}, Policy: varmor.Policy{Mode: varmor.AlwaysAllowMode, Enforcer: enforcer}}
			if kind == "VarmorPolicy" {
				return &varmor.VarmorPolicy{Spec: spec}
			}
			return &varmor.VarmorClusterPolicy{Spec: spec}
		}
		for _, enforcer := range []string{"NetworkProxy", "SeccompNetworkProxy", "networkproxybpf"} {
			req := &admissionv1.AdmissionRequest{Kind: metav1.GroupVersionKind{Kind: kind}, Operation: admissionv1.Create}
			proxy := policy(enforcer)
			denied := ws.validatePolicy(req, proxy, nil, logr.Discard())
			require.False(t, denied.Allowed)
			require.Equal(t, config.NetworkProxyDisabledMessage, denied.Result.Message)
			req.Operation = admissionv1.Update
			denied = ws.validatePolicy(req, proxy, policy("Seccomp"), logr.Discard())
			require.False(t, denied.Allowed)
			require.Equal(t, config.NetworkProxyDisabledMessage, denied.Result.Message)
			require.True(t, ws.validatePolicy(req, proxy, policy(enforcer), logr.Discard()).Allowed)
		}
	}
}

func TestNetworkProxyGateMutationFallback(t *testing.T) {
	previous := config.NetworkProxyEnforcerEnabled
	config.NetworkProxyEnforcerEnabled = false
	t.Cleanup(func() { config.NetworkProxyEnforcerEnabled = previous })
	for _, kind := range []string{"Pod", multiTemplateGVK.Kind} {
		target := varmor.Target{Kind: kind, Name: "cr"}
		ws := WebhookServer{
			registry: testRegistry(t), deserializer: scheme.Codecs.UniversalDeserializer(),
			policyCacher: &policycacher.PolicyCacher{
				ClusterPolicyTargets:  map[string]varmor.Target{"disabled": target},
				ClusterPolicyEnforcer: map[string]string{"disabled": "NetworkProxyBPF"},
				PolicyTargets:         map[string]varmor.Target{"default/enabled": target},
				PolicyEnforcer:        map[string]string{"default/enabled": "AppArmor"},
			},
		}
		req := &admissionv1.AdmissionRequest{
			Name: "cr", Namespace: "default", Kind: metav1.GroupVersionKind{Version: "v1", Kind: kind},
			Object: runtime.RawExtension{Raw: []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"cr"},"spec":{"containers":[{"name":"app"}]}}`)},
		}
		if kind == multiTemplateGVK.Kind {
			raw, err := json.Marshal(multiTemplateObject(t, false))
			require.NoError(t, err)
			req.Object.Raw = raw
			req.Kind.Group = multiTemplateGVK.Group
		}
		response := ws.resourceMutation(req)
		require.True(t, response.Allowed)
		require.Contains(t, string(response.Patch), "apparmor")
		require.NotContains(t, string(response.Patch), "varmor-network-proxy")
	}
}
