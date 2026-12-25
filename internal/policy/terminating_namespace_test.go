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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
	statusmanager "github.com/bytedance/vArmor/internal/status/apis/v1"
	varmorfake "github.com/bytedance/vArmor/pkg/client/clientset/versioned/fake"
	"github.com/bytedance/vArmor/pkg/workload/workloadtest"
)

// proxyNamespaceServer lists namespaces and stores Secrets. Creating a Secret in a namespace in reject
// fails like the API server: with the NamespaceTerminating cause if the value is true, else Forbidden.
type proxyNamespaceServer struct {
	mu         sync.Mutex
	namespaces []corev1.Namespace
	reject     map[string]bool
	secrets    map[string]map[string]*corev1.Secret
	creates    map[string]int
}

func (s *proxyNamespaceServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces" {
		_ = json.NewEncoder(w).Encode(&corev1.NamespaceList{Items: s.namespaces})
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/"), "/")
	if len(parts) < 2 || parts[1] != "secrets" {
		http.Error(w, "unexpected API path", http.StatusNotFound)
		return
	}
	ns, name := parts[0], parts[len(parts)-1]
	if s.secrets[ns] == nil {
		s.secrets[ns] = map[string]*corev1.Secret{}
	}
	status := metav1.Status{TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"}, Status: metav1.StatusFailure}
	var secret corev1.Secret
	switch {
	case r.Method == http.MethodGet && s.secrets[ns][name] != nil:
		_ = json.NewEncoder(w).Encode(s.secrets[ns][name])
		return
	case r.Method == http.MethodGet:
		status.Code, status.Reason = http.StatusNotFound, metav1.StatusReasonNotFound
	case json.NewDecoder(r.Body).Decode(&secret) != nil:
		http.Error(w, "invalid Secret", http.StatusBadRequest)
		return
	case r.Method == http.MethodPost:
		s.creates[ns]++
		terminating, rejected := s.reject[ns]
		if !rejected {
			break
		}
		status.Code, status.Reason, status.Message = http.StatusForbidden, metav1.StatusReasonForbidden, "secrets is forbidden"
		if terminating {
			status.Message = "unable to create new content in namespace " + ns + " because it is being terminated"
			status.Details = &metav1.StatusDetails{Causes: []metav1.StatusCause{{Type: corev1.NamespaceTerminatingCause}}}
		}
	}
	if status.Code != 0 {
		w.WriteHeader(int(status.Code))
		_ = json.NewEncoder(w).Encode(&status)
		return
	}
	s.secrets[ns][secret.Name] = secret.DeepCopy()
	_ = json.NewEncoder(w).Encode(&secret)
}

func TestSyncClusterPolicy_TerminatingNamespace(t *testing.T) {
	previous := varmorconfig.NetworkProxyEnforcerEnabled
	varmorconfig.NetworkProxyEnforcerEnabled = true
	t.Cleanup(func() { varmorconfig.NetworkProxyEnforcerEnabled = previous })

	const active, other = "active", "other"
	deleting := corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: other, DeletionTimestamp: &metav1.Time{}},
		Status: corev1.NamespaceStatus{Phase: corev1.NamespaceTerminating}}
	listedActive := corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: other}}

	testCases := []struct {
		name        string
		listed      corev1.Namespace
		terminating bool
		wantErr     bool
		wantCreates int
	}{
		{name: "terminating before listing", listed: deleting, terminating: true, wantCreates: 0},
		{name: "terminating after listing", listed: listedActive, terminating: true, wantCreates: 1},
		{name: "forbidden in active namespace", listed: listedActive, wantErr: true, wantCreates: 1},
	}

	for _, tc := range testCases {
		for _, event := range []varmor.VarmorPolicyConditionType{varmor.VarmorPolicyCreated, varmor.VarmorPolicyUpdated} {
			t.Run(tc.name+"/"+string(event), func(t *testing.T) {
				server := &proxyNamespaceServer{namespaces: []corev1.Namespace{{ObjectMeta: metav1.ObjectMeta{Name: active}}},
					reject: map[string]bool{}, secrets: map[string]map[string]*corev1.Secret{}, creates: map[string]int{}}
				httpServer := httptest.NewServer(server)
				defer httpServer.Close()
				kube, err := kubernetes.NewForConfig(&rest.Config{Host: httpServer.URL, QPS: 100, Burst: 100})
				require.NoError(t, err)

				vcp := &varmor.VarmorClusterPolicy{ObjectMeta: metav1.ObjectMeta{Name: "proxy-namespace-race", UID: "policy", Generation: 1}}
				vcp.Spec.Target = varmor.Target{Kind: "Deployment", Name: "demo"}
				vcp.Spec.Policy = varmor.Policy{Enforcer: "NetworkProxy", Mode: varmor.EnhanceProtectMode, EnhanceProtect: &varmor.EnhanceProtect{
					NetworkProxyRawRules: &varmor.NetworkProxyRules{Egress: &varmor.NetworkProxyEgress{DefaultAction: "allow"}}}}
				cr := varmorfake.NewSimpleClientset(vcp).CrdV1beta1()
				controller := ClusterPolicyController{
					kubeClient: kube, varmorInterface: cr, workloadRegistry: workloadtest.NewRegistry(t),
					egressCacheMutex: &sync.RWMutex{},
					statusManager:    &statusmanager.StatusManager{UpdateStatusCh: make(chan string, 4)},
				}
				if event == varmor.VarmorPolicyUpdated {
					// Create the policy while only the active namespace exists.
					require.NoError(t, controller.syncClusterPolicy(vcp.Name))
				}

				// Add the other namespace, and make the update path recreate the active Secret.
				server.mu.Lock()
				server.namespaces = []corev1.Namespace{tc.listed, {ObjectMeta: metav1.ObjectMeta{Name: active}}}
				server.reject[other] = tc.terminating
				server.secrets[active] = map[string]*corev1.Secret{}
				server.mu.Unlock()

				require.NoError(t, controller.syncClusterPolicy(vcp.Name))

				got, err := cr.VarmorClusterPolicies().Get(t.Context(), vcp.Name, metav1.GetOptions{})
				require.NoError(t, err)
				server.mu.Lock()
				defer server.mu.Unlock()
				assert.Equal(t, tc.wantCreates, server.creates[other])
				if tc.wantErr {
					assert.Equal(t, varmor.VarmorPolicyError, got.Status.Phase)
					condition := requirePolicyCondition(t, &got.Status, event, corev1.ConditionFalse, "Error")
					assert.Contains(t, condition.Message, "forbidden")
					return
				}
				assert.Equal(t, varmor.VarmorPolicyPending, got.Status.Phase)
				requirePolicyCondition(t, &got.Status, event, corev1.ConditionTrue, "")
				assert.Len(t, server.secrets[active], 1, "the active namespace receives the Secret")
			})
		}
	}
}
