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
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	"github.com/bytedance/vArmor/internal/config"
	statusmanager "github.com/bytedance/vArmor/internal/status/apis/v1"
	"github.com/bytedance/vArmor/internal/status/common"
	fake "github.com/bytedance/vArmor/pkg/client/clientset/versioned/fake"
	"github.com/bytedance/vArmor/pkg/workload/workloadtest"
)

func TestNetworkProxyGateReconcile(t *testing.T) {
	previous := config.NetworkProxyEnforcerEnabled
	config.NetworkProxyEnforcerEnabled = false
	t.Cleanup(func() { config.NetworkProxyEnforcerEnabled = previous })
	ctx := context.Background()
	for _, cluster := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster=%t", cluster), func(t *testing.T) {
			meta := metav1.ObjectMeta{Name: "demo", Namespace: "workload", UID: "owner"}
			mitm := &varmor.MITMConfig{
				Domains: []string{"example.test"},
				HeaderMutations: []varmor.HeaderMutation{{
					Domain:  "example.test",
					Headers: []varmor.HeaderAction{{Name: "X-Test", SecretRef: &varmor.SecretKeyRef{Name: "absent", Key: "value"}}},
				}},
			}
			spec := varmor.VarmorPolicySpec{
				Target: varmor.Target{Kind: "Pod", Name: "demo"},
				Policy: varmor.Policy{
					Enforcer: "AppArmor", Mode: varmor.AlwaysAllowMode,
					NetworkProxyConfig: &varmor.NetworkProxyConfig{MITM: mitm},
				},
			}
			cr := fake.NewSimpleClientset().CrdV1beta1()
			manager := &statusmanager.StatusManager{DeleteCh: make(chan string, 1), UpdateStatusCh: make(chan string, 1)}
			reg := workloadtest.NewRegistry(t)
			// The nil Kubernetes client makes any namespace or Secret request fail the test.
			// CR operations, including profile finalizer cleanup, go through the separate fake CR client.
			pc := PolicyController{varmorInterface: cr, statusManager: manager, egressCacheMutex: &sync.RWMutex{}, workloadRegistry: reg}
			cc := ClusterPolicyController{varmorInterface: cr, statusManager: manager, egressCacheMutex: &sync.RWMutex{}, workloadRegistry: reg}
			reconcile := func() error { return pc.syncPolicy("workload/demo") }
			var disablePolicy, reportReady, remove func() error
			var readStatus func() varmor.VarmorPolicyStatus
			if cluster {
				meta.Namespace = ""
				policies := cr.VarmorClusterPolicies()
				_, err := policies.Create(ctx, &varmor.VarmorClusterPolicy{ObjectMeta: meta, Spec: spec}, metav1.CreateOptions{})
				require.NoError(t, err)
				get := func() *varmor.VarmorClusterPolicy {
					p, err := policies.Get(ctx, meta.Name, metav1.GetOptions{})
					require.NoError(t, err)
					return p
				}
				disablePolicy = func() error {
					p := get()
					p.Spec.Policy.Enforcer = "AppArmorNetworkProxy"
					_, err := policies.Update(ctx, p, metav1.UpdateOptions{})
					return err
				}
				reportReady = func() error {
					return common.UpdateVarmorClusterPolicyStatus(cr, get(), "", true, varmor.VarmorPolicyProtecting, varmor.VarmorPolicyReady, corev1.ConditionTrue, "AllAgentsReady", "")
				}
				readStatus = func() varmor.VarmorPolicyStatus { return get().Status }
				remove = func() error { return policies.Delete(ctx, meta.Name, metav1.DeleteOptions{}) }
				reconcile = func() error { return cc.syncClusterPolicy("demo") }
			} else {
				policies := cr.VarmorPolicies(meta.Namespace)
				_, err := policies.Create(ctx, &varmor.VarmorPolicy{ObjectMeta: meta, Spec: spec}, metav1.CreateOptions{})
				require.NoError(t, err)
				get := func() *varmor.VarmorPolicy {
					p, err := policies.Get(ctx, meta.Name, metav1.GetOptions{})
					require.NoError(t, err)
					return p
				}
				disablePolicy = func() error {
					p := get()
					p.Spec.Policy.Enforcer = "AppArmorNetworkProxy"
					_, err := policies.Update(ctx, p, metav1.UpdateOptions{})
					return err
				}
				reportReady = func() error {
					return common.UpdateVarmorPolicyStatus(cr, get(), "", true, varmor.VarmorPolicyProtecting, varmor.VarmorPolicyReady, corev1.ConditionTrue, "AllAgentsReady", "")
				}
				readStatus = func() varmor.VarmorPolicyStatus { return get().Status }
				remove = func() error { return policies.Delete(ctx, meta.Name, metav1.DeleteOptions{}) }
			}
			require.NoError(t, reconcile())
			require.NoError(t, reconcile()) // restart with an existing AppArmor profile
			profiles, err := cr.ArmorProfiles("").List(ctx, metav1.ListOptions{})
			require.NoError(t, err)
			require.Len(t, profiles.Items, 1)
			profile := profiles.Items[0]
			require.Equal(t, "AppArmor", profile.Spec.Profile.Enforcer)
			require.NoError(t, disablePolicy()) // simulate a write while the validating webhook was unavailable
			require.NoError(t, reconcile())
			require.NoError(t, reportReady())
			s := readStatus()
			require.False(t, s.Ready)
			require.Equal(t, varmor.VarmorPolicyError, s.Phase)
			require.Equal(t, config.NetworkProxyDisabledReason, s.Conditions[len(s.Conditions)-1].Reason)
			require.NoError(t, remove())
			require.NoError(t, reconcile())
			cleaned, err := cr.ArmorProfiles(profile.Namespace).Get(ctx, profile.Name, metav1.GetOptions{})
			require.NoError(t, err)
			require.Empty(t, cleaned.Finalizers)
		})
	}
}

func TestNetworkProxyGate_ReenableWithMissingSecret(t *testing.T) {
	previous := config.NetworkProxyEnforcerEnabled
	t.Cleanup(func() { config.NetworkProxyEnforcerEnabled = previous })

	ctx := context.Background()
	const namespace = "workload"
	spec := varmor.VarmorPolicySpec{
		Target: varmor.Target{Kind: "Pod", Name: "demo"},
		Policy: varmor.Policy{
			Enforcer: "NetworkProxy", Mode: varmor.AlwaysAllowMode,
			NetworkProxyConfig: &varmor.NetworkProxyConfig{MITM: &varmor.MITMConfig{
				Domains: []string{"example.test"},
				HeaderMutations: []varmor.HeaderMutation{{Domain: "example.test", Headers: []varmor.HeaderAction{
					{Name: "X-Test", SecretRef: &varmor.SecretKeyRef{Name: "absent", Key: "value"}},
				}}},
			}},
		},
	}
	cr := fake.NewSimpleClientset(
		&varmor.VarmorPolicy{ObjectMeta: metav1.ObjectMeta{Name: "demo", Namespace: namespace}, Spec: spec},
		&varmor.VarmorClusterPolicy{ObjectMeta: metav1.ObjectMeta{Name: "demo"}, Spec: spec},
	).CrdV1beta1()
	client, _ := newMITMSecretTestClient(t, namespace)
	reg := workloadtest.NewRegistry(t)
	pc := PolicyController{varmorInterface: cr, kubeClient: client, workloadRegistry: reg}
	cc := ClusterPolicyController{varmorInterface: cr, kubeClient: client, workloadRegistry: reg}

	for _, enabled := range []bool{false, true} {
		config.NetworkProxyEnforcerEnabled = enabled
		require.NoError(t, pc.syncPolicy(namespace+"/demo"))
		require.NoError(t, cc.syncClusterPolicy("demo"))
		vp, err := cr.VarmorPolicies(namespace).Get(ctx, "demo", metav1.GetOptions{})
		require.NoError(t, err)
		vcp, err := cr.VarmorClusterPolicies().Get(ctx, "demo", metav1.GetOptions{})
		require.NoError(t, err)
		for scope, status := range map[string]varmor.VarmorPolicyStatus{"namespace": vp.Status, "cluster": vcp.Status} {
			require.False(t, status.Ready, scope)
			require.Equal(t, varmor.VarmorPolicyError, status.Phase, scope)
			if enabled {
				require.Len(t, status.Conditions, 2, scope)
				failure := requirePolicyCondition(t, &status, varmor.VarmorPolicyCreated, corev1.ConditionFalse, "Error")
				require.Contains(t, failure.Message, "secret workload/absent not found", scope)
				requirePolicyCondition(t, &status, varmor.VarmorPolicyReady, corev1.ConditionFalse, "ProfilePublicationFailed")
			} else {
				require.Len(t, status.Conditions, 1, scope)
				requirePolicyCondition(t, &status, varmor.VarmorPolicyReady, corev1.ConditionFalse, config.NetworkProxyDisabledReason)
			}
		}
	}
}
