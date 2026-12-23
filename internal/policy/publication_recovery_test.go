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
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kt "k8s.io/client-go/testing"

	v "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	"github.com/bytedance/vArmor/internal/config"
	"github.com/bytedance/vArmor/internal/policycacher"
	"github.com/bytedance/vArmor/internal/profile"
	statusmanager "github.com/bytedance/vArmor/internal/status/apis/v1"
	"github.com/bytedance/vArmor/internal/status/common"
	it "github.com/bytedance/vArmor/internal/types"
	fake "github.com/bytedance/vArmor/pkg/client/clientset/versioned/fake"
	"github.com/bytedance/vArmor/pkg/workload/workloadtest"
)

// kubectl wait selects the Ready condition independently of the top-level ready field.
func requirePolicyCondition(t *testing.T, policy *v.VarmorPolicyStatus, kind v.VarmorPolicyConditionType, want core.ConditionStatus, reason string) v.VarmorPolicyCondition {
	t.Helper()
	var matches []v.VarmorPolicyCondition
	for _, condition := range policy.Conditions {
		if condition.Type == kind {
			matches = append(matches, condition)
		}
	}
	require.Len(t, matches, 1)
	require.Equal(t, want, matches[0].Status)
	require.Equal(t, reason, matches[0].Reason)
	return matches[0]
}

func TestMissingSecretPublicationRecovery(t *testing.T) {
	previous := config.NetworkProxyEnforcerEnabled
	config.NetworkProxyEnforcerEnabled = true
	t.Cleanup(func() { config.NetworkProxyEnforcerEnabled = previous })
	for _, cluster := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster=%t", cluster), func(t *testing.T) {
			ctx := t.Context()
			const ns, name = "workload", "example"
			spec := v.VarmorPolicySpec{
				Target: v.Target{Kind: "Deployment", Name: name},
				Policy: v.Policy{Enforcer: "NetworkProxy", Mode: v.EnhanceProtectMode,
					EnhanceProtect: &v.EnhanceProtect{NetworkProxyRawRules: &v.NetworkProxyRules{Egress: &v.NetworkProxyEgress{DefaultAction: "allow"}}}},
			}
			metadata := meta.ObjectMeta{Name: name, Namespace: ns, UID: "policy", Generation: 1}
			kube, _ := newMITMSecretTestClient(t, ns)
			manager := &statusmanager.StatusManager{UpdateStatusCh: make(chan string, 4)}
			client := fake.NewSimpleClientset()
			cr := client.CrdV1beta1()
			registry := workloadtest.NewRegistry(t)
			policyNS, apNS, key, resource := ns, ns, ns+"/"+name, "varmorpolicies"
			var reconcile func(string) error
			var obj runtime.Object = &v.VarmorPolicy{ObjectMeta: metadata, Spec: spec}
			if cluster {
				policyNS, apNS, key, resource = "", config.Namespace, name, "varmorclusterpolicies"
				metadata.Namespace = ""
				obj = &v.VarmorClusterPolicy{ObjectMeta: metadata, Spec: spec}
				cc := ClusterPolicyController{kubeClient: kube, varmorInterface: cr, statusManager: manager, workloadRegistry: registry, egressCacheMutex: &sync.RWMutex{}}
				reconcile = cc.syncClusterPolicy
			} else {
				pc := PolicyController{kubeClient: kube, varmorInterface: cr, statusManager: manager, workloadRegistry: registry, egressCacheMutex: &sync.RWMutex{}}
				reconcile = pc.syncPolicy
			}
			require.NoError(t, client.Tracker().Add(obj))
			gvr := v.SchemeGroupVersion.WithResource(resource)
			get := func() (runtime.Object, *v.VarmorPolicySpec, *v.VarmorPolicyStatus) {
				t.Helper()
				obj, err := client.Tracker().Get(gvr, policyNS, name)
				require.NoError(t, err)
				if p, ok := obj.(*v.VarmorPolicy); ok {
					return p, &p.Spec, &p.Status
				}
				p := obj.(*v.VarmorClusterPolicy)
				return p, &p.Spec, &p.Status
			}
			apName := profile.GenerateArmorProfileName(apNS, name, cluster)
			report := func() {
				t.Helper()
				ap, err := cr.ArmorProfiles(apNS).Get(ctx, apName, meta.GetOptions{})
				require.NoError(t, err)
				require.NoError(t, common.UpdateArmorProfileStatus(cr, ap, &it.PolicyStatus{SuccessedNumber: 1}, 1))
				obj, _, _ := get()
				if cluster {
					err = common.UpdateVarmorClusterPolicyStatus(cr, obj.(*v.VarmorClusterPolicy), "", true, v.VarmorPolicyProtecting, v.VarmorPolicyReady, core.ConditionTrue, "AllAgentsReady", "")
				} else {
					err = common.UpdateVarmorPolicyStatus(cr, obj.(*v.VarmorPolicy), "", true, v.VarmorPolicyProtecting, v.VarmorPolicyReady, core.ConditionTrue, "AllAgentsReady", "")
				}
				require.NoError(t, err)
			}
			require.NoError(t, reconcile(key))
			report()
			obj, spec2, status := get()
			require.True(t, status.Ready)
			requirePolicyCondition(t, status, v.VarmorPolicyReady, core.ConditionTrue, "AllAgentsReady")
			obj.(meta.Object).SetGeneration(2)
			spec2.Policy.NetworkProxyConfig = &v.NetworkProxyConfig{MITM: &v.MITMConfig{Domains: []string{"api.example.test"},
				HeaderMutations: []v.HeaderMutation{{Domain: "api.example.test", Headers: []v.HeaderAction{{Name: "Authorization", SecretRef: &v.SecretKeyRef{Name: "credential", Key: "value"}}}}}}}
			require.NoError(t, client.Tracker().Update(gvr, obj, policyNS))
			require.NoError(t, reconcile(key))
			_, _, status = get()
			requirePolicyCondition(t, status, v.VarmorPolicyReady, core.ConditionFalse, "ProfilePublicationFailed")
			client.ClearActions()
			require.NoError(t, reconcile(key)) // still missing, with the same generation
			report()
			ap, err := cr.ArmorProfiles(apNS).Get(ctx, apName, meta.GetOptions{})
			require.NoError(t, err)
			require.EqualValues(t, 1, ap.Status.DesiredNumberLoaded)
			require.EqualValues(t, 1, ap.Status.CurrentNumberLoaded)
			_, _, status = get()
			require.Equal(t, v.VarmorPolicyError, status.Phase)
			require.False(t, status.Ready)
			requirePolicyCondition(t, status, v.VarmorPolicyReady, core.ConditionFalse, "ProfilePublicationFailed")
			requirePolicyCondition(t, status, v.VarmorPolicyUpdated, core.ConditionFalse, "Error")
			for _, a := range client.Actions() {
				if a.Matches("update", resource) && a.GetSubresource() == "status" {
					o := a.(kt.UpdateAction).GetObject()
					var written v.VarmorPolicyStatus
					if p, ok := o.(*v.VarmorPolicy); ok {
						written = p.Status
					} else {
						written = o.(*v.VarmorClusterPolicy).Status
					}
					require.Equal(t, v.VarmorPolicyError, written.Phase)
					require.False(t, written.Ready)
					requirePolicyCondition(t, &written, v.VarmorPolicyReady, core.ConditionFalse, "ProfilePublicationFailed")
				}
			}
			_, err = kube.CoreV1().Secrets(ns).Create(ctx, &core.Secret{ObjectMeta: meta.ObjectMeta{Name: "credential"}, Data: map[string][]byte{"value": []byte("test-value")}}, meta.CreateOptions{})
			require.NoError(t, err)
			require.NoError(t, reconcile(key))
			_, _, status = get()
			require.Equal(t, v.VarmorPolicyPending, status.Phase)
			require.False(t, status.Ready)
			for _, condition := range status.Conditions {
				require.NotEqual(t, v.VarmorPolicyReady, condition.Type, "awaiting the new agent status")
			}
			report()
			_, _, status = get()
			require.True(t, status.Ready)
			requirePolicyCondition(t, status, v.VarmorPolicyReady, core.ConditionTrue, "AllAgentsReady")
			require.Equal(t, v.VarmorPolicyProtecting, status.Phase)
		})
	}
}

func TestForbiddenClusterUpdateRecovery(t *testing.T) {
	previous := config.NetworkProxyEnforcerEnabled
	config.NetworkProxyEnforcerEnabled = false
	t.Cleanup(func() { config.NetworkProxyEnforcerEnabled = previous })
	ctx := t.Context()
	policy := &v.VarmorClusterPolicy{
		ObjectMeta: meta.ObjectMeta{Name: "example", UID: "owner", Generation: 1},
		Spec: v.VarmorPolicySpec{
			Target: v.Target{Kind: "Pod", Name: "workload"},
			Policy: v.Policy{Mode: v.AlwaysAllowMode, Enforcer: "Seccomp"},
		},
	}
	cr := fake.NewSimpleClientset(policy).CrdV1beta1()
	controller := ClusterPolicyController{
		varmorInterface: cr, workloadRegistry: workloadtest.NewRegistry(t), egressCacheMutex: &sync.RWMutex{},
		statusManager: &statusmanager.StatusManager{UpdateStatusCh: make(chan string, 1)},
	}
	read := func() *v.VarmorClusterPolicy {
		t.Helper()
		p, err := cr.VarmorClusterPolicies().Get(ctx, policy.Name, meta.GetOptions{})
		require.NoError(t, err)
		return p
	}
	setMode := func(mode v.VarmorPolicyMode) {
		t.Helper()
		p := read()
		p.Generation++
		p.Spec.Policy.Mode = mode
		_, err := cr.VarmorClusterPolicies().Update(ctx, p, meta.UpdateOptions{})
		require.NoError(t, err)
		require.NoError(t, controller.syncClusterPolicy(p.Name))
	}
	reportReady := func() {
		t.Helper()
		require.NoError(t, common.UpdateVarmorClusterPolicyStatus(cr, read(), "", true, v.VarmorPolicyProtecting,
			v.VarmorPolicyReady, core.ConditionTrue, "AllAgentsReady", ""))
	}

	require.NoError(t, controller.syncClusterPolicy(policy.Name))
	reportReady()
	setMode(v.EnhanceProtectMode) // Missing enhanceProtect settings.
	rejected := read().Status
	require.Equal(t, v.VarmorPolicyProtecting, rejected.Phase)
	require.False(t, rejected.Ready)
	requirePolicyCondition(t, &rejected, v.VarmorPolicyUpdated, core.ConditionFalse, "Forbidden")
	requirePolicyCondition(t, &rejected, v.VarmorPolicyReady, core.ConditionFalse, "ProfilePublicationFailed")

	setMode(v.AlwaysAllowMode)
	pending := read().Status
	require.Equal(t, v.VarmorPolicyPending, pending.Phase)
	require.False(t, pending.Ready)
	requirePolicyCondition(t, &pending, v.VarmorPolicyUpdated, core.ConditionTrue, "")
	reportReady()
	restored := read().Status
	require.True(t, restored.Ready)
	requirePolicyCondition(t, &restored, v.VarmorPolicyReady, core.ConditionTrue, "AllAgentsReady")
}

// Admission can be bypassed, and an existing policy can predate the flag.
// Neither controller should publish a conflicting profile in either case.
func TestBPFExclusive_ControllerValidation(t *testing.T) {
	for _, kind := range []string{"VarmorPolicy", "VarmorClusterPolicy"} {
		for _, event := range []v.VarmorPolicyConditionType{v.VarmorPolicyCreated, v.VarmorPolicyUpdated} {
			t.Run(kind+"/"+string(event), func(t *testing.T) {
				p := policyForEnforcerValidation("AppArmorBPF", kind == "VarmorClusterPolicy")
				client := fake.NewSimpleClientset(p.(runtime.Object))
				cr := client.CrdV1beta1()
				old := &v.ArmorProfile{}
				old.Spec.Profile.Enforcer = "AppArmor"
				var status v.VarmorPolicyStatus
				switch obj := p.(type) {
				case *v.VarmorPolicy:
					c := PolicyController{varmorInterface: cr, bpfExclusiveMode: true}
					if event == v.VarmorPolicyCreated {
						require.NoError(t, c.handleAddVarmorPolicy(obj, "profile"))
					} else {
						old.Spec.Target = obj.Spec.Target
						require.NoError(t, c.handleUpdateVarmorPolicy(obj, old))
					}
					got, err := cr.VarmorPolicies(obj.Namespace).Get(t.Context(), obj.Name, meta.GetOptions{})
					require.NoError(t, err)
					status = got.Status
				case *v.VarmorClusterPolicy:
					c := ClusterPolicyController{varmorInterface: cr, bpfExclusiveMode: true}
					if event == v.VarmorPolicyCreated {
						require.NoError(t, c.handleAddVarmorClusterPolicy(obj, "profile"))
					} else {
						old.Spec.Target = obj.Spec.Target
						require.NoError(t, c.handleUpdateVarmorClusterPolicy(obj, old))
					}
					got, err := cr.VarmorClusterPolicies().Get(t.Context(), obj.Name, meta.GetOptions{})
					require.NoError(t, err)
					status = got.Status
				}
				require.False(t, status.Ready)
				condition := requirePolicyCondition(t, &status, event, core.ConditionFalse, "Forbidden")
				require.Contains(t, condition.Message, "BPF exclusive mode")
				for _, a := range client.Actions() {
					require.NotEqual(t, "armorprofiles", a.GetResource().Resource)
				}
			})
		}
	}
}

// Namespace events publish Secrets independently of policy reconciliation.
// The live policy may have changed since the informer snapshot.
func TestBPFExclusive_NamespacePropagation(t *testing.T) {
	const conflict = "NetworkProxyAppArmorBPF"
	for _, tc := range []struct {
		name, cached, live string
		exclusive          bool
		writes             int32
	}{
		{"existing conflict", conflict, conflict, true, 0},
		{"new conflict", "NetworkProxy", conflict, true, 0},
		{"corrected", conflict, "NetworkProxyAppArmor", true, 1},
		{"compatible", "NetworkProxyBPF", "NetworkProxyBPF", true, 1},
		{"disabled", conflict, conflict, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const ns, name = "new", "example"
			kube, writes := newMITMSecretTestClient(t, ns)
			vcp := &v.VarmorClusterPolicy{
				ObjectMeta: meta.ObjectMeta{Name: name, UID: "owner"},
				Spec: v.VarmorPolicySpec{
					Target: v.Target{Kind: "Deployment", Name: "demo"},
					Policy: v.Policy{Mode: v.AlwaysAllowMode, Enforcer: tc.live},
				},
			}
			p := ProxyConfigPropagator{
				kubeClient:       kube,
				varmorInterface:  fake.NewSimpleClientset(vcp).CrdV1beta1(),
				bpfExclusiveMode: tc.exclusive,
				policyCacher: &policycacher.PolicyCacher{
					ClusterPolicyEnforcer: map[string]string{name: tc.cached},
					ClusterPolicyMode:     map[string]v.VarmorPolicyMode{name: v.AlwaysAllowMode},
				},
			}
			p.addNamespace(&core.Namespace{ObjectMeta: meta.ObjectMeta{Name: ns}})
			require.Equal(t, tc.writes, writes.Load())
		})
	}
}
