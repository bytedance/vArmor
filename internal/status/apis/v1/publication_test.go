// Copyright 2022-2023 vArmor Authors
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

package statusmanagerv1

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	common "github.com/bytedance/vArmor/internal/status/common"
	errors "k8s.io/apimachinery/pkg/api/errors"
	kt "k8s.io/client-go/testing"

	v "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	cfg "github.com/bytedance/vArmor/internal/config"
	profile "github.com/bytedance/vArmor/internal/profile"
	it "github.com/bytedance/vArmor/internal/types"
	fake "github.com/bytedance/vArmor/pkg/client/clientset/versioned/fake"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func TestExistingProfileAfterFailedReenable(t *testing.T) {
	for _, cluster := range []bool{false, true} {
		t.Run(map[bool]string{false: "namespaced", true: "cluster"}[cluster], func(t *testing.T) {
			previous := cfg.NetworkProxyEnforcerEnabled
			cfg.NetworkProxyEnforcerEnabled = true
			t.Cleanup(func() { cfg.NetworkProxyEnforcerEnabled = previous })
			ns, key := "default", "default/p"
			if cluster {
				ns, key = cfg.Namespace, "p"
			}
			spec := v.VarmorPolicySpec{Policy: v.Policy{Enforcer: "NetworkProxy", Mode: v.AlwaysAllowMode}}
			status := v.VarmorPolicyStatus{Phase: v.VarmorPolicyError, Conditions: []v.VarmorPolicyCondition{{Type: v.VarmorPolicyUpdated, Status: core.ConditionFalse, Reason: "Error", Message: "referenced Secret not found"}}}
			metadata := meta.ObjectMeta{Name: "p", Namespace: ns, UID: "policy-uid", Generation: 2}
			ownerKind := "VarmorPolicy"
			var policy runtime.Object = &v.VarmorPolicy{ObjectMeta: metadata, Spec: spec, Status: status}
			if cluster {
				metadata.Namespace = ""
				ownerKind = "VarmorClusterPolicy"
				policy = &v.VarmorClusterPolicy{ObjectMeta: metadata, Spec: spec, Status: status}
			}
			ap := &v.ArmorProfile{ObjectMeta: meta.ObjectMeta{Name: profile.GenerateArmorProfileName(ns, "p", cluster), Namespace: ns, UID: "older-profile", Generation: 1,
				OwnerReferences: []meta.OwnerReference{*meta.NewControllerRef(&metadata, v.SchemeGroupVersion.WithKind(ownerKind))}}}
			m := newPeriodicStatusTestManager(0, 0)
			m.desiredNumber = 1
			m.statusUpdateCycle = time.Hour
			m.varmorInterface = fake.NewSimpleClientset(ap, policy).CrdV1beta1()
			m.policyStatuses[key] = it.PolicyStatus{SuccessedNumber: 1, NodeMessages: map[string]string{"node": string(v.ArmorProfileReady)}}
			reconcileTestStatus(m, key)
			if cluster {
				p, e := m.varmorInterface.VarmorClusterPolicies().Get(context.Background(), "p", meta.GetOptions{})
				require.NoError(t, e)
				status = p.Status
			} else {
				p, e := m.varmorInterface.VarmorPolicies(ns).Get(context.Background(), "p", meta.GetOptions{})
				require.NoError(t, e)
				status = p.Status
			}
			t.Logf("ready=%t phase=%s conditions=%v", status.Ready, status.Phase, status.Conditions)
			require.False(t, status.Ready, "failed update must not be advertised as protecting")
			require.Equal(t, v.VarmorPolicyError, status.Phase)
			require.True(t, slices.ContainsFunc(status.Conditions, func(c v.VarmorPolicyCondition) bool {
				return c.Type == v.VarmorPolicyUpdated && c.Status == core.ConditionFalse && c.Reason == "Error" && c.Message == "referenced Secret not found"
			}))
		})
	}
}

func TestPublicationFailureArrivingDuringReadyConflict(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cluster bool
		phase   v.VarmorPolicyPhase
		reason  string
	}{
		{"namespaced failure", false, v.VarmorPolicyError, "Error"},
		{"cluster failure", true, v.VarmorPolicyError, "Error"},
		{"cluster rejection", true, v.VarmorPolicyProtecting, "Forbidden"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := meta.ObjectMeta{Name: "example", Namespace: "workload", UID: "policy", Generation: 2, ResourceVersion: "1"}
			if tc.cluster {
				original.Namespace = ""
			}
			fresh := original
			fresh.ResourceVersion = "2"
			status := v.VarmorPolicyStatus{Phase: tc.phase, Conditions: []v.VarmorPolicyCondition{{Type: v.VarmorPolicyUpdated, Status: core.ConditionFalse, Reason: tc.reason}}}
			var obj runtime.Object = &v.VarmorPolicy{ObjectMeta: fresh, Status: status}
			if tc.cluster {
				obj = &v.VarmorClusterPolicy{ObjectMeta: fresh, Status: status}
			}
			client := fake.NewSimpleClientset(obj)
			attempts := 0
			client.PrependReactor("update", "*", func(a kt.Action) (bool, runtime.Object, error) {
				attempts++
				if attempts == 1 {
					return true, nil, errors.NewConflict(a.GetResource().GroupResource(), original.Name, fmt.Errorf("concurrent controller status"))
				}
				return false, nil, nil
			})
			cr := client.CrdV1beta1()
			if tc.cluster {
				require.NoError(t, common.UpdateVarmorClusterPolicyStatus(cr, &v.VarmorClusterPolicy{ObjectMeta: original}, "", true, v.VarmorPolicyProtecting, v.VarmorPolicyReady, core.ConditionTrue, "AllAgentsReady", ""))
			} else {
				require.NoError(t, common.UpdateVarmorPolicyStatus(cr, &v.VarmorPolicy{ObjectMeta: original}, "", true, v.VarmorPolicyProtecting, v.VarmorPolicyReady, core.ConditionTrue, "AllAgentsReady", ""))
			}
			require.Equal(t, 1, attempts)
		})
	}
}

func TestForbiddenClusterUpdateSurvivesPeriodicRefresh(t *testing.T) {
	for _, phase := range []v.VarmorPolicyPhase{v.VarmorPolicyProtecting, v.VarmorPolicyModeling} {
		t.Run(string(phase), func(t *testing.T) {
			policy := &v.VarmorClusterPolicy{
				ObjectMeta: meta.ObjectMeta{Name: "example", UID: "owner", Generation: 2},
				Spec:       v.VarmorPolicySpec{Policy: v.Policy{Enforcer: "Seccomp", Mode: v.AlwaysAllowMode}},
				Status: v.VarmorPolicyStatus{Phase: phase, Conditions: []v.VarmorPolicyCondition{
					{Type: v.VarmorPolicyUpdated, Status: core.ConditionFalse, Reason: "Forbidden"},
					{Type: v.VarmorPolicyReady, Status: core.ConditionFalse, Reason: "ProfilePublicationFailed"},
				}},
			}
			ap := &v.ArmorProfile{ObjectMeta: meta.ObjectMeta{
				Name: profile.GenerateArmorProfileName(cfg.Namespace, policy.Name, true), Namespace: cfg.Namespace,
				OwnerReferences: []meta.OwnerReference{*meta.NewControllerRef(policy, v.SchemeGroupVersion.WithKind("VarmorClusterPolicy"))},
			}}
			m := newPeriodicStatusTestManager(1, 0)
			m.varmorInterface = fake.NewSimpleClientset(policy, ap).CrdV1beta1()
			m.statusUpdateCycle = time.Hour
			m.policyStatuses[policy.Name] = it.PolicyStatus{NodeMessages: map[string]string{"node": string(v.ArmorProfileReady)}}
			refresh := func() {
				t.Helper()
				refreshStatusWithoutConsumer(t, m)
				runStatusBatch(t, m)
				batch := m.UpdateStatusCh
				require.Len(t, batch, 1)
				key := <-batch
				require.Equal(t, policy.Name, key)
				m.UpdateStatusCh = make(chan string)
				reconcileTestStatus(m, key)
				m.UpdateStatusCh = batch
			}

			policies := m.varmorInterface.VarmorClusterPolicies()
			for range 2 {
				refresh()
				got, err := policies.Get(t.Context(), policy.Name, meta.GetOptions{})
				require.NoError(t, err)
				require.Equal(t, policy.Status, got.Status)
				loaded, err := m.varmorInterface.ArmorProfiles(ap.Namespace).Get(t.Context(), ap.Name, meta.GetOptions{})
				require.NoError(t, err)
				require.EqualValues(t, 1, loaded.Status.DesiredNumberLoaded)
				require.EqualValues(t, 1, loaded.Status.CurrentNumberLoaded)
			}

			// After the controller accepts the corrected spec, the next refresh can report Ready.
			current, err := policies.Get(t.Context(), policy.Name, meta.GetOptions{})
			require.NoError(t, err)
			require.NoError(t, common.UpdateVarmorClusterPolicyStatus(m.varmorInterface, current, ap.Name, false,
				v.VarmorPolicyPending, v.VarmorPolicyUpdated, core.ConditionTrue, "", ""))
			refresh()
			recovered, err := policies.Get(t.Context(), policy.Name, meta.GetOptions{})
			require.NoError(t, err)
			require.True(t, recovered.Status.Ready)
			require.Equal(t, v.VarmorPolicyProtecting, recovered.Status.Phase)
		})
	}
}

// An agent can report the old profile before the policy controller records
// its validation failure. That report should not mark the policy ready.
func TestBPFExclusive_PreviousProfileReport(t *testing.T) {
	for _, kind := range []string{"VarmorPolicy", "VarmorClusterPolicy"} {
		t.Run(kind, func(t *testing.T) {
			const name = "example"
			ns, key := "default", "default/"+name
			spec := v.VarmorPolicySpec{
				Target: v.Target{Kind: "Deployment", Name: "demo"},
				Policy: v.Policy{Enforcer: "AppArmorBPF", Mode: v.AlwaysAllowMode},
			}
			var obj runtime.Object = &v.VarmorPolicy{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: ns}, Spec: spec}
			cluster := kind == "VarmorClusterPolicy"
			if cluster {
				ns, key = cfg.Namespace, name
				obj = &v.VarmorClusterPolicy{ObjectMeta: meta.ObjectMeta{Name: name}, Spec: spec}
			}
			ap := &v.ArmorProfile{ObjectMeta: meta.ObjectMeta{Name: profile.GenerateArmorProfileName(ns, name, cluster), Namespace: ns}}
			ap.Spec.Profile.Enforcer = spec.Policy.Enforcer
			client := fake.NewSimpleClientset(obj, ap)
			m := newPeriodicStatusTestManager(0, 0)
			m.varmorInterface = client.CrdV1beta1()
			m.desiredNumber = 1
			m.statusUpdateCycle = time.Hour
			m.policyStatuses[key] = it.PolicyStatus{SuccessedNumber: 1, NodeMessages: map[string]string{"node": string(v.ArmorProfileReady)}}
			for _, exclusive := range []bool{true, false} {
				m.bpfExclusiveMode = exclusive
				reconcileTestStatus(m, key)
				if cluster {
					p, err := m.varmorInterface.VarmorClusterPolicies().Get(t.Context(), name, meta.GetOptions{})
					require.NoError(t, err)
					require.Equal(t, !exclusive, p.Status.Ready)
				} else {
					p, err := m.varmorInterface.VarmorPolicies(ns).Get(t.Context(), name, meta.GetOptions{})
					require.NoError(t, err)
					require.Equal(t, !exclusive, p.Status.Ready)
				}
			}
		})
	}
}
