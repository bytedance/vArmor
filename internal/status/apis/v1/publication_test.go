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
	for _, cluster := range []bool{false, true} {
		t.Run(fmt.Sprintf("cluster=%t", cluster), func(t *testing.T) {
			original := meta.ObjectMeta{Name: "example", Namespace: "workload", UID: "policy", Generation: 2, ResourceVersion: "1"}
			if cluster {
				original.Namespace = ""
			}
			fresh := original
			fresh.ResourceVersion = "2"
			status := v.VarmorPolicyStatus{Phase: v.VarmorPolicyError, Conditions: []v.VarmorPolicyCondition{{Type: v.VarmorPolicyUpdated, Status: core.ConditionFalse, Reason: "Error", Message: "missing Secret"}}}
			var obj runtime.Object = &v.VarmorPolicy{ObjectMeta: fresh, Status: status}
			if cluster {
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
			if cluster {
				require.NoError(t, common.UpdateVarmorClusterPolicyStatus(cr, &v.VarmorClusterPolicy{ObjectMeta: original}, "", true, v.VarmorPolicyProtecting, v.VarmorPolicyReady, core.ConditionTrue, "AllAgentsReady", ""))
			} else {
				require.NoError(t, common.UpdateVarmorPolicyStatus(cr, &v.VarmorPolicy{ObjectMeta: original}, "", true, v.VarmorPolicyProtecting, v.VarmorPolicyReady, core.ConditionTrue, "AllAgentsReady", ""))
			}
			require.Equal(t, 1, attempts)
		})
	}
}
