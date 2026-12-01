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

	profile "github.com/bytedance/vArmor/internal/profile"

	v "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	common "github.com/bytedance/vArmor/internal/status/common"
	it "github.com/bytedance/vArmor/internal/types"
	fake "github.com/bytedance/vArmor/pkg/client/clientset/versioned/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	errors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	kt "k8s.io/client-go/testing"
)

func TestConflict(t *testing.T) {
	for _, kind := range []string{"policy", "clusterpolicy", "profile"} {
		for _, change := range []string{"resourceVersion", "generation", "uid"} {
			t.Run(kind+"/"+change, func(t *testing.T) {
				before := meta.ObjectMeta{Name: "p", Namespace: "default", UID: "original", Generation: 1, ResourceVersion: "10"}
				after := *before.DeepCopy()
				after.ResourceVersion = "12"
				switch change {
				case "uid":
					after.UID = "replacement"
				case "generation":
					after.Generation++
				}
				if kind == "clusterpolicy" {
					before.Namespace = ""
					after.Namespace = ""
				}
				preserved := v.VarmorPolicyCondition{Type: v.VarmorPolicyCreated, Status: core.ConditionTrue, Reason: "ControllerAccepted", Message: "written after the original GET"}
				policyBefore := v.VarmorPolicyStatus{Phase: v.VarmorPolicyPending, ProfileName: "current-profile", Conditions: []v.VarmorPolicyCondition{preserved}}
				profileBefore := v.ArmorProfileStatus{DesiredNumberLoaded: 3, CurrentNumberLoaded: 2, Conditions: []v.ArmorProfileCondition{{NodeName: "third", Type: v.ArmorProfileReady, Status: core.ConditionFalse, Message: "delayed"}}}
				var obj runtime.Object
				switch kind {
				case "policy":
					obj = &v.VarmorPolicy{ObjectMeta: after, Status: policyBefore}
				case "clusterpolicy":
					obj = &v.VarmorClusterPolicy{ObjectMeta: after, Status: policyBefore}
				case "profile":
					obj = &v.ArmorProfile{ObjectMeta: after, Status: profileBefore}
				}
				store := fake.NewSimpleClientset(obj)
				attempts := 0
				store.PrependReactor("update", "*", func(a kt.Action) (bool, runtime.Object, error) {
					if a.GetSubresource() == "status" {
						attempts++
						if attempts == 1 {
							return true, nil, errors.NewConflict(schema.GroupResource{Resource: a.GetResource().Resource}, "p", fmt.Errorf("stale resourceVersion"))
						}
					}
					return false, nil, nil
				})
				cr := store.CrdV1beta1()
				ctx := context.Background()
				var policyAfter v.VarmorPolicyStatus
				var profileAfter v.ArmorProfileStatus
				var writeErr error
				switch kind {
				case "policy":
					writeErr = common.UpdateVarmorPolicyStatus(cr, &v.VarmorPolicy{ObjectMeta: before}, "", true, v.VarmorPolicyProtecting, v.VarmorPolicyReady, core.ConditionTrue, "AllAgentsReady", "")
					saved, err := cr.VarmorPolicies(after.Namespace).Get(ctx, after.Name, meta.GetOptions{})
					require.NoError(t, err)
					policyAfter = saved.Status
				case "clusterpolicy":
					writeErr = common.UpdateVarmorClusterPolicyStatus(cr, &v.VarmorClusterPolicy{ObjectMeta: before}, "", true, v.VarmorPolicyProtecting, v.VarmorPolicyReady, core.ConditionTrue, "AllAgentsReady", "")
					saved, err := cr.VarmorClusterPolicies().Get(ctx, after.Name, meta.GetOptions{})
					require.NoError(t, err)
					policyAfter = saved.Status
				case "profile":
					writeErr = common.UpdateArmorProfileStatus(cr, &v.ArmorProfile{ObjectMeta: before}, &it.PolicyStatus{SuccessedNumber: 1}, 1)
					saved, err := cr.ArmorProfiles(after.Namespace).Get(ctx, after.Name, meta.GetOptions{})
					require.NoError(t, err)
					profileAfter = saved.Status
				}
				t.Logf("status attempts=%d error=%v", attempts, writeErr)
				if change != "resourceVersion" {
					assert.Equal(t, 1, attempts, "only the rejected initial PUT is allowed")
					if kind == "profile" {
						assert.Equal(t, profileBefore, profileAfter)
					} else {
						assert.Equal(t, policyBefore, policyAfter)
					}
					return
				}
				require.NoError(t, writeErr)
				require.Equal(t, 2, attempts)
				if kind == "profile" {
					require.Equal(t, v.ArmorProfileStatus{CurrentNumberLoaded: 1, DesiredNumberLoaded: 1}, profileAfter)
					return
				}
				require.Equal(t, policyBefore.ProfileName, policyAfter.ProfileName)
				require.True(t, policyAfter.Ready)
				require.Equal(t, v.VarmorPolicyProtecting, policyAfter.Phase)
				require.Len(t, policyAfter.Conditions, 2)
				require.Contains(t, policyAfter.Conditions, preserved)
				require.True(t, slices.ContainsFunc(policyAfter.Conditions, func(c v.VarmorPolicyCondition) bool {
					return c.Type == v.VarmorPolicyReady && c.Status == core.ConditionTrue && c.Reason == "AllAgentsReady"
				}))
			})
		}
	}
}

func TestDiscardedProfileStatusDoesNotMarkPolicyReady(t *testing.T) {
	for _, scenario := range []string{"profile-spec-changed", "policy-replaced"} {
		t.Run(scenario, func(t *testing.T) {
			const ns, name = "default", "p"
			metaPolicy := meta.ObjectMeta{Name: name, Namespace: ns, UID: "policy"}
			owner := meta.NewControllerRef(&metaPolicy, v.SchemeGroupVersion.WithKind("VarmorPolicy"))
			if scenario == "policy-replaced" {
				metaPolicy.UID = "replacement"
			}
			vp := &v.VarmorPolicy{ObjectMeta: metaPolicy}
			ap := &v.ArmorProfile{ObjectMeta: meta.ObjectMeta{Name: profile.GenerateArmorProfileName(ns, name, false), Namespace: ns, UID: "ap", Generation: 1, OwnerReferences: []meta.OwnerReference{*owner}}}
			c := fake.NewSimpleClientset(vp, ap)
			if scenario == "profile-spec-changed" {
				c.PrependReactor("update", "armorprofiles", func(a kt.Action) (bool, runtime.Object, error) {
					newer := ap.DeepCopy()
					newer.Generation++
					require.NoError(t, c.Tracker().Update(a.GetResource(), newer, ns))
					return true, nil, errors.NewConflict(a.GetResource().GroupResource(), ap.Name, fmt.Errorf("profile changed"))
				})
			}
			m := newPeriodicStatusTestManager(0, 0)
			m.statusUpdateCycle = time.Hour
			m.desiredNumber = 1
			m.varmorInterface = c.CrdV1beta1()
			m.policyStatuses[ns+"/"+name] = it.PolicyStatus{SuccessedNumber: 1}
			reconcileTestStatus(m, ns+"/"+name)
			policy, err := m.varmorInterface.VarmorPolicies(ns).Get(t.Context(), name, meta.GetOptions{})
			require.NoError(t, err)
			require.Equal(t, vp.Status, policy.Status)
		})
	}
}
