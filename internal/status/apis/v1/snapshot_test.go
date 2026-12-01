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
	"testing"
	"time"

	v "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	profile "github.com/bytedance/vArmor/internal/profile"
	it "github.com/bytedance/vArmor/internal/types"
	fake "github.com/bytedance/vArmor/pkg/client/clientset/versioned/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kt "k8s.io/client-go/testing"
)

func TestProfileSnapshot(t *testing.T) {
	ctx := context.Background()
	key := "default/p"
	name := profile.GenerateArmorProfileName("default", "p", false)
	ap := &v.ArmorProfile{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: "default"}}
	vp := &v.VarmorPolicy{ObjectMeta: meta.ObjectMeta{Name: "p", Namespace: "default"}, Spec: v.VarmorPolicySpec{Policy: v.Policy{Enforcer: "AppArmor", Mode: v.AlwaysAllowMode}}}
	client := fake.NewSimpleClientset(ap, vp)
	m := newPeriodicStatusTestManager(0, 0)
	m.desiredNumber = 1
	m.statusUpdateCycle = time.Hour
	m.varmorInterface = client.CrdV1beta1()
	require.NoError(t, m.updatePolicyStatus(key, &it.ProfileStatus{NodeName: "node-a", Status: it.Succeeded}))
	// A node result changes between reading the counters and constructing the API status.
	switched := false
	client.PrependReactor("get", "armorprofiles", func(a kt.Action) (bool, runtime.Object, error) {
		if switched {
			return false, nil, nil
		}
		switched = true
		err := m.updatePolicyStatus(key, &it.ProfileStatus{NodeName: "node-a", Status: it.Failed, Message: "loading failed"})
		return false, nil, err
	})
	validFailure := func(s v.ArmorProfileStatus) bool {
		return s.DesiredNumberLoaded == 1 && s.CurrentNumberLoaded == 0 && len(s.Conditions) == 1 &&
			s.Conditions[0].NodeName == "node-a" && s.Conditions[0].Message == "loading failed" &&
			s.Conditions[0].Type == v.ArmorProfileReady && s.Conditions[0].Status == core.ConditionFalse
	}
	reconcileTestStatus(m, key)
	require.True(t, switched)
	writes := 0
	for _, action := range client.Actions() {
		if action.Matches("update", "armorprofiles") && action.GetSubresource() == "status" {
			s := action.(kt.UpdateAction).GetObject().(*v.ArmorProfile).Status
			writes++
			success := s.DesiredNumberLoaded == 1 && s.CurrentNumberLoaded == 1 && len(s.Conditions) == 0
			assert.True(t, success || validFailure(s), "incoherent first-round write: %+v", s)
		}
	}
	require.Positive(t, writes)
	reconcileTestStatus(m, key)
	saved, err := m.varmorInterface.ArmorProfiles("default").Get(ctx, name, meta.GetOptions{})
	require.NoError(t, err)
	assert.True(t, validFailure(saved.Status), "latest failure must converge: %+v", saved.Status)
	policy, err := m.varmorInterface.VarmorPolicies("default").Get(ctx, "p", meta.GetOptions{})
	require.NoError(t, err)
	assert.False(t, policy.Status.Ready)
	assert.Equal(t, v.VarmorPolicyError, policy.Status.Phase)
}

func reconcileTestStatus(m *StatusManager, key string) {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); m.reconcileStatus(stop) }()
	m.UpdateStatusCh <- key
	close(stop)
	<-done
}
