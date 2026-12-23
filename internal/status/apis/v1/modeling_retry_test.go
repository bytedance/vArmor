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
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	v "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	apmstore "github.com/bytedance/vArmor/internal/apm"
	cfg "github.com/bytedance/vArmor/internal/config"
	profile "github.com/bytedance/vArmor/internal/profile"
	it "github.com/bytedance/vArmor/internal/types"
	fake "github.com/bytedance/vArmor/pkg/client/clientset/versioned/fake"
	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	errors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kt "k8s.io/client-go/testing"
	"k8s.io/client-go/util/workqueue"
)

func TestModelingReports(t *testing.T) {
	for _, tc := range []struct {
		name              string
		reports           []it.BehaviorData
		completed, failed int32
	}{
		{"distinct", []it.BehaviorData{{NodeName: "a", Status: it.Succeeded}, {NodeName: "b", Status: it.Succeeded}}, 2, 0},
		{"duplicate-success", []it.BehaviorData{{NodeName: "a", Status: it.Succeeded}, {NodeName: "a", Status: it.Succeeded}}, 1, 0},
		{"duplicate-failure", []it.BehaviorData{{NodeName: "a", Status: it.Failed, Message: "load failed"}, {NodeName: "a", Status: it.Failed, Message: "load failed"}}, 0, 1},
		{"recovery", []it.BehaviorData{{NodeName: "a", Status: it.Failed, Message: "load failed"}, {NodeName: "a", Status: it.Succeeded}}, 1, 0},
		{"regression", []it.BehaviorData{{NodeName: "a", Status: it.Succeeded}, {NodeName: "a", Status: it.Failed, Message: "load failed"}}, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newPeriodicStatusTestManager(0, 0)
			m.desiredNumber = 2
			m.modelingStatuses = map[string]it.ModelingStatus{}
			for _, r := range tc.reports {
				require.NoError(t, m.updateModelingStatus("default/p", &r))
			}
			s := m.modelingStatuses["default/p"]
			t.Logf("completed=%d failed=%d unique=%d", s.CompletedNumber, s.FailedNumber, len(s.NodeMessages))
			require.EqualValues(t, tc.completed, s.CompletedNumber)
			require.EqualValues(t, tc.failed, s.FailedNumber)
		})
	}
}

func TestNewModelingRound(t *testing.T) {
	m := newPeriodicStatusTestManager(0, 0)
	m.desiredNumber = 2
	m.ResetCh = make(chan string)
	m.statusUpdateCycle = time.Hour
	const key = "default/p"
	m.modelingStatuses = map[string]it.ModelingStatus{key: {
		CompletedNumber: 1, FailedNumber: 1,
		NodeMessages: map[string]string{"a": string(v.ArmorProfileModelReady), "b": "failed"},
	}}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); m.reconcileStatus(stop) }()
	m.ResetCh <- key
	close(stop)
	<-done
	s := m.modelingStatuses[key]
	t.Logf("new round completed=%d failed=%d nodes=%d", s.CompletedNumber, s.FailedNumber, len(s.NodeMessages))
	require.Zero(t, s.CompletedNumber)
	require.Zero(t, s.FailedNumber)
	require.Empty(t, s.NodeMessages)
	require.NoError(t, m.updateModelingStatus(key, &it.BehaviorData{NodeName: "a", Status: it.Succeeded}))
	require.EqualValues(t, 1, m.modelingStatuses[key].CompletedNumber)
}

func TestModelDataPersistence(t *testing.T) {
	for _, stage := range []string{"no-fault", "input", "final-profile"} {
		t.Run(stage, func(t *testing.T) {
			m := newPeriodicStatusTestManager(0, 0)
			m.desiredNumber = 1
			m.modelingStatuses = map[string]it.ModelingStatus{}
			m.UpdateModeCh = make(chan string, 3)
			client := fake.NewSimpleClientset()
			m.varmorInterface = client.CrdV1beta1()
			failOnce := stage != "no-fault"
			client.PrependReactor("update", "armorprofilemodels", func(action kt.Action) (bool, runtime.Object, error) {
				model := action.(kt.UpdateAction).GetObject().(*v.ArmorProfileModel)
				if action.GetSubresource() == "status" {
					return persistTestModelStatus(client, action)
				}
				final := model.Data.Profile.Name != ""
				if failOnce && final == (stage == "final-profile") {
					failOnce = false
					return true, nil, errors.NewServiceUnavailable("temporary storage outage")
				}
				return false, nil, nil
			})
			name := profile.GenerateArmorProfileName("default", "p", false)
			report := it.BehaviorData{Namespace: "default", ProfileName: name, NodeName: "a", Status: it.Succeeded, DynamicResult: v.DynamicResult{Seccomp: &v.Seccomp{Syscalls: []string{"read"}}}}
			var err error
			require.NotPanics(t, func() { err = m.syncData(report) }, "storage failures must return to the worker")
			require.False(t, failOnce)
			if stage == "no-fault" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.Empty(t, m.UpdateModeCh)
				require.NoError(t, m.syncData(report))
			}
			saved, err := m.varmorInterface.ArmorProfileModels("default").Get(context.Background(), name, meta.GetOptions{})
			require.NoError(t, err)
			require.EqualValues(t, 1, saved.Status.CompletedNumber)
			require.True(t, saved.Status.Ready)
			require.NotEmpty(t, saved.Data.Profile.Seccomp)
			require.Len(t, m.UpdateModeCh, 1)
		})
	}
}

func persistTestModelStatus(client *fake.Clientset, action kt.Action) (bool, runtime.Object, error) {
	model := action.(kt.UpdateAction).GetObject().(*v.ArmorProfileModel)
	current, err := client.Tracker().Get(action.GetResource(), action.GetNamespace(), model.Name)
	if err != nil {
		return true, nil, err
	}
	saved := current.(*v.ArmorProfileModel).DeepCopy()
	saved.Status = model.Status
	return true, saved, client.Tracker().Update(action.GetResource(), saved, action.GetNamespace())
}

func TestFinalModelReportQueue(t *testing.T) {
	for _, scenario := range []string{"no-fault", "last-status-failure", "duplicate-before-last"} {
		t.Run(scenario, func(t *testing.T) {
			client := fake.NewSimpleClientset()
			m := newPeriodicStatusTestManager(0, 0)
			m.desiredNumber = 2
			m.modelingStatuses = map[string]it.ModelingStatus{}
			m.UpdateModeCh = make(chan string, 8)
			m.varmorInterface = client.CrdV1beta1()
			m.dataQueue = workqueue.NewRateLimitingQueue(workqueue.DefaultControllerRateLimiter())
			t.Cleanup(m.dataQueue.ShutDown)
			failNextStatus := false
			client.PrependReactor("update", "armorprofilemodels", func(action kt.Action) (bool, runtime.Object, error) {
				if action.GetSubresource() != "status" {
					return false, nil, nil
				}
				if failNextStatus {
					failNextStatus = false
					return true, nil, errors.NewServiceUnavailable("temporary final status outage")
				}
				return persistTestModelStatus(client, action)
			})
			name := profile.GenerateArmorProfileName("default", "p", false)
			report := func(node, call string) it.BehaviorData {
				return it.BehaviorData{Namespace: "default", ProfileName: name, NodeName: node, Status: it.Succeeded, DynamicResult: v.DynamicResult{Seccomp: &v.Seccomp{Syscalls: []string{call}}}}
			}
			process := func() {
				t.Helper()
				require.Eventually(t, func() bool { return m.dataQueue.Len() > 0 }, 2*time.Second, time.Millisecond, "worker must enqueue the failed report")
				require.True(t, m.processNextDataWorkItem())
			}
			model := func() *v.ArmorProfileModel {
				t.Helper()
				saved, err := m.varmorInterface.ArmorProfileModels("default").Get(context.Background(), name, meta.GetOptions{})
				require.NoError(t, err)
				return saved
			}
			a := report("a", "getuid")
			m.dataQueue.Add(a)
			process()
			if scenario == "duplicate-before-last" {
				m.dataQueue.Add(a)
				process()
			}
			first := model()
			assert.EqualValues(t, 1, first.Status.CompletedNumber)
			assert.False(t, first.Status.Ready)
			assert.Empty(t, m.UpdateModeCh)
			b := report("b", "chdir")
			failNextStatus = scenario != "no-fault"
			m.dataQueue.Add(b)
			process()
			require.False(t, failNextStatus, "must exercise final status PUT")
			if scenario != "no-fault" {
				assert.False(t, model().Status.Ready)
				assert.Empty(t, m.UpdateModeCh)
				assert.EqualValues(t, 1, m.modelingStatuses["default/p"].CompletedNumber)
				// Only the worker may schedule this delivery.
				process()
			}
			m.dataQueue.Add(b) // Duplicate after durable completion must not trigger another mode change.
			process()
			final := model()
			require.EqualValues(t, 2, final.Status.CompletedNumber)
			require.EqualValues(t, 2, final.Status.DesiredNumber)
			require.True(t, final.Status.Ready)
			require.Equal(t, 0, m.dataQueue.NumRequeues(b))
			require.NotNil(t, final.Data.DynamicResult.Seccomp)
			require.ElementsMatch(t, []string{"getuid", "chdir"}, final.Data.DynamicResult.Seccomp.Syscalls)
			var generated struct {
				Syscalls []struct {
					Names  []string
					Action string
				}
			}
			require.NoError(t, json.Unmarshal([]byte(final.Data.Profile.Seccomp), &generated))
			var allowed []string
			for _, rule := range generated.Syscalls {
				if rule.Action == "SCMP_ACT_ALLOW" {
					allowed = append(allowed, rule.Names...)
				}
			}
			require.Contains(t, allowed, "getuid")
			require.Contains(t, allowed, "chdir")
			require.Len(t, m.UpdateModeCh, 1)
			require.Equal(t, "default/p", <-m.UpdateModeCh)
		})
	}
}

func TestModelDiskFallback(t *testing.T) {
	original := cfg.ArmorProfileModelDataDirectory
	dir := filepath.Join(t.TempDir(), "models")
	cfg.ArmorProfileModelDataDirectory = dir
	t.Cleanup(func() { cfg.ArmorProfileModelDataDirectory = original })
	initial := &v.ArmorProfileModel{ObjectMeta: meta.ObjectMeta{Namespace: "default", Name: "disk-test"}, StorageType: v.StorageTypeCRDInternal}
	client := fake.NewSimpleClientset(initial)
	tooLarge := 0
	client.PrependReactor("update", "armorprofilemodels", func(action kt.Action) (bool, runtime.Object, error) {
		obj := action.(kt.UpdateAction).GetObject().(*v.ArmorProfileModel)
		if obj.StorageType == v.StorageTypeCRDInternal {
			tooLarge++
			return true, nil, errors.NewRequestEntityTooLargeError("etcdserver: request is too large")
		}
		return false, nil, nil
	})
	write := func() error {
		model := initial.DeepCopy()
		model.Data.DynamicResult.Seccomp = &v.Seccomp{Syscalls: []string{"getuid"}}
		_, err := apmstore.PersistArmorProfileModel(client.CrdV1beta1(), model, logr.Discard())
		return err
	}
	assert.Error(t, write(), "missing backing directory must propagate the write failure")
	saved, err := client.CrdV1beta1().ArmorProfileModels("default").Get(context.Background(), initial.Name, meta.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, initial.StorageType, saved.StorageType, "must not point to an absent file")
	require.NoError(t, os.Mkdir(dir, 0700))
	require.NoError(t, write())
	require.Equal(t, 2, tooLarge)
	saved, err = apmstore.RetrieveArmorProfileModel(client.CrdV1beta1(), "default", initial.Name, false, logr.Discard())
	require.NoError(t, err)
	require.Equal(t, v.StorageTypeLocalDisk, saved.StorageType)
	require.NotNil(t, saved.Data.DynamicResult.Seccomp)
	require.Equal(t, []string{"getuid"}, saved.Data.DynamicResult.Seccomp.Syscalls)
}

func TestModeWriteRetriesAfterReportIsDurable(t *testing.T) {
	const ns, name = "default", "p"
	apName := profile.GenerateArmorProfileName(ns, name, false)
	vp := &v.VarmorPolicy{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: ns}, Spec: v.VarmorPolicySpec{Policy: v.Policy{Enforcer: "Seccomp", Mode: v.BehaviorModelingMode}}}
	ap := &v.ArmorProfile{ObjectMeta: meta.ObjectMeta{Name: apName, Namespace: ns}}
	ap.Spec.BehaviorModeling.Enable = true
	c := fake.NewSimpleClientset(vp, ap)
	attempts := 0
	c.PrependReactor("update", "armorprofiles", func(a kt.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() != "" {
			return false, nil, nil
		}
		attempts++
		if attempts == 1 {
			return true, nil, errors.NewServiceUnavailable("profile write unavailable")
		}
		return false, nil, nil
	})
	m := newPeriodicStatusTestManager(1, 0)
	m.varmorInterface = c.CrdV1beta1()
	key := ns + "/" + name
	m.modelingStatuses = map[string]it.ModelingStatus{key: {ModeSwitchRequested: true, CompletedNumber: 1}}
	m.UpdateModeCh = make(chan string, 1)
	m.UpdateModeCh <- key
	m.statusUpdateCycle = 10 * time.Millisecond
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); m.reconcileStatus(stop) }()
	t.Cleanup(func() { close(stop); <-done })
	require.Eventually(t, func() bool {
		saved, err := m.varmorInterface.ArmorProfiles(ns).Get(t.Context(), apName, meta.GetOptions{})
		return err == nil && !saved.Spec.BehaviorModeling.Enable && saved.Spec.Profile.Mode == v.ProfileModeEnforce
	}, 2*time.Second, time.Millisecond)
}

func TestRetriedReportCannotEnterAnotherModelingRound(t *testing.T) {
	const key = "default/p"
	m := newPeriodicStatusTestManager(0, 0)
	m.modelingStatuses = make(map[string]it.ModelingStatus)
	c := fake.NewSimpleClientset()
	m.varmorInterface = c.CrdV1beta1()
	report := it.BehaviorData{Namespace: "default", ProfileName: profile.GenerateArmorProfileName("default", "p", false), NodeName: "node", Status: it.Succeeded}
	m.assignModelingRound(key, &report)
	m.ResetCh = make(chan string)
	m.DeleteCh = make(chan string)
	m.statusUpdateCycle = time.Hour
	for _, ch := range []chan string{m.ResetCh, m.DeleteCh} {
		stop, done := make(chan struct{}), make(chan struct{})
		go func() { defer close(done); m.reconcileStatus(stop) }()
		ch <- key
		close(stop)
		<-done
		require.NoError(t, m.syncData(report))
		require.Empty(t, c.Actions(), "a stale retry must not touch the model")
		next := report
		m.assignModelingRound(key, &next)
		require.NotEqual(t, report.ManagerRound, next.ManagerRound)
		require.NoError(t, m.syncData(report))
		require.Empty(t, c.Actions())
		report = next
	}
}

// A report from a previous modeling round can reach the manager after an
// upgrade enables exclusive mode. It must not publish a rejected policy.
func TestBPFExclusive_ModelingCompletion(t *testing.T) {
	for _, kind := range []string{"VarmorPolicy", "VarmorClusterPolicy"} {
		for _, tc := range []struct {
			name, enforcer     string
			exclusive, publish bool
		}{
			{"conflict", "AppArmorBPF", true, false},
			{"compatible", "BPFSeccomp", true, true},
			{"disabled", "AppArmorBPF", false, true},
		} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				const name = "example"
				ns, key := "default", "default/"+name
				spec := v.VarmorPolicySpec{
					Target: v.Target{Kind: "Deployment", Name: "demo"},
					Policy: v.Policy{Mode: v.BehaviorModelingMode, Enforcer: tc.enforcer, ModelingOptions: &v.ModelingOptions{Duration: 5}},
				}
				var policy runtime.Object = &v.VarmorPolicy{ObjectMeta: meta.ObjectMeta{Name: name, Namespace: ns}, Spec: spec}
				cluster := kind == "VarmorClusterPolicy"
				if cluster {
					ns, key = cfg.Namespace, name
					policy = &v.VarmorClusterPolicy{ObjectMeta: meta.ObjectMeta{Name: name}, Spec: spec}
				}
				ap := &v.ArmorProfile{ObjectMeta: meta.ObjectMeta{Name: profile.GenerateArmorProfileName(ns, name, cluster), Namespace: ns}}
				ap.Spec.BehaviorModeling.Enable = true
				ap.Spec.Profile.Mode = v.ProfileModeComplain
				ap.Spec.Profile.Enforcer = tc.enforcer
				m := newPeriodicStatusTestManager(1, 0)
				m.varmorInterface = fake.NewSimpleClientset(policy, ap).CrdV1beta1()
				m.bpfExclusiveMode = tc.exclusive
				require.NoError(t, m.applyModelingMode(key, logr.Discard()))
				got, err := m.varmorInterface.ArmorProfiles(ns).Get(t.Context(), ap.Name, meta.GetOptions{})
				require.NoError(t, err)
				if tc.publish {
					require.False(t, got.Spec.BehaviorModeling.Enable)
					require.Equal(t, v.ProfileModeEnforce, got.Spec.Profile.Mode)
				} else {
					require.Equal(t, ap.Spec, got.Spec)
				}
			})
		}
	}
}
