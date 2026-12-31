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

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorauditor "github.com/bytedance/vArmor/internal/auditor"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
	apparmorprofile "github.com/bytedance/vArmor/internal/profile/apparmor"
	varmortypes "github.com/bytedance/vArmor/internal/types"
	varmorclient "github.com/bytedance/vArmor/pkg/client/clientset/versioned/fake"
	informers "github.com/bytedance/vArmor/pkg/client/informers/externalversions"
)

type fakeAppArmorStore struct {
	applied, removed, cleaned []types.NamespacedName
	err, cleanupErr           error
	busy                      bool
}

func (s *fakeAppArmorStore) Apply(key types.NamespacedName, _ string, _ varmor.ProfileMode) error {
	s.applied = append(s.applied, key)
	return s.err
}

func (s *fakeAppArmorStore) CleanupLearningProfiles(key types.NamespacedName) (bool, error) {
	s.cleaned = append(s.cleaned, key)
	return s.busy, s.cleanupErr
}

func (s *fakeAppArmorStore) Remove(key types.NamespacedName) error {
	s.removed = append(s.removed, key)
	return s.err
}

func (s *fakeAppArmorStore) UnloadAll(keys []types.NamespacedName) error {
	s.removed = append(s.removed, keys...)
	return nil
}

func appArmorAP(name string) *varmor.ArmorProfile {
	return &varmor.ArmorProfile{
		ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: name},
		Spec:       varmor.ArmorProfileSpec{Profile: varmor.Profile{Name: name, Enforcer: "AppArmor", Mode: varmor.ProfileModeEnforce}},
	}
}

func TestApplyAppArmor_UseArmorProfileName(t *testing.T) {
	store := &fakeAppArmorStore{}
	agent := Agent{appArmorStore: store}
	ap := appArmorAP("varmor-test-demo")
	require.NoError(t, agent.applyAppArmor(ap))
	require.Equal(t, []types.NamespacedName{{Namespace: ap.Namespace, Name: ap.Name}}, store.applied)
	ap.Spec.Profile.Name = "varmor-test-other"
	require.Error(t, agent.applyAppArmor(ap))
	require.Len(t, store.applied, 1)
}

func TestSyncProfile_AppArmorStatusAndDeletion(t *testing.T) {
	statuses := make(chan varmortypes.ProfileStatus, 4)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var status varmortypes.ProfileStatus
		if err := json.NewDecoder(r.Body).Decode(&status); err != nil {
			t.Error(err)
		}
		statuses <- status
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	ap := appArmorAP("varmor-test-demo")
	key := types.NamespacedName{Namespace: ap.Namespace, Name: ap.Name}
	client := varmorclient.NewSimpleClientset(ap).CrdV1beta1()
	store := &fakeAppArmorStore{err: errors.New("unexpected root")}
	agent := &Agent{varmorInterface: client, appArmorSupported: true, appArmorStore: store,
		auditor: &varmorauditor.Auditor{}, log: logr.Discard(), seccompProfileDir: t.TempDir(),
		svcAddresses: map[string]string{varmorconfig.StatusServiceName: strings.TrimPrefix(server.URL, "https://")}}
	require.NoError(t, agent.syncProfile(key.String()))
	status := <-statuses
	require.Equal(t, varmortypes.Failed, status.Status)
	require.Contains(t, status.Message, "unexpected root")
	store.err = nil
	require.NoError(t, agent.syncProfile(key.String()))
	require.Equal(t, varmortypes.Succeeded, (<-statuses).Status)
	// The live GET must be checked again even for previously queued keys.
	ap.Spec.Profile.Name = "different"
	_, err := client.ArmorProfiles(ap.Namespace).Update(context.Background(), ap, metav1.UpdateOptions{})
	require.NoError(t, err)
	require.NoError(t, agent.syncProfile(key.String()))
	require.Equal(t, varmortypes.Failed, (<-statuses).Status)
	require.Equal(t, []types.NamespacedName{key, key}, store.applied)

	require.NoError(t, client.ArmorProfiles(ap.Namespace).Delete(context.Background(), ap.Name, metav1.DeleteOptions{}))
	require.NoError(t, agent.syncProfile(key.String()))
	require.Equal(t, []types.NamespacedName{key}, store.removed)
}

type countingDeleteEnforcer struct {
	failingBpfEnforcer
	deletes int
}

func (e *countingDeleteEnforcer) DeleteBpfProfile(string) error {
	e.deletes++
	return nil
}

func TestDeleteArmorProfile_AppArmorOnlyRetry(t *testing.T) {
	key := types.NamespacedName{Namespace: "test", Name: "varmor-test-demo"}
	store := &fakeAppArmorStore{err: errors.New("unload failed")}
	bpf := &countingDeleteEnforcer{}
	queue := workqueue.NewRateLimitingQueue(workqueue.DefaultControllerRateLimiter())
	defer queue.ShutDown()
	agent := &Agent{
		varmorInterface:   varmorclient.NewSimpleClientset().CrdV1beta1(),
		appArmorSupported: true, appArmorStore: store, bpfLsmSupported: true, bpfEnforcer: bpf,
		auditor: &varmorauditor.Auditor{}, log: logr.Discard(), queue: queue, seccompProfileDir: t.TempDir(),
	}
	path := filepath.Join(agent.seccompProfileDir, key.Name)
	require.NoError(t, os.WriteFile(path, []byte("old"), 0600))
	queue.Add(key.String())
	require.True(t, agent.processNextWorkItem())
	require.NoFileExists(t, path)
	require.Zero(t, queue.NumRequeues(key.String()))
	require.Equal(t, 1, queue.NumRequeues(key))

	require.NoError(t, os.WriteFile(path, []byte("new"), 0600))
	store.err = nil
	require.Eventually(t, func() bool { return queue.Len() == 1 }, time.Second, time.Millisecond)
	require.True(t, agent.processNextWorkItem())
	require.Equal(t, []types.NamespacedName{key, key}, store.removed)
	require.Equal(t, 1, bpf.deletes)
	require.FileExists(t, path)
	require.Zero(t, queue.NumRequeues(key))
}

func TestRetryAppArmorDelete_RecheckLiveObject(t *testing.T) {
	ap := appArmorAP("varmor-test-demo")
	key := types.NamespacedName{Namespace: ap.Namespace, Name: ap.Name}
	client := varmorclient.NewSimpleClientset(ap).CrdV1beta1()
	store := &fakeAppArmorStore{}
	agent := &Agent{varmorInterface: client, appArmorStore: store, queue: workqueue.NewRateLimitingQueue(workqueue.DefaultControllerRateLimiter())}
	defer agent.queue.ShutDown()
	agent.queue.Add(key)
	require.True(t, agent.processNextWorkItem())
	require.Empty(t, store.removed)
	require.Empty(t, store.applied)
	require.NoError(t, client.ArmorProfiles(key.Namespace).Delete(context.Background(), key.Name, metav1.DeleteOptions{}))
	agent.queue.Add(key)
	require.True(t, agent.processNextWorkItem())
	require.Equal(t, []types.NamespacedName{key}, store.removed)
}

func TestApplyAppArmor_CleanupAfterModeling(t *testing.T) {
	ap := appArmorAP("varmor-test-demo")
	store := &fakeAppArmorStore{}
	agent := Agent{appArmorStore: store, log: logr.Discard(), queue: workqueue.NewRateLimitingQueue(workqueue.DefaultControllerRateLimiter())}
	defer agent.queue.ShutDown()
	require.NoError(t, agent.applyAppArmor(ap))
	ap.Spec.BehaviorModeling = varmor.BehaviorModeling{Duration: 10, Enable: true}
	ap.Spec.Profile.Mode = varmor.ProfileModeComplain
	require.NoError(t, agent.applyAppArmor(ap))
	ap.Spec.BehaviorModeling.Enable = false
	require.NoError(t, agent.applyAppArmor(ap))
	ap.Spec.Profile.Mode = varmor.ProfileModeEnforce
	// A subsequent policy can inherit Duration without being a completion.
	ap.Spec.Profile.AppArmor = apparmorprofile.GenerateRuntimeDefaultProfile(ap.Name)
	require.NoError(t, agent.applyAppArmor(ap))
	ap.Spec.Profile.AppArmor = apparmorprofile.GenerateAlwaysAllowProfile(ap.Name)
	terminating := ap.DeepCopy()
	now := metav1.Now()
	terminating.DeletionTimestamp = &now
	require.NoError(t, agent.applyAppArmor(terminating))
	store.err = errors.New("apply failed")
	require.Error(t, agent.applyAppArmor(ap))
	require.Empty(t, store.cleaned)
	store.err = nil
	store.cleanupErr = errors.New("unavailable kernel view")
	require.NoError(t, agent.applyAppArmor(ap))
	store.cleanupErr = nil
	// A restarted agent sees the completed AP without a local modeller.
	require.NoError(t, agent.applyAppArmor(ap))
	key := types.NamespacedName{Namespace: ap.Namespace, Name: ap.Name}
	require.Equal(t, []types.NamespacedName{key, key}, store.cleaned)
}

func TestUnloadAppArmorProfiles(t *testing.T) {
	inf := informers.NewSharedInformerFactory(varmorclient.NewSimpleClientset(), 0).Crd().V1beta1().ArmorProfiles()
	store := &fakeAppArmorStore{}
	agent := Agent{apInformer: inf, appArmorStore: store, log: logr.Discard()}
	for _, enforcer := range []string{"AppArmorSeccomp", "Seccomp", "BPF", "AppArmor"} {
		ap := appArmorAP("varmor-test-" + strings.ToLower(enforcer))
		ap.Spec.Profile.Enforcer = enforcer
		if enforcer == "AppArmor" {
			ap.Spec.Profile.Name = "mismatched"
		}
		require.NoError(t, inf.Informer().GetStore().Add(ap))
	}
	agent.unloadAppArmorProfiles()
	require.Equal(t, []types.NamespacedName{{Namespace: "test", Name: "varmor-test-apparmorseccomp"}}, store.removed)
}

type cleanupQueue struct {
	workqueue.RateLimitingInterface
	scheduled []any
}

func (q *cleanupQueue) AddAfter(item any, _ time.Duration) {
	q.scheduled = append(q.scheduled, item)
}

func TestLearningCleanup_RecheckOnce(t *testing.T) {
	ap := appArmorAP("varmor-test-demo")
	ap.UID, ap.Generation = "original", 2
	ap.Spec.BehaviorModeling.Duration = 1
	ap.Spec.Profile.AppArmor = apparmorprofile.GenerateAlwaysAllowProfile(ap.Name)
	client := varmorclient.NewSimpleClientset(ap).CrdV1beta1()
	store := &fakeAppArmorStore{busy: true}
	queue := &cleanupQueue{RateLimitingInterface: workqueue.NewRateLimitingQueue(workqueue.DefaultControllerRateLimiter())}
	defer queue.ShutDown()
	agent := Agent{varmorInterface: client, appArmorStore: store, queue: queue, log: logr.Discard()}
	require.NoError(t, agent.applyAppArmor(ap))
	require.Len(t, queue.scheduled, 1)
	run := func() {
		queue.Add(queue.scheduled[0])
		require.True(t, agent.processNextWorkItem())
		require.Len(t, queue.scheduled, 1)
		require.Len(t, store.applied, 1)
		require.Len(t, store.cleaned, 2)
		require.Empty(t, store.removed)
	}
	run()
	profiles := client.ArmorProfiles(ap.Namespace)
	for _, update := range []func(*varmor.ArmorProfile){
		func(next *varmor.ArmorProfile) { next.Generation++ },
		func(next *varmor.ArmorProfile) { next.Spec.Profile.Name = "other" },
		func(next *varmor.ArmorProfile) { next.Spec.Profile.Enforcer = "Seccomp" },
		func(next *varmor.ArmorProfile) { next.UID = "recreated" },
		func(next *varmor.ArmorProfile) { next.Spec.BehaviorModeling.Enable = true },
		func(next *varmor.ArmorProfile) { now := metav1.Now(); next.DeletionTimestamp = &now },
	} {
		next := ap.DeepCopy()
		update(next)
		_, err := profiles.Update(t.Context(), next, metav1.UpdateOptions{})
		require.NoError(t, err)
		run()
	}
	require.NoError(t, profiles.Delete(t.Context(), ap.Name, metav1.DeleteOptions{}))
	run()
}
