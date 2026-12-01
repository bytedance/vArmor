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

package policycacher

import (
	"fmt"
	"sync"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	"github.com/bytedance/vArmor/internal/config"
	"github.com/bytedance/vArmor/pkg/client/clientset/versioned/fake"
	"github.com/bytedance/vArmor/pkg/client/informers/externalversions"
)

// Test_SnapshotClusterPolicyEnforcers_ConcurrentAccess reproduces the data
// race between the ProxyConfigPropagator (which reads the cluster-policy
// enforcer/mode maps on Namespace add events) and the PolicyCacher informer
// handlers (which mutate those maps on ClusterPolicy add/update/delete events).
//
// Before the fix the propagator ranged over ClusterPolicyEnforcer directly
// without holding the cacher lock, which under `go test -race` reports a data
// race and can trigger a "concurrent map iteration and map write" fatal error.
// SnapshotClusterPolicyEnforcers takes the read lock and returns copies, so a
// reader can iterate safely while writers mutate the maps concurrently.
func Test_SnapshotClusterPolicyEnforcers_ConcurrentAccess(t *testing.T) {
	c := &PolicyCacher{
		ClusterPolicyEnforcer: make(map[string]string),
		ClusterPolicyMode:     make(map[string]varmor.VarmorPolicyMode),
	}

	const (
		writers = 8
		readers = 8
		iters   = 2000
	)

	var wg sync.WaitGroup

	// Writers mirror the cacher's informer handlers: mutate the maps under the
	// write lock.
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				key := fmt.Sprintf("ns-%d/policy-%d", w, i%16)
				c.mutex.Lock()
				c.ClusterPolicyEnforcer[key] = "NetworkProxy"
				c.ClusterPolicyMode[key] = varmor.BehaviorModelingMode
				c.mutex.Unlock()

				c.mutex.Lock()
				delete(c.ClusterPolicyEnforcer, key)
				delete(c.ClusterPolicyMode, key)
				c.mutex.Unlock()
			}
		}(w)
	}

	// Readers mirror the propagator: snapshot then iterate outside the lock.
	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				enforcerByKey, modeByKey := c.SnapshotClusterPolicyEnforcers()
				for key := range enforcerByKey {
					_ = enforcerByKey[key]
					_ = modeByKey[key]
				}
			}
		}()
	}

	wg.Wait()
}

// Exercise the informer event sequences that can occur when admission fails open.
func TestNetworkProxyGate_CachedPolicyRecovery(t *testing.T) {
	previous := config.NetworkProxyEnforcerEnabled
	config.NetworkProxyEnforcerEnabled = false
	t.Cleanup(func() { config.NetworkProxyEnforcerEnabled = previous })

	informers := externalversions.NewSharedInformerFactory(nil, 0).Crd().V1beta1()
	client := fake.NewSimpleClientset()
	c, err := NewPolicyCacher(client.CrdV1beta1(), informers.VarmorClusterPolicies(), informers.VarmorPolicies(), logr.Discard())
	require.NoError(t, err)

	vp := &varmor.VarmorPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "test"}}
	vcp := &varmor.VarmorClusterPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p"}}
	add := func(enforcer string) {
		vp.Spec.Policy.Enforcer = enforcer
		vcp.Spec = vp.Spec
		c.addVarmorPolicy(vp)
		c.addVarmorClusterPolicy(vcp)
	}
	update := func(enforcer string) {
		next, nextCluster := vp.DeepCopy(), vcp.DeepCopy()
		next.Spec.Policy.Enforcer = enforcer
		nextCluster.Spec = next.Spec
		c.updateVarmorPolicy(vp, next)
		c.updateVarmorClusterPolicy(vcp, nextCluster)
		vp, vcp = next, nextCluster
	}
	check := func(want map[string]string) {
		t.Helper()
		got := map[string]string{}
		collect := func(key string, entry PolicyEntry) bool {
			got[key] = entry.Enforcer
			return true
		}
		c.RangePolicyTargets(collect)
		c.RangeClusterPolicyTargets(collect)
		require.Equal(t, want, got)
	}

	appArmor := map[string]string{"test/p": "AppArmor", "p": "AppArmor"}
	none := map[string]string{}
	add("AppArmor")
	check(appArmor)
	update("NetworkProxy")
	check(none)
	update("BPFNetworkProxy") // A second disabled update must preserve the original baseline.
	check(none)
	update("Seccomp") // Removing the previously active AppArmor is still invalid.
	check(none)
	update("AppArmor")
	check(appArmor)
	update("Seccomp")
	check(appArmor) // Ordinary invalid updates retain the last active entry.

	require.Empty(t, client.Actions(), "ordinary updates and warm recovery use the cache")

	update("NetworkProxy")
	c.deleteVarmorPolicy(vp)
	c.deleteVarmorClusterPolicy(vcp)
	add("NetworkProxy") // Recreated under the same key, with no previously active enforcer.
	check(none)
	update("Seccomp")
	check(map[string]string{"test/p": "Seccomp", "p": "Seccomp"})

	update("NetworkProxy")
	replacement, clusterReplacement := vp.DeepCopy(), vcp.DeepCopy()
	replacement.UID, clusterReplacement.UID = "new-policy", "new-cluster-policy"
	replacement.Spec.Policy.Enforcer = "AppArmor"
	clusterReplacement.Spec = replacement.Spec
	c.updateVarmorPolicy(vp, replacement)
	c.updateVarmorClusterPolicy(vcp, clusterReplacement)
	check(appArmor)
}

func TestUpdateEnforcer_OrdinaryUpdates(t *testing.T) {
	previous := config.NetworkProxyEnforcerEnabled
	t.Cleanup(func() { config.NetworkProxyEnforcerEnabled = previous })
	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("networkProxy=%t", enabled), func(t *testing.T) {
			config.NetworkProxyEnforcerEnabled = enabled
			c := &PolicyCacher{}
			enforcers := map[string]string{"policy": "AppArmorBPF"}
			require.True(t, c.updateEnforcer(enforcers, "policy", "AppArmorSeccomp"))
			require.Equal(t, "AppArmorSeccomp", enforcers["policy"])

			enforcers["policy"] = "BPF"
			require.False(t, c.updateEnforcer(enforcers, "policy", "SeccompTypo"))
			require.Equal(t, "BPF", enforcers["policy"])

			enforcers["policy"] = "AppArmorTypo"
			require.False(t, c.updateEnforcer(enforcers, "policy", "Seccomp"))
			require.Equal(t, "AppArmorTypo", enforcers["policy"])
		})
	}
}

func TestNetworkProxyGate_ColdPolicyRecovery(t *testing.T) {
	previous := config.NetworkProxyEnforcerEnabled
	config.NetworkProxyEnforcerEnabled = false
	t.Cleanup(func() { config.NetworkProxyEnforcerEnabled = previous })

	for _, tc := range []struct {
		name         string
		profileOwner types.UID
		wantSeccomp  bool
	}{
		{"owned AppArmorBPF profile", "current", false},
		{"profile from a deleted policy", "previous", true},
		{"no profile", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var profiles []runtime.Object
			if tc.profileOwner != "" {
				for _, meta := range []metav1.ObjectMeta{
					{Name: "varmor-workload-p", Namespace: "workload", OwnerReferences: []metav1.OwnerReference{{UID: tc.profileOwner + "-vp"}}},
					{Name: "varmor-cluster-" + config.Namespace + "-p", Namespace: config.Namespace, OwnerReferences: []metav1.OwnerReference{{UID: tc.profileOwner + "-vcp"}}},
				} {
					profiles = append(profiles, &varmor.ArmorProfile{
						ObjectMeta: meta,
						Spec:       varmor.ArmorProfileSpec{Profile: varmor.Profile{Enforcer: "AppArmorBPF"}},
					})
				}
			}
			client := fake.NewSimpleClientset(profiles...)
			informers := externalversions.NewSharedInformerFactory(client, 0).Crd().V1beta1()
			c, err := NewPolicyCacher(client.CrdV1beta1(), informers.VarmorClusterPolicies(), informers.VarmorPolicies(), logr.Discard())
			require.NoError(t, err)
			vp := &varmor.VarmorPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "workload", UID: "current-vp"},
				Spec:       varmor.VarmorPolicySpec{Policy: varmor.Policy{Enforcer: "AppArmorNetworkProxy"}},
			}
			vcp := &varmor.VarmorClusterPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", UID: "current-vcp"}, Spec: vp.Spec}
			c.addVarmorPolicy(vp)
			c.addVarmorClusterPolicy(vcp)
			require.Empty(t, client.Actions())

			update := func(enforcer string) {
				next, nextCluster := vp.DeepCopy(), vcp.DeepCopy()
				next.Spec.Policy.Enforcer = enforcer
				nextCluster.Spec = next.Spec
				c.updateVarmorPolicy(vp, next)
				c.updateVarmorClusterPolicy(vcp, nextCluster)
				vp, vcp = next, nextCluster
			}
			matching := func() map[string]string {
				got := map[string]string{}
				collect := func(key string, entry PolicyEntry) bool {
					got[key] = entry.Enforcer
					return true
				}
				c.RangePolicyTargets(collect)
				c.RangeClusterPolicyTargets(collect)
				return got
			}

			unavailable := true
			client.PrependReactor("get", "armorprofiles", func(k8stesting.Action) (bool, runtime.Object, error) {
				require.True(t, c.mutex.TryLock(), "profile GET must leave the admission cache unlocked")
				c.mutex.Unlock()
				if unavailable {
					return true, nil, apierrors.NewServiceUnavailable("temporarily unavailable")
				}
				return false, nil, nil
			})
			update("Seccomp")
			require.Empty(t, matching())
			require.Greater(t, len(client.Actions()), 2, "transient profile GET failures should be retried")
			unavailable = false
			client.ClearActions()
			update("Seccomp") // Informer resync after the API becomes available.
			require.Len(t, client.Actions(), 2)
			if tc.wantSeccomp {
				require.Equal(t, map[string]string{"workload/p": "Seccomp", "p": "Seccomp"}, matching())
				return
			}
			require.Empty(t, matching(), "the applied AppArmor enforcer cannot be removed")
			client.ClearActions()
			update("AppArmorSeccomp") // Keep AppArmor while replacing BPF with Seccomp.
			require.Equal(t, map[string]string{"workload/p": "AppArmorSeccomp", "p": "AppArmorSeccomp"}, matching())
			require.Empty(t, client.Actions(), "the recovered baseline should be reused")
		})
	}
}
