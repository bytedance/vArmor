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
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
)

func TestDeleteHandlers(t *testing.T) {
	policy := &varmor.VarmorPolicy{ObjectMeta: metav1.ObjectMeta{Name: "demo", Namespace: "default"}}
	clusterPolicy := &varmor.VarmorClusterPolicy{ObjectMeta: metav1.ObjectMeta{Name: "demo"}}

	for _, tombstone := range []bool{false, true} {
		name := "object"
		var policyObj, clusterPolicyObj interface{} = policy, clusterPolicy
		if tombstone {
			name = "tombstone"
			policyObj = cache.DeletedFinalStateUnknown{Key: "default/demo", Obj: policy}
			clusterPolicyObj = cache.DeletedFinalStateUnknown{Key: "demo", Obj: clusterPolicy}
		}

		t.Run(name, func(t *testing.T) {
			c := &PolicyCacher{
				ClusterPolicyTargets:     map[string]varmor.Target{"demo": {}, "other": {}},
				ClusterPolicyEnforcer:    map[string]string{"demo": "BPF", "other": "BPF"},
				ClusterPolicyMode:        map[string]varmor.VarmorPolicyMode{"demo": varmor.EnhanceProtectMode, "other": varmor.EnhanceProtectMode},
				ClusterPolicyProxyConfig: map[string]*varmor.NetworkProxyConfig{"demo": {}, "other": {}},
				PolicyTargets:            map[string]varmor.Target{"default/demo": {}, "default/other": {}},
				PolicyEnforcer:           map[string]string{"default/demo": "BPF", "default/other": "BPF"},
				PolicyMode:               map[string]varmor.VarmorPolicyMode{"default/demo": varmor.EnhanceProtectMode, "default/other": varmor.EnhanceProtectMode},
				PolicyProxyConfig:        map[string]*varmor.NetworkProxyConfig{"default/demo": {}, "default/other": {}},
				enforcerBeforeDisable:    map[string]string{"demo": "BPF", "other": "BPF", "default/demo": "BPF", "default/other": "BPF"},
				log:                      logr.Discard(),
			}

			c.deleteVarmorPolicy(policyObj)
			require.Equal(t, map[string]varmor.Target{"default/other": {}}, c.PolicyTargets)
			require.Equal(t, map[string]string{"default/other": "BPF"}, c.PolicyEnforcer)
			require.Equal(t, map[string]varmor.VarmorPolicyMode{"default/other": varmor.EnhanceProtectMode}, c.PolicyMode)
			require.Equal(t, map[string]*varmor.NetworkProxyConfig{"default/other": {}}, c.PolicyProxyConfig)
			require.Equal(t, map[string]string{"demo": "BPF", "other": "BPF", "default/other": "BPF"}, c.enforcerBeforeDisable)

			c.deleteVarmorClusterPolicy(clusterPolicyObj)
			require.Equal(t, map[string]varmor.Target{"other": {}}, c.ClusterPolicyTargets)
			require.Equal(t, map[string]string{"other": "BPF"}, c.ClusterPolicyEnforcer)
			require.Equal(t, map[string]varmor.VarmorPolicyMode{"other": varmor.EnhanceProtectMode}, c.ClusterPolicyMode)
			require.Equal(t, map[string]*varmor.NetworkProxyConfig{"other": {}}, c.ClusterPolicyProxyConfig)
			require.Equal(t, map[string]string{"other": "BPF", "default/other": "BPF"}, c.enforcerBeforeDisable)
		})
	}
}
