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
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
)

func TestDeleteHandlers(t *testing.T) {
	policy := &varmor.VarmorPolicy{ObjectMeta: metav1.ObjectMeta{Name: "demo", Namespace: "default"}}
	clusterPolicy := &varmor.VarmorClusterPolicy{ObjectMeta: metav1.ObjectMeta{Name: "demo"}}

	testCases := []struct {
		name    string
		obj     interface{}
		handler func(workqueue.RateLimitingInterface, interface{})
		key     string
	}{
		{
			name: "VarmorPolicy",
			obj:  policy,
			handler: func(queue workqueue.RateLimitingInterface, obj interface{}) {
				(&PolicyController{queue: queue, log: logr.Discard()}).deleteVarmorPolicy(obj)
			},
			key: "default/demo",
		},
		{
			name: "VarmorClusterPolicy",
			obj:  clusterPolicy,
			handler: func(queue workqueue.RateLimitingInterface, obj interface{}) {
				(&ClusterPolicyController{queue: queue, log: logr.Discard()}).deleteVarmorClusterPolicy(obj)
			},
			key: "demo",
		},
	}

	for _, tc := range testCases {
		for name, obj := range map[string]interface{}{
			"object":    tc.obj,
			"tombstone": cache.DeletedFinalStateUnknown{Key: tc.key, Obj: tc.obj},
		} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				queue := workqueue.NewRateLimitingQueue(workqueue.DefaultControllerRateLimiter())
				defer queue.ShutDown()

				tc.handler(queue, obj)

				require.Equal(t, 1, queue.Len())
				key, _ := queue.Get()
				require.Equal(t, tc.key, key)
			})
		}
	}
}
