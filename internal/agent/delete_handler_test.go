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
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
)

func TestDeleteArmorProfile(t *testing.T) {
	newProfile := func(name string) *varmor.ArmorProfile {
		return &varmor.ArmorProfile{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec:       varmor.ArmorProfileSpec{Profile: varmor.Profile{Name: "demo"}},
		}
	}

	testCases := []struct {
		name   string
		obj    interface{}
		queued bool
	}{
		{
			name:   "object",
			obj:    newProfile("demo"),
			queued: true,
		},
		{
			name:   "tombstone",
			obj:    cache.DeletedFinalStateUnknown{Key: "default/demo", Obj: newProfile("demo")},
			queued: true,
		},
		{
			name: "tombstone with another profile name",
			obj:  cache.DeletedFinalStateUnknown{Key: "default/other", Obj: newProfile("other")},
		},
		{
			name: "tombstone without the object",
			obj:  cache.DeletedFinalStateUnknown{Key: "default/demo"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			agent := &Agent{
				queue: workqueue.NewRateLimitingQueue(workqueue.DefaultControllerRateLimiter()),
				log:   logr.Discard(),
			}
			defer agent.queue.ShutDown()

			agent.deleteArmorProfile(tc.obj)

			if !tc.queued {
				require.Zero(t, agent.queue.Len())
				return
			}
			require.Equal(t, 1, agent.queue.Len())
			key, _ := agent.queue.Get()
			require.Equal(t, "default/demo", key)
		})
	}
}
