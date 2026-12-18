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

package ipwatcher

import (
	"sync"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	varmortypes "github.com/bytedance/vArmor/internal/types"
)

func newTestIPWatcher(t *testing.T) *IPWatcher {
	t.Helper()
	i, err := NewIPWatcher(nil, nil, nil, nil, map[string]varmortypes.EgressInfo{}, &sync.RWMutex{}, logr.Discard())
	require.NoError(t, err)
	t.Cleanup(i.queue.ShutDown)
	return i
}

func TestDeleteHandlers_Tombstone(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "pod", Namespace: "default", UID: "pod-uid"},
		Status: corev1.PodStatus{
			PodIPs: []corev1.PodIP{{IP: "10.0.0.1"}},
		},
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "svc", Namespace: "default", UID: "svc-uid"},
		Spec: corev1.ServiceSpec{
			ClusterIPs: []string{"10.96.0.1"},
		},
	}
	eps := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "svc-abcde",
			Namespace: "default",
			UID:       "eps-uid",
			Labels:    map[string]string{"kubernetes.io/service-name": "svc"},
		},
		Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.2"}}},
	}

	testCases := []struct {
		name       string
		obj        interface{}
		handler    func(*IPWatcher, interface{})
		deletedIPs []string
	}{
		{
			name:       "Pod",
			obj:        cache.DeletedFinalStateUnknown{Key: "default/pod", Obj: pod},
			handler:    (*IPWatcher).deletePod,
			deletedIPs: []string{"10.0.0.1"},
		},
		{
			name:       "Service",
			obj:        cache.DeletedFinalStateUnknown{Key: "default/svc", Obj: svc},
			handler:    (*IPWatcher).deleteService,
			deletedIPs: []string{"10.96.0.1"},
		},
		{
			name:       "EndpointSlice",
			obj:        cache.DeletedFinalStateUnknown{Key: "default/svc-abcde", Obj: eps},
			handler:    (*IPWatcher).deleteEndpointSlice,
			deletedIPs: []string{"10.0.0.2"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			i := newTestIPWatcher(t)

			tc.handler(i, tc.obj)

			require.Equal(t, 1, i.queue.Len())
			item, _ := i.queue.Get()
			slim := item.(*SlimObject)
			assert.Equal(t, tc.name, slim.Kind)
			assert.Equal(t, "DELETE", slim.EventType)
			assert.Equal(t, tc.deletedIPs, slim.DeletedIPs)
		})
	}
}

func TestDeleteHandlers_UnexpectedObject(t *testing.T) {
	handlers := map[string]func(*IPWatcher, interface{}){
		"Pod":           (*IPWatcher).deletePod,
		"Service":       (*IPWatcher).deleteService,
		"EndpointSlice": (*IPWatcher).deleteEndpointSlice,
	}

	for name, handler := range handlers {
		t.Run(name, func(t *testing.T) {
			i := newTestIPWatcher(t)

			assert.NotPanics(t, func() {
				handler(i, cache.DeletedFinalStateUnknown{Key: "default/cm", Obj: &corev1.ConfigMap{}})
			})
			assert.Equal(t, 0, i.queue.Len())
		})
	}
}
