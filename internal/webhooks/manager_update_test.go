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

package webhooks

import (
	"fmt"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	"github.com/bytedance/vArmor/internal/policycacher"
)

func managerTestServer(kind, namespace string) *WebhookServer {
	key := namespace + "/test"
	return &WebhookServer{managerUsername: "system:serviceaccount:installation:controller", log: logr.Discard(), deserializer: scheme.Codecs.UniversalDeserializer(), policyCacher: &policycacher.PolicyCacher{
		PolicyTargets:  map[string]varmor.Target{key: {Kind: kind, Name: "demo"}},
		PolicyEnforcer: map[string]string{key: "Seccomp"},
	}}
}

func TestResourceMutation_ManagerUpdates(t *testing.T) {
	for _, kind := range []string{"Deployment", "StatefulSet", "DaemonSet"} {
		t.Run(kind, func(t *testing.T) {
			ws := managerTestServer(kind, "business")
			req := &admissionv1.AdmissionRequest{
				UID: "request", Name: "demo", Namespace: "business", Operation: admissionv1.Update,
				UserInfo: authenticationv1.UserInfo{Username: ws.managerUsername},
				Kind:     metav1.GroupVersionKind{Group: "apps", Version: "v1", Kind: kind},
				Resource: metav1.GroupVersionResource{Group: "apps", Version: "v1", Resource: strings.ToLower(kind) + "s"},
				Object:   runtime.RawExtension{Raw: []byte(fmt.Sprintf(`{"apiVersion":"apps/v1","kind":"%s","metadata":{"name":"demo"},"spec":{"template":{"metadata":{"annotations":{"controller.varmor.org/restartedAt":"now"}},"spec":{"containers":[{"name":"app"}]}}}}`, kind))},
			}
			// A cached policy still selects this object when its cleanup arrives.
			r := ws.resourceMutation(req)
			require.True(t, r.Allowed)
			require.Equal(t, req.UID, r.UID)
			require.Nil(t, r.Patch)
			require.Nil(t, r.PatchType)
			for name, change := range map[string]func(*admissionv1.AdmissionRequest){
				"user": func(r *admissionv1.AdmissionRequest) { r.UserInfo.Username = "user" },
				"different namespace": func(r *admissionv1.AdmissionRequest) {
					r.UserInfo.Username = "system:serviceaccount:business:controller"
				},
				"create":         func(r *admissionv1.AdmissionRequest) { r.Operation = admissionv1.Create },
				"subresource":    func(r *admissionv1.AdmissionRequest) { r.SubResource = "status" },
				"custom group":   func(r *admissionv1.AdmissionRequest) { r.Resource.Group = "example.test" },
				"other version":  func(r *admissionv1.AdmissionRequest) { r.Resource.Version = "v2" },
				"other resource": func(r *admissionv1.AdmissionRequest) { r.Resource.Resource = "replicasets" },
			} {
				t.Run(name, func(t *testing.T) {
					other := req.DeepCopy()
					change(other)
					response := ws.resourceMutation(other)
					require.True(t, response.Allowed)
					require.Contains(t, string(response.Patch), "seccompProfile")
				})
			}
			ws.managerUsername = ""
			require.Contains(t, string(ws.resourceMutation(req).Patch), "seccompProfile")
		})
	}
}

func TestManagerUpdate_OtherResources(t *testing.T) {
	ws := managerTestServer("Deployment", "business")
	for _, resource := range []metav1.GroupVersionResource{
		{Version: "v1", Resource: "pods"},
		{Group: "example.test", Version: "v1", Resource: "applications"},
	} {
		req := &admissionv1.AdmissionRequest{Operation: admissionv1.Update, Resource: resource, UserInfo: authenticationv1.UserInfo{Username: ws.managerUsername}}
		require.False(t, ws.isManagerWorkloadUpdate(req))
	}
}

func TestManagerUpdate_BusinessAdmissionUnchanged(t *testing.T) {
	for _, enforcer := range []string{"AppArmor", "BPF", "Seccomp", "NetworkProxy"} {
		t.Run(enforcer, func(t *testing.T) {
			ws := managerTestServer("Deployment", "business")
			ws.policyCacher.PolicyEnforcer["business/test"] = enforcer
			req := &admissionv1.AdmissionRequest{
				UID: "request", Name: "demo", Namespace: "business",
				UserInfo: authenticationv1.UserInfo{Username: "user"},
				Kind:     metav1.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"},
				Resource: metav1.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"},
				Object:   runtime.RawExtension{Raw: []byte(`{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"demo"},"spec":{"template":{"spec":{"containers":[{"name":"app","image":"demo:1"}]}}}}`)},
			}
			for _, op := range []admissionv1.Operation{admissionv1.Create, admissionv1.Update} {
				req.Operation = op
				response := ws.resourceMutation(req)
				require.NotEmpty(t, response.Patch)
				identity := ws.managerUsername
				ws.managerUsername = ""
				require.Equal(t, ws.resourceMutation(req), response)
				ws.managerUsername = identity
			}
		})
	}
}
