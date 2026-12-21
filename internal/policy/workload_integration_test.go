//go:build workloadintegration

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
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
)

type patchTransport func(*http.Request) (*http.Response, error)

func (f patchTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// Use an explicitly selected disposable API server with PodLevelResources.
// The unstructured client represents a newer workload writer.
func TestWorkloadPatch_APIServer(t *testing.T) {
	path := os.Getenv("VARMOR_TEST_KUBECONFIG")
	require.NotEmpty(t, path, "set VARMOR_TEST_KUBECONFIG to a disposable cluster's kubeconfig")
	cfg, err := clientcmd.BuildConfigFromFlags("", path)
	require.NoError(t, err)
	client, err := kubernetes.NewForConfig(cfg)
	require.NoError(t, err)
	dyn, err := dynamic.NewForConfig(cfg)
	require.NoError(t, err)
	ctx := context.Background()
	ns, err := client.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "workload-patch-"}}, metav1.CreateOptions{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.CoreV1().Namespaces().Delete(ctx, ns.Name, metav1.DeleteOptions{})) })
	for _, kind := range []string{"Deployment", "StatefulSet", "DaemonSet"} {
		t.Run(kind, func(t *testing.T) {
			gvr := schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: strings.ToLower(kind) + "s"}
			api := dyn.Resource(gvr).Namespace(ns.Name)
			name := strings.ToLower(kind)
			spec := map[string]any{
				"selector": map[string]any{"matchLabels": map[string]any{"app": name}},
				"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": name}},
					"spec": map[string]any{"containers": []any{map[string]any{"name": "app", "image": "demo:1"}},
						"resources": map[string]any{"limits": map[string]any{"cpu": "2"}}}},
			}
			if kind == "StatefulSet" {
				spec["serviceName"] = name
			}
			obj, err := api.Create(ctx, &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "apps/v1", "kind": kind, "metadata": map[string]any{"name": name}, "spec": spec,
			}}, metav1.CreateOptions{})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, api.Delete(ctx, name, metav1.DeleteOptions{})) })
			checkCPU := func(obj *unstructured.Unstructured) {
				cpu, found, err := unstructured.NestedString(obj.Object, "spec", "template", "spec", "resources", "limits", "cpu")
				require.NoError(t, err)
				require.True(t, found)
				require.Equal(t, "2", cpu)
			}
			checkCPU(obj)
			// Race the first PATCH with a business image update. Observe a real
			// conflict rather than simulating resourceVersion checks in a fake client.
			var codes []int
			controllerConfig := rest.CopyConfig(cfg)
			controllerConfig.Wrap(func(rt http.RoundTripper) http.RoundTripper {
				return patchTransport(func(req *http.Request) (*http.Response, error) {
					if req.Method != "PATCH" {
						return rt.RoundTrip(req)
					}
					if len(codes) == 0 {
						_, err := api.Patch(ctx, name, types.JSONPatchType, []byte(`[{"op":"replace","path":"/spec/template/spec/containers/0/image","value":"demo:2"}]`), metav1.PatchOptions{})
						if err != nil {
							return nil, fmt.Errorf("update image: %w", err)
						}
					}
					resp, err := rt.RoundTrip(req)
					if err == nil {
						codes = append(codes, resp.StatusCode)
					}
					return resp, err
				})
			})
			controller, err := kubernetes.NewForConfig(controllerConfig)
			require.NoError(t, err)
			for _, profile := range []string{"test-profile", ""} {
				updateWorkloadAnnotationsAndEnv(controller.AppsV1(), ns.Name, "Seccomp", varmor.EnhanceProtectMode, varmor.Target{Kind: kind, Name: name}, nil, profile, AuditPolicyIdentity{}, false, logr.Discard())
				obj, err = api.Get(ctx, name, metav1.GetOptions{})
				require.NoError(t, err)
				checkCPU(obj)
				containers, _, err := unstructured.NestedSlice(obj.Object, "spec", "template", "spec", "containers")
				require.NoError(t, err)
				app := containers[0].(map[string]any)
				require.Equal(t, "demo:2", app["image"])
				p, found, err := unstructured.NestedMap(app, "securityContext", "seccompProfile")
				require.NoError(t, err)
				require.Equal(t, profile != "", found)
				if found {
					require.Equal(t, profile, p["localhostProfile"])
				}
			}
			require.Equal(t, []int{409, 200, 200}, codes)
		})
	}
}
