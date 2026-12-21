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
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
)

type patchTransport func(*http.Request) (*http.Response, error)

func (f patchTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// Use an explicitly selected disposable API server with PodLevelResources.
// The unstructured client represents a newer workload writer.
func TestWorkloadPatch_APIServer(t *testing.T) {
	oldGA := varmorconfig.AppArmorGA
	oldImage, oldInit := proxyContainer.Image, proxyInitContainer.Image
	t.Cleanup(func() {
		varmorconfig.AppArmorGA = oldGA
		proxyContainer.Image = oldImage
		proxyInitContainer.Image = oldInit
	})
	varmorconfig.AppArmorGA = true
	proxyContainer.Image = "proxy:test"
	proxyInitContainer.Image = "proxy-init:test"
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
			// An empty reference is accepted by the API but has no SMP merge key.
			pullSecrets := []any{map[string]any{}, map[string]any{"name": "registry"}}
			spec := map[string]any{
				"selector": map[string]any{"matchLabels": map[string]any{"app": name}},
				"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": name}},
					"spec": map[string]any{"containers": []any{map[string]any{"name": "app", "image": "demo:1"}},
						"imagePullSecrets": pullSecrets,
						"resources":        map[string]any{"limits": map[string]any{"cpu": "2"}}}},
			}
			if kind == "StatefulSet" {
				spec["serviceName"] = name
			}
			obj, err := api.Create(ctx, &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "apps/v1", "kind": kind, "metadata": map[string]any{"name": name}, "spec": spec,
			}}, metav1.CreateOptions{})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, api.Delete(ctx, name, metav1.DeleteOptions{})) })
			checkBusinessFields := func(obj *unstructured.Unstructured) {
				cpu, found, err := unstructured.NestedString(obj.Object, "spec", "template", "spec", "resources", "limits", "cpu")
				require.NoError(t, err)
				require.True(t, found)
				require.Equal(t, "2", cpu)
				refs, _, err := unstructured.NestedSlice(obj.Object, "spec", "template", "spec", "imagePullSecrets")
				require.NoError(t, err)
				require.Equal(t, pullSecrets, refs)
			}
			checkBusinessFields(obj)
			// The controller lists with resourceVersion=0. Wait for each fixture
			// write to reach that cache so only the deliberate races yield 409.
			waitForCache := func(version string) {
				t.Helper()
				require.Eventually(t, func() bool {
					list, err := api.List(ctx, metav1.ListOptions{ResourceVersion: "0"})
					return err == nil && len(list.Items) == 1 && list.Items[0].GetResourceVersion() == version
				}, 5*time.Second, 10*time.Millisecond)
			}
			// Race the first PATCH with a business image update. Observe a real
			// conflict rather than simulating resourceVersion checks in a fake client.
			var codes []int
			var replaceOnPatch bool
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
					if replaceOnPatch {
						replaceOnPatch = false
						if err := api.Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
							return nil, fmt.Errorf("delete original: %w", err)
						}
						_, err := api.Create(ctx, &unstructured.Unstructured{Object: map[string]any{
							"apiVersion": "apps/v1", "kind": kind, "metadata": map[string]any{"name": name}, "spec": spec,
						}}, metav1.CreateOptions{})
						if err != nil {
							return nil, fmt.Errorf("create replacement: %w", err)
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
			for _, profile := range []string{"test-profile", "test-profile", "", ""} {
				waitForCache(obj.GetResourceVersion())
				updateWorkloadAnnotationsAndEnv(controller.AppsV1(), ns.Name, "Seccomp", varmor.EnhanceProtectMode, varmor.Target{Kind: kind, Name: name}, nil, profile, AuditPolicyIdentity{}, false, logr.Discard())
				obj, err = api.Get(ctx, name, metav1.GetOptions{})
				require.NoError(t, err)
				checkBusinessFields(obj)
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

			// Seed conflicting reserved items and a business sidecar. Check
			// the persisted lists after both injection and cleanup.
			obj, err = api.Patch(ctx, name, types.MergePatchType, []byte(`{"spec":{"template":{
              "metadata":{"annotations":{"container.apparmor.security.beta.kubernetes.io/app":"runtime/default"}},
              "spec":{"containers":[{"name":"app","image":"demo:2","env":[{"name":"SSL_CERT_FILE","valueFrom":{"secretKeyRef":{"name":"custom","key":"cert"}}}],
                "volumeMounts":[{"name":"business","mountPath":"/etc/varmor/ca-bundle","subPath":"old"}]},
                {"name":"varmor-network-proxy","image":"old","command":["old"]},{"name":"logger","image":"demo:3"}],
              "initContainers":[{"name":"setup","image":"demo:1"},{"name":"varmor-network-proxy-init","image":"old"}],
              "volumes":[{"name":"business","emptyDir":{}},{"name":"varmor-network-proxy-config","emptyDir":{}}]
            }}}}`), metav1.PatchOptions{})
			require.NoError(t, err)
			for _, profile := range []string{"test-profile", ""} {
				// Simulate removing BPF from the policy before deletion.
				enforcer := "SeccompNetworkProxy"
				var proxy *varmor.NetworkProxyConfig
				if profile != "" {
					enforcer = "BPFSeccompNetworkProxy"
					proxy = &varmor.NetworkProxyConfig{MITM: &varmor.MITMConfig{Domains: []string{"example.test"}}}
				}
				waitForCache(obj.GetResourceVersion())
				updateWorkloadAnnotationsAndEnv(controller.AppsV1(), ns.Name, enforcer, varmor.EnhanceProtectMode, varmor.Target{Kind: kind, Name: name, Containers: []string{"app"}}, proxy, profile, AuditPolicyIdentity{}, profile != "", logr.Discard())
				obj, err = api.Get(ctx, name, metav1.GetOptions{})
				require.NoError(t, err)
				checkBusinessFields(obj)
				annotations, _, err := unstructured.NestedStringMap(obj.Object, "spec", "template", "metadata", "annotations")
				require.NoError(t, err)
				require.NotContains(t, annotations, legacyAppArmorPrefix+"app")
				spec, _, err := unstructured.NestedMap(obj.Object, "spec", "template", "spec")
				require.NoError(t, err)
				var result corev1.PodSpec
				require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(spec, &result))
				require.GreaterOrEqual(t, len(result.Containers), 2)
				app := result.Containers[0]
				require.Equal(t, "logger", result.Containers[1].Name)
				require.Equal(t, "setup", result.InitContainers[0].Name)
				if profile != "" {
					require.Len(t, result.Containers, 3)
					require.Equal(t, proxyContainer.Image, result.Containers[2].Image)
					require.Empty(t, result.Containers[2].Command)
					require.Len(t, app.Env, 4)
					require.Nil(t, app.Env[0].ValueFrom)
					require.Equal(t, varmorconfig.MITMCABundlePath, app.Env[0].Value)
					require.Empty(t, app.VolumeMounts[0].SubPath)
					require.Equal(t, corev1.AppArmorProfileTypeUnconfined, app.SecurityContext.AppArmorProfile.Type)
					require.NotNil(t, app.SecurityContext.SeccompProfile)
				} else {
					require.NotContains(t, annotations, exclusivePrefix+"app")
					require.Len(t, result.Containers, 2)
					require.Len(t, result.InitContainers, 1)
					require.Len(t, result.Volumes, 1)
					require.Equal(t, "business", result.Volumes[0].Name)
					require.Empty(t, app.Env)
					require.Empty(t, app.VolumeMounts)
					if app.SecurityContext != nil {
						require.Nil(t, app.SecurityContext.AppArmorProfile)
						require.Nil(t, app.SecurityContext.SeccompProfile)
					}
				}
			}
			require.Equal(t, []int{409, 200, 200, 200, 200}, codes)

			// An identically named replacement must never receive the retry.
			oldUID := obj.GetUID()
			replaceOnPatch = true
			waitForCache(obj.GetResourceVersion())
			updateWorkloadAnnotationsAndEnv(controller.AppsV1(), ns.Name, "Seccomp", varmor.EnhanceProtectMode, varmor.Target{Kind: kind, Name: name}, nil, "test-profile", AuditPolicyIdentity{}, false, logr.Discard())
			obj, err = api.Get(ctx, name, metav1.GetOptions{})
			require.NoError(t, err)
			require.NotEqual(t, oldUID, obj.GetUID())
			require.Equal(t, []int{409, 200, 200, 200, 200, 409}, codes)
			_, found, err := unstructured.NestedString(obj.Object, "spec", "template", "metadata", "annotations", restartedAt)
			require.NoError(t, err)
			require.False(t, found)
		})
	}
}
