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

package webhooks

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admission/v1"
	registration "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	"github.com/bytedance/vArmor/internal/config"
)

func TestNetworkProxyMITM_APIServer(t *testing.T) {
	cfg, admin, ns := admissionTestClient(t)
	client, err := dynamic.NewForConfig(cfg)
	require.NoError(t, err)
	oldProxy, oldInit := config.ProxyImage, config.ProxyInitImage
	config.ProxyImage, config.ProxyInitImage = "proxy:test", "init:test"
	t.Cleanup(func() { config.ProxyImage, config.ProxyInitImage = oldProxy, oldInit })

	// Switch the cached policy between requests, without a controller write.
	var enabled atomic.Bool
	handler := managerTestServer("Deployment", ns.Name).handlerFunc(func(req *admissionv1.AdmissionRequest) *admissionv1.AdmissionResponse {
		ws := managerTestServer(req.Kind.Kind, ns.Name)
		key := ns.Name + "/test"
		ws.policyCacher.PolicyEnforcer[key] = "SeccompNetworkProxy"
		if enabled.Load() {
			ws.policyCacher.PolicyProxyConfig = map[string]*varmor.NetworkProxyConfig{key: mitmConfig()}
		}
		return ws.resourceMutation(req)
	})
	installTestWebhook(t, admin, ns.Name, handler, []registration.OperationType{registration.Create, registration.Update}, "deployments", "statefulsets", "daemonsets")
	ctx := context.Background()
	for _, kind := range []string{"Deployment", "StatefulSet", "DaemonSet"} {
		t.Run(kind, func(t *testing.T) {
			enabled.Store(false)
			api := client.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: strings.ToLower(kind) + "s"}).Namespace(ns.Name)
			spec := map[string]any{
				"selector": map[string]any{"matchLabels": map[string]any{"app": "demo"}},
				"template": map[string]any{
					"metadata": map[string]any{"labels": map[string]any{"app": "demo"}},
					"spec":     map[string]any{"containers": []any{map[string]any{"name": "app", "image": "demo:1"}}},
				},
			}
			if kind == "StatefulSet" {
				spec["serviceName"] = "demo"
			}
			obj := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "apps/v1", "kind": kind, "metadata": map[string]any{"name": "demo"}, "spec": spec,
			}}
			// Wait for webhook registration before persisting the plain proxy.
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				dry, err := api.Create(ctx, obj, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
				require.NoError(c, err)
				checkAdmissionTemplate(c, dry, false)
			}, 10*time.Second, 100*time.Millisecond)
			enabled.Store(true)
			dryRun := metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}
			dry, err := api.Create(ctx, obj, dryRun)
			require.NoError(t, err)
			checkAdmissionTemplate(t, dry, true)
			optOut := obj.DeepCopy()
			require.NoError(t, unstructured.SetNestedField(optOut.Object, "unconfined", "spec", "template", "metadata", "annotations", proxyMarker))
			dry, err = api.Create(ctx, optOut, dryRun)
			require.NoError(t, err)
			skipped := admissionTemplate(t, dry)
			require.Len(t, skipped.Spec.Containers, 1)
			require.Empty(t, skipped.Spec.InitContainers)
			require.Empty(t, skipped.Spec.Volumes)
			require.Empty(t, skipped.Spec.Containers[0].VolumeMounts)
			require.Empty(t, skipped.Spec.Containers[0].Env)
			require.NotNil(t, skipped.Spec.Containers[0].SecurityContext)
			require.NotNil(t, skipped.Spec.Containers[0].SecurityContext.SeccompProfile)

			enabled.Store(false)
			_, err = api.Create(ctx, obj, metav1.CreateOptions{})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, api.Delete(ctx, "demo", metav1.DeleteOptions{})) })
			// A Pod-level CPU budget can fit the original proxy but not the
			// default MITM tier. A policy change must not break admission.
			enabled.Store(true)
			budget := []byte(`{"spec":{"template":{"spec":{"resources":{"limits":{"cpu":"750m"}}}}}}`)
			bounded, err := api.Patch(ctx, "demo", types.MergePatchType, budget, metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}})
			require.NoError(t, err)
			limited := checkAdmissionTemplate(t, bounded, true)
			require.Equal(t, "500m", limited.Spec.Containers[1].Resources.Limits.Cpu().String())
			require.Equal(t, "512Mi", limited.Spec.Containers[1].Resources.Limits.Memory().String())
			cpu, found, err := unstructured.NestedString(bounded.Object, "spec", "template", "spec", "resources", "limits", "cpu")
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, "750m", cpu)
			for i, on := range []bool{true, true, false, false} {
				enabled.Store(on)
				patch := fmt.Sprintf(`{"metadata":{"annotations":{"test-step":"%d"}}}`, i)
				got, err := api.Patch(ctx, "demo", types.MergePatchType, []byte(patch), metav1.PatchOptions{})
				require.NoError(t, err)
				tpl := checkAdmissionTemplate(t, got, on)
				// Some workload APIs allow dangling mounts. Validate the stored
				// template as a Pod too, without scheduling any containers.
				_, err = admin.CoreV1().Pods(ns.Name).Create(ctx, &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{Name: "check-template"}, Spec: tpl.Spec,
				}, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
				require.NoError(t, err)
			}
			// Persist the opt-out, then remove it under each policy mode.
			// Read back the workload so admission and storage are both covered.
			pause := []byte(`{"spec":{"template":{"metadata":{"annotations":{"pod.networkproxy.security.beta.varmor.org":"unconfined"}}}}}`)
			resume := []byte(`{"spec":{"template":{"metadata":{"annotations":{"pod.networkproxy.security.beta.varmor.org":null}}}}}`)
			current, err := api.Get(ctx, "demo", metav1.GetOptions{})
			require.NoError(t, err)
			previous := checkAdmissionTemplate(t, current, false)
			marker := previous.Annotations[proxyMarker]
			require.Equal(t, "localhost/varmor-"+ns.Name+"-test", marker)
			wasEnabled := false
			for _, on := range []bool{false, true, true, false} {
				enabled.Store(!wasEnabled)
				retained, err := api.Patch(ctx, "demo", types.MergePatchType, pause, metav1.PatchOptions{})
				require.NoError(t, err)
				paused := checkAdmissionTemplate(t, retained, wasEnabled)
				require.Equal(t, "unconfined", paused.Annotations[proxyMarker])
				require.Equal(t, previous.Spec, paused.Spec)

				enabled.Store(on)
				if !wasEnabled && on {
					// A partial template must not regain its marker or switch
					// modes until the redirect init container is back.
					incomplete := []byte(`{"spec":{"template":{"metadata":{"annotations":{"pod.networkproxy.security.beta.varmor.org":null}},"spec":{"initContainers":null}}}}`)
					unclaimed, err := api.Patch(ctx, "demo", types.MergePatchType, incomplete, metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}})
					require.NoError(t, err)
					partial := admissionTemplate(t, unclaimed)
					require.NotContains(t, partial.Annotations, proxyMarker)
					require.Empty(t, partial.Spec.InitContainers)
					require.Equal(t, paused.Spec.Containers, partial.Spec.Containers)
					require.Equal(t, paused.Spec.Volumes, partial.Spec.Volumes)

					limits := []byte(`{"spec":{"template":{"metadata":{"annotations":{"pod.networkproxy.security.beta.varmor.org":null}},"spec":{"resources":{"limits":{"cpu":"750m","memory":"384Mi"}}}}}}`)
					bounded, err := api.Patch(ctx, "demo", types.MergePatchType, limits, metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}})
					require.NoError(t, err)
					tpl := checkAdmissionTemplate(t, bounded, true)
					require.Equal(t, marker, tpl.Annotations[proxyMarker])
					require.Equal(t, previous.Spec.Containers[1].Resources, tpl.Spec.Containers[1].Resources)
				}
				_, err = api.Patch(ctx, "demo", types.MergePatchType, resume, metav1.PatchOptions{})
				require.NoError(t, err)
				stored, err := api.Get(ctx, "demo", metav1.GetOptions{})
				require.NoError(t, err)
				previous = checkAdmissionTemplate(t, stored, on)
				require.Equal(t, marker, previous.Annotations[proxyMarker])
				wasEnabled = on
			}
		})
	}
}

func admissionTemplate(t require.TestingT, obj *unstructured.Unstructured) corev1.PodTemplateSpec {
	raw, found, err := unstructured.NestedMap(obj.Object, "spec", "template")
	require.NoError(t, err)
	require.True(t, found)
	var tpl corev1.PodTemplateSpec
	require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &tpl))
	return tpl
}

func checkAdmissionTemplate(t require.TestingT, obj *unstructured.Unstructured, enabled bool) corev1.PodTemplateSpec {
	tpl := admissionTemplate(t, obj)
	require.Len(t, tpl.Spec.Containers, 2)
	require.Len(t, tpl.Spec.InitContainers, 1)
	app, proxy := tpl.Spec.Containers[0], tpl.Spec.Containers[1]
	require.Equal(t, sidecarName, proxy.Name)
	require.NotNil(t, app.SecurityContext)
	require.NotNil(t, app.SecurityContext.SeccompProfile)
	require.NotNil(t, proxy.SecurityContext)
	require.Nil(t, proxy.SecurityContext.SeccompProfile)
	if enabled {
		require.Len(t, tpl.Spec.Volumes, 4)
		require.Len(t, app.Env, 4)
		require.Len(t, app.VolumeMounts, 1)
		require.Equal(t, caVolumeName, app.VolumeMounts[0].Name)
		require.Contains(t, proxy.VolumeMounts, corev1.VolumeMount{Name: tlsVolumeName, MountPath: config.MITMCertsMountDir, ReadOnly: true})
	} else {
		require.Len(t, tpl.Spec.Volumes, 2)
		require.Len(t, proxy.VolumeMounts, 2)
		require.Empty(t, app.Env)
		require.Empty(t, app.VolumeMounts)
	}
	return tpl
}
