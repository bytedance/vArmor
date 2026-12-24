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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/strategicpatch"
	"k8s.io/client-go/kubernetes/fake"
	appsclient "k8s.io/client-go/kubernetes/typed/apps/v1"
	"k8s.io/client-go/rest"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
)

func testDeployment() *appsv1.Deployment {
	d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "demo", UID: "original", ResourceVersion: "31", Labels: map[string]string{"app": "web"}}}
	d.Spec.Template.Spec.Containers = []corev1.Container{{Name: "app", Image: "demo:1"}}
	return d
}

func TestWorkloadPatch_PreservesUnknownFields(t *testing.T) {
	for _, tc := range []struct {
		kind   string
		schema any
	}{
		{"Deployment", appsv1.Deployment{}}, {"StatefulSet", appsv1.StatefulSet{}}, {"DaemonSet", appsv1.DaemonSet{}},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			raw := []byte(`{"spec":{"template":{"spec":{"resources":{"limits":{"cpu":"500m"}},"imagePullSecrets":[{},{"name":"registry"}],"containers":[{"name":"app","image":"demo:1","future":true,"securityContext":{"extra":"keep"}},{"name":"other","image":"sidecar","unknown":1}]}}}}`)
			for _, profile := range []string{"profile", ""} {
				var d appsv1.Deployment
				require.NoError(t, json.Unmarshal(raw, &d))
				before := d.Spec.Template.DeepCopy()
				mutate := func(tpl *corev1.PodTemplateSpec) error {
					return modifyPodTemplate("Seccomp", varmor.EnhanceProtectMode, varmor.Target{Kind: tc.kind, Containers: []string{"app"}}, nil, tpl, profile, AuditPolicyIdentity{}, false)
				}
				patch, err := workloadPatch(&d.Spec.Template, "31", mutate)
				require.NoError(t, err)
				require.Equal(t, *before, d.Spec.Template)
				require.NotContains(t, string(patch), "image")
				require.NotContains(t, string(patch), "resources")
				require.NotContains(t, string(patch), "imagePullSecrets")
				var payload map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(patch, &payload))
				require.Len(t, payload, 2)
				require.JSONEq(t, `{"resourceVersion":"31"}`, string(payload["metadata"]))
				raw, err = strategicpatch.StrategicMergePatch(raw, patch, tc.schema)
				require.NoError(t, err)
				for _, field := range []string{`"cpu":"500m"`, `"extra":"keep"`, `"future":true`, `"unknown":1`, `"image":"demo:1"`, restartedAt} {
					require.Contains(t, string(raw), field)
				}
				var updated appsv1.Deployment
				require.NoError(t, json.Unmarshal(raw, &updated))
				require.Equal(t, before.Spec.ImagePullSecrets, updated.Spec.Template.Spec.ImagePullSecrets)
				sc := updated.Spec.Template.Spec.Containers[0].SecurityContext
				require.NotNil(t, sc)
				if profile == "" {
					require.Nil(t, sc.SeccompProfile)
				} else {
					require.Equal(t, profile, *sc.SeccompProfile.LocalhostProfile)
				}
				again, err := workloadPatch(&updated.Spec.Template, "32", mutate)
				require.NoError(t, err)
				require.Nil(t, again)
			}
		})
	}
}

func TestUpdateWorkloadAnnotationsAndEnv_Conflict(t *testing.T) {
	old := varmorconfig.WebhookSelectorLabel
	varmorconfig.WebhookSelectorLabel = map[string]string{"enabled": "yes"}
	t.Cleanup(func() { varmorconfig.WebhookSelectorLabel = old })
	for _, tc := range []struct {
		name   string
		change func(*appsv1.Deployment)
		want   int
	}{
		{"new container", func(d *appsv1.Deployment) { d.Spec.Template.Spec.Containers[0].Name = "new" }, 2},
		{"recreated", func(d *appsv1.Deployment) { d.UID = "replacement" }, 1},
		{"deleting", func(d *appsv1.Deployment) { now := metav1.Now(); d.DeletionTimestamp = &now }, 1},
		{"selector changed", func(d *appsv1.Deployment) { delete(d.Labels, "app") }, 1},
		{"opted out", func(d *appsv1.Deployment) { delete(d.Labels, "enabled") }, 1},
		{"gone", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := testDeployment()
			d.Labels["enabled"] = "yes"
			client := fake.NewSimpleClientset(d)
			writes := 0
			client.PrependReactor("patch", "deployments", func(a ktesting.Action) (bool, runtime.Object, error) {
				writes++
				p := a.(ktesting.PatchAction)
				require.Equal(t, types.StrategicMergePatchType, p.GetPatchType())
				require.Equal(t, "demo", p.GetNamespace())
				if writes == 1 {
					require.Contains(t, string(p.GetPatch()), `"resourceVersion":"31"`)
					require.Contains(t, string(p.GetPatch()), "org/app")
					return true, nil, apierrors.NewConflict(a.GetResource().GroupResource(), d.Name, errors.New("stale"))
				}
				require.Contains(t, string(p.GetPatch()), `"resourceVersion":"32"`)
				require.Contains(t, string(p.GetPatch()), "org/new")
				require.NotContains(t, string(p.GetPatch()), "org/app")
				return true, d, nil
			})
			client.PrependReactor("get", "deployments", func(a ktesting.Action) (bool, runtime.Object, error) {
				if tc.change == nil {
					return true, nil, apierrors.NewNotFound(a.GetResource().GroupResource(), d.Name)
				}
				next := d.DeepCopy()
				next.ResourceVersion = "32"
				tc.change(next)
				return true, next, nil
			})
			target := varmor.Target{Kind: "Deployment", Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}
			updateWorkloadAnnotationsAndEnv(t.Context(), client.AppsV1(), "", "Seccomp", varmor.EnhanceProtectMode, target, nil, "profile", AuditPolicyIdentity{}, false, logr.Discard())
			require.NotContains(t, target.Selector.MatchLabels, "enabled")
			require.Equal(t, tc.want, writes)
			require.Len(t, client.Actions(), 2+tc.want)
		})
	}
}

func TestUpdateWorkloadAnnotationsAndEnv_NoFallback(t *testing.T) {
	for _, version := range []string{"", "0", "31", "32"} {
		t.Run("version="+version, func(t *testing.T) {
			d := testDeployment()
			d.ResourceVersion = version
			client := fake.NewSimpleClientset(d)
			client.PrependReactor("patch", "deployments", func(a ktesting.Action) (bool, runtime.Object, error) {
				if version == "32" {
					return true, nil, apierrors.NewBadRequest("invalid patch")
				}
				return true, nil, apierrors.NewForbidden(a.GetResource().GroupResource(), d.Name, errors.New("denied"))
			})
			updateWorkloadAnnotationsAndEnv(t.Context(), client.AppsV1(), d.Namespace, "BPF", varmor.EnhanceProtectMode, varmor.Target{Kind: "Deployment", Name: d.Name}, nil, "profile", AuditPolicyIdentity{}, false, logr.Discard())
			actions := client.Actions()
			if version == "31" || version == "32" {
				require.Len(t, actions, 2)
				require.Equal(t, "patch", actions[1].GetVerb())
			} else {
				require.Len(t, actions, 1)
			}
		})
	}
}

// Exercise the generated patch against each workload schema, including
// cleanup with the exclusive flag off as on policy deletion.
func TestWorkloadPatch_ProfileLifecycle(t *testing.T) {
	previous := varmorconfig.AppArmorGA
	t.Cleanup(func() { varmorconfig.AppArmorGA = previous })
	for kind, schema := range map[string]any{
		"Deployment": appsv1.Deployment{}, "StatefulSet": appsv1.StatefulSet{}, "DaemonSet": appsv1.DaemonSet{},
	} {
		for _, ga := range []bool{true, false} {
			for _, which := range []string{"exclusive", "regular", "opt-out"} {
				t.Run(fmt.Sprintf("%s/ga=%t/%s", kind, ga, which), func(t *testing.T) {
					checkProfileLifecycle(t, kind, schema, ga, which)
				})
			}
		}
	}
}

func checkProfileLifecycle(t *testing.T, kind string, schema any, ga bool, which string) {
	t.Helper()
	varmorconfig.AppArmorGA = ga
	const bpf = "container.bpf.security.beta.varmor.org/app"
	const marker = exclusivePrefix + "app"
	const legacy = legacyAppArmorPrefix + "app"
	tpl := &testDeployment().Spec.Template
	tpl.Annotations = map[string]string{}
	tpl.Spec.SecurityContext = &corev1.PodSecurityContext{RunAsUser: ptr.To[int64](1001)}
	ctx := &corev1.SecurityContext{RunAsNonRoot: ptr.To(true), SeccompProfile: &corev1.SeccompProfile{Type: "RuntimeDefault"}}
	if ga {
		ctx.AppArmorProfile = &corev1.AppArmorProfile{Type: "Localhost", LocalhostProfile: ptr.To("business")}
	} else {
		tpl.Annotations[legacy] = "localhost/business"
	}
	tpl.Spec.Containers[0].SecurityContext = ctx
	if which == "opt-out" {
		tpl.Annotations[bpf] = "unconfined"
	}
	apply := func(profile string, exclusive bool) {
		t.Helper()
		mutate := func(after *corev1.PodTemplateSpec) error {
			return modifyPodTemplate("AppArmorBPFSeccomp", varmor.EnhanceProtectMode, varmor.Target{Kind: kind}, nil, after, profile, AuditPolicyIdentity{}, exclusive)
		}
		patch, err := workloadPatch(tpl, "31", mutate)
		require.NoError(t, err)
		require.NotEmpty(t, patch)
		raw, err := json.Marshal(map[string]any{"spec": map[string]any{"template": tpl}})
		require.NoError(t, err)
		merged, err := strategicpatch.StrategicMergePatch(raw, patch, schema)
		require.NoError(t, err)
		var obj struct {
			Spec struct{ Template corev1.PodTemplateSpec }
		}
		require.NoError(t, json.Unmarshal(merged, &obj))
		tpl = &obj.Spec.Template
		ctx = tpl.Spec.Containers[0].SecurityContext
		require.True(t, *ctx.RunAsNonRoot)
		require.Equal(t, int64(1001), *tpl.Spec.SecurityContext.RunAsUser)
		again, err := workloadPatch(tpl, "32", mutate)
		require.NoError(t, err)
		require.Nil(t, again)
	}
	apply("profile", which != "regular")
	require.Equal(t, "profile", *ctx.SeccompProfile.LocalhostProfile)
	require.Equal(t, which == "exclusive", tpl.Annotations[marker] != "")
	if ga {
		require.NotContains(t, tpl.Annotations, legacy)
		if which == "exclusive" {
			require.Equal(t, &corev1.AppArmorProfile{Type: "Unconfined"}, ctx.AppArmorProfile)
		} else {
			require.Equal(t, "profile", *ctx.AppArmorProfile.LocalhostProfile)
		}
	} else if which == "exclusive" {
		require.Equal(t, "unconfined", tpl.Annotations[legacy])
	} else {
		require.Equal(t, "localhost/profile", tpl.Annotations[legacy])
	}
	apply("", false)
	require.Nil(t, ctx.AppArmorProfile)
	require.Nil(t, ctx.SeccompProfile)
	require.NotContains(t, tpl.Annotations, legacy)
	require.NotContains(t, tpl.Annotations, marker)
	if which == "opt-out" {
		require.Equal(t, "unconfined", tpl.Annotations[bpf])
	} else {
		require.NotContains(t, tpl.Annotations, bpf)
	}
}

func TestUpdateWorkloadAnnotationsAndEnv_StaleListAfterAdd(t *testing.T) {
	d := testDeployment()
	client := fake.NewSimpleClientset(d)
	// A resourceVersion=0 list can still return the pre-injection template.
	// Cleanup would then compute an empty diff and never encounter a conflict.
	client.PrependReactor("list", "deployments", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.(ktesting.ListActionImpl).GetListOptions().ResourceVersion == "0" {
			return true, &appsv1.DeploymentList{Items: []appsv1.Deployment{*d.DeepCopy()}}, nil
		}
		return false, nil, nil
	})
	for _, profile := range []string{"profile", ""} {
		updateWorkloadAnnotationsAndEnv(t.Context(), client.AppsV1(), d.Namespace, "Seccomp", varmor.EnhanceProtectMode, varmor.Target{Kind: "Deployment", Name: d.Name}, nil, profile, AuditPolicyIdentity{}, false, logr.Discard())
		got, err := client.AppsV1().Deployments(d.Namespace).Get(t.Context(), d.Name, metav1.GetOptions{})
		require.NoError(t, err)
		sc := got.Spec.Template.Spec.Containers[0].SecurityContext
		if profile == "" {
			require.True(t, sc == nil || sc.SeccompProfile == nil, "cleanup skipped after successful injection")
		} else {
			require.NotNil(t, sc)
			require.NotNil(t, sc.SeccompProfile)
		}
	}
}

func TestWorkloadUpdateExecutor_FailedPatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := testDeployment()
		client := fake.NewSimpleClientset(d)
		writes := 0
		client.PrependReactor("patch", "deployments", func(a ktesting.Action) (bool, runtime.Object, error) {
			writes++
			if writes == 1 {
				return true, nil, apierrors.NewForbidden(a.GetResource().GroupResource(), d.Name, errors.New("denied"))
			}
			return false, nil, nil
		})
		e := newWorkloadUpdateExecutor(t.Context())
		for _, profile := range []string{"old", "new"} {
			e.submit("demo/policy", func(ctx context.Context) {
				updateWorkloadAnnotationsAndEnv(ctx, client.AppsV1(), d.Namespace, "Seccomp", varmor.EnhanceProtectMode,
					varmor.Target{Kind: "Deployment", Name: d.Name}, nil, profile, AuditPolicyIdentity{}, false, logr.Discard())
			})
		}
		synctest.Wait()
		require.Equal(t, 2, writes)
		got, err := client.AppsV1().Deployments(d.Namespace).Get(t.Context(), d.Name, metav1.GetOptions{})
		require.NoError(t, err)
		require.Equal(t, "localhost/new", got.Spec.Template.Annotations["container.seccomp.security.beta.varmor.org/app"])
	})
}

func TestUpdateWorkloadAnnotationsAndEnv_CancelDuringConflict(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := testDeployment()
	other := d.DeepCopy()
	other.Name = "other"
	client := fake.NewSimpleClientset(d, other)
	client.PrependReactor("patch", "deployments", func(a ktesting.Action) (bool, runtime.Object, error) {
		cancel()
		return true, nil, apierrors.NewConflict(a.GetResource().GroupResource(), d.Name, errors.New("stale"))
	})
	updateWorkloadAnnotationsAndEnv(ctx, client.AppsV1(), d.Namespace, "Seccomp", varmor.EnhanceProtectMode,
		varmor.Target{Kind: "Deployment"}, nil, "profile", AuditPolicyIdentity{}, false, logr.Discard())
	// Only the list and the first patch. No retry GET or patch of the next item.
	require.Len(t, client.Actions(), 2)
}

type patchTransport func(*http.Request) (*http.Response, error)

func (f patchTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestWorkloadUpdateExecutor_StalledRequest(t *testing.T) {
	for _, stall := range []string{"list", "patch", "get"} {
		t.Run(stall, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Keep the leader alive well beyond a single request's deadline.
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
				defer cancel()
				var stalled bool
				transport := patchTransport(func(req *http.Request) (*http.Response, error) {
					op := "list"
					if req.Method == http.MethodPatch {
						op = "patch"
					} else if strings.HasSuffix(req.URL.Path, "/web") {
						op = "get"
					}
					if op == stall {
						stalled = true
						<-req.Context().Done()
						return nil, req.Context().Err()
					}
					code := http.StatusOK
					body := `{"items":[{"metadata":{"name":"web","namespace":"demo","resourceVersion":"1"},"spec":{"template":{"spec":{"containers":[{"name":"app"}]}}}}]}`
					if op == "patch" {
						code = http.StatusConflict
						body = `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Conflict","code":409}`
					}
					return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
				})
				apps, err := appsclient.NewForConfig(&rest.Config{Host: "https://test.invalid", Transport: transport})
				require.NoError(t, err)
				e := newWorkloadUpdateExecutor(ctx)
				e.submit("demo/policy", func(ctx context.Context) {
					updateWorkloadAnnotationsAndEnv(ctx, apps, "demo", "Seccomp", varmor.EnhanceProtectMode,
						varmor.Target{Kind: "Deployment"}, nil, "profile", AuditPolicyIdentity{}, false, logr.Discard())
				})
				done := make(chan struct{})
				e.submit("demo/policy", func(context.Context) { close(done) })
				select {
				case <-done:
					require.True(t, stalled)
				case <-ctx.Done():
					t.Fatal("stalled request blocked the next update for the entire leadership term")
				}
			})
		})
	}
}
