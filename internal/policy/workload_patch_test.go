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
	"encoding/json"
	"errors"
	"testing"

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
	ktesting "k8s.io/client-go/testing"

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
			raw := []byte(`{"spec":{"template":{"spec":{"resources":{"limits":{"cpu":"500m"}},"containers":[{"name":"app","image":"demo:1","future":true,"securityContext":{"extra":"keep"}},{"name":"other","image":"sidecar","unknown":1}]}}}}`)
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
			updateWorkloadAnnotationsAndEnv(client.AppsV1(), "", "Seccomp", varmor.EnhanceProtectMode, target, nil, "profile", AuditPolicyIdentity{}, false, logr.Discard())
			require.NotContains(t, target.Selector.MatchLabels, "enabled")
			require.Equal(t, tc.want, writes)
			require.Len(t, client.Actions(), 2+tc.want)
		})
	}
}

func TestUpdateWorkloadAnnotationsAndEnv_NoFallback(t *testing.T) {
	for _, version := range []string{"", "0", "31"} {
		t.Run("version="+version, func(t *testing.T) {
			d := testDeployment()
			d.ResourceVersion = version
			client := fake.NewSimpleClientset(d)
			client.PrependReactor("patch", "deployments", func(a ktesting.Action) (bool, runtime.Object, error) {
				return true, nil, apierrors.NewForbidden(a.GetResource().GroupResource(), d.Name, errors.New("denied"))
			})
			updateWorkloadAnnotationsAndEnv(client.AppsV1(), d.Namespace, "BPF", varmor.EnhanceProtectMode, varmor.Target{Kind: "Deployment", Name: d.Name}, nil, "profile", AuditPolicyIdentity{}, false, logr.Discard())
			actions := client.Actions()
			if version == "31" {
				require.Len(t, actions, 2)
				require.Equal(t, "patch", actions[1].GetVerb())
			} else {
				require.Len(t, actions, 1)
			}
		})
	}
}
