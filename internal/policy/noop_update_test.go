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
	"maps"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
)

// TestModifyWorkloads_NoOpLeavesObjectUnchanged asserts that modifying a workload
// with no cleanup and no injection leaves the object untouched. Preserve nil maps on no-op paths.
func TestModifyWorkloads_NoOpLeavesObjectUnchanged(t *testing.T) {
	cases := []struct {
		name        string
		enforcer    string
		mode        varmor.VarmorPolicyMode
		target      []string
		profileName string
		annotations map[string]string
		wantChange  bool
	}{
		{
			name:        "create skips unmatched target containers",
			enforcer:    "AppArmor",
			mode:        varmor.EnhanceProtectMode,
			target:      []string{"api"},
			profileName: "varmor-default-test",
			wantChange:  false,
		},
		{
			name:        "delete leaves an unannotated workload alone",
			enforcer:    "AppArmor",
			profileName: "",
			wantChange:  false,
		},
		{
			name:        "create protects a matched container",
			enforcer:    "AppArmor",
			mode:        varmor.EnhanceProtectMode,
			target:      []string{"web"},
			profileName: "varmor-default-test",
			wantChange:  true,
		},
		{
			name:        "delete removes a leftover annotation",
			enforcer:    "BPF",
			profileName: "",
			annotations: map[string]string{"container.bpf.security.beta.varmor.org/web": "localhost/old"},
			wantChange:  true,
		},
	}

	for _, kind := range []string{"Deployment", "StatefulSet", "DaemonSet"} {
		for _, tc := range cases {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				template := corev1.PodTemplateSpec{
					// Clone: cleanup deletes keys in place and the table is shared across kinds.
					ObjectMeta: metav1.ObjectMeta{Annotations: maps.Clone(tc.annotations)},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: "web", Image: "demo:web"}},
					},
				}
				target := varmor.Target{Kind: kind, Containers: tc.target}
				id := AuditPolicyIdentity{Kind: "VarmorPolicy", Name: "test", Namespace: "default"}

				var before, after interface{}
				switch kind {
				case "Deployment":
					obj := &appsv1.Deployment{Spec: appsv1.DeploymentSpec{Template: template}}
					before = obj.DeepCopy()
					require.NoError(t, modifyPodTemplate(tc.enforcer, tc.mode, target, nil, &obj.Spec.Template, tc.profileName, id, false))
					after = obj
				case "StatefulSet":
					obj := &appsv1.StatefulSet{Spec: appsv1.StatefulSetSpec{Template: template}}
					before = obj.DeepCopy()
					require.NoError(t, modifyPodTemplate(tc.enforcer, tc.mode, target, nil, &obj.Spec.Template, tc.profileName, id, false))
					after = obj
				case "DaemonSet":
					obj := &appsv1.DaemonSet{Spec: appsv1.DaemonSetSpec{Template: template}}
					before = obj.DeepCopy()
					require.NoError(t, modifyPodTemplate(tc.enforcer, tc.mode, target, nil, &obj.Spec.Template, tc.profileName, id, false))
					after = obj
				}

				if tc.wantChange {
					require.False(t, reflect.DeepEqual(before, after),
						"protection or cleanup was requested but the workload was not modified")
				} else {
					require.True(t, reflect.DeepEqual(before, after),
						"an update with nothing to clean up or inject must not modify the workload")
				}
			})
		}
	}
}
