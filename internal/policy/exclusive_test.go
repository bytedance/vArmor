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
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/utils/ptr"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
)

func TestModifyPodTemplate_BPFExclusive(t *testing.T) {
	prev := varmorconfig.AppArmorGA
	t.Cleanup(func() { varmorconfig.AppArmorGA = prev })
	for _, ga := range []bool{true, false} {
		for _, tc := range []string{"absent", "override", "unconfined", "changed", "disabled", "opt-out", "removed"} {
			t.Run(fmt.Sprintf("ga=%t/%s", ga, tc), func(t *testing.T) {
				varmorconfig.AppArmorGA = ga
				tpl := &testDeployment().Spec.Template
				tpl.Annotations = map[string]string{}
				const ann = "container.apparmor.security.beta.kubernetes.io/app"
				const marker = "bpf-exclusive.varmor.org/app"
				const bpf = "container.bpf.security.beta.varmor.org/app"
				tpl.Spec.Containers = append(tpl.Spec.Containers, corev1.Container{Name: "other"})
				app := &tpl.Spec.Containers[0]
				tpl.Spec.SecurityContext = &corev1.PodSecurityContext{AppArmorProfile: &corev1.AppArmorProfile{Type: "RuntimeDefault"}}
				if tc == "opt-out" {
					tpl.Annotations[bpf] = "unconfined"
				}
				if tc == "unconfined" || tc == "override" {
					if ga {
						app.SecurityContext = &corev1.SecurityContext{RunAsNonRoot: ptr.To(true), AppArmorProfile: &corev1.AppArmorProfile{Type: "Unconfined"}}
						if tc == "override" {
							app.SecurityContext.AppArmorProfile = &corev1.AppArmorProfile{Type: "Localhost", LocalhostProfile: ptr.To("original")}
						}
					} else {
						tpl.Annotations[ann] = "unconfined"
						if tc == "override" {
							tpl.Annotations[ann] = "localhost/original"
						}
					}
				}
				enforcer := "BPFSeccomp"
				mutate := func(profile string, exclusive bool) error {
					return modifyPodTemplate(enforcer, varmor.EnhanceProtectMode, varmor.Target{Containers: []string{"app"}}, nil, tpl, profile, AuditPolicyIdentity{}, exclusive)
				}
				for pass := 0; pass < 2; pass++ {
					require.NoError(t, mutate("profile", tc != "disabled"))
					require.Nil(t, tpl.Spec.Containers[1].SecurityContext)
					require.NotNil(t, app.SecurityContext.SeccompProfile)
					if tc == "disabled" || tc == "opt-out" {
						require.Nil(t, app.SecurityContext.AppArmorProfile)
						require.NotContains(t, tpl.Annotations, ann)
					} else if ga {
						require.Equal(t, &corev1.AppArmorProfile{Type: "Unconfined"}, app.SecurityContext.AppArmorProfile)
						require.NotContains(t, tpl.Annotations, ann)
					} else {
						require.Equal(t, "unconfined", tpl.Annotations[ann])
					}
					require.Equal(t, tc == "absent" || tc == "override" || tc == "changed" || tc == "removed", tpl.Annotations[marker] != "")
				}
				if tc == "changed" {
					if ga {
						app.SecurityContext.AppArmorProfile = &corev1.AppArmorProfile{Type: "RuntimeDefault"}
					} else {
						tpl.Annotations[ann] = "runtime/default"
					}
				}
				if tc == "removed" {
					// Policy updates can drop BPF without rewriting the workload.
					enforcer = "Seccomp"
				}
				require.NoError(t, mutate("", false))
				require.NotContains(t, tpl.Annotations, marker)
				require.Equal(t, corev1.AppArmorProfileTypeRuntimeDefault, tpl.Spec.SecurityContext.AppArmorProfile.Type)
				require.Nil(t, app.SecurityContext.SeccompProfile)
				if tc == "changed" || tc == "unconfined" {
					if ga {
						require.NotNil(t, app.SecurityContext.AppArmorProfile)
					} else {
						require.Contains(t, tpl.Annotations, ann)
					}
				} else {
					require.Nil(t, app.SecurityContext.AppArmorProfile)
					require.NotContains(t, tpl.Annotations, ann)
				}
				if ga && tc == "override" {
					require.True(t, *app.SecurityContext.RunAsNonRoot)
				}
			})
		}
	}
}

func TestModifyPodTemplate_ProxyIsolation(t *testing.T) {
	prev := varmorconfig.AppArmorGA
	varmorconfig.AppArmorGA = true
	t.Cleanup(func() { varmorconfig.AppArmorGA = prev })
	for i := range 8 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			tpl := &testDeployment().Spec.Template
			name := fmt.Sprintf("profile-%d", i)
			port := uint16(15001 + i)
			cpu := resource.MustParse(fmt.Sprintf("%dm", 100+i))
			config := &varmor.NetworkProxyConfig{ProxyPort: &port, Resources: &varmor.ProxyResourceOverride{
				Requests: corev1.ResourceList{corev1.ResourceCPU: cpu},
			}}
			require.NoError(t, modifyPodTemplate("AppArmorBPFSeccompNetworkProxy", varmor.EnhanceProtectMode, varmor.Target{}, config, tpl, name, AuditPolicyIdentity{}, true))
			app, proxy := tpl.Spec.Containers[0], tpl.Spec.Containers[1]
			require.Equal(t, corev1.AppArmorProfileTypeUnconfined, app.SecurityContext.AppArmorProfile.Type)
			require.NotNil(t, app.SecurityContext.SeccompProfile)
			require.Nil(t, proxy.SecurityContext.AppArmorProfile)
			require.Nil(t, proxy.SecurityContext.SeccompProfile)
			require.NotContains(t, tpl.Annotations, "container.bpf.security.beta.varmor.org/"+proxy.Name)
			require.NotSame(t, proxyContainer.SecurityContext, proxy.SecurityContext)
			require.NotSame(t, proxyContainer.ReadinessProbe, proxy.ReadinessProbe)
			require.NotSame(t, proxyInitContainer.SecurityContext, tpl.Spec.InitContainers[0].SecurityContext)
			require.NotSame(t, proxyVolume.Secret, tpl.Spec.Volumes[0].Secret)
			require.Contains(t, tpl.Spec.InitContainers[0].Command[2], fmt.Sprint(port))
			require.Equal(t, cpu.MilliValue(), proxy.Resources.Requests.Cpu().MilliValue())
			require.Equal(t, int32(port), proxy.ReadinessProbe.TCPSocket.Port.IntVal)
			require.Equal(t, name, tpl.Spec.Volumes[0].Secret.SecretName)
		})
	}
}

func TestModifyPodTemplate_BPFExclusiveLegacyAnnotationOnGA(t *testing.T) {
	prev := varmorconfig.AppArmorGA
	varmorconfig.AppArmorGA = true
	t.Cleanup(func() { varmorconfig.AppArmorGA = prev })
	for _, value := range []string{"runtime/default", "localhost/business", "unconfined"} {
		t.Run(value, func(t *testing.T) {
			tpl := &testDeployment().Spec.Template
			const key = legacyAppArmorPrefix + "app"
			tpl.Annotations = map[string]string{key: value, legacyAppArmorPrefix + "other": "runtime/default"}
			tpl.Spec.Containers = append(tpl.Spec.Containers, corev1.Container{Name: "other"})
			target := varmor.Target{Containers: []string{"app"}}
			for _, profile := range []string{"profile", ""} {
				require.NoError(t, modifyPodTemplate("BPF", varmor.RuntimeDefaultMode, target, nil, tpl, profile, AuditPolicyIdentity{}, profile != ""))
				require.Equal(t, "runtime/default", tpl.Annotations[legacyAppArmorPrefix+"other"])
				if value == "unconfined" {
					require.Equal(t, value, tpl.Annotations[key])
				} else {
					require.NotContains(t, tpl.Annotations, key)
				}
				sc := tpl.Spec.Containers[0].SecurityContext
				if profile != "" {
					require.Equal(t, &corev1.AppArmorProfile{Type: "Unconfined"}, sc.AppArmorProfile)
				} else {
					require.Nil(t, sc.AppArmorProfile)
				}
			}
		})
	}
}
