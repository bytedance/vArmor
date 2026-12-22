// Copyright 2022-2023 vArmor Authors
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
	"encoding/json"
	"strings"
	"testing"

	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	yaml "gopkg.in/yaml.v3"
	"gotest.tools/assert"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorpolicy "github.com/bytedance/vArmor/internal/policy"
)

// applyNativePatch applies patch to a JSON serialization of obj, so tests can
// assert the resulting object rather than the patch string.
func applyNativePatch(t *testing.T, obj interface{}, patch string) []byte {
	t.Helper()
	assert.Assert(t, patch != "", "expected a non-empty patch")
	raw, err := json.Marshal(obj)
	assert.NilError(t, err)
	decoded, err := jsonpatch.DecodePatch([]byte(patch))
	assert.NilError(t, err)
	applied, err := decoded.Apply(raw)
	assert.NilError(t, err)
	return applied
}

// TestBuildNativePatch_BPFExclusiveGA_SeccompKeepsUnconfined is the regression:
// a second "add securityContext {}" replaces the object and wipes
// appArmorProfile. Both fields must survive.
func TestBuildNativePatch_BPFExclusiveGA_SeccompKeepsUnconfined(t *testing.T) {
	for _, mode := range []varmor.VarmorPolicyMode{varmor.EnhanceProtectMode, varmor.RuntimeDefaultMode} {
		t.Run(string(mode), func(t *testing.T) {
			deploy := &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: "bpf-seccomp", Namespace: "test"},
				Spec: appsv1.DeploymentSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{{Name: "app", Image: "demo:latest"}},
						},
					},
				},
			}
			target := varmor.Target{Kind: "Deployment", Name: "bpf-seccomp"}

			patch, err := buildNativePatch(deploy, false, "BPFSeccomp", mode, target, nil,
				"varmor-test-ns-bpf", varmorpolicy.AuditPolicyIdentity{}, true, true)
			assert.NilError(t, err)
			assert.Assert(t, strings.Count(patch, `"op": "add", "path": "/spec/template/spec/containers/0/securityContext"`) == 1,
				"securityContext parent must be added exactly once: %s", patch)

			applied := applyNativePatch(t, deploy, patch)
			got := &appsv1.Deployment{}
			assert.NilError(t, json.Unmarshal(applied, got))
			sc := got.Spec.Template.Spec.Containers[0].SecurityContext
			assert.Assert(t, sc != nil, "securityContext must exist after patch")
			assert.Assert(t, sc.AppArmorProfile != nil, "appArmorProfile must survive")
			assert.Equal(t, sc.AppArmorProfile.Type, corev1.AppArmorProfileTypeUnconfined)
			assert.Assert(t, sc.SeccompProfile != nil, "seccompProfile must be present")
		})
	}
}

func Test_buildPatch(t *testing.T) {
	testCases := []struct {
		name             string
		kind             string
		enforcer         string
		mode             varmor.VarmorPolicyMode
		bpfExclusiveMode bool
		apparmorGA       bool
		expectedResult   string
		rawTarget        []byte
		rawResource      []byte
	}{
		{
			name:             "patchDeploymentAllContainersConfined",
			kind:             "Deployment",
			enforcer:         "AppArmor",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "add", "path": "/metadata/annotations", "value": {}},{"op": "add", "path": "/spec/template/metadata/annotations", "value": {}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.apparmor.security.beta.kubernetes.io~1test1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/template/metadata/annotations/container.apparmor.security.beta.kubernetes.io~1test2", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Deployment
    name: 1.1-test`),
			rawResource: []byte(`
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: 1.1-test
      namespace: test
      labels:
        app: 1.1-test
        environment: dev
        varmor: enable
        varmor-version: v0.3.0
        varmor-protect: enable
    spec:
      replicas: 1
      selector:
        matchLabels:
          app: 1.1-test
      template:
        metadata:
          labels:
            app: 1.1-test
        spec:
          containers:
          - name: test1
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000
          - name: test2
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000`),
		},
		{
			name:             "patchDeploymentPartContainerConfined",
			kind:             "Deployment",
			enforcer:         "AppArmor",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "add", "path": "/metadata/annotations", "value": {}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.apparmor.security.beta.kubernetes.io~1test1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Deployment
    name: 1.1-test`),
			rawResource: []byte(`
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: 1.1-test
      namespace: test
      labels:
        app: 1.1-test
        environment: dev
        varmor: enable
        varmor-version: v0.3.0
        varmor-protect: enable        
    spec:
      replicas: 1
      selector:
        matchLabels:
          app: 1.1-test
      template:
        metadata:
          labels:
            app: 1.1-test
          annotations:
            container.apparmor.security.beta.kubernetes.io/test2: unconfined
        spec:
          containers:
          - name: test1
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000
          - name: test2
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000`),
		},
		{
			name:             "patchDeploymentAllContainersAppArmorUnconfined",
			kind:             "Deployment",
			enforcer:         "AppArmor",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			// Nothing to protect: the patch must be empty.
			expectedResult: ``,
			rawTarget: []byte(`
    kind: Deployment
    name: 1.1-test`),
			rawResource: []byte(`
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: 1.1-test
      namespace: test
      labels:
        app: 1.1-test
        environment: dev
        varmor: enable
        varmor-version: v0.3.0
        varmor-protect: enable        
    spec:
      replicas: 1
      selector:
        matchLabels:
          app: 1.1-test
      template:
        metadata:
          labels:
            app: 1.1-test
          annotations:
            container.apparmor.security.beta.kubernetes.io/test1: unconfined
            container.apparmor.security.beta.kubernetes.io/test2: unconfined
        spec:
          containers:
          - name: test1
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000
          - name: test2
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000`),
		},
		{
			name:             "patchDeploymentNoContainersConfined",
			kind:             "Deployment",
			mode:             varmor.EnhanceProtectMode,
			enforcer:         "AppArmor",
			bpfExclusiveMode: false,
			apparmorGA:       false,
			// Only the targeted container opts out: the patch must be empty.
			expectedResult: ``,
			rawTarget: []byte(`
    kind: Deployment
    name: 1.1-test
    containers:
    - test1`),
			rawResource: []byte(`
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: 1.1-test
      namespace: test
      labels:
        app: 1.1-test
        environment: dev
        varmor: enable
        varmor-version: v0.3.0
        varmor-protect: enable
    spec:
      replicas: 1
      selector:
        matchLabels:
          app: 1.1-test
      template:
        metadata:
          labels:
            app: 1.1-test
          annotations:
            container.apparmor.security.beta.kubernetes.io/test1: unconfined
        spec:
          containers:
          - name: test1
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000
          - name: test2
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000`),
		},
		{
			name:             "patchPodAllContainersConfined",
			kind:             "Pod",
			enforcer:         "AppArmor",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "replace", "path": "/metadata/annotations/container.apparmor.security.beta.kubernetes.io~1test", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/metadata/annotations/container.apparmor.security.beta.kubernetes.io~1test1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Pod
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: v1
      kind: Pod
      metadata:
        name: 4.1-test
        namespace: test
        labels:
          varmor: enable
          varmor-policy: demo-v0.3.0
        annotations:
          b: v
      spec:
        containers:
        - name: test
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
        - name: test1
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
      `),
		},
		{
			name:             "patchPodPartContainerConfined",
			kind:             "Pod",
			enforcer:         "AppArmor",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "replace", "path": "/metadata/annotations/container.apparmor.security.beta.kubernetes.io~1test", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Pod
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: v1
      kind: Pod
      metadata:
        name: 4.1-test
        namespace: test
        labels:
          varmor: enable
          varmor-policy: demo-v0.3.0
        annotations:
          container.apparmor.security.beta.kubernetes.io/test1: unconfined
      spec:
        containers:
        - name: test
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
        - name: test1
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
      `),
		},
		{
			name:             "patchPodNoContainersConfined",
			kind:             "Pod",
			enforcer:         "AppArmor",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   "",
			rawTarget: []byte(`
    kind: Pod
    name: 4.1-test
    containers:
    - test1`),
			rawResource: []byte(`
      apiVersion: v1
      kind: Pod
      metadata:
        name: 4.1-test
        namespace: test
        labels:
          varmor: enable
          varmor-policy: demo-v0.3.0
        annotations:
          container.apparmor.security.beta.kubernetes.io/test1: unconfined
      spec:
        containers:
        - name: test
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
        - name: test1
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
      `),
		},
		{
			name:             "patchDeploymentPartContainerConfinedWithBPFAndExclusiveMode",
			kind:             "Deployment",
			enforcer:         "BPF",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: true,
			apparmorGA:       false,
			expectedResult:   `[{"op": "add", "path": "/metadata/annotations", "value": {}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.bpf.security.beta.varmor.org~1c1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/template/metadata/annotations/container.apparmor.security.beta.kubernetes.io~1c1", "value": "unconfined"},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Deployment
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: 4.1-test
        namespace: demo
        labels:
          sandbox.varmor.org/enable: "true"
          environment: production
          app: demo
      spec:
        replicas: 1
        selector:
          matchLabels:
            app: demo
        template:
          metadata:
            labels:
              app: demo
            annotations:
              container.bpf.security.beta.varmor.org/c0: unconfined
          spec:
            containers:
            - name: c0
              image: debian:10
              command: ["/bin/sh", "-c", "sleep infinity"]
            - name: c1
              image: debian:10
              command: ["/bin/sh", "-c", "sleep infinity"]
      `),
		},
		{
			name:             "patchDeploymentPartContainerConfinedWithBPF",
			kind:             "Deployment",
			enforcer:         "BPF",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "add", "path": "/metadata/annotations", "value": {}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.bpf.security.beta.varmor.org~1c1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Deployment
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: 4.1-test
        namespace: demo
        labels:
          sandbox.varmor.org/enable: "true"
          environment: production
          app: demo
      spec:
        replicas: 1
        selector:
          matchLabels:
            app: demo
        template:
          metadata:
            labels:
              app: demo
            annotations:
              container.bpf.security.beta.varmor.org/c0: unconfined
          spec:
            containers:
            - name: c0
              image: debian:10
              command: ["/bin/sh", "-c", "sleep infinity"]
            - name: c1
              image: debian:10
              command: ["/bin/sh", "-c", "sleep infinity"]
      `),
		},
		{
			name:             "patchPodAllContainersSeccomp",
			kind:             "Pod",
			enforcer:         "Seccomp",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "replace", "path": "/metadata/annotations/container.seccomp.security.beta.varmor.org~1test", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/containers/0/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/container.seccomp.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "add", "path": "/spec/containers/1/securityContext", "value": {}},{"op": "replace", "path": "/spec/containers/1/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Pod
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: v1
      kind: Pod
      metadata:
        name: 4.1-test
        namespace: test
        labels:
          varmor: enable
          varmor-policy: demo-v0.3.0
        annotations:
          b: v
      spec:
        containers:
        - name: test
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
          securityContext:
            runAsUser: 1001
        - name: test1
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
      `),
		},
		{
			name:             "overridePodAllContainersSeccomp",
			kind:             "Pod",
			enforcer:         "Seccomp",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "replace", "path": "/metadata/annotations/container.seccomp.security.beta.varmor.org~1test", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/containers/0/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/container.seccomp.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "add", "path": "/spec/containers/1/securityContext", "value": {}},{"op": "replace", "path": "/spec/containers/1/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Pod
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: v1
      kind: Pod
      metadata:
        name: 4.1-test
        namespace: test
        labels:
          varmor: enable
          varmor-policy: demo-v0.3.0
        annotations:
          b: v
      spec:
        containers:
        - name: test
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
          securityContext:
            runAsUser: 1001
            seccompProfile:
              type: RuntimeDefault
        - name: test1
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
      `),
		},
		{
			name:             "overridePodAllContainersSeccompInRuntimeDefault",
			kind:             "Pod",
			enforcer:         "Seccomp",
			mode:             varmor.RuntimeDefaultMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "replace", "path": "/metadata/annotations/container.seccomp.security.beta.varmor.org~1test", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/containers/0/securityContext/seccompProfile", "value": {"type": "RuntimeDefault"}},{"op": "replace", "path": "/metadata/annotations/container.seccomp.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "add", "path": "/spec/containers/1/securityContext", "value": {}},{"op": "replace", "path": "/spec/containers/1/securityContext/seccompProfile", "value": {"type": "RuntimeDefault"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Pod
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: v1
      kind: Pod
      metadata:
        name: 4.1-test
        namespace: test
        labels:
          varmor: enable
          varmor-policy: demo-v0.3.0
        annotations:
          b: v
      spec:
        containers:
        - name: test
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
          securityContext:
            runAsUser: 1001
            seccompProfile:
              type: RuntimeDefault
        - name: test1
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
      `),
		},
		{
			name:             "patchPodOneContainerSeccomp",
			kind:             "Pod",
			enforcer:         "Seccomp",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "replace", "path": "/metadata/annotations/container.seccomp.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/containers/1/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Pod
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: v1
      kind: Pod
      metadata:
        name: 4.1-test
        namespace: test
        labels:
          varmor: enable
          varmor-policy: demo-v0.3.0
        annotations:
          b: v
      spec:
        containers:
        - name: test
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
          securityContext:
            runAsUser: 1001
            seccompProfile:
              type: Unconfined
        - name: test1
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
          securityContext:
            runAsUser: 1001
      `),
		},
		{
			name:             "notPatchPrivilegedContainerSeccomp",
			kind:             "Pod",
			enforcer:         "Seccomp",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "replace", "path": "/metadata/annotations/container.seccomp.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/containers/1/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Pod
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: v1
      kind: Pod
      metadata:
        name: 4.1-test
        namespace: test
        labels:
          varmor: enable
          varmor-policy: demo-v0.3.0
        annotations:
          b: v
      spec:
        containers:
        - name: test
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
          securityContext:
            privileged: true
        - name: test1
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
          securityContext:
            runAsUser: 1001
      `),
		},
		{
			name:             "patchDeploymentOneContainerSeccomp",
			kind:             "Deployment",
			enforcer:         "Seccomp",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "add", "path": "/metadata/annotations", "value": {}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.seccomp.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/template/spec/containers/1/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Deployment
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: 4.1-test
        namespace: test
      spec:
        replicas: 1
        selector:
          matchLabels:
            app: demo
        template:
          metadata:
            labels:
              app: demo
            annotations:
              b: v
          spec:
            containers:
            - name: test
              image: debian:10
              command: ["/bin/sh", "-c", "sleep infinity", "1"]
              securityContext:
                runAsUser: 1001
                seccompProfile:
                  type: Unconfined
            - name: test1
              image: debian:10
              command: ["/bin/sh", "-c", "sleep infinity", "1"]
              securityContext:
                runAsUser: 1001
      `),
		},
		{
			name:             "patchSeccompWithAlwaysAllowMode",
			kind:             "Pod",
			enforcer:         "Seccomp",
			mode:             varmor.AlwaysAllowMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "replace", "path": "/metadata/annotations/container.seccomp.security.beta.varmor.org~1test", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/containers/0/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/container.seccomp.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "add", "path": "/spec/containers/1/securityContext", "value": {}},{"op": "replace", "path": "/spec/containers/1/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Pod
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: v1
      kind: Pod
      metadata:
        name: 4.1-test
        namespace: test
        labels:
          varmor: enable
          varmor-policy: demo-v0.3.0
        annotations:
          b: v
      spec:
        containers:
        - name: test
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
          securityContext:
            runAsUser: 1001
        - name: test1
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
      `),
		},
		{
			name:             "patchSeccompWithRuntimeDefaultMode",
			kind:             "Pod",
			enforcer:         "Seccomp",
			mode:             varmor.RuntimeDefaultMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "replace", "path": "/metadata/annotations/container.seccomp.security.beta.varmor.org~1test", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/containers/0/securityContext/seccompProfile", "value": {"type": "RuntimeDefault"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Pod
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: v1
      kind: Pod
      metadata:
        name: 4.1-test
        namespace: test
        labels:
          varmor: enable
          varmor-policy: demo-v0.3.0
        annotations:
          b: v
      spec:
        containers:
        - name: test
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
          securityContext:
            runAsUser: 1001
            seccompProfile:
              type: RuntimeDefault
        - name: test1
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
          securityContext:
            seccompProfile:
              type: Unconfined
      `),
		},
		{
			name:             "onlyPatchDeploymentPartContainerConfinedWithAppArmorSeccomp",
			kind:             "Deployment",
			enforcer:         "AppArmorSeccomp",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "add", "path": "/metadata/annotations", "value": {}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.apparmor.security.beta.kubernetes.io~1test2", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/template/metadata/annotations/container.seccomp.security.beta.varmor.org~1test2", "value": "localhost/varmor-testns-test"},{"op": "add", "path": "/spec/template/spec/containers/1/securityContext", "value": {}},{"op": "replace", "path": "/spec/template/spec/containers/1/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Deployment
    name: 1.1-test`),
			rawResource: []byte(`
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: 1.1-test
      namespace: test
      labels:
        app: 1.1-test
        environment: dev
        varmor: enable
        varmor-version: v0.3.0
        varmor-protect: enable        
    spec:
      replicas: 1
      selector:
        matchLabels:
          app: 1.1-test
      template:
        metadata:
          labels:
            app: 1.1-test
          annotations:
            container.apparmor.security.beta.kubernetes.io/test1: unconfined
            container.seccomp.security.beta.varmor.org/test1: unconfined
        spec:
          containers:
          - name: test1
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000
          - name: test2
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000`),
		},
		{
			name:             "patchDeploymentPartContainerConfinedWithAppArmorSeccomp",
			kind:             "Deployment",
			enforcer:         "AppArmorSeccomp",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			expectedResult:   `[{"op": "add", "path": "/metadata/annotations", "value": {}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.apparmor.security.beta.kubernetes.io~1test1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/template/metadata/annotations/container.seccomp.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "add", "path": "/spec/template/spec/containers/0/securityContext", "value": {}},{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.seccomp.security.beta.varmor.org~1test2", "value": "localhost/varmor-testns-test"},{"op": "add", "path": "/spec/template/spec/containers/1/securityContext", "value": {}},{"op": "replace", "path": "/spec/template/spec/containers/1/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Deployment
    name: 1.1-test`),
			rawResource: []byte(`
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: 1.1-test
      namespace: test
      labels:
        app: 1.1-test
        environment: dev
        varmor: enable
        varmor-version: v0.3.0
        varmor-protect: enable        
    spec:
      replicas: 1
      selector:
        matchLabels:
          app: 1.1-test
      template:
        metadata:
          labels:
            app: 1.1-test
          annotations:
            container.apparmor.security.beta.kubernetes.io/test2: unconfined
        spec:
          containers:
          - name: test1
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000
          - name: test2
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000`),
		},
		{
			name:             "patchDeploymentAllContainersSeccompUnconfined",
			kind:             "Deployment",
			enforcer:         "Seccomp",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       false,
			// Already seccomp-unconfined: the patch must be empty.
			expectedResult: ``,
			rawTarget: []byte(`
    kind: Deployment
    name: 1.1-test`),
			rawResource: []byte(`
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: 1.1-test
      namespace: test
      labels:
        app: 1.1-test
        environment: dev
        varmor: enable
        varmor-version: v0.3.0
        varmor-protect: enable        
    spec:
      replicas: 1
      selector:
        matchLabels:
          app: 1.1-test
      template:
        metadata:
          labels:
            app: 1.1-test
          annotations:
            container.seccomp.security.beta.varmor.org/test1: unconfined
            container.seccomp.security.beta.varmor.org/test2: unconfined
        spec:
          containers:
          - name: test1
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000
          - name: test2
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000`),
		},
		{
			name:             "patchPodAllContainersAppArmorOnK8s130",
			kind:             "Pod",
			enforcer:         "AppArmor",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       true,
			expectedResult:   `[{"op": "replace", "path": "/metadata/annotations/container.apparmor.security.beta.varmor.org~1test", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/containers/0/securityContext/appArmorProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/container.apparmor.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "add", "path": "/spec/containers/1/securityContext", "value": {}},{"op": "replace", "path": "/spec/containers/1/securityContext/appArmorProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Pod
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: v1
      kind: Pod
      metadata:
        name: 4.1-test
        namespace: test
        labels:
          varmor: enable
          varmor-policy: demo-v0.3.0
        annotations:
          b: v
      spec:
        containers:
        - name: test
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
          securityContext:
            runAsUser: 1001
        - name: test1
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
      `),
		},
		{
			name:             "patchPodOneContainerAppArmorOnK8s130",
			kind:             "Pod",
			enforcer:         "AppArmor",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       true,
			expectedResult:   `[{"op": "replace", "path": "/metadata/annotations/container.apparmor.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/containers/1/securityContext/appArmorProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Pod
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: v1
      kind: Pod
      metadata:
        name: 4.1-test
        namespace: test
        labels:
          varmor: enable
          varmor-policy: demo-v0.3.0
        annotations:
          b: v
      spec:
        containers:
        - name: test
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
          securityContext:
            runAsUser: 1001
            appArmorProfile:
              type: Unconfined
        - name: test1
          image: debian:10
          command: ["/bin/sh", "-c", "sleep infinity", "1"]
          securityContext:
            runAsUser: 1001
      `),
		},
		{
			name:             "patchDeploymentOneContainerAppArmorOnK8s130",
			kind:             "Deployment",
			enforcer:         "AppArmor",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       true,
			expectedResult:   `[{"op": "add", "path": "/metadata/annotations", "value": {}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.apparmor.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/template/spec/containers/1/securityContext/appArmorProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Deployment
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: 4.1-test
        namespace: test
      spec:
        replicas: 1
        selector:
          matchLabels:
            app: demo
        template:
          metadata:
            labels:
              app: demo
            annotations:
              b: v
          spec:
            containers:
            - name: test
              image: debian:10
              command: ["/bin/sh", "-c", "sleep infinity", "1"]
              securityContext:
                runAsUser: 1001
                appArmorProfile:
                  type: Unconfined
            - name: test1
              image: debian:10
              command: ["/bin/sh", "-c", "sleep infinity", "1"]
              securityContext:
                runAsUser: 1001
      `),
		},
		{
			name:             "patchDeploymentOneContainerAppArmorOnK8s1302",
			kind:             "Deployment",
			enforcer:         "AppArmor",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       true,
			expectedResult:   `[{"op": "add", "path": "/metadata/annotations", "value": {}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.apparmor.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/template/spec/containers/1/securityContext/appArmorProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Deployment
    name: 4.1-test`),
			rawResource: []byte(`
      apiVersion: apps/v1
      kind: Deployment
      metadata:
        name: 4.1-test
        namespace: test
      spec:
        replicas: 1
        selector:
          matchLabels:
            app: demo
        template:
          metadata:
            labels:
              app: demo
            annotations:
              b: v
              container.apparmor.security.beta.varmor.org/test: unconfined
          spec:
            containers:
            - name: test
              image: debian:10
              command: ["/bin/sh", "-c", "sleep infinity", "1"]
              securityContext:
                runAsUser: 1001
            - name: test1
              image: debian:10
              command: ["/bin/sh", "-c", "sleep infinity", "1"]
              securityContext:
                runAsUser: 1001
      `),
		},
		{
			name:             "onlyPatchDeploymentPartContainerConfinedWithAppArmorSeccompOnK8s130",
			kind:             "Deployment",
			enforcer:         "AppArmorSeccomp",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       true,
			expectedResult:   `[{"op": "add", "path": "/metadata/annotations", "value": {}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.apparmor.security.beta.varmor.org~1test2", "value": "localhost/varmor-testns-test"},{"op": "add", "path": "/spec/template/spec/containers/1/securityContext", "value": {}},{"op": "replace", "path": "/spec/template/spec/containers/1/securityContext/appArmorProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.seccomp.security.beta.varmor.org~1test2", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/template/spec/containers/1/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Deployment
    name: 1.1-test`),
			rawResource: []byte(`
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: 1.1-test
      namespace: test
      labels:
        app: 1.1-test
        environment: dev
        varmor: enable
        varmor-version: v0.3.0
        varmor-protect: enable        
    spec:
      replicas: 1
      selector:
        matchLabels:
          app: 1.1-test
      template:
        metadata:
          labels:
            app: 1.1-test
          annotations:
            container.apparmor.security.beta.varmor.org/test1: unconfined
            container.seccomp.security.beta.varmor.org/test1: unconfined
        spec:
          containers:
          - name: test1
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000
          - name: test2
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000`),
		},
		{
			name:             "patchDeploymentPartContainerConfinedWithAppArmorSeccompOnK8s130",
			kind:             "Deployment",
			enforcer:         "AppArmorSeccomp",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       true,
			expectedResult:   `[{"op": "add", "path": "/metadata/annotations", "value": {}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.apparmor.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "add", "path": "/spec/template/spec/containers/0/securityContext", "value": {}},{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/appArmorProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.seccomp.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.seccomp.security.beta.varmor.org~1test2", "value": "localhost/varmor-testns-test"},{"op": "add", "path": "/spec/template/spec/containers/1/securityContext", "value": {}},{"op": "replace", "path": "/spec/template/spec/containers/1/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Deployment
    name: 1.1-test`),
			rawResource: []byte(`
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: 1.1-test
      namespace: test
      labels:
        app: 1.1-test
        environment: dev
        varmor: enable
        varmor-version: v0.3.0
        varmor-protect: enable        
    spec:
      replicas: 1
      selector:
        matchLabels:
          app: 1.1-test
      template:
        metadata:
          labels:
            app: 1.1-test
          annotations:
            container.apparmor.security.beta.varmor.org/test2: unconfined
        spec:
          containers:
          - name: test1
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000
          - name: test2
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000`),
		},
		{
			name:             "patchDeploymentPartContainerConfinedWithAppArmorSeccompOnK8s1302",
			kind:             "Deployment",
			enforcer:         "AppArmorSeccomp",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       true,
			expectedResult:   `[{"op": "add", "path": "/metadata/annotations", "value": {}},{"op": "add", "path": "/spec/template/metadata/annotations", "value": {}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.apparmor.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "add", "path": "/spec/template/spec/containers/0/securityContext", "value": {}},{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/appArmorProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.seccomp.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/spec/template/metadata/annotations/container.seccomp.security.beta.varmor.org~1test2", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/template/spec/containers/1/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Deployment
    name: 1.1-test`),
			rawResource: []byte(`
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: 1.1-test
      namespace: test
      labels:
        app: 1.1-test
        environment: dev
        varmor: enable
        varmor-version: v0.3.0
        varmor-protect: enable        
    spec:
      replicas: 1
      selector:
        matchLabels:
          app: 1.1-test
      template:
        metadata:
          labels:
            app: 1.1-test
        spec:
          containers:
          - name: test1
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000
          - name: test2
            image: schindler36/peer-server:v1.0
            ports:
            - containerPort: 5000
            securityContext:
              appArmorProfile:
                type: Unconfined`),
		},
		{
			name:             "patchPodPartContainerConfinedWithAppArmorSeccompOnK8s130",
			kind:             "Pod",
			enforcer:         "AppArmorSeccomp",
			mode:             varmor.EnhanceProtectMode,
			bpfExclusiveMode: false,
			apparmorGA:       true,
			expectedResult:   `[{"op": "add", "path": "/metadata/annotations", "value": {}},{"op": "replace", "path": "/metadata/annotations/container.apparmor.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "add", "path": "/spec/containers/0/securityContext", "value": {}},{"op": "replace", "path": "/spec/containers/0/securityContext/appArmorProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/container.seccomp.security.beta.varmor.org~1test1", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/containers/0/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/container.seccomp.security.beta.varmor.org~1test2", "value": "localhost/varmor-testns-test"},{"op": "replace", "path": "/spec/containers/1/securityContext/seccompProfile", "value": {"type": "Localhost", "localhostProfile": "varmor-testns-test"}},{"op": "replace", "path": "/metadata/annotations/webhook.varmor.org~1mutatedAt", "value": "TIME_STRING"}]`,
			rawTarget: []byte(`
    kind: Pod
    name: 1.1-test`),
			rawResource: []byte(`
    apiVersion: v1
    kind: Pod
    metadata:
      name: 1.1-test
      namespace: test
      labels:
        app: 1.1-test
        environment: dev
        varmor: enable
        varmor-version: v0.3.0
        varmor-protect: enable        
    spec:
      containers:
      - name: test1
        image: schindler36/peer-server:v1.0
        ports:
        - containerPort: 5000
      - name: test2
        image: schindler36/peer-server:v1.0
        ports:
        - containerPort: 5000
        securityContext:
          appArmorProfile:
            type: Unconfined`),
		},
	}

	profileName := "varmor-testns-test"

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var target varmor.Target
			err := yaml.Unmarshal(tc.rawTarget, &target)
			assert.NilError(t, err)

			switch tc.kind {
			case "Deployment":
				decode := scheme.Codecs.UniversalDeserializer().Decode
				obj, _, err := decode(tc.rawResource, nil, nil)
				assert.NilError(t, err)

				deploy := obj.(*appsv1.Deployment)
				patch, err := buildNativePatch(deploy, false, tc.enforcer, tc.mode, target, nil, profileName, varmorpolicy.AuditPolicyIdentity{}, tc.bpfExclusiveMode, tc.apparmorGA)
				if err != nil {
					assert.Assert(t, err != nil)
				}

				if strings.Contains(patch, "1mutatedAt") {
					index := strings.Index(patch, `1mutatedAt", "value": `)
					patch = patch[:index+len(`1mutatedAt", "value": `)] + `"TIME_STRING"}]`
				}
				assert.Equal(t, patch, tc.expectedResult)
			case "Pod":
				decode := scheme.Codecs.UniversalDeserializer().Decode
				obj, _, err := decode(tc.rawResource, nil, nil)
				assert.NilError(t, err)

				pod := obj.(*corev1.Pod)
				patch, err := buildNativePatch(pod, false, tc.enforcer, tc.mode, target, nil, profileName, varmorpolicy.AuditPolicyIdentity{}, tc.bpfExclusiveMode, tc.apparmorGA)
				if err != nil {
					assert.Assert(t, err != nil)
				}

				if strings.Contains(patch, "1mutatedAt") {
					index := strings.Index(patch, `1mutatedAt", "value": `)
					patch = patch[:index+len(`1mutatedAt", "value": `)] + `"TIME_STRING"}]`
				}
				assert.Equal(t, patch, tc.expectedResult)
			}
		})
	}
}

// TestBuildNativePatch_NetworkProxyTargetContainersGate checks the template
// gate: no listed container means no patch; one match injects for the whole pod.
func TestBuildNativePatch_NetworkProxyTargetContainersGate(t *testing.T) {
	newDeploy := func() *appsv1.Deployment {
		return &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "np-target", Namespace: "test"},
			Spec: appsv1.DeploymentSpec{
				Template: corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{
							{Name: "web", Image: "demo:web"},
							{Name: "logger", Image: "demo:logger"},
						},
					},
				},
			},
		}
	}

	t.Run("no listed container present gets no sidecar", func(t *testing.T) {
		deploy := newDeploy()
		target := varmor.Target{Kind: "Deployment", Name: "np-target", Containers: []string{"api"}}
		patch, err := buildNativePatch(deploy, false, "NetworkProxy", varmor.EnhanceProtectMode, target, nil,
			"varmor-test-ns-np", varmorpolicy.AuditPolicyIdentity{}, false, true)
		assert.NilError(t, err)
		assert.Assert(t, !strings.Contains(patch, "/spec/containers"), "no sidecar may be appended: %s", patch)
		assert.Assert(t, !strings.Contains(patch, "/spec/initContainers"), "no init container may be appended: %s", patch)
		assert.Assert(t, !strings.Contains(patch, "/spec/volumes"), "no volumes may be added: %s", patch)
		assertPatchApplies(t, deploy, patch)
	})

	t.Run("one listed container injects the whole pod", func(t *testing.T) {
		deploy := newDeploy()
		target := varmor.Target{Kind: "Deployment", Name: "np-target", Containers: []string{"web"}}
		patch, err := buildNativePatch(deploy, false, "NetworkProxy", varmor.EnhanceProtectMode, target, nil,
			"varmor-test-ns-np", varmorpolicy.AuditPolicyIdentity{}, false, true)
		assert.NilError(t, err)
		assert.Assert(t, patch != "", "template with a listed container must be injected")

		// The sidecar is appended exactly once; an append cannot drop the
		// existing containers, so no decode is needed.
		assert.Equal(t, strings.Count(patch, "/spec/containers/-"), 1)
		assert.Assert(t, strings.Contains(patch, `"name": "varmor-network-proxy"`))
		assertPatchApplies(t, deploy, patch)
	})

	t.Run("empty target list keeps all-containers behavior", func(t *testing.T) {
		deploy := newDeploy()
		target := varmor.Target{Kind: "Deployment", Name: "np-target"}
		patch, err := buildNativePatch(deploy, false, "NetworkProxy", varmor.EnhanceProtectMode, target, nil,
			"varmor-test-ns-np", varmorpolicy.AuditPolicyIdentity{}, false, true)
		assert.NilError(t, err)
		assert.Assert(t, patch != "", "empty target.containers must target every container")
	})

	t.Run("reserved vArmor names are never targets", func(t *testing.T) {
		deploy := newDeploy()
		deploy.Spec.Template.Spec.Containers = []corev1.Container{
			{Name: "varmor-network-proxy", Image: "demo:proxy"},
			{Name: "varmor-network-proxy-init", Image: "demo:init"},
		}
		target := varmor.Target{Kind: "Deployment", Name: "np-target", Containers: []string{"varmor-network-proxy-init"}}
		patch, err := buildNativePatch(deploy, false, "NetworkProxy", varmor.EnhanceProtectMode, target, nil,
			"varmor-test-ns-np", varmorpolicy.AuditPolicyIdentity{}, false, true)
		assert.NilError(t, err)
		assert.Assert(t, !strings.Contains(patch, "/spec/containers/-"), "reserved names must not trigger injection: %s", patch)
	})
}

// TestBuildNativePatch_NetworkProxyMITMSkipsReservedInitName verifies the MITM
// target loop skips the reserved init-container name, matching
// applyMITMToTargetContainers in the reconcile path.
func TestBuildNativePatch_NetworkProxyMITMSkipsReservedInitName(t *testing.T) {
	deploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "np-mitm-reserved", Namespace: "test"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "varmor-network-proxy-init", Image: "demo:init"}},
				},
			},
		},
	}
	mitmConfig := &varmor.NetworkProxyConfig{MITM: &varmor.MITMConfig{Domains: []string{"example.test"}}}
	patch, err := buildNativePatch(deploy, false, "NetworkProxy", varmor.EnhanceProtectMode,
		varmor.Target{Kind: "Deployment", Name: "np-mitm-reserved"}, mitmConfig,
		"varmor-test-ns-np", varmorpolicy.AuditPolicyIdentity{}, false, true)
	assert.NilError(t, err)
	assert.Assert(t, !strings.Contains(patch, "/spec/containers/0/"), "reserved init name must not receive MITM ops: %s", patch)
	assertPatchApplies(t, deploy, patch)
}
