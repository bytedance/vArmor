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
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/bytedance/vArmor/internal/config"
)

// Validate the admission result as a Pod. Workload APIs can accept templates
// that the Pod API rejects when the controller tries to create a replica.
func TestBPFExclusive_APIServer(t *testing.T) {
	path := os.Getenv("VARMOR_TEST_KUBECONFIG")
	require.NotEmpty(t, path, "set VARMOR_TEST_KUBECONFIG to a disposable local cluster's kubeconfig")
	cfg, err := clientcmd.BuildConfigFromFlags("", path)
	require.NoError(t, err)
	client, err := kubernetes.NewForConfig(cfg)
	require.NoError(t, err)
	ns, err := client.CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "exclusive-"},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	defer func() {
		require.NoError(t, client.CoreV1().Namespaces().Delete(t.Context(), ns.Name, metav1.DeleteOptions{}))
	}()
	prev := config.AppArmorGA
	config.AppArmorGA = true
	t.Cleanup(func() { config.AppArmorGA = prev })
	pods := client.CoreV1().Pods(ns.Name)
	opts := metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}
	for _, value := range []string{"runtime/default", "localhost/custom", "unconfined"} {
		t.Run(value, func(t *testing.T) {
			pod := exclusivePod(ns.Name)
			key := legacyAppArmor + "app"
			pod.Annotations[key] = value
			result := mutateExclusivePod(t, pod, true)
			got, err := pods.Create(t.Context(), result, opts)
			require.NoError(t, err)
			require.Equal(t, corev1.AppArmorProfileTypeUnconfined, got.Spec.Containers[0].SecurityContext.AppArmorProfile.Type)
			if value != "unconfined" {
				// Restore the former conflict as a negative control.
				result.Annotations[key] = value
				_, err = pods.Create(t.Context(), result, opts)
				require.True(t, apierrors.IsInvalid(err), "expected conflicting AppArmor profiles to be rejected, got %v", err)
			}
		})
	}
}
