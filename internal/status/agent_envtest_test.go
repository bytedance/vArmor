//go:build agentintegration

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

package status

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	authnv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/bytedance/vArmor/internal/config"
	varmortls "github.com/bytedance/vArmor/internal/tls"
	"github.com/bytedance/vArmor/pkg/metrics"
)

// Set KUBEBUILDER_ASSETS to a local envtest binary directory and run
// go test -tags=agentintegration ./internal/status -run TestAgentReportTokenReview.
// Use an isolated API server even if USE_EXISTING_CLUSTER is set.
func TestAgentReportTokenReview(t *testing.T) {
	useExisting := false
	env := &envtest.Environment{UseExistingCluster: &useExisting}
	cfg, err := env.Start()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, env.Stop()) })
	client, err := kubernetes.NewForConfig(cfg)
	require.NoError(t, err)
	ctx := t.Context()
	const namespace = "security"
	_, err = client.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: namespace},
	}, metav1.CreateOptions{})
	require.NoError(t, err)

	_, pair, err := varmortls.GenerateCACert(time.Hour)
	require.NoError(t, err)
	dir := config.ArmorProfileModelDataDirectory
	config.ArmorProfileModelDataDirectory = t.TempDir()
	t.Cleanup(func() { config.ArmorProfileModelDataDirectory = dir })
	svc, err := NewStatusService("", 0, pair, false, true, client.CoreV1(), client.AppsV1(), nil,
		agentUsername, client.AuthenticationV1(), client.AuthorizationV1(), time.Minute, false,
		&metrics.MetricsModule{}, logr.Discard())
	require.NoError(t, err)
	t.Cleanup(svc.CleanUp)

	accounts := client.CoreV1().ServiceAccounts(namespace)
	for _, account := range []string{"varmor-agent", "varmor-manager", "custom-agent"} {
		_, err := accounts.Create(ctx, &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Name: account},
		}, metav1.CreateOptions{})
		require.NoError(t, err)
		pod, err := client.CoreV1().Pods(namespace).Create(ctx, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: account},
			Spec: corev1.PodSpec{
				ServiceAccountName: account,
				Containers:         []corev1.Container{{Name: "test", Image: "example.invalid/test"}},
			},
		}, metav1.CreateOptions{})
		require.NoError(t, err)
		binding := &authnv1.BoundObjectReference{APIVersion: "v1", Kind: "Pod", Name: pod.Name, UID: pod.UID}
		for _, tc := range []struct {
			audience string
			binding  *authnv1.BoundObjectReference
		}{
			{managerAudience, binding},
			{managerAudience, nil},
			{"other-service", binding},
		} {
			token, err := accounts.CreateToken(ctx, account, &authnv1.TokenRequest{
				Spec: authnv1.TokenRequestSpec{Audiences: []string{tc.audience}, BoundObjectRef: tc.binding},
			}, metav1.CreateOptions{})
			require.NoError(t, err)
			want := http.StatusUnauthorized
			if account == "varmor-agent" && tc.binding != nil && tc.audience == managerAudience {
				want = http.StatusOK
			}
			for _, path := range []string{config.StatusSyncPath, config.DataSyncPath} {
				const report = `{"namespace":"demo","armorProfile":"varmor-demo-policy","nodeName":"node1","status":"succeeded"}`
				req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(report))
				req.Header.Set("Token", token.Status.Token)
				w := httptest.NewRecorder()
				svc.router.ServeHTTP(w, req)
				require.Equal(t, want, w.Code, "account=%s audience=%s bound=%t path=%s", account, tc.audience, tc.binding != nil, path)
			}
		}
	}
}
