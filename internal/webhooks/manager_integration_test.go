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
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admission/v1"
	registration "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// Use a disposable local API server that can reach the test's loopback listener.
func admissionTestClient(t *testing.T) (*rest.Config, *kubernetes.Clientset, *corev1.Namespace) {
	t.Helper()
	path := os.Getenv("VARMOR_TEST_KUBECONFIG")
	require.NotEmpty(t, path, "set VARMOR_TEST_KUBECONFIG to a disposable local cluster's kubeconfig")
	cfg, err := clientcmd.BuildConfigFromFlags("", path)
	require.NoError(t, err)
	admin, err := kubernetes.NewForConfig(cfg)
	require.NoError(t, err)
	ctx := context.Background()
	namespaces := admin.CoreV1().Namespaces()
	ns, err := namespaces.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "manager-update-"}}, metav1.CreateOptions{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, namespaces.Delete(ctx, ns.Name, metav1.DeleteOptions{})) })
	return cfg, admin, ns
}

func installTestWebhook(t *testing.T, admin *kubernetes.Clientset, namespace string, handler http.Handler, operations []registration.OperationType, resources ...string) {
	t.Helper()
	ctx := context.Background()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	none := registration.SideEffectClassNone
	hooks := admin.AdmissionregistrationV1().MutatingWebhookConfigurations()
	hook, err := hooks.Create(ctx, &registration.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "manager-update-"},
		Webhooks: []registration.MutatingWebhook{{
			Name: "manager-update.example.test", AdmissionReviewVersions: []string{"v1"}, SideEffects: &none,
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": namespace}},
			ClientConfig:      registration.WebhookClientConfig{URL: &srv.URL, CABundle: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})},
			Rules: []registration.RuleWithOperations{{Operations: operations,
				Rule: registration.Rule{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: resources}}},
		}},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hooks.Delete(ctx, hook.Name, metav1.DeleteOptions{})) })
}

func TestManagerUpdate_APIServer(t *testing.T) {
	cfg, admin, ns := admissionTestClient(t)
	ctx := context.Background()
	ws := managerTestServer("Deployment", ns.Name)
	var managerCalls atomic.Int32
	handler := ws.handlerFunc(func(req *admissionv1.AdmissionRequest) *admissionv1.AdmissionResponse {
		if req.UserInfo.Username == ws.managerUsername {
			managerCalls.Add(1)
		}
		return ws.resourceMutation(req)
	})
	installTestWebhook(t, admin, ns.Name, handler, []registration.OperationType{registration.Update}, "deployments")
	role, err := admin.RbacV1().Roles(ns.Name).Create(ctx, &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "patcher"},
		Rules:      []rbacv1.PolicyRule{{Verbs: []string{"patch"}, APIGroups: []string{"apps"}, Resources: []string{"deployments"}}},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = admin.RbacV1().RoleBindings(ns.Name).Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: role.Name},
		Subjects:   []rbacv1.Subject{{Kind: "User", Name: ws.managerUsername, APIGroup: rbacv1.GroupName}},
		RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: role.Name, APIGroup: rbacv1.GroupName},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	apps := admin.AppsV1().Deployments(ns.Name)
	labels := map[string]string{"app": "demo"}
	_, err = apps.Create(ctx, &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "demo"},
		Spec: appsv1.DeploymentSpec{Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "demo:1"}}}}},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	// Wait for registration to propagate and observe an ordinary UPDATE being mutated.
	var version string
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		obj, err := apps.Patch(ctx, "demo", types.MergePatchType, []byte(`{"metadata":{"annotations":{"trigger":"update"}}}`), metav1.PatchOptions{})
		require.NoError(c, err)
		sc := obj.Spec.Template.Spec.Containers[0].SecurityContext
		require.NotNil(c, sc)
		require.NotNil(c, sc.SeccompProfile)
		version = obj.ResourceVersion
	}, 10*time.Second, 100*time.Millisecond)
	// The same policy is still cached when the manager removes its profile.
	impersonated := rest.CopyConfig(cfg)
	impersonated.Impersonate.UserName = ws.managerUsername
	manager, err := kubernetes.NewForConfig(impersonated)
	require.NoError(t, err)
	patch := fmt.Sprintf(`{"metadata":{"resourceVersion":%q},"spec":{"template":{"metadata":{"annotations":{"container.seccomp.security.beta.varmor.org/app":null}},"spec":{"containers":[{"name":"app","securityContext":{"seccompProfile":null}}]}}}}`, version)
	obj, err := manager.AppsV1().Deployments(ns.Name).Patch(ctx, "demo", types.StrategicMergePatchType, []byte(patch), metav1.PatchOptions{})
	require.NoError(t, err)
	require.Positive(t, managerCalls.Load())
	require.NotContains(t, obj.Spec.Template.Annotations, "container.seccomp.security.beta.varmor.org/app")
	if sc := obj.Spec.Template.Spec.Containers[0].SecurityContext; sc != nil {
		require.Nil(t, sc.SeccompProfile)
	}
}
