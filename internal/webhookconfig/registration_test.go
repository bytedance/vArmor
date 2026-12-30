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

package webhookconfig

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admission "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	k8errors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8testing "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/bytedance/vArmor/internal/config"
	varmortls "github.com/bytedance/vArmor/internal/tls"
	"github.com/bytedance/vArmor/pkg/workload"
	"github.com/bytedance/vArmor/pkg/workload/workloadtest"
)

func newTestRegister(t *testing.T) (*Register, *fake.Clientset, *corev1.Secret) {
	t.Helper()
	withServerVersion(t, "1", "30")
	cfg := &rest.Config{Host: "https://kubernetes.example.test"}
	props, err := varmortls.GetTLSCertProps(cfg)
	require.NoError(t, err)
	ca := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: varmortls.GenerateRootCASecretName(props), Namespace: config.Namespace},
		Data:       map[string][]byte{varmortls.RootCAKey: []byte("original")},
	}
	client := fake.NewSimpleClientset(ca)
	return &Register{
		clientConfig:      cfg,
		mutateInterface:   client.AdmissionregistrationV1().MutatingWebhookConfigurations(),
		validateInterface: client.AdmissionregistrationV1().ValidatingWebhookConfigurations(),
		secretInterface:   client.CoreV1().Secrets(config.Namespace),
		leaseInterface:    client.CoordinationV1().Leases(config.Namespace),
		managerIP:         "127.0.0.1",
		timeoutSeconds:    10,
		inContainer:       true,
	}, client, ca
}

func webhookWrites(client *fake.Clientset) []string {
	var writes []string
	for _, a := range client.Actions() {
		if a.GetResource().Group == admission.GroupName && a.GetVerb() != "get" {
			writes = append(writes, a.GetVerb()+" "+a.GetResource().Resource)
		}
	}
	return writes
}

func TestRegister_Lifecycle(t *testing.T) {
	for _, inContainer := range []bool{true, false} {
		t.Run(fmt.Sprintf("inContainer=%t", inContainer), func(t *testing.T) {
			ctx := t.Context()
			r, client, ca := newTestRegister(t)
			r.inContainer = inContainer
			r.registry = workloadtest.NewRegistry(t, widgetFake())
			mName, vName := getResourceMutatingWebhookConfigName(inContainer), getPolicyValidatingWebhookConfigName(inContainer)

			require.NoError(t, r.Register(ctx))
			assert.ElementsMatch(t, []string{"create mutatingwebhookconfigurations", "create validatingwebhookconfigurations"}, webhookWrites(client))
			m, err := r.mutateInterface.Get(ctx, mName, metav1.GetOptions{})
			require.NoError(t, err)
			v, err := r.validateInterface.Get(ctx, vName, metav1.GetOptions{})
			require.NoError(t, err)
			require.Len(t, m.Webhooks, 3)
			require.Len(t, v.Webhooks, 1)

			// Simulate defaulting and omission of empty collections on an API round trip.
			for i := range m.Webhooks {
				h := &m.Webhooks[i]
				h.MatchPolicy = ptr.To(admission.Equivalent)
				h.NamespaceSelector = &metav1.LabelSelector{}
				h.ObjectSelector.MatchLabels = nil
				h.Rules[0].Scope = ptr.To(admission.AllScopes)
				if inContainer {
					h.ClientConfig.Service.Port = ptr.To[int32](443)
					assert.Equal(t, admission.IfNeededReinvocationPolicy, *h.ReinvocationPolicy)
				} else {
					assert.Equal(t, fmt.Sprintf("https://127.0.0.1:%d/mutate", config.WebhookServicePort), *h.ClientConfig.URL)
					assert.Equal(t, admission.NeverReinvocationPolicy, *h.ReinvocationPolicy)
				}
			}
			v.Webhooks[0].MatchPolicy = ptr.To(admission.Equivalent)
			v.Webhooks[0].NamespaceSelector = &metav1.LabelSelector{}
			v.Webhooks[0].ObjectSelector = &metav1.LabelSelector{}
			v.Webhooks[0].Rules[0].Scope = ptr.To(admission.AllScopes)
			if inContainer {
				v.Webhooks[0].ClientConfig.Service.Port = ptr.To[int32](443)
			}
			m.UID, m.ResourceVersion, m.Labels = "m", "12", map[string]string{"owner": "test"}
			v.UID, v.ResourceVersion, v.Annotations = "v", "23", map[string]string{"note": "test"}
			_, err = r.mutateInterface.Update(ctx, m, metav1.UpdateOptions{})
			require.NoError(t, err)
			_, err = r.validateInterface.Update(ctx, v, metav1.UpdateOptions{})
			require.NoError(t, err)

			client.ClearActions()
			require.NoError(t, r.Register(ctx))
			assert.Empty(t, webhookWrites(client))

			r.adapterConfig = map[string]workload.WorkloadAdapterConfig{
				"pod":  {Enabled: ptr.To(false)},
				"apps": {FailurePolicy: ptr.To(admission.Fail)},
			}
			require.NoError(t, r.Register(ctx))
			assert.Equal(t, []string{"update mutatingwebhookconfigurations"}, webhookWrites(client))

			client.ClearActions()
			ca.Data[varmortls.RootCAKey] = []byte("rotated")
			_, err = r.secretInterface.Update(ctx, ca, metav1.UpdateOptions{})
			require.NoError(t, err)
			require.NoError(t, r.Register(ctx))
			assert.ElementsMatch(t, []string{"update mutatingwebhookconfigurations", "update validatingwebhookconfigurations"}, webhookWrites(client))
			gotM, err := r.mutateInterface.Get(ctx, mName, metav1.GetOptions{})
			require.NoError(t, err)
			gotV, err := r.validateInterface.Get(ctx, vName, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, m.ObjectMeta, gotM.ObjectMeta)
			assert.Equal(t, v.ObjectMeta, gotV.ObjectMeta)
			require.Len(t, gotM.Webhooks, 2)
			assert.Equal(t, admission.Fail, *gotM.Webhooks[0].FailurePolicy)
			for _, h := range gotM.Webhooks {
				assert.NotEqual(t, config.MutatingPodWebhookName, h.Name)
				assert.Equal(t, []byte("rotated"), h.ClientConfig.CABundle)
			}
			assert.Equal(t, []byte("rotated"), gotV.Webhooks[0].ClientConfig.CABundle)

			client.ClearActions()
			r.Remove()
			assert.ElementsMatch(t, []string{"delete mutatingwebhookconfigurations", "delete validatingwebhookconfigurations"}, webhookWrites(client))
			_, err = r.mutateInterface.Get(ctx, mName, metav1.GetOptions{})
			assert.True(t, k8errors.IsNotFound(err))
			_, err = r.validateInterface.Get(ctx, vName, metav1.GetOptions{})
			assert.True(t, k8errors.IsNotFound(err))
		})
	}
}

func TestRegister_MissingCA(t *testing.T) {
	r, client, ca := newTestRegister(t)
	require.NoError(t, r.Register(t.Context()))
	require.NoError(t, r.secretInterface.Delete(t.Context(), ca.Name, metav1.DeleteOptions{}))
	client.ClearActions()
	assert.True(t, k8errors.IsNotFound(r.Register(t.Context())))
	assert.Empty(t, webhookWrites(client))
}

func TestRegister_RejectsUpdateIndependently(t *testing.T) {
	for _, resource := range []string{"mutatingwebhookconfigurations", "validatingwebhookconfigurations", "*"} {
		t.Run(resource, func(t *testing.T) {
			r, client, _ := newTestRegister(t)
			ctx := t.Context()
			require.NoError(t, r.Register(ctx))
			client.ClearActions()
			rejected := errors.New("rejected by API server")
			reject := true
			client.PrependReactor("update", resource, func(k8testing.Action) (bool, runtime.Object, error) {
				if !reject {
					return false, nil, nil
				}
				return true, nil, rejected
			})
			r.timeoutSeconds = 20
			err := r.Register(ctx)
			require.ErrorIs(t, err, rejected)
			assert.ElementsMatch(t, []string{"update mutatingwebhookconfigurations", "update validatingwebhookconfigurations"}, webhookWrites(client))
			m, getErr := r.mutateInterface.Get(ctx, config.MutatingWebhookConfigurationName, metav1.GetOptions{})
			require.NoError(t, getErr)
			v, getErr := r.validateInterface.Get(ctx, config.ValidatingWebhookConfigurationName, metav1.GetOptions{})
			require.NoError(t, getErr)
			var pending []string
			if resource != "validatingwebhookconfigurations" {
				pending = append(pending, "update mutatingwebhookconfigurations")
				assert.ErrorContains(t, err, m.Name)
				assert.Equal(t, int32(10), *m.Webhooks[0].TimeoutSeconds)
			} else {
				assert.Equal(t, int32(20), *m.Webhooks[0].TimeoutSeconds)
			}
			if resource != "mutatingwebhookconfigurations" {
				pending = append(pending, "update validatingwebhookconfigurations")
				assert.ErrorContains(t, err, v.Name)
				assert.Equal(t, int32(10), *v.Webhooks[0].TimeoutSeconds)
			} else {
				assert.Equal(t, int32(20), *v.Webhooks[0].TimeoutSeconds)
			}

			// A new leader should only write configurations that failed.
			client.ClearActions()
			reject = false
			require.NoError(t, r.Register(ctx))
			assert.ElementsMatch(t, pending, webhookWrites(client))
		})
	}
}

func TestRegister_GetFailureDoesNotTriggerCreate(t *testing.T) {
	r, client, _ := newTestRegister(t)
	require.NoError(t, r.Register(t.Context()))
	client.ClearActions()
	client.PrependReactor("get", "mutatingwebhookconfigurations", func(a k8testing.Action) (bool, runtime.Object, error) {
		return true, nil, k8errors.NewForbidden(a.GetResource().GroupResource(), config.MutatingWebhookConfigurationName, errors.New("denied"))
	})
	require.True(t, k8errors.IsForbidden(r.Register(t.Context())))
	assert.Empty(t, webhookWrites(client))
}

func TestRegister_ConcurrentCreateAndUpdate(t *testing.T) {
	r, client, _ := newTestRegister(t)
	name := config.MutatingWebhookConfigurationName
	other := &admission.MutatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: name, ResourceVersion: "1"}}
	client.PrependReactor("create", "mutatingwebhookconfigurations", func(a k8testing.Action) (bool, runtime.Object, error) {
		require.NoError(t, client.Tracker().Create(a.GetResource(), other, ""))
		return true, nil, k8errors.NewAlreadyExists(a.GetResource().GroupResource(), name)
	})
	client.PrependReactor("update", "mutatingwebhookconfigurations", func(a k8testing.Action) (bool, runtime.Object, error) {
		submitted := a.(k8testing.UpdateAction).GetObject().(*admission.MutatingWebhookConfiguration)
		require.Equal(t, other.ResourceVersion, submitted.ResourceVersion)
		if other.ResourceVersion == "1" {
			other.ResourceVersion = "2"
			other.Annotations = map[string]string{"concurrent": "preserved"}
			require.NoError(t, client.Tracker().Update(a.GetResource(), other, ""))
			return true, nil, k8errors.NewConflict(a.GetResource().GroupResource(), name, errors.New("concurrent update"))
		}
		return false, nil, nil
	})
	require.NoError(t, r.Register(t.Context()))
	got, err := r.mutateInterface.Get(t.Context(), name, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "2", got.ResourceVersion)
	assert.Equal(t, "preserved", got.Annotations["concurrent"])
	assert.Len(t, got.Webhooks, 2)
}

func TestRegister_PersistentConflict(t *testing.T) {
	r, client, _ := newTestRegister(t)
	require.NoError(t, r.Register(t.Context()))
	r.timeoutSeconds++
	client.ClearActions()
	client.PrependReactor("update", "validatingwebhookconfigurations", func(a k8testing.Action) (bool, runtime.Object, error) {
		return true, nil, k8errors.NewConflict(a.GetResource().GroupResource(), config.ValidatingWebhookConfigurationName, errors.New("conflict"))
	})
	require.True(t, k8errors.IsConflict(r.Register(t.Context())))
	assert.Greater(t, len(webhookWrites(client)), 2)
	v, err := r.validateInterface.Get(t.Context(), config.ValidatingWebhookConfigurationName, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, int32(10), *v.Webhooks[0].TimeoutSeconds)
}

func TestRegister_LeadershipLostDuringConflict(t *testing.T) {
	r, client, _ := newTestRegister(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	require.NoError(t, r.Register(ctx))
	client.ClearActions()
	r.timeoutSeconds++
	client.PrependReactor("update", "mutatingwebhookconfigurations", func(a k8testing.Action) (bool, runtime.Object, error) {
		cancel()
		return true, nil, k8errors.NewConflict(a.GetResource().GroupResource(), config.MutatingWebhookConfigurationName, errors.New("conflict"))
	})
	require.ErrorIs(t, r.Register(ctx), context.Canceled)
	assert.Equal(t, []string{"update mutatingwebhookconfigurations"}, webhookWrites(client))
}

func TestRegister_TerminatingConfiguration(t *testing.T) {
	r, client, _ := newTestRegister(t)
	ctx := t.Context()
	require.NoError(t, r.Register(ctx))
	v, err := r.validateInterface.Get(ctx, config.ValidatingWebhookConfigurationName, metav1.GetOptions{})
	require.NoError(t, err)
	v.DeletionTimestamp = ptr.To(metav1.Now())
	_, err = r.validateInterface.Update(ctx, v, metav1.UpdateOptions{})
	require.NoError(t, err)
	client.ClearActions()
	require.ErrorContains(t, r.Register(ctx), "being deleted")
	assert.Empty(t, webhookWrites(client))
}
