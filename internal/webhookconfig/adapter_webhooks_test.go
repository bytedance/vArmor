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
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionregistrationapi "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apimachinery/pkg/version"
	"k8s.io/utils/ptr"

	"github.com/bytedance/vArmor/internal/config"
	"github.com/bytedance/vArmor/internal/utils"
	"github.com/bytedance/vArmor/pkg/workload"
	"github.com/bytedance/vArmor/pkg/workload/workloadtest"
)

func testClientConfig() admissionregistrationapi.WebhookClientConfig {
	path := config.MutatingWebhookServicePath
	return admissionregistrationapi.WebhookClientConfig{
		Service: &admissionregistrationapi.ServiceReference{
			Namespace: config.Namespace,
			Name:      config.WebhookServiceName,
			Path:      &path,
		},
	}
}

func widgetFake() workload.FakeAdapter {
	return workload.FakeAdapter{
		AdapterName: "widget-v1",
		AdapterGVK: schema.GroupVersionKind{
			Group: "widgets.example.com", Version: "v1", Kind: "Widget",
		},
		AdapterGVR: schema.GroupVersionResource{
			Group: "widgets.example.com", Version: "v1", Resource: "widgets",
		},
	}
}

// TestCustomAdapterWebhooks_NilOrEmptyReturnsNil checks a nil registry yields
// no entries; the empty-registry case is covered in
// TestGenerateMutatingWebhookConfig_AppendsCustomEntries.
func TestCustomAdapterWebhooks_NilOrEmptyReturnsNil(t *testing.T) {
	clientConfig := testClientConfig()
	wrc := &Register{timeoutSeconds: 10}
	assert.Nil(t, wrc.customAdapterWebhooks(clientConfig, admissionregistrationapi.IfNeededReinvocationPolicy))
}

func TestCustomAdapterWebhooks_RendersCustomEntry(t *testing.T) {
	clientConfig := testClientConfig()
	registry := workloadtest.NewRegistry(t, widgetFake())
	wrc := &Register{registry: registry, timeoutSeconds: 10}

	entries := wrc.customAdapterWebhooks(clientConfig, admissionregistrationapi.IfNeededReinvocationPolicy)
	require.Len(t, entries, 1)

	entry := entries[0]
	assert.Equal(t, "mutate-widgets.widgets.example.com.varmor.org", entry.Name)
	assert.Equal(t, clientConfig, entry.ClientConfig)
	require.Len(t, entry.Rules, 1)

	rule := entry.Rules[0]
	assert.Equal(t, []admissionregistrationapi.OperationType{
		admissionregistrationapi.Create, admissionregistrationapi.Update,
	}, rule.Operations, "an adapter without explicit options defaults to CREATE+UPDATE")
	assert.Equal(t, []string{"widgets.example.com"}, rule.APIGroups)
	assert.Equal(t, []string{"v1"}, rule.APIVersions)
	assert.Equal(t, []string{"widgets"}, rule.Resources)

	// Every custom entry stays fail-open and inherits the shared admission
	// settings of the built-in entries.
	require.NotNil(t, entry.FailurePolicy)
	assert.Equal(t, admissionregistrationapi.Ignore, *entry.FailurePolicy)
	require.NotNil(t, entry.SideEffects)
	assert.Equal(t, admissionregistrationapi.SideEffectClassNoneOnDryRun, *entry.SideEffects)
	require.NotNil(t, entry.TimeoutSeconds)
	assert.Equal(t, int32(10), *entry.TimeoutSeconds)
	assert.Equal(t, []string{"v1"}, entry.AdmissionReviewVersions)
	require.NotNil(t, entry.ReinvocationPolicy)
	assert.Equal(t, admissionregistrationapi.IfNeededReinvocationPolicy, *entry.ReinvocationPolicy)
	assert.Equal(t, &metav1.LabelSelector{MatchLabels: config.WebhookSelectorLabel}, entry.ObjectSelector)
	assert.Nil(t, entry.MatchConditions)
}

func TestCustomAdapterWebhooks_CustomOptionsAndMatchConditions(t *testing.T) {
	fake := widgetFake()
	fake.Options = workload.WebhookOptions{
		Operations: []admissionregistrationapi.OperationType{admissionregistrationapi.Create},
		MatchConditions: []admissionregistrationapi.MatchCondition{
			{Name: "exclude-lease-objects", Expression: "!has(object.metadata.labels['lease'])"},
		},
	}
	registry := workloadtest.NewRegistry(t, fake)
	wrc := &Register{registry: registry, timeoutSeconds: 5}

	entries := wrc.customAdapterWebhooks(testClientConfig(), admissionregistrationapi.NeverReinvocationPolicy)
	require.Len(t, entries, 1)

	entry := entries[0]
	assert.Equal(t, "mutate-widgets.widgets.example.com.varmor.org", entry.Name)
	require.Len(t, entry.Rules, 1)
	assert.Equal(t, []admissionregistrationapi.OperationType{admissionregistrationapi.Create}, entry.Rules[0].Operations)
	assert.Equal(t, []string{"widgets.example.com"}, entry.Rules[0].APIGroups)
	assert.Equal(t, fake.Options.MatchConditions, entry.MatchConditions)
}

func TestCustomAdapterWebhooks_MultiVersionMergesOneEntry(t *testing.T) {
	v1 := widgetFake()
	v2 := widgetFake()
	v2.AdapterName = "widget-v2"
	v2.AdapterGVK.Version = "v2"
	v2.AdapterGVR.Version = "v2"
	registry := workloadtest.NewRegistry(t, v1, v2)
	wrc := &Register{registry: registry, timeoutSeconds: 10}

	entries := wrc.customAdapterWebhooks(testClientConfig(), admissionregistrationapi.IfNeededReinvocationPolicy)
	require.Len(t, entries, 1, "versions of one Kind share one entry instead of colliding names")

	entry := entries[0]
	assert.Equal(t, "mutate-widgets.widgets.example.com.varmor.org", entry.Name)
	require.Len(t, entry.Rules, 2)

	versions := []string{entry.Rules[0].APIVersions[0], entry.Rules[1].APIVersions[0]}
	assert.ElementsMatch(t, []string{"v1", "v2"}, versions)
	for _, rule := range entry.Rules {
		assert.Equal(t, []string{"widgets.example.com"}, rule.APIGroups)
		assert.Equal(t, []string{"widgets"}, rule.Resources)
	}
}

func TestCustomAdapterWebhooks_OverLongIdentityTruncated(t *testing.T) {
	// Max-length resource plus a 253-char group overflows the raw entry
	// name; the rendered entry is truncated, not rejected. The zero-value
	// logger exercises the warning path.
	resource := strings.Repeat("a", 63)
	group := strings.Repeat("b.", 126) + "b"
	fake := workload.FakeAdapter{
		AdapterName: "long-v1",
		AdapterGVK:  schema.GroupVersionKind{Group: group, Version: "v1", Kind: "Long"},
		AdapterGVR:  schema.GroupVersionResource{Group: group, Version: "v1", Resource: resource},
	}
	registry := workloadtest.NewRegistry(t, fake)
	wrc := &Register{registry: registry, timeoutSeconds: 10}

	entries := wrc.customAdapterWebhooks(testClientConfig(), admissionregistrationapi.IfNeededReinvocationPolicy)
	require.Len(t, entries, 1)

	name := entries[0].Name
	assert.LessOrEqual(t, len(name), validation.DNS1123SubdomainMaxLength)
	assert.Empty(t, validation.IsDNS1123Subdomain(name), "truncated entry name must pass the API server's own validator")
	assert.Empty(t, validation.IsFullyQualifiedName(field.NewPath("webhooks").Index(0).Child("name"), name),
		"truncated entry name must keep at least three dot-separated segments so the API server accepts the MutatingWebhookConfiguration")
	assert.True(t, strings.HasPrefix(name, "mutate-"), "truncated names retain the fixed mutate- prefix: %q", name)
	assert.True(t, strings.HasSuffix(name, ".varmor.org"), "truncated names retain the fixed .varmor.org suffix around the hash: %q", name)
	wantName, _ := workload.WebhookEntryName(fake)
	assert.Equal(t, wantName, name, "the shared helper and the renderer must agree")
}

func TestGenerateMutatingWebhookConfig_AppendsCustomEntries(t *testing.T) {
	clientConfig := testClientConfig()

	t.Run("empty custom registry stays byte-identical to a nil registry", func(t *testing.T) {
		withRegistry := &Register{registry: workloadtest.NewRegistry(t), timeoutSeconds: 10}
		withoutRegistry := &Register{timeoutSeconds: 10}

		got := withRegistry.generateMutatingWebhookConfig(
			config.MutatingWebhookConfigurationName, clientConfig, admissionregistrationapi.IfNeededReinvocationPolicy)
		want := withoutRegistry.generateMutatingWebhookConfig(
			config.MutatingWebhookConfigurationName, clientConfig, admissionregistrationapi.IfNeededReinvocationPolicy)

		require.Len(t, got.Webhooks, 4)
		assert.Equal(t, config.MutatingDeploymentWebhookName, got.Webhooks[0].Name)
		assert.Equal(t, config.MutatingStatefulSetWebhookName, got.Webhooks[1].Name)
		assert.Equal(t, config.MutatingDaemonSetWebhookName, got.Webhooks[2].Name)
		assert.Equal(t, config.MutatingPodWebhookName, got.Webhooks[3].Name)
		assert.Equal(t, want, got)
	})

	t.Run("custom adapters append after the built-in entries", func(t *testing.T) {
		wrc := &Register{registry: workloadtest.NewRegistry(t, widgetFake()), timeoutSeconds: 10}
		cfg := wrc.generateMutatingWebhookConfig(
			config.MutatingWebhookConfigurationName, clientConfig, admissionregistrationapi.IfNeededReinvocationPolicy)

		require.Len(t, cfg.Webhooks, 5)
		assert.Equal(t, config.MutatingDeploymentWebhookName, cfg.Webhooks[0].Name)
		assert.Equal(t, config.MutatingStatefulSetWebhookName, cfg.Webhooks[1].Name)
		assert.Equal(t, config.MutatingDaemonSetWebhookName, cfg.Webhooks[2].Name)
		assert.Equal(t, config.MutatingPodWebhookName, cfg.Webhooks[3].Name)
		assert.Equal(t, "mutate-widgets.widgets.example.com.varmor.org", cfg.Webhooks[4].Name)
		assert.Equal(t, config.MutatingWebhookConfigurationName, cfg.Name)
	})
}

func TestBuiltinWebhookSpecs_PerKindRulesAndOperations(t *testing.T) {
	specs := builtinWebhookSpecs()
	require.Len(t, specs, 4)

	byKey := make(map[string]builtinWebhookSpec, len(specs))
	for _, spec := range specs {
		byKey[spec.configKey] = spec
	}

	deployment := byKey["deployment"]
	assert.Equal(t, config.MutatingDeploymentWebhookName, deployment.name)
	assert.Equal(t, []string{"deployments"}, deployment.rule.Resources)
	assert.Equal(t, []string{"apps"}, deployment.rule.APIGroups)
	assert.Equal(t, []admissionregistrationapi.OperationType{
		admissionregistrationapi.Create, admissionregistrationapi.Update,
	}, deployment.operations)

	statefulSet := byKey["statefulset"]
	assert.Equal(t, config.MutatingStatefulSetWebhookName, statefulSet.name)
	assert.Equal(t, []string{"statefulsets"}, statefulSet.rule.Resources)

	daemonSet := byKey["daemonset"]
	assert.Equal(t, config.MutatingDaemonSetWebhookName, daemonSet.name)
	assert.Equal(t, []string{"daemonsets"}, daemonSet.rule.Resources)

	pod := byKey["pod"]
	assert.Equal(t, config.MutatingPodWebhookName, pod.name)
	assert.Equal(t, []string{"pods"}, pod.rule.Resources)
	assert.Equal(t, []string{""}, pod.rule.APIGroups)
	assert.Equal(t, []admissionregistrationapi.OperationType{admissionregistrationapi.Create}, pod.operations)
}

func TestGenerateMutatingWebhookConfig_DefaultBuiltinSettings(t *testing.T) {
	wrc := &Register{timeoutSeconds: 10}
	cfg := wrc.generateMutatingWebhookConfig(
		config.MutatingWebhookConfigurationName, testClientConfig(), admissionregistrationapi.IfNeededReinvocationPolicy)

	require.Len(t, cfg.Webhooks, 4)
	for _, entry := range cfg.Webhooks {
		require.NotNil(t, entry.FailurePolicy)
		assert.Equal(t, admissionregistrationapi.Ignore, *entry.FailurePolicy, entry.Name)
		require.NotNil(t, entry.TimeoutSeconds)
		assert.Equal(t, int32(10), *entry.TimeoutSeconds, entry.Name)
		assert.Nil(t, entry.MatchConditions, entry.Name)
		require.NotNil(t, entry.ObjectSelector)
		assert.Equal(t, config.WebhookSelectorLabel, entry.ObjectSelector.MatchLabels)
	}
}

func TestGenerateMutatingWebhookConfig_BuiltinOverridesAndDisable(t *testing.T) {
	conditions := []admissionregistrationapi.MatchCondition{{Name: "c1", Expression: "true"}}
	wrc := &Register{
		timeoutSeconds: 10,
		adapterConfig: map[string]workload.WorkloadAdapterConfig{
			"deployment": {
				FailurePolicy:   ptr.To(admissionregistrationapi.Fail),
				TimeoutSeconds:  ptr.To(int32(30)),
				MatchConditions: conditions,
			},
			"statefulset": {TimeoutSeconds: ptr.To(int32(5))},
			"pod":         {Enabled: ptr.To(false)},
		},
	}

	cfg := wrc.generateMutatingWebhookConfig(
		config.MutatingWebhookConfigurationName, testClientConfig(), admissionregistrationapi.IfNeededReinvocationPolicy)

	require.Len(t, cfg.Webhooks, 3, "pod is omitted when enabled=false; the other three remain")
	assert.Equal(t, config.MutatingDeploymentWebhookName, cfg.Webhooks[0].Name)
	assert.Equal(t, config.MutatingStatefulSetWebhookName, cfg.Webhooks[1].Name)
	assert.Equal(t, config.MutatingDaemonSetWebhookName, cfg.Webhooks[2].Name)

	deployment := cfg.Webhooks[0]
	require.NotNil(t, deployment.FailurePolicy)
	assert.Equal(t, admissionregistrationapi.Fail, *deployment.FailurePolicy)
	require.NotNil(t, deployment.TimeoutSeconds)
	assert.Equal(t, int32(30), *deployment.TimeoutSeconds)
	assert.Equal(t, conditions, deployment.MatchConditions)

	statefulSet := cfg.Webhooks[1]
	assert.Equal(t, admissionregistrationapi.Ignore, *statefulSet.FailurePolicy, "unset policy inherits Ignore")
	assert.Equal(t, int32(5), *statefulSet.TimeoutSeconds)

	daemonSet := cfg.Webhooks[2]
	assert.Equal(t, int32(10), *daemonSet.TimeoutSeconds, "unset timeout inherits global")
	assert.Nil(t, daemonSet.MatchConditions)
}

func TestCustomAdapterWebhooks_OverrideFailurePolicyTimeoutConditions(t *testing.T) {
	conditions := []admissionregistrationapi.MatchCondition{{Name: "flag-cond", Expression: "false"}}
	fake := widgetFake()
	registry := workloadtest.NewRegistry(t, fake)
	wrc := &Register{
		registry:       registry,
		timeoutSeconds: 10,
		adapterConfig: map[string]workload.WorkloadAdapterConfig{
			"widget-v1": {
				FailurePolicy:   ptr.To(admissionregistrationapi.Fail),
				TimeoutSeconds:  ptr.To(int32(20)),
				MatchConditions: conditions,
			},
		},
	}

	entries := wrc.customAdapterWebhooks(testClientConfig(), admissionregistrationapi.IfNeededReinvocationPolicy)
	require.Len(t, entries, 1)
	entry := entries[0]
	assert.Equal(t, admissionregistrationapi.Fail, *entry.FailurePolicy)
	assert.Equal(t, int32(20), *entry.TimeoutSeconds)
	assert.Equal(t, conditions, entry.MatchConditions)
}

func TestCustomAdapterWebhooks_DisabledOmitsEntry(t *testing.T) {
	registry := workloadtest.NewRegistry(t, widgetFake())
	wrc := &Register{
		registry:       registry,
		timeoutSeconds: 10,
		adapterConfig: map[string]workload.WorkloadAdapterConfig{
			"widget-v1": {Enabled: ptr.To(false)},
		},
	}
	assert.Empty(t, wrc.customAdapterWebhooks(testClientConfig(), admissionregistrationapi.IfNeededReinvocationPolicy))
}

func TestCustomAdapterWebhooks_EmptyMatchConditionsClearsDefaults(t *testing.T) {
	fake := widgetFake()
	fake.Options = workload.WebhookOptions{
		MatchConditions: []admissionregistrationapi.MatchCondition{
			{Name: "default-cond", Expression: "true"},
		},
	}
	registry := workloadtest.NewRegistry(t, fake)
	wrc := &Register{
		registry:       registry,
		timeoutSeconds: 10,
		adapterConfig: map[string]workload.WorkloadAdapterConfig{
			"widget-v1": {MatchConditions: []admissionregistrationapi.MatchCondition{}},
		},
	}

	entries := wrc.customAdapterWebhooks(testClientConfig(), admissionregistrationapi.IfNeededReinvocationPolicy)
	require.Len(t, entries, 1)
	assert.Empty(t, entries[0].MatchConditions, "an explicit empty list replaces the adapter default conditions")
}

func TestParseWorkloadAdapterConfig(t *testing.T) {
	t.Run("empty blob yields empty config", func(t *testing.T) {
		cfg, err := ParseWorkloadAdapterConfig("   \n ")
		require.NoError(t, err)
		assert.Empty(t, cfg)
	})

	t.Run("yaml full override", func(t *testing.T) {
		raw := `
deployment:
  failurePolicy: Fail
  timeoutSeconds: 15
  matchConditions:
    - name: c1
      expression: "true"
pod:
  enabled: false
widget-v1:
  timeoutSeconds: 30
`
		cfg, err := ParseWorkloadAdapterConfig(raw)
		require.NoError(t, err)
		require.Len(t, cfg, 3)

		deployment := cfg["deployment"]
		require.NotNil(t, deployment.FailurePolicy)
		assert.Equal(t, admissionregistrationapi.Fail, *deployment.FailurePolicy)
		require.NotNil(t, deployment.TimeoutSeconds)
		assert.Equal(t, int32(15), *deployment.TimeoutSeconds)
		require.Len(t, deployment.MatchConditions, 1)
		assert.Equal(t, "c1", deployment.MatchConditions[0].Name)

		pod := cfg["pod"]
		require.NotNil(t, pod.Enabled)
		assert.False(t, *pod.Enabled)

		assert.Equal(t, int32(30), *cfg["widget-v1"].TimeoutSeconds)
	})

	t.Run("json is accepted", func(t *testing.T) {
		raw := `{"deployment":{"failurePolicy":"Ignore","timeoutSeconds":7}}`
		cfg, err := ParseWorkloadAdapterConfig(raw)
		require.NoError(t, err)
		assert.Equal(t, admissionregistrationapi.Ignore, *cfg["deployment"].FailurePolicy)
		assert.Equal(t, int32(7), *cfg["deployment"].TimeoutSeconds)
	})

	t.Run("malformed yaml errors", func(t *testing.T) {
		_, err := ParseWorkloadAdapterConfig("deployment: [unclosed")
		require.Error(t, err)
	})

	t.Run("unknown field rejected", func(t *testing.T) {
		_, err := ParseWorkloadAdapterConfig("deployment:\n  failurePolic: Fail\n")
		require.Error(t, err)
	})

	t.Run("wrong value type rejected", func(t *testing.T) {
		_, err := ParseWorkloadAdapterConfig("deployment:\n  timeoutSeconds: soon\n")
		require.Error(t, err)
	})

	t.Run("explicit empty conditions stay non-nil", func(t *testing.T) {
		cfg, err := ParseWorkloadAdapterConfig("deployment:\n  matchConditions: []\n")
		require.NoError(t, err)
		assert.NotNil(t, cfg["deployment"].MatchConditions)
		assert.Empty(t, cfg["deployment"].MatchConditions)
	})
}

func TestValidateWorkloadAdapterConfig(t *testing.T) {
	known := map[string]struct{}{
		"deployment": {},
		"pod":        {},
		"widget-v1":  {},
	}
	validCondition := []admissionregistrationapi.MatchCondition{{Name: "c", Expression: "true"}}
	tooManyConditions := make([]admissionregistrationapi.MatchCondition, maxMatchConditions+1)
	for i := range tooManyConditions {
		tooManyConditions[i] = admissionregistrationapi.MatchCondition{
			Name:       fmt.Sprintf("cond-%d", i),
			Expression: "true",
		}
	}

	tests := []struct {
		name    string
		cfg     map[string]workload.WorkloadAdapterConfig
		wantErr string
	}{
		{
			name: "valid full config",
			cfg: map[string]workload.WorkloadAdapterConfig{
				"deployment": {
					FailurePolicy:   ptr.To(admissionregistrationapi.Fail),
					TimeoutSeconds:  ptr.To(int32(30)),
					MatchConditions: validCondition,
				},
				"pod": {TimeoutSeconds: ptr.To(int32(1))},
			},
		},
		{
			name: "unknown key",
			cfg: map[string]workload.WorkloadAdapterConfig{
				"builtin": {},
			},
			wantErr: "does not match a built-in kind",
		},
		{
			name: "invalid failure policy",
			cfg: map[string]workload.WorkloadAdapterConfig{
				"pod": {FailurePolicy: ptr.To(admissionregistrationapi.FailurePolicyType("Bogus"))},
			},
			wantErr: "failurePolicy must be",
		},
		{
			name: "timeout zero",
			cfg: map[string]workload.WorkloadAdapterConfig{
				"pod": {TimeoutSeconds: ptr.To(int32(0))},
			},
			wantErr: "between 1 and 30",
		},
		{
			name: "timeout above 30",
			cfg: map[string]workload.WorkloadAdapterConfig{
				"pod": {TimeoutSeconds: ptr.To(int32(31))},
			},
			wantErr: "between 1 and 30",
		},
		{
			name: "empty condition name",
			cfg: map[string]workload.WorkloadAdapterConfig{
				"pod": {MatchConditions: []admissionregistrationapi.MatchCondition{{Name: " ", Expression: "true"}}},
			},
			wantErr: "name must not be empty",
		},
		{
			name: "empty condition expression",
			cfg: map[string]workload.WorkloadAdapterConfig{
				"pod": {MatchConditions: []admissionregistrationapi.MatchCondition{{Name: "c", Expression: ""}}},
			},
			wantErr: "expression must not be empty",
		},
		{
			name: "duplicate condition name",
			cfg: map[string]workload.WorkloadAdapterConfig{
				"pod": {MatchConditions: []admissionregistrationapi.MatchCondition{
					{Name: "c", Expression: "true"},
					{Name: "c", Expression: "false"},
				}},
			},
			wantErr: "duplicate name",
		},
		{
			name: "condition name not qualified",
			cfg: map[string]workload.WorkloadAdapterConfig{
				"pod": {MatchConditions: []admissionregistrationapi.MatchCondition{
					{Name: "Bad Name", Expression: "true"},
				}},
			},
			wantErr: "is invalid",
		},
		{
			name: "too many match conditions",
			cfg: map[string]workload.WorkloadAdapterConfig{
				"pod": {MatchConditions: tooManyConditions},
			},
			wantErr: "at most 64",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateWorkloadAdapterConfig(tt.cfg, known)
			if tt.wantErr == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			}
		})
	}
}

// withServerVersion pins config.ServerVersion for the gate test and restores
// the previous value on cleanup.
func withServerVersion(t *testing.T, major, minor string) {
	t.Helper()
	original := config.ServerVersion
	config.ServerVersion = &version.Info{Major: major, Minor: minor}
	t.Cleanup(func() { config.ServerVersion = original })
}

func TestValidateAdapterConfig_MatchConditionsVersionGate(t *testing.T) {
	defaultMC := []admissionregistrationapi.MatchCondition{{Name: "default-cond", Expression: "true"}}
	adapterWithDefaultMC := widgetFake()
	adapterWithDefaultMC.Options = workload.WebhookOptions{MatchConditions: defaultMC}

	t.Run("adapter default conditions rejected on 1.29", func(t *testing.T) {
		withServerVersion(t, "1", "29")
		wrc := &Register{registry: workloadtest.NewRegistry(t, adapterWithDefaultMC), timeoutSeconds: 10}
		err := wrc.validateAdapterConfig()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "requires Kubernetes 1.30")
	})

	t.Run("explicit empty override clears defaults and passes on 1.29", func(t *testing.T) {
		withServerVersion(t, "1", "29")
		wrc := &Register{
			registry:       workloadtest.NewRegistry(t, adapterWithDefaultMC),
			timeoutSeconds: 10,
			adapterConfig: map[string]workload.WorkloadAdapterConfig{
				"widget-v1": {MatchConditions: []admissionregistrationapi.MatchCondition{}},
			},
		}
		require.NoError(t, wrc.validateAdapterConfig())
	})

	t.Run("flag conditions rejected on 1.29", func(t *testing.T) {
		withServerVersion(t, "1", "29")
		wrc := &Register{
			timeoutSeconds: 10,
			adapterConfig: map[string]workload.WorkloadAdapterConfig{
				"pod": {MatchConditions: []admissionregistrationapi.MatchCondition{{Name: "c", Expression: "true"}}},
			},
		}
		err := wrc.validateAdapterConfig()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "matchConditions")
	})

	t.Run("disabled entry conditions are not gated on 1.29", func(t *testing.T) {
		withServerVersion(t, "1", "29")
		wrc := &Register{
			timeoutSeconds: 10,
			adapterConfig: map[string]workload.WorkloadAdapterConfig{
				"pod": {
					Enabled:         ptr.To(false),
					MatchConditions: []admissionregistrationapi.MatchCondition{{Name: "c", Expression: "true"}},
				},
			},
		}
		require.NoError(t, wrc.validateAdapterConfig())
	})

	t.Run("conditions accepted on 1.30", func(t *testing.T) {
		withServerVersion(t, "1", "30")
		wrc := &Register{registry: workloadtest.NewRegistry(t, adapterWithDefaultMC), timeoutSeconds: 10}
		require.NoError(t, wrc.validateAdapterConfig())
	})
}

func TestIsMatchConditionsSupported(t *testing.T) {
	tests := []struct {
		name    string
		major   string
		minor   string
		want    bool
		wantErr bool
	}{
		{"1.29 unsupported", "1", "29", false, false},
		{"1.30 supported", "1", "30", true, false},
		{"1.31 supported", "1", "31", true, false},
		{"2.0 supported", "2", "0", true, false},
		{"1.30 with plus suffix", "1", "30+", true, false},
		{"bad major", "x", "30", false, true},
		{"bad minor", "1", "x", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := utils.IsMatchConditionsSupported(&version.Info{Major: tt.major, Minor: tt.minor})
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
