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
	"bytes"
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
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"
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
	withServerVersion(t, "1", "30")
	v1 := widgetFake()
	v1.Options = workload.WebhookOptions{FailurePolicy: admissionregistrationapi.Fail, TimeoutSeconds: 20}
	v2 := v1
	v2.AdapterName = "widget-v2"
	v2.AdapterGVK.Version = "v2"
	v2.AdapterGVR.Version = "v2"
	registry := workloadtest.NewRegistry(t, v1, v2)
	wrc := &Register{registry: registry, timeoutSeconds: 10}

	require.NoError(t, wrc.ValidateConfig())
	entries := wrc.customAdapterWebhooks(testClientConfig(), admissionregistrationapi.IfNeededReinvocationPolicy)
	require.Len(t, entries, 1, "versions of one Kind share one entry instead of colliding names")

	entry := entries[0]
	assert.Equal(t, "mutate-widgets.widgets.example.com.varmor.org", entry.Name)
	assert.Equal(t, ptr.To(admissionregistrationapi.Fail), entry.FailurePolicy)
	assert.Equal(t, ptr.To(int32(20)), entry.TimeoutSeconds)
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

		require.Len(t, got.Webhooks, 2)
		assert.Equal(t, want, got)

		apps, pod := got.Webhooks[0], got.Webhooks[1]
		assert.Equal(t, config.MutatingWorkloadWebhookName, apps.Name)
		assert.Equal(t, config.MutatingPodWebhookName, pod.Name)
		assert.Equal(t, []admissionregistrationapi.RuleWithOperations{{
			Operations: []admissionregistrationapi.OperationType{admissionregistrationapi.Create, admissionregistrationapi.Update},
			Rule:       admissionregistrationapi.Rule{APIGroups: []string{"apps"}, APIVersions: []string{"v1"}, Resources: []string{"daemonsets", "deployments", "statefulsets"}},
		}}, apps.Rules)
		assert.Equal(t, []admissionregistrationapi.RuleWithOperations{{
			Operations: []admissionregistrationapi.OperationType{admissionregistrationapi.Create},
			Rule:       admissionregistrationapi.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
		}}, pod.Rules)
		for _, entry := range got.Webhooks {
			assert.Equal(t, ptr.To(admissionregistrationapi.Ignore), entry.FailurePolicy, entry.Name)
			assert.Equal(t, ptr.To(int32(10)), entry.TimeoutSeconds, entry.Name)
			assert.Nil(t, entry.MatchConditions, entry.Name)
			assert.Equal(t, &metav1.LabelSelector{MatchLabels: config.WebhookSelectorLabel}, entry.ObjectSelector, entry.Name)
		}
	})

	t.Run("custom adapters append after the built-in entries", func(t *testing.T) {
		wrc := &Register{registry: workloadtest.NewRegistry(t, widgetFake()), timeoutSeconds: 10}
		cfg := wrc.generateMutatingWebhookConfig(
			config.MutatingWebhookConfigurationName, clientConfig, admissionregistrationapi.IfNeededReinvocationPolicy)

		require.Len(t, cfg.Webhooks, 3)
		assert.Equal(t, config.MutatingWorkloadWebhookName, cfg.Webhooks[0].Name)
		assert.Equal(t, config.MutatingPodWebhookName, cfg.Webhooks[1].Name)
		assert.Equal(t, "mutate-widgets.widgets.example.com.varmor.org", cfg.Webhooks[2].Name)
		assert.Equal(t, config.MutatingWebhookConfigurationName, cfg.Name)
	})
}

func TestGenerateMutatingWebhookConfig_BuiltinOverrides(t *testing.T) {
	conditions := []admissionregistrationapi.MatchCondition{{Name: "c1", Expression: "true"}}
	wrc := &Register{
		timeoutSeconds: 10,
		adapterConfig: map[string]workload.WorkloadAdapterConfig{
			"apps": {
				FailurePolicy:   ptr.To(admissionregistrationapi.Fail),
				TimeoutSeconds:  ptr.To(int32(30)),
				MatchConditions: conditions,
			},
			"pod": {TimeoutSeconds: ptr.To(int32(5))},
		},
	}

	cfg := wrc.generateMutatingWebhookConfig(
		config.MutatingWebhookConfigurationName, testClientConfig(), admissionregistrationapi.IfNeededReinvocationPolicy)

	require.Len(t, cfg.Webhooks, 2)
	assert.Equal(t, config.MutatingWorkloadWebhookName, cfg.Webhooks[0].Name)
	assert.Equal(t, config.MutatingPodWebhookName, cfg.Webhooks[1].Name)

	workload := cfg.Webhooks[0]
	require.NotNil(t, workload.FailurePolicy)
	assert.Equal(t, admissionregistrationapi.Fail, *workload.FailurePolicy)
	require.NotNil(t, workload.TimeoutSeconds)
	assert.Equal(t, int32(30), *workload.TimeoutSeconds)
	assert.Equal(t, conditions, workload.MatchConditions)

	pod := cfg.Webhooks[1]
	assert.Equal(t, admissionregistrationapi.Ignore, *pod.FailurePolicy, "unset policy inherits Ignore")
	assert.Equal(t, int32(5), *pod.TimeoutSeconds)
	assert.Nil(t, pod.MatchConditions)
}

func TestGenerateMutatingWebhookConfig_BuiltinDisabledEntryOmitted(t *testing.T) {
	tests := []struct {
		name        string
		disabledKey string
		wantName    string
	}{
		{name: "apps", disabledKey: "apps", wantName: config.MutatingPodWebhookName},
		{name: "pod", disabledKey: "pod", wantName: config.MutatingWorkloadWebhookName},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wrc := &Register{
				timeoutSeconds: 10,
				adapterConfig: map[string]workload.WorkloadAdapterConfig{
					tt.disabledKey: {Enabled: ptr.To(false)},
				},
			}

			cfg := wrc.generateMutatingWebhookConfig(
				config.MutatingWebhookConfigurationName, testClientConfig(), admissionregistrationapi.IfNeededReinvocationPolicy)

			require.Len(t, cfg.Webhooks, 1)
			assert.Equal(t, tt.wantName, cfg.Webhooks[0].Name)
		})
	}
}

func TestCustomAdapterWebhooks_OverrideFailurePolicyTimeoutConditions(t *testing.T) {
	conditions := []admissionregistrationapi.MatchCondition{{Name: "flag-cond", Expression: "false"}}
	fake := widgetFake()
	registry := workloadtest.NewRegistry(t, fake)
	wrc := &Register{
		registry:       registry,
		timeoutSeconds: 10,
		adapterConfig: map[string]workload.WorkloadAdapterConfig{
			"widgets.example.com/widgets": {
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
			"widgets.example.com/widgets": {MatchConditions: []admissionregistrationapi.MatchCondition{}},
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
apps:
  failurePolicy: Fail
  timeoutSeconds: 15
  matchConditions:
    - name: c1
      expression: "true"
pod:
  enabled: false
widgets.example.com/widgets:
  timeoutSeconds: 30
`
		cfg, err := ParseWorkloadAdapterConfig(raw)
		require.NoError(t, err)
		require.Len(t, cfg, 3)

		workload := cfg["apps"]
		require.NotNil(t, workload.FailurePolicy)
		assert.Equal(t, admissionregistrationapi.Fail, *workload.FailurePolicy)
		require.NotNil(t, workload.TimeoutSeconds)
		assert.Equal(t, int32(15), *workload.TimeoutSeconds)
		require.Len(t, workload.MatchConditions, 1)
		assert.Equal(t, "c1", workload.MatchConditions[0].Name)

		pod := cfg["pod"]
		require.NotNil(t, pod.Enabled)
		assert.False(t, *pod.Enabled)

		assert.Equal(t, int32(30), *cfg["widgets.example.com/widgets"].TimeoutSeconds)
	})

	t.Run("json is accepted", func(t *testing.T) {
		raw := `{"apps":{"failurePolicy":"Ignore","timeoutSeconds":7}}`
		cfg, err := ParseWorkloadAdapterConfig(raw)
		require.NoError(t, err)
		assert.Equal(t, admissionregistrationapi.Ignore, *cfg["apps"].FailurePolicy)
		assert.Equal(t, int32(7), *cfg["apps"].TimeoutSeconds)
	})

	t.Run("single document with end marker is accepted", func(t *testing.T) {
		cfg, err := ParseWorkloadAdapterConfig("---\npod:\n  timeoutSeconds: 1\n...\n# end\n")
		require.NoError(t, err)
		require.NotNil(t, cfg["pod"].TimeoutSeconds)
		assert.Equal(t, int32(1), *cfg["pod"].TimeoutSeconds)
	})

	for _, tt := range []struct {
		name    string
		raw     string
		wantErr string
	}{
		{"second document", "pod: {}\n---\napps: {}\n", "exactly one YAML document"},
		{"empty second document", "pod: {}\n---\n", "exactly one YAML document"},
		{"malformed second document", "pod: {}\n---\napps: [unclosed", "parse --workloadAdapterConfig"},
		{"fractional YAML timeout", "pod:\n  timeoutSeconds: 1.9\n", "timeoutSeconds must be an integer"},
		{"fractional JSON timeout", `{"pod":{"timeoutSeconds":30.5}}`, "timeoutSeconds must be an integer"},
		{"float with integer value", "pod:\n  timeoutSeconds: 2.0\n", "timeoutSeconds must be an integer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := ParseWorkloadAdapterConfig(tt.raw)
			require.ErrorContains(t, err, tt.wantErr)
			assert.Nil(t, cfg)
		})
	}

	t.Run("malformed yaml errors", func(t *testing.T) {
		_, err := ParseWorkloadAdapterConfig("apps: [unclosed")
		require.Error(t, err)
	})

	t.Run("unknown field rejected", func(t *testing.T) {
		_, err := ParseWorkloadAdapterConfig("apps:\n  failurePolic: Fail\n")
		require.Error(t, err)
	})

	t.Run("wrong value type rejected", func(t *testing.T) {
		_, err := ParseWorkloadAdapterConfig("apps:\n  timeoutSeconds: soon\n")
		require.Error(t, err)
	})

	t.Run("explicit empty conditions stay non-nil", func(t *testing.T) {
		cfg, err := ParseWorkloadAdapterConfig("apps:\n  matchConditions: []\n")
		require.NoError(t, err)
		assert.NotNil(t, cfg["apps"].MatchConditions)
		assert.Empty(t, cfg["apps"].MatchConditions)
	})

	t.Run("null timeout inherits default", func(t *testing.T) {
		cfg, err := ParseWorkloadAdapterConfig("pod:\n  timeoutSeconds: null\n")
		require.NoError(t, err)
		require.Contains(t, cfg, "pod")
		assert.Nil(t, cfg["pod"].TimeoutSeconds)
	})
}

func TestValidateConfig_GlobalTimeoutWithOverrides(t *testing.T) {
	withServerVersion(t, "1", "30")
	overrides := map[string]workload.WorkloadAdapterConfig{
		"apps": {TimeoutSeconds: ptr.To[int32](10)},
		"pod":  {TimeoutSeconds: ptr.To[int32](10)},
	}
	for _, tt := range []struct {
		timeout int64
		valid   bool
	}{
		{0, false},
		{1, true},
		{30, true},
		{31, false},
		{1<<32 + 10, false}, // Would become 10 if narrowed to int32 before validation.
	} {
		t.Run(fmt.Sprint(tt.timeout), func(t *testing.T) {
			timeout := int(tt.timeout)
			if int64(timeout) != tt.timeout {
				t.Skip("timeout cannot be represented as int on this platform")
			}
			wrc := &Register{timeoutSeconds: timeout, adapterConfig: overrides}
			err := wrc.ValidateConfig()
			if tt.valid {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "--webhookTimeout must be between 1 and 30")
			}
		})
	}
}

func TestValidateConfig_Options(t *testing.T) {
	withServerVersion(t, "1", "30")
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
				"apps": {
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
			wantErr: `unknown key "builtin"`,
		},
		{
			name: "legacy per-kind apps key is not an alias",
			cfg: map[string]workload.WorkloadAdapterConfig{
				"deployment": {},
			},
			wantErr: `unknown key "deployment"`,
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
			name: "blank condition name",
			cfg: map[string]workload.WorkloadAdapterConfig{
				"pod": {MatchConditions: []admissionregistrationapi.MatchCondition{{Name: " ", Expression: "true"}}},
			},
			wantErr: `matchConditions[0].name " " is invalid`,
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
			wrc := &Register{timeoutSeconds: 10, adapterConfig: tt.cfg}
			err := wrc.ValidateConfig()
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

func TestRegister_RejectsVersionChangeBeforeDeletingWebhooks(t *testing.T) {
	withServerVersion(t, "1", "30")
	client := fake.NewSimpleClientset()
	wrc := &Register{
		clientConfig:      &rest.Config{Host: "https://kubernetes.example.test"},
		mutateInterface:   client.AdmissionregistrationV1().MutatingWebhookConfigurations(),
		validateInterface: client.AdmissionregistrationV1().ValidatingWebhookConfigurations(),
		secretInterface:   client.CoreV1().Secrets(config.Namespace),
		timeoutSeconds:    10,
		inContainer:       true,
		adapterConfig: map[string]workload.WorkloadAdapterConfig{
			"pod": {MatchConditions: []admissionregistrationapi.MatchCondition{{Name: "example", Expression: "true"}}},
		},
	}
	require.NoError(t, wrc.ValidateConfig())

	withServerVersion(t, "1", "29")
	assert.ErrorContains(t, wrc.Register(), "matchConditions requires Kubernetes 1.30 or later")
	assert.Empty(t, client.Actions(), "registration must return before deleting either webhook")
}

func TestValidateConfig_MatchConditionsVersionGate(t *testing.T) {
	defaultMC := []admissionregistrationapi.MatchCondition{{Name: "default-cond", Expression: "true"}}
	adapterWithDefaultMC := widgetFake()
	adapterWithDefaultMC.Options = workload.WebhookOptions{MatchConditions: defaultMC}

	t.Run("adapter default conditions rejected on 1.29", func(t *testing.T) {
		withServerVersion(t, "1", "29")
		wrc := &Register{registry: workloadtest.NewRegistry(t, adapterWithDefaultMC), timeoutSeconds: 10}
		err := wrc.ValidateConfig()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "requires Kubernetes 1.30")
	})

	t.Run("explicit empty override clears defaults and passes on 1.29", func(t *testing.T) {
		withServerVersion(t, "1", "29")
		wrc := &Register{
			registry:       workloadtest.NewRegistry(t, adapterWithDefaultMC),
			timeoutSeconds: 10,
			adapterConfig: map[string]workload.WorkloadAdapterConfig{
				"widgets.example.com/widgets": {MatchConditions: []admissionregistrationapi.MatchCondition{}},
			},
		}
		require.NoError(t, wrc.ValidateConfig())
	})

	t.Run("flag conditions rejected on 1.29", func(t *testing.T) {
		withServerVersion(t, "1", "29")
		wrc := &Register{
			timeoutSeconds: 10,
			adapterConfig: map[string]workload.WorkloadAdapterConfig{
				"pod": {MatchConditions: []admissionregistrationapi.MatchCondition{{Name: "c", Expression: "true"}}},
			},
		}
		err := wrc.ValidateConfig()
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
		require.NoError(t, wrc.ValidateConfig())
	})

	t.Run("conditions accepted on 1.30", func(t *testing.T) {
		withServerVersion(t, "1", "30")
		wrc := &Register{registry: workloadtest.NewRegistry(t, adapterWithDefaultMC), timeoutSeconds: 10}
		require.NoError(t, wrc.ValidateConfig())
	})
}

func TestValidateConfig_ParsesMatchConditions(t *testing.T) {
	withServerVersion(t, "1", "30")
	for _, tt := range []struct {
		name       string
		expression string
		wantErr    string
	}{
		{
			name:       "optional syntax",
			expression: "object.?metadata.hasValue()",
		},
		{
			name:       "syntax error",
			expression: "request.namespace ==",
			wantErr:    "Syntax error",
		},
		{
			name:       "unknown request field left to API server",
			expression: "request.namespce == 'test'",
		},
		{
			name:       "non-boolean result left to API server",
			expression: "request.namespace",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wrc := &Register{
				timeoutSeconds: 10,
				adapterConfig: map[string]workload.WorkloadAdapterConfig{
					"pod": {MatchConditions: []admissionregistrationapi.MatchCondition{
						{Name: "target-namespace", Expression: tt.expression},
					}},
				},
			}
			err := wrc.ValidateConfig()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
			assert.ErrorContains(t, err, fmt.Sprintf(`webhook entry %q matchConditions["target-namespace"].expression`, config.MutatingPodWebhookName))
		})
	}
}

func TestValidateConfig_ResolvedOptions(t *testing.T) {
	withServerVersion(t, "1", "30")
	adapter := widgetFake()
	adapter.Options = workload.WebhookOptions{
		MatchConditions: []admissionregistrationapi.MatchCondition{{Name: "adapter-default", Expression: "request.namespace =="}},
	}
	registry := workloadtest.NewRegistry(t, adapter)
	for _, tt := range []struct {
		name        string
		override    workload.WorkloadAdapterConfig
		wantErr     string
		wantWarning string
	}{
		{name: "invalid adapter default", wantErr: `matchConditions["adapter-default"].expression`},
		{name: "cleared adapter default", override: workload.WorkloadAdapterConfig{MatchConditions: []admissionregistrationapi.MatchCondition{}}},
		{
			name:        "disabled adapter with invalid default CEL",
			override:    workload.WorkloadAdapterConfig{Enabled: ptr.To(false)},
			wantWarning: `matchConditions["adapter-default"].expression`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var warnings bytes.Buffer
			t.Cleanup(klog.CaptureState().Restore)
			klog.LogToStderr(false)
			klog.SetOutput(&warnings)

			wrc := &Register{
				registry:       registry,
				timeoutSeconds: 10,
				adapterConfig:  map[string]workload.WorkloadAdapterConfig{"widgets.example.com/widgets": tt.override},
			}
			err := wrc.ValidateConfig()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			if tt.wantWarning != "" {
				assert.Contains(t, warnings.String(), "Disabled webhook has invalid settings")
				assert.Contains(t, warnings.String(), "--workloadAdapterConfig[widgets.example.com/widgets]")
				assert.Contains(t, warnings.String(), tt.wantWarning)
			} else {
				assert.Empty(t, warnings.String())
			}
		})
	}
}

func TestValidateConfig_AdapterNameKeyRejected(t *testing.T) {
	withServerVersion(t, "1", "30")
	wrc := &Register{
		registry:       workloadtest.NewRegistry(t, widgetFake()),
		timeoutSeconds: 10,
		adapterConfig: map[string]workload.WorkloadAdapterConfig{
			"widget-v1": {Enabled: ptr.To(false)},
		},
	}
	err := wrc.ValidateConfig()
	require.ErrorContains(t, err, `unknown key "widget-v1"`)
	assert.ErrorContains(t, err, "valid keys: apps, pod, widgets.example.com/widgets")
}

func TestCustomAdapterWebhooks_GroupResourceKeyDisablesAllRegisteredVersions(t *testing.T) {
	withServerVersion(t, "1", "30")
	v1 := widgetFake()
	v2 := v1
	v2.AdapterName = "widget-v2"
	v2.AdapterGVK.Version = "v2"
	v2.AdapterGVR.Version = "v2"

	for _, tt := range []struct {
		name     string
		adapters []workload.Adapter
	}{
		{"v2 only", []workload.Adapter{v2}},
		{"v1 sorts before v2", []workload.Adapter{v2, v1}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wrc := &Register{
				registry:       workloadtest.NewRegistry(t, tt.adapters...),
				timeoutSeconds: 10,
				adapterConfig: map[string]workload.WorkloadAdapterConfig{
					"widgets.example.com/widgets": {Enabled: ptr.To(false)},
				},
			}
			require.NoError(t, wrc.ValidateConfig())
			assert.Empty(t, wrc.customAdapterWebhooks(testClientConfig(), admissionregistrationapi.IfNeededReinvocationPolicy))
		})
	}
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
