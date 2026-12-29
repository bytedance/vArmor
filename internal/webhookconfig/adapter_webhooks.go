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
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/google/cel-go/cel"
	"gopkg.in/yaml.v3"
	admissionregistrationapi "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/klog/v2"

	"github.com/bytedance/vArmor/internal/config"
	"github.com/bytedance/vArmor/internal/utils"
	"github.com/bytedance/vArmor/pkg/workload"
)

// maxMatchConditions mirrors the API-server cap on MatchCondition entries
// for one webhook (k8s.io/api/admissionregistration/v1).
const maxMatchConditions = 64

// admissionSettings is the resolved, defaulted admission behavior of one entry.
type admissionSettings struct {
	failurePolicy   admissionregistrationapi.FailurePolicyType
	timeoutSeconds  int32
	matchConditions []admissionregistrationapi.MatchCondition
}

// withOverride merges the override field by field. Nil scalars keep the base;
// a non-nil MatchConditions slice replaces it, even when explicitly empty.
func (s admissionSettings) withOverride(c workload.WorkloadAdapterConfig) admissionSettings {
	if c.FailurePolicy != nil {
		s.failurePolicy = *c.FailurePolicy
	}
	if c.TimeoutSeconds != nil {
		s.timeoutSeconds = *c.TimeoutSeconds
	}
	if c.MatchConditions != nil {
		s.matchConditions = c.MatchConditions
	}
	return s
}

type webhookCandidate struct {
	configKey string
	name      string
	disabled  bool
	settings  admissionSettings
}

func (wrc *Register) resolveWebhook(configKey, name string, defaults workload.WebhookOptions) webhookCandidate {
	settings := admissionSettings{
		failurePolicy:   cmp.Or(defaults.FailurePolicy, admissionregistrationapi.Ignore),
		timeoutSeconds:  cmp.Or(defaults.TimeoutSeconds, int32(wrc.timeoutSeconds)),
		matchConditions: defaults.MatchConditions,
	}
	override := wrc.adapterConfig[configKey]
	return webhookCandidate{
		configKey: configKey,
		name:      name,
		disabled:  override.Enabled != nil && !*override.Enabled,
		settings:  settings.withOverride(override),
	}
}

type yamlTimeoutSeconds int32

func (s *yamlTimeoutSeconds) UnmarshalYAML(node *yaml.Node) error {
	// yaml.v3 truncates floats when decoding them into integer fields.
	if node.Kind != yaml.ScalarNode || node.ShortTag() != "!!int" {
		return fmt.Errorf("line %d: timeoutSeconds must be an integer", node.Line)
	}
	return node.Decode((*int32)(s))
}

// ParseWorkloadAdapterConfig decodes a single YAML or JSON document and
// rejects unknown fields. Entry keys are validated separately.
func ParseWorkloadAdapterConfig(raw string) (map[string]workload.WorkloadAdapterConfig, error) {
	cfg := make(map[string]workload.WorkloadAdapterConfig)
	if strings.TrimSpace(raw) == "" {
		return cfg, nil
	}
	decoder := yaml.NewDecoder(strings.NewReader(raw))
	decoder.KnownFields(true)
	var entries map[string]struct {
		Enabled         *bool                                       `yaml:"enabled"`
		FailurePolicy   *admissionregistrationapi.FailurePolicyType `yaml:"failurePolicy"`
		TimeoutSeconds  *yamlTimeoutSeconds                         `yaml:"timeoutSeconds"`
		MatchConditions []admissionregistrationapi.MatchCondition   `yaml:"matchConditions"`
	}
	if err := decoder.Decode(&entries); err != nil {
		return nil, fmt.Errorf("parse --workloadAdapterConfig: %w", err)
	}
	if err := decoder.Decode(&yaml.Node{}); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("parse --workloadAdapterConfig: %w", err)
		}
		return nil, fmt.Errorf("parse --workloadAdapterConfig: expected exactly one YAML document")
	}
	for key, entry := range entries {
		cfg[key] = workload.WorkloadAdapterConfig{
			Enabled:         entry.Enabled,
			FailurePolicy:   entry.FailurePolicy,
			TimeoutSeconds:  (*int32)(entry.TimeoutSeconds),
			MatchConditions: entry.MatchConditions,
		}
	}
	return cfg, nil
}

func validWebhookTimeout(seconds int) bool {
	return seconds >= 1 && seconds <= 30
}

func (s admissionSettings) validate(matchConditionsSupported bool, parser func() (*cel.Env, error)) error {
	switch s.failurePolicy {
	case admissionregistrationapi.Ignore, admissionregistrationapi.Fail:
	default:
		return fmt.Errorf("failurePolicy must be %q or %q, got %q", admissionregistrationapi.Ignore, admissionregistrationapi.Fail, s.failurePolicy)
	}
	if !validWebhookTimeout(int(s.timeoutSeconds)) {
		return fmt.Errorf("timeoutSeconds must be between 1 and 30, got %d", s.timeoutSeconds)
	}
	if len(s.matchConditions) == 0 {
		return nil
	}
	if !matchConditionsSupported {
		return fmt.Errorf("matchConditions requires Kubernetes 1.30 or later")
	}
	if len(s.matchConditions) > maxMatchConditions {
		return fmt.Errorf("matchConditions may contain at most %d entries, got %d", maxMatchConditions, len(s.matchConditions))
	}
	env, err := parser()
	if err != nil {
		return fmt.Errorf("initialize CEL parser: %w", err)
	}
	names := make(map[string]struct{}, len(s.matchConditions))
	for i, condition := range s.matchConditions {
		if errs := validation.IsQualifiedName(condition.Name); len(errs) > 0 {
			return fmt.Errorf("matchConditions[%d].name %q is invalid: %s", i, condition.Name, strings.Join(errs, "; "))
		}
		if _, dup := names[condition.Name]; dup {
			return fmt.Errorf("matchConditions has duplicate name %q; names must be unique within a webhook", condition.Name)
		}
		names[condition.Name] = struct{}{}
		expression := strings.TrimSpace(condition.Expression)
		if expression == "" {
			return fmt.Errorf("matchConditions[%d].expression must not be empty", i)
		}
		_, issues := env.Parse(expression)
		if err := issues.Err(); err != nil {
			return fmt.Errorf("matchConditions[%q].expression: %w", condition.Name, err)
		}
	}
	return nil
}

// ValidateConfig checks the global timeout and resolved webhook settings.
// Invalid settings on disabled entries only produce warnings.
func (wrc *Register) ValidateConfig() error {
	// The validating webhook always uses the global timeout.
	if !validWebhookTimeout(wrc.timeoutSeconds) {
		return fmt.Errorf("--webhookTimeout must be between 1 and 30, got %d", wrc.timeoutSeconds)
	}
	matchConditionsSupported, err := utils.IsMatchConditionsSupported(config.ServerVersion)
	if err != nil {
		return fmt.Errorf("validate APIServer version for --workloadAdapterConfig: %w", err)
	}

	specs := builtinWebhookSpecs()
	entries := wrc.adapterWebhookEntries()
	candidates := make([]webhookCandidate, 0, len(specs)+len(entries))
	knownKeys := make(map[string]struct{}, len(specs)+len(entries))
	for _, spec := range specs {
		candidates = append(candidates, wrc.resolveWebhook(spec.configKey, spec.name, workload.WebhookOptions{}))
		knownKeys[spec.configKey] = struct{}{}
	}
	for _, entry := range entries {
		candidates = append(candidates, wrc.resolveCustomWebhook(entry))
		knownKeys[entry.configKey] = struct{}{}
	}

	for _, key := range slices.Sorted(maps.Keys(wrc.adapterConfig)) {
		if _, ok := knownKeys[key]; !ok {
			return fmt.Errorf("--workloadAdapterConfig has unknown key %q; valid keys: %s",
				key, strings.Join(slices.Sorted(maps.Keys(knownKeys)), ", "))
		}
	}

	parser := sync.OnceValues(func() (*cel.Env, error) {
		// Accept optional syntax and leave type checking to the target API server.
		return cel.NewEnv(cel.OptionalTypes())
	})
	for _, candidate := range candidates {
		if err := candidate.settings.validate(matchConditionsSupported, parser); err != nil {
			err = fmt.Errorf("--workloadAdapterConfig[%s], webhook entry %q %w", candidate.configKey, candidate.name, err)
			if !candidate.disabled {
				return err
			}
			klog.Warningf("Disabled webhook has invalid settings; fix them before enabling: %v", err)
		}
	}
	return nil
}

// adapterWebhookRule renders one adapter version's Rule from its GVK/GVR,
// targeting the main resource rather than the status subresource.
func adapterWebhookRule(a workload.Adapter) admissionregistrationapi.Rule {
	return admissionregistrationapi.Rule{
		APIGroups:   []string{a.GVK().Group},
		APIVersions: []string{a.GVK().Version},
		Resources:   []string{a.GVR().Resource},
	}
}

// adapterOperations returns the adapter's operations, defaulting to CREATE+UPDATE.
func adapterOperations(a workload.Adapter) []admissionregistrationapi.OperationType {
	ops := a.DefaultWebhookOptions().Operations
	if len(ops) == 0 {
		return []admissionregistrationapi.OperationType{
			admissionregistrationapi.Create,
			admissionregistrationapi.Update,
		}
	}
	return append([]admissionregistrationapi.OperationType(nil), ops...)
}

type adapterWebhookEntry struct {
	name      string
	configKey string
	truncated bool
	adapters  []workload.Adapter
}

func (wrc *Register) resolveCustomWebhook(entry adapterWebhookEntry) webhookCandidate {
	// The registry requires all versions to agree on shared defaults.
	return wrc.resolveWebhook(entry.configKey, entry.name, entry.adapters[0].DefaultWebhookOptions())
}

// adapterWebhookEntries groups served versions by webhook name.
// All versions share the group/resource override key.
func (wrc *Register) adapterWebhookEntries() []adapterWebhookEntry {
	if wrc.registry == nil {
		return nil
	}

	entries := make([]adapterWebhookEntry, 0)
	index := make(map[string]int)

	for _, a := range wrc.registry.List() {
		name, truncated := workload.WebhookEntryName(a)
		if i, ok := index[name]; ok {
			entries[i].adapters = append(entries[i].adapters, a)
			continue
		}
		index[name] = len(entries)
		gvr := a.GVR()
		entries = append(entries, adapterWebhookEntry{
			name:      name,
			configKey: gvr.Group + "/" + gvr.Resource,
			truncated: truncated,
			adapters:  []workload.Adapter{a},
		})
	}
	return entries
}

// customAdapterWebhooks renders one entry per enabled custom kind.
func (wrc *Register) customAdapterWebhooks(
	clientConfig admissionregistrationapi.WebhookClientConfig,
	reinvocationPolicy admissionregistrationapi.ReinvocationPolicyType,
) []admissionregistrationapi.MutatingWebhook {
	entries := wrc.adapterWebhookEntries()
	if entries == nil {
		return nil
	}

	selector := metav1.LabelSelector{MatchLabels: config.WebhookSelectorLabel}
	sideEffect := admissionregistrationapi.SideEffectClassNoneOnDryRun

	webhooks := make([]admissionregistrationapi.MutatingWebhook, 0, len(entries))
	for _, entry := range entries {
		name := entry.name
		adapters := entry.adapters
		representative := adapters[0]

		if entry.truncated {
			wrc.log.Info("webhook entry name exceeds the DNS-1123 subdomain limit; applying deterministic truncation with a hash suffix",
				"adapter", representative.Name(), "entryName", name)
		}

		candidate := wrc.resolveCustomWebhook(entry)
		if candidate.disabled {
			continue
		}

		rules := make([]admissionregistrationapi.RuleWithOperations, 0, len(adapters))
		for _, a := range adapters {
			rules = append(rules, admissionregistrationapi.RuleWithOperations{
				Operations: adapterOperations(a),
				Rule:       adapterWebhookRule(a),
			})
		}

		failurePolicy := candidate.settings.failurePolicy
		timeoutSeconds := candidate.settings.timeoutSeconds
		webhooks = append(webhooks, admissionregistrationapi.MutatingWebhook{
			Name:                    name,
			ClientConfig:            clientConfig,
			Rules:                   rules,
			FailurePolicy:           &failurePolicy,
			ObjectSelector:          &selector,
			SideEffects:             &sideEffect,
			TimeoutSeconds:          &timeoutSeconds,
			AdmissionReviewVersions: []string{"v1"},
			ReinvocationPolicy:      &reinvocationPolicy,
			MatchConditions:         candidate.settings.matchConditions,
		})
	}

	return webhooks
}
