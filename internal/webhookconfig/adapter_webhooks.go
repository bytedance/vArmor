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
	"maps"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
	admissionregistrationapi "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"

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
	out := s
	if c.FailurePolicy != nil {
		out.failurePolicy = *c.FailurePolicy
	}
	if c.TimeoutSeconds != nil {
		out.timeoutSeconds = *c.TimeoutSeconds
	}
	if c.MatchConditions != nil {
		out.matchConditions = c.MatchConditions
	}
	return out
}

// defaultAdmissionSettings returns the historical fail-open defaults for
// both built-in and custom entries: Ignore and the global --webhookTimeout.
func defaultAdmissionSettings(globalTimeout int32) admissionSettings {
	return admissionSettings{
		failurePolicy:  admissionregistrationapi.Ignore,
		timeoutSeconds: globalTimeout,
	}
}

func customAdmissionSettings(opts workload.WebhookOptions, globalTimeout int32) admissionSettings {
	settings := defaultAdmissionSettings(globalTimeout)
	if opts.FailurePolicy != "" {
		settings.failurePolicy = opts.FailurePolicy
	}
	if opts.TimeoutSeconds != 0 {
		settings.timeoutSeconds = opts.TimeoutSeconds
	}
	settings.matchConditions = opts.MatchConditions
	return settings
}

// ParseWorkloadAdapterConfig decodes YAML or JSON overrides and rejects
// unknown fields. Entry keys are validated separately.
func ParseWorkloadAdapterConfig(raw string) (map[string]workload.WorkloadAdapterConfig, error) {
	cfg := make(map[string]workload.WorkloadAdapterConfig)
	if strings.TrimSpace(raw) == "" {
		return cfg, nil
	}
	decoder := yaml.NewDecoder(strings.NewReader(raw))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse --workloadAdapterConfig: %w", err)
	}
	return cfg, nil
}

// validateWorkloadAdapterConfig checks built-in and custom group/resource keys,
// API-server bounds on failurePolicy and timeoutSeconds, and MatchCondition
// structure without compiling CEL. The version gate runs on resolved entries.
func validateWorkloadAdapterConfig(
	cfg map[string]workload.WorkloadAdapterConfig,
	knownKeys map[string]struct{},
) error {
	keys := slices.Sorted(maps.Keys(cfg))

	for _, key := range keys {
		c := cfg[key]
		if _, ok := knownKeys[key]; !ok {
			return fmt.Errorf("--workloadAdapterConfig has unknown key %q; valid keys: %s",
				key, strings.Join(slices.Sorted(maps.Keys(knownKeys)), ", "))
		}

		if c.FailurePolicy != nil {
			switch *c.FailurePolicy {
			case admissionregistrationapi.Ignore, admissionregistrationapi.Fail:
			default:
				return fmt.Errorf("--workloadAdapterConfig[%s].failurePolicy must be %q or %q, got %q",
					key, admissionregistrationapi.Ignore, admissionregistrationapi.Fail, *c.FailurePolicy)
			}
		}

		if c.TimeoutSeconds != nil {
			timeout := *c.TimeoutSeconds
			if timeout < 1 || timeout > 30 {
				return fmt.Errorf("--workloadAdapterConfig[%s].timeoutSeconds must be between 1 and 30, got %d", key, timeout)
			}
		}

		if len(c.MatchConditions) > maxMatchConditions {
			return fmt.Errorf("--workloadAdapterConfig[%s].matchConditions may contain at most %d entries, got %d", key, maxMatchConditions, len(c.MatchConditions))
		}
		if len(c.MatchConditions) > 0 {
			names := make(map[string]struct{}, len(c.MatchConditions))
			for i, condition := range c.MatchConditions {
				if strings.TrimSpace(condition.Name) == "" {
					return fmt.Errorf("--workloadAdapterConfig[%s].matchConditions[%d].name must not be empty", key, i)
				}
				if errs := validation.IsQualifiedName(condition.Name); len(errs) > 0 {
					return fmt.Errorf("--workloadAdapterConfig[%s].matchConditions[%d].name %q is invalid: %s", key, i, condition.Name, strings.Join(errs, "; "))
				}
				if strings.TrimSpace(condition.Expression) == "" {
					return fmt.Errorf("--workloadAdapterConfig[%s].matchConditions[%d].expression must not be empty", key, i)
				}
				if _, dup := names[condition.Name]; dup {
					return fmt.Errorf("--workloadAdapterConfig[%s].matchConditions has duplicate name %q; names must be unique within a webhook", key, condition.Name)
				}
				names[condition.Name] = struct{}{}
			}
		}
	}
	return nil
}

// validateAdapterConfig checks overrides and Kubernetes support for match
// conditions. The API server compiles CEL, so Create can still fail after
// deletion.
func (wrc *Register) validateAdapterConfig() error {
	matchConditionsSupported, err := utils.IsMatchConditionsSupported(config.ServerVersion)
	if err != nil {
		return fmt.Errorf("validate APIServer version for --workloadAdapterConfig: %w", err)
	}

	specs := builtinWebhookSpecs()
	knownKeys := make(map[string]struct{}, len(specs))
	for _, spec := range specs {
		knownKeys[spec.configKey] = struct{}{}
	}
	for _, entry := range wrc.adapterWebhookEntries() {
		knownKeys[entry.configKey] = struct{}{}
	}

	if err := validateWorkloadAdapterConfig(wrc.adapterConfig, knownKeys); err != nil {
		return err
	}
	if !matchConditionsSupported {
		// Empty client config is enough: only the admission fields are read.
		cfg := wrc.generateMutatingWebhookConfig(
			"", admissionregistrationapi.WebhookClientConfig{}, admissionregistrationapi.IfNeededReinvocationPolicy)
		for _, webhook := range cfg.Webhooks {
			if len(webhook.MatchConditions) > 0 {
				return fmt.Errorf("webhook entry %q carries matchConditions, which requires Kubernetes 1.30 or later", webhook.Name)
			}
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

		override := wrc.adapterConfig[entry.configKey]
		if override.Enabled != nil && !*override.Enabled {
			continue
		}
		// The registry requires all versions to agree on shared defaults.
		settings := customAdmissionSettings(representative.DefaultWebhookOptions(), wrc.timeoutSeconds).withOverride(override)

		rules := make([]admissionregistrationapi.RuleWithOperations, 0, len(adapters))
		for _, a := range adapters {
			rules = append(rules, admissionregistrationapi.RuleWithOperations{
				Operations: adapterOperations(a),
				Rule:       adapterWebhookRule(a),
			})
		}

		failurePolicy := settings.failurePolicy
		timeoutSeconds := settings.timeoutSeconds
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
			MatchConditions:         settings.matchConditions,
		})
	}

	return webhooks
}
