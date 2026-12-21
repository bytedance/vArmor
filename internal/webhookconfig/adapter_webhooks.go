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

// builtInAdmissionSettings returns the historical fail-open defaults for a
// native entry: Ignore, the global --webhookTimeout and no conditions.
func builtInAdmissionSettings(globalTimeout int32) admissionSettings {
	return admissionSettings{
		failurePolicy:  admissionregistrationapi.Ignore,
		timeoutSeconds: globalTimeout,
	}
}

// customAdmissionSettings takes an adapter's DefaultWebhookOptions, falling
// back to Ignore and the global timeout for zero-valued fields.
func customAdmissionSettings(opts workload.WebhookOptions, globalTimeout int32) admissionSettings {
	failurePolicy := opts.FailurePolicy
	if failurePolicy == "" {
		failurePolicy = admissionregistrationapi.Ignore
	}
	timeoutSeconds := opts.TimeoutSeconds
	if timeoutSeconds == 0 {
		timeoutSeconds = globalTimeout
	}
	return admissionSettings{
		failurePolicy:   failurePolicy,
		timeoutSeconds:  timeoutSeconds,
		matchConditions: opts.MatchConditions,
	}
}

// ParseWorkloadAdapterConfig decodes the flag blob (YAML is a superset of
// JSON). KnownFields rejects mistyped struct fields; unknown top-level keys
// are checked later against the built-in keys and registry. An empty blob
// preserves all defaults.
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

// validateWorkloadAdapterConfig checks keys against the built-in kinds and
// registered adapters, and enforces the API-server bounds on failurePolicy and
// timeoutSeconds plus the structural MatchCondition rules checkable without
// compiling CEL. The version gate runs separately on resolved entries.
func validateWorkloadAdapterConfig(
	cfg map[string]workload.WorkloadAdapterConfig,
	knownKeys map[string]struct{},
) error {
	keys := slices.Sorted(maps.Keys(cfg))

	for _, key := range keys {
		c := cfg[key]
		if _, ok := knownKeys[key]; !ok {
			return fmt.Errorf("--workloadAdapterConfig key %q does not match a built-in kind (%s) or a registered adapter name",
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

// validateAdapterConfig runs the local rules before Register deletes the MWC:
// key membership, bounds, condition names/count and the 1.30 matchConditions
// floor, evaluated on resolved entries (defaults merged, disabled omitted).
// CEL is not compiled here; the apiserver is authoritative, so a bad
// expression can still fail Create after the delete.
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
	if wrc.registry != nil {
		for _, adapter := range wrc.registry.List() {
			knownKeys[adapter.Name()] = struct{}{}
		}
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

// adapterOperations returns the operations an adapter subscribes to,
// defaulting to CREATE+UPDATE when it declares none (as built-ins do).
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

// customAdapterWebhooks renders one entry per custom adapter Kind. Adapters
// of one Kind sharing an entry name (multi-version) merge into one entry; the
// first in name-sorted order is the representative whose options and flag
// override govern it. A nil or empty registry returns nil.
func (wrc *Register) customAdapterWebhooks(
	clientConfig admissionregistrationapi.WebhookClientConfig,
	reinvocationPolicy admissionregistrationapi.ReinvocationPolicyType,
) []admissionregistrationapi.MutatingWebhook {
	if wrc.registry == nil {
		return nil
	}

	selector := metav1.LabelSelector{MatchLabels: config.WebhookSelectorLabel}
	sideEffect := admissionregistrationapi.SideEffectClassNoneOnDryRun

	// entryOrder keeps registry order (List is name-sorted) while groups
	// merge adapters that share an entry name.
	var entryOrder []string
	groups := make(map[string][]workload.Adapter)

	for _, a := range wrc.registry.List() {
		name, truncated := workload.WebhookEntryName(a)
		if truncated {
			// WebhookEntryName already applied the deterministic hash truncation.
			wrc.log.Info("webhook entry name exceeds the DNS-1123 subdomain limit; applying deterministic truncation with a hash suffix",
				"adapter", a.Name(), "entryName", name)
		}
		if _, ok := groups[name]; !ok {
			entryOrder = append(entryOrder, name)
		}
		groups[name] = append(groups[name], a)
	}

	webhooks := make([]admissionregistrationapi.MutatingWebhook, 0, len(entryOrder))
	for _, name := range entryOrder {
		adapters := groups[name]
		representative := adapters[0]

		override := wrc.adapterConfig[representative.Name()]
		if override.Enabled != nil && !*override.Enabled {
			// Disabled: omit this entry from the rebuilt MWC.
			continue
		}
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
