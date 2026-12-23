// Copyright 2021-2023 vArmor Authors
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

// Package types defines the types used in vArmor.
package types

import (
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
)

// Enforcer represents policy enforcement mechanisms.
type Enforcer int

const (
	// Enforcer types
	AppArmor     Enforcer = 0x00000001
	BPF          Enforcer = 0x00000002
	Seccomp      Enforcer = 0x00000004
	NetworkProxy Enforcer = 0x00000008
	Unknown      Enforcer = 0x00000010

	// AppArmor Profile process Status
	Succeeded Status = "succeeded"
	Failed    Status = "failed"

	// AgentLabelSelector is the label selector for agents.
	AgentLabelSelector string = "app.kubernetes.io/component=varmor-agent"

	// Event type for the bpf tracer
	SchedProcessFork uint32 = 1
	SchedProcessExec uint32 = 2

	// ReconcileAnnotation control whether to force agents to update the profile
	ReconcileAnnotation string = "profile-reconcile-counter"
)

type Status string

// ProfileStatus describes the process result of an ArmorProfile object by agents.
type ProfileStatus struct {
	Namespace   string `json:"namespace"`
	ProfileName string `json:"armorProfile"` //  varmor-{namespace}-{name} or varmor-cluster-{namespace}-{name}
	NodeName    string `json:"nodeName"`
	Status      Status `json:"status"`
	Message     string `json:"message"`
}

// PolicyStatus used to cache the status of ArmorProfile and VarmorProfile objects.
type PolicyStatus struct {
	SuccessedNumber int32
	FailedNumber    int32
	NodeMessages    map[string]string // Use NodeName as its key
}

// BehaviorData describes the behavior data of the target container that collected by agents.
type BehaviorData struct {
	// ManagerRound is assigned at intake so a delayed workqueue retry cannot enter a newer round.
	ManagerRound  uint64               `json:"-"`
	Namespace     string               `json:"namespace"`
	ProfileName   string               `json:"armorProfile"` //  varmor-{namespace}-{name}
	DynamicResult varmor.DynamicResult `json:"dynamicResult"`
	NodeName      string               `json:"nodeName"`
	Status        Status               `json:"status"`
	Message       string               `json:"message"`
}

// ModelingStatus used to cache the status of ArmorProfileModel objects.
type ModelingStatus struct {
	ModeSwitchRequested bool   // A durable final model has queued the mode change for this round.
	Round               uint64 // Incremented when a reset invalidates an in-flight model report.
	CompletedNumber     int32
	FailedNumber        int32
	NodeMessages        map[string]string // Use NodeName as its key
}

// GetEnforcerType parses a case-insensitive concatenation of enforcer names.
// It returns Unknown for unsupported or duplicate components.
func GetEnforcerType(enforcer string) Enforcer {
	remaining := strings.ToLower(enforcer)
	parsed := Enforcer(0)

	for remaining != "" {
		var token string
		var component Enforcer
		switch {
		case strings.HasPrefix(remaining, "apparmor"):
			token, component = "apparmor", AppArmor
		case strings.HasPrefix(remaining, "networkproxy"):
			token, component = "networkproxy", NetworkProxy
		case strings.HasPrefix(remaining, "seccomp"):
			token, component = "seccomp", Seccomp
		case strings.HasPrefix(remaining, "bpf"):
			token, component = "bpf", BPF
		default:
			return Unknown
		}

		if parsed&component != 0 {
			return Unknown
		}
		parsed |= component
		remaining = strings.TrimPrefix(remaining, token)
	}

	if parsed == 0 {
		return Unknown
	}
	return parsed
}

// ConflictsWithBPFExclusiveMode reports whether applying BPF would disable
// the AppArmor profile requested by the same policy.
func (e Enforcer) ConflictsWithBPFExclusiveMode() bool {
	const both = AppArmor | BPF
	return e&both == both
}

// RetainsRequiredEnforcers reports whether next keeps every enforcer in previous
// that requires policy recreation to remove. BPF can be removed while adding another enforcer.
func RetainsRequiredEnforcers(previous, next Enforcer) bool {
	const nonRemovable = AppArmor | Seccomp | NetworkProxy
	removed := previous &^ next
	return removed&nonRemovable == 0
}

// Pod saves the rule for matching the traffic of pods
type Pod struct {
	Mode        uint32
	Namespace   string
	PodSelector *metav1.LabelSelector
	Ports       []varmor.Port
}

// Service saves the rule for matching the traffic of services and endpointslices
type Service struct {
	Mode            uint32
	Namespace       string
	Name            string
	ServiceSelector *metav1.LabelSelector
}

// EgressInfo caches the pod and service rules that a policy wants to match.
type EgressInfo struct {
	ToPods     []Pod
	ToServices []Service
}
