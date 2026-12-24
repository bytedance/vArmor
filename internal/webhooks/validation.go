// Copyright 2025 vArmor Authors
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
	"reflect"

	"github.com/go-logr/logr"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
	varmorpolicy "github.com/bytedance/vArmor/internal/policy"
	varmortypes "github.com/bytedance/vArmor/internal/types"
)

func (ws *WebhookServer) validatePolicy(request *admissionv1.AdmissionRequest, new, old interface{}, logger logr.Logger) *admissionv1.AdmissionResponse {
	if request.Kind.Kind != "VarmorPolicy" && request.Kind.Kind != "VarmorClusterPolicy" {
		return successResponse(request.UID, nil)
	}
	switch request.Operation {
	case admissionv1.Create:
		logger.V(2).Info("policy validating", "new", new)
		valid, message := varmorpolicy.ValidateAddPolicy(new, ws.enableBehaviorModeling, ws.registry, ws.bpfExclusiveMode)
		if !valid {
			return failureResponse(request.UID, message)
		}
	case admissionv1.Update:
		logger.V(2).Info("policy validating", "new", new, "old", old)
		var previous, next *varmor.VarmorPolicySpec
		var oldMeta, newMeta *metav1.ObjectMeta
		if request.Kind.Kind == "VarmorClusterPolicy" {
			before, after := old.(*varmor.VarmorClusterPolicy), new.(*varmor.VarmorClusterPolicy)
			previous, next = &before.Spec, &after.Spec
			oldMeta, newMeta = &before.ObjectMeta, &after.ObjectMeta
		} else {
			before, after := old.(*varmor.VarmorPolicy), new.(*varmor.VarmorPolicy)
			previous, next = &before.Spec, &after.Spec
			oldMeta, newMeta = &before.ObjectMeta, &after.ObjectMeta
		}

		// A policy stored before exclusive mode was enabled must still be
		// deletable. Kubernetes removes finalizers through the update webhook.
		enforcer := previous.Policy.Enforcer
		finalizingConflict := ws.bpfExclusiveMode && oldMeta.DeletionTimestamp != nil &&
			len(newMeta.Finalizers) < len(oldMeta.Finalizers) &&
			varmortypes.GetEnforcerType(enforcer).ConflictsWithBPFExclusiveMode()
		if (finalizingConflict || varmorconfig.NetworkProxyPolicyDisabled(enforcer)) && reflect.DeepEqual(previous, next) {
			return successResponse(request.UID, nil)
		}
		oldProxyConfig := previous.Policy.NetworkProxyConfig
		if oldProxyConfig == nil {
			oldProxyConfig = &varmor.NetworkProxyConfig{}
		}
		valid, message := varmorpolicy.ValidateUpdatePolicy(new, enforcer, previous.Target, oldProxyConfig, ws.bpfExclusiveMode)
		if !valid {
			return failureResponse(request.UID, message)
		}
	}
	return successResponse(request.UID, nil)
}
