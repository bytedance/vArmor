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

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/strategicpatch"
	appsclient "k8s.io/client-go/kubernetes/typed/apps/v1"
	"k8s.io/client-go/util/retry"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
)

const restartedAt = "controller.varmor.org/restartedAt"

type templateMutation func(*corev1.PodTemplateSpec) error

// Only diff the fields modifyPodTemplate manages. SMP also validates unchanged
// lists, so unrelated entries such as an empty imagePullSecrets reference
// can otherwise block every update due to a missing merge key.
// Keep this projection in sync with modifyPodTemplate. Changes to fields
// omitted here are invisible to both change detection and patch generation.
func marshalManagedTemplate(tpl *corev1.PodTemplateSpec) ([]byte, error) {
	return json.Marshal(corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Annotations: tpl.Annotations},
		Spec: corev1.PodSpec{
			Containers:     tpl.Spec.Containers,
			InitContainers: tpl.Spec.InitContainers,
			Volumes:        tpl.Spec.Volumes,
		},
	})
}

// Diff two typed views of the same snapshot. Fields unknown to this client
// are absent on both sides, so they don't become deletions in the patch.
func workloadPatch(before *corev1.PodTemplateSpec, version string, mutate templateMutation) ([]byte, error) {
	after := before.DeepCopy()
	if err := mutate(after); err != nil {
		return nil, err
	}
	original, err := marshalManagedTemplate(before)
	if err != nil {
		return nil, err
	}
	modified, err := marshalManagedTemplate(after)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(original, modified) {
		return nil, nil
	}
	if version == "" || version == "0" {
		return nil, fmt.Errorf("missing workload resourceVersion")
	}
	if after.Annotations == nil {
		after.Annotations = make(map[string]string)
	}
	after.Annotations[restartedAt] = time.Now().UTC().Format(time.RFC3339)
	modified, err = marshalManagedTemplate(after)
	if err != nil {
		return nil, err
	}
	delta, err := strategicpatch.CreateTwoWayMergePatch(original, modified, corev1.PodTemplateSpec{})
	if err != nil {
		return nil, fmt.Errorf("diff pod template: %w", err)
	}
	delta, err = replaceProxyItems(delta, before, after)
	if err != nil {
		return nil, fmt.Errorf("replace proxy items: %w", err)
	}
	return json.Marshal(map[string]any{
		"metadata": map[string]string{"resourceVersion": version},
		"spec":     map[string]json.RawMessage{"template": delta},
	})
}

type workloadClient[T metav1.Object] interface {
	Get(context.Context, string, metav1.GetOptions) (T, error)
	Patch(context.Context, string, types.PatchType, []byte, metav1.PatchOptions, ...string) (T, error)
}

type workloadUpdate struct {
	target   varmor.Target
	selector labels.Selector
	mutate   templateMutation
	logger   logr.Logger
}

func patchWorkload[T metav1.Object](ctx context.Context, u workloadUpdate, client workloadClient[T], item T, template func(T) *corev1.PodTemplateSpec) {
	name, uid := item.GetName(), item.GetUID()
	log := u.logger.WithValues("kind", u.target.Kind, "namespace", item.GetNamespace(), "name", name)
	first := true
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if !first {
			// A new version may have different labels, containers or even a new owner.
			current, err := client.Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return err
			}
			item = current
		}
		first = false
		if item.GetUID() != uid || item.GetDeletionTimestamp() != nil ||
			(u.target.Name != "" && item.GetName() != u.target.Name) || !u.selector.Matches(labels.Set(item.GetLabels())) {
			return nil
		}
		patch, err := workloadPatch(template(item), item.GetResourceVersion(), u.mutate)
		if err != nil || patch == nil {
			return err
		}
		_, err = client.Patch(ctx, name, types.StrategicMergePatchType, patch, metav1.PatchOptions{})
		if err == nil {
			log.Info("patched pod template")
		}
		return err
	})
	if err != nil && !apierrors.IsNotFound(err) {
		log.Error(err, "failed to patch workload")
	}
}

func updateWorkloadAnnotationsAndEnv(
	appsInterface appsclient.AppsV1Interface,
	namespace string,
	enforcer string,
	mode varmor.VarmorPolicyMode,
	target varmor.Target,
	proxyConfig *varmor.NetworkProxyConfig,
	profileName string,
	id AuditPolicyIdentity,
	bpfExclusiveMode bool,
	logger logr.Logger) {

	ctx := context.Background()
	filter := target.Selector.DeepCopy()
	if filter == nil {
		filter = &metav1.LabelSelector{}
	}
	if filter.MatchLabels == nil {
		filter.MatchLabels = make(map[string]string)
	}
	for key, value := range varmorconfig.WebhookSelectorLabel {
		filter.MatchLabels[key] = value
	}
	selector, err := metav1.LabelSelectorAsSelector(filter)
	if err != nil {
		logger.Error(err, "invalid workload selector")
		return
	}
	opts := metav1.ListOptions{LabelSelector: selector.String(), ResourceVersion: "0"}
	if target.Name != "" {
		opts.FieldSelector = fields.OneTermEqualSelector("metadata.name", target.Name).String()
	}
	u := workloadUpdate{target: target, selector: selector, logger: logger, mutate: func(tpl *corev1.PodTemplateSpec) error {
		return modifyPodTemplate(enforcer, mode, target, proxyConfig, tpl, profileName, id, bpfExclusiveMode)
	}}
	switch target.Kind {
	case "Deployment":
		list, err := appsInterface.Deployments(namespace).List(ctx, opts)
		if err != nil {
			logger.Error(err, "failed to list Deployments", "namespace", namespace)
			return
		}
		for i := range list.Items {
			item := &list.Items[i]
			patchWorkload(ctx, u, appsInterface.Deployments(item.Namespace), item, func(obj *appsv1.Deployment) *corev1.PodTemplateSpec { return &obj.Spec.Template })
		}
	case "StatefulSet":
		list, err := appsInterface.StatefulSets(namespace).List(ctx, opts)
		if err != nil {
			logger.Error(err, "failed to list StatefulSets", "namespace", namespace)
			return
		}
		for i := range list.Items {
			item := &list.Items[i]
			patchWorkload(ctx, u, appsInterface.StatefulSets(item.Namespace), item, func(obj *appsv1.StatefulSet) *corev1.PodTemplateSpec { return &obj.Spec.Template })
		}
	case "DaemonSet":
		list, err := appsInterface.DaemonSets(namespace).List(ctx, opts)
		if err != nil {
			logger.Error(err, "failed to list DaemonSets", "namespace", namespace)
			return
		}
		for i := range list.Items {
			item := &list.Items[i]
			patchWorkload(ctx, u, appsInterface.DaemonSets(item.Namespace), item, func(obj *appsv1.DaemonSet) *corev1.PodTemplateSpec { return &obj.Spec.Template })
		}
	}
}
