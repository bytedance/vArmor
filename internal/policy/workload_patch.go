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
	"k8s.io/client-go/tools/cache"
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

// Limit individual requests so a stalled API connection cannot block every
// subsequent update for this policy. A large batch has no overall time limit.
const workloadRequestTimeout = 2 * time.Minute

func listWorkloads[T any](ctx context.Context, list func(context.Context, metav1.ListOptions) (T, error), opts metav1.ListOptions) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, workloadRequestTimeout)
	defer cancel()
	return list(ctx, opts)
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
		if err := ctx.Err(); err != nil {
			return err
		}
		if !first {
			// A new version may have different labels, containers or even a new owner.
			getCtx, cancel := context.WithTimeout(ctx, workloadRequestTimeout)
			current, err := client.Get(getCtx, name, metav1.GetOptions{})
			cancel()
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
		patchCtx, cancel := context.WithTimeout(ctx, workloadRequestTimeout)
		defer cancel()
		_, err = client.Patch(patchCtx, name, types.StrategicMergePatchType, patch, metav1.PatchOptions{})
		if err == nil {
			log.Info("patched pod template")
		}
		return err
	})
	if err != nil && !apierrors.IsNotFound(err) {
		log.Error(err, "failed to patch workload")
	}
}

// Capture only the inputs needed for the patch. Queued tasks can outlive
// reconciliation and must not retain entire policies or generated profiles.
func (e *workloadUpdateExecutor) submitAdd(apps appsclient.AppsV1Interface, id AuditPolicyIdentity,
	spec *varmor.VarmorPolicySpec, profileName string, exclusive bool, logger logr.Logger) {
	key := cache.NewObjectName(id.Namespace, id.Name).String()
	target, enforcer, mode := spec.Target, spec.Policy.Enforcer, spec.Policy.Mode
	proxyConfig := spec.Policy.NetworkProxyConfig
	e.submit(key, func(ctx context.Context) {
		updateWorkloadAnnotationsAndEnv(ctx, apps, id.Namespace, enforcer, mode, target, proxyConfig, profileName, id, exclusive, logger)
	})
}

func (e *workloadUpdateExecutor) submitDelete(apps appsclient.AppsV1Interface, namespace, name, enforcer string,
	target varmor.Target, logger logr.Logger) {
	// Use the same key across UIDs so recreation waits for the old cleanup.
	key := cache.NewObjectName(namespace, name).String()
	e.submit(key, func(ctx context.Context) {
		updateWorkloadAnnotationsAndEnv(ctx, apps, namespace, enforcer, "", target, nil, "", AuditPolicyIdentity{}, false, logger)
	})
}

func updateWorkloadAnnotationsAndEnv(
	ctx context.Context,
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
	// Each task must see writes from the previous task. A stale list can
	// produce an empty patch, bypassing conflict detection entirely.
	opts := metav1.ListOptions{LabelSelector: selector.String()}
	if target.Name != "" {
		opts.FieldSelector = fields.OneTermEqualSelector("metadata.name", target.Name).String()
	}
	u := workloadUpdate{target: target, selector: selector, logger: logger, mutate: func(tpl *corev1.PodTemplateSpec) error {
		return modifyPodTemplate(enforcer, mode, target, proxyConfig, tpl, profileName, id, bpfExclusiveMode)
	}}
	switch target.Kind {
	case "Deployment":
		list, err := listWorkloads(ctx, appsInterface.Deployments(namespace).List, opts)
		if err != nil {
			logger.Error(err, "failed to list Deployments", "namespace", namespace)
			return
		}
		for i := range list.Items {
			if ctx.Err() != nil {
				return
			}
			item := &list.Items[i]
			patchWorkload(ctx, u, appsInterface.Deployments(item.Namespace), item, func(obj *appsv1.Deployment) *corev1.PodTemplateSpec { return &obj.Spec.Template })
		}
	case "StatefulSet":
		list, err := listWorkloads(ctx, appsInterface.StatefulSets(namespace).List, opts)
		if err != nil {
			logger.Error(err, "failed to list StatefulSets", "namespace", namespace)
			return
		}
		for i := range list.Items {
			if ctx.Err() != nil {
				return
			}
			item := &list.Items[i]
			patchWorkload(ctx, u, appsInterface.StatefulSets(item.Namespace), item, func(obj *appsv1.StatefulSet) *corev1.PodTemplateSpec { return &obj.Spec.Template })
		}
	case "DaemonSet":
		list, err := listWorkloads(ctx, appsInterface.DaemonSets(namespace).List, opts)
		if err != nil {
			logger.Error(err, "failed to list DaemonSets", "namespace", namespace)
			return
		}
		for i := range list.Items {
			if ctx.Err() != nil {
				return
			}
			item := &list.Items[i]
			patchWorkload(ctx, u, appsInterface.DaemonSets(item.Namespace), item, func(obj *appsv1.DaemonSet) *corev1.PodTemplateSpec { return &obj.Spec.Template })
		}
	}
}
