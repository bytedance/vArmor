// This file may have been modified by vArmor Authors. ("vArmor Modifications").
// All vArmor Modifications are Copyright 2022 vArmor Authors.
//
// Copyright 2021 Kyverno Authors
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

// Package webhookconfig implements the webhook register and cert manager for the admission webhook.
package webhookconfig

import (
	"context"
	"errors"
	"fmt"

	"github.com/go-logr/logr"
	admissionregistrationapi "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	k8errors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	adminformers "k8s.io/client-go/informers/admissionregistration/v1"
	admissionv1 "k8s.io/client-go/kubernetes/typed/admissionregistration/v1"
	appsv1 "k8s.io/client-go/kubernetes/typed/apps/v1"
	coordinationv1 "k8s.io/client-go/kubernetes/typed/coordination/v1"
	corev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	admlisters "k8s.io/client-go/listers/admissionregistration/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"

	"github.com/bytedance/vArmor/internal/config"
	varmortls "github.com/bytedance/vArmor/internal/tls"
	varmorinterface "github.com/bytedance/vArmor/pkg/client/clientset/versioned/typed/varmor/v1beta1"
	"github.com/bytedance/vArmor/pkg/workload"
)

// Register manages webhook registration.
type Register struct {
	clientConfig         *rest.Config
	mutateInterface      admissionv1.MutatingWebhookConfigurationInterface
	validateInterface    admissionv1.ValidatingWebhookConfigurationInterface
	secretInterface      corev1.SecretInterface
	deploymentInterface  appsv1.DeploymentInterface
	leaseInterface       coordinationv1.LeaseInterface
	mwcLister            admlisters.MutatingWebhookConfigurationLister
	mwcListerSynced      func() bool
	vwcLister            admlisters.ValidatingWebhookConfigurationLister
	vwcListerSynced      func() bool
	managerIP            string
	timeoutSeconds       int
	inContainer          bool
	stopCh               <-chan struct{}
	createDefaultWebhook chan string
	registry             *workload.Registry
	adapterConfig        map[string]workload.WorkloadAdapterConfig
	log                  logr.Logger
}

// NewRegister creates new Register instance
func NewRegister(
	clientConfig *rest.Config,
	mutateInterface admissionv1.MutatingWebhookConfigurationInterface,
	validateInterface admissionv1.ValidatingWebhookConfigurationInterface,
	secretInterface corev1.SecretInterface,
	deploymentInterface appsv1.DeploymentInterface,
	leaseInterface coordinationv1.LeaseInterface,
	varmorInterface varmorinterface.CrdV1beta1Interface,
	mwcInformer adminformers.MutatingWebhookConfigurationInformer,
	vwcInformer adminformers.ValidatingWebhookConfigurationInformer,
	managerIP string,
	webhookTimeout int,
	inContainer bool,
	stopCh <-chan struct{},
	workloadRegistry *workload.Registry,
	adapterConfig map[string]workload.WorkloadAdapterConfig,
	log logr.Logger) *Register {

	register := &Register{
		clientConfig:         clientConfig,
		mutateInterface:      mutateInterface,
		validateInterface:    validateInterface,
		secretInterface:      secretInterface,
		deploymentInterface:  deploymentInterface,
		leaseInterface:       leaseInterface,
		managerIP:            managerIP,
		timeoutSeconds:       webhookTimeout,
		inContainer:          inContainer,
		createDefaultWebhook: make(chan string),
		mwcLister:            mwcInformer.Lister(),
		mwcListerSynced:      mwcInformer.Informer().HasSynced,
		vwcLister:            vwcInformer.Lister(),
		vwcListerSynced:      vwcInformer.Informer().HasSynced,
		stopCh:               stopCh,
		registry:             workloadRegistry,
		adapterConfig:        adapterConfig,
		log:                  log.WithName("Register"),
	}

	return register
}

// Register reconciles both webhook configurations without removing live registrations.
func (wrc *Register) Register(ctx context.Context) error {
	// Recheck before registration: the cached API server version can change after startup.
	if err := wrc.ValidateConfig(); err != nil {
		return err
	}

	certProps, err := varmortls.GetTLSCertProps(wrc.clientConfig)
	if err != nil {
		return err
	}
	secretName := varmortls.GenerateRootCASecretName(certProps)
	caData, err := varmortls.ReadRootCASecret(ctx, wrc.secretInterface, secretName)
	if err != nil {
		return fmt.Errorf("unable to extract CA data from %s secret: %w", secretName, err)
	}

	reinvocation := admissionregistrationapi.IfNeededReinvocationPolicy
	if !wrc.inContainer {
		reinvocation = admissionregistrationapi.NeverReinvocationPolicy
	}
	mutating := wrc.generateMutatingWebhookConfig(getResourceMutatingWebhookConfigName(wrc.inContainer),
		wrc.webhookClientConfig(config.MutatingWebhookServicePath, caData), reinvocation)
	validating := wrc.generateValidatingWebhookConfig(getPolicyValidatingWebhookConfigName(wrc.inContainer),
		wrc.webhookClientConfig(config.ValidatingWebhookServicePath, caData))

	// A rejected configuration must not block CA rotation for the other one.
	mutatingErr := reconcileWebhookConfiguration(ctx, wrc.log, wrc.mutateInterface, mutating,
		func(c *admissionregistrationapi.MutatingWebhookConfiguration) *[]admissionregistrationapi.MutatingWebhook {
			return &c.Webhooks
		})
	validatingErr := reconcileWebhookConfiguration(ctx, wrc.log, wrc.validateInterface, validating,
		func(c *admissionregistrationapi.ValidatingWebhookConfiguration) *[]admissionregistrationapi.ValidatingWebhook {
			return &c.Webhooks
		})
	return errors.Join(mutatingErr, validatingErr)
}

func (wrc *Register) webhookClientConfig(path string, caData []byte) admissionregistrationapi.WebhookClientConfig {
	client := admissionregistrationapi.WebhookClientConfig{CABundle: caData}
	if wrc.inContainer {
		client.Service = &admissionregistrationapi.ServiceReference{
			Namespace: config.Namespace,
			Name:      config.WebhookServiceName,
			Path:      &path,
			Port:      ptr.To[int32](443),
		}
	} else {
		client.URL = ptr.To(fmt.Sprintf("https://%s:%d%s", wrc.managerIP, config.WebhookServicePort, path))
	}
	return client
}

type webhookConfigurationClient[T metav1.Object] interface {
	Get(context.Context, string, metav1.GetOptions) (T, error)
	Create(context.Context, T, metav1.CreateOptions) (T, error)
	Update(context.Context, T, metav1.UpdateOptions) (T, error)
}

// Re-read on races with another creator, updater or deleter. A successful GET
// returns a private object with the latest resourceVersion and user metadata.
func reconcileWebhookConfiguration[T metav1.Object, W any](
	ctx context.Context, log logr.Logger, client webhookConfigurationClient[T], desired T, webhooks func(T) *[]W,
) error {
	name := desired.GetName()
	retriable := func(err error) bool {
		return k8errors.IsConflict(err) || k8errors.IsAlreadyExists(err) || k8errors.IsNotFound(err)
	}
	err := retry.OnError(retry.DefaultRetry, retriable, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, err := client.Get(ctx, name, metav1.GetOptions{})
		if k8errors.IsNotFound(err) {
			_, err = client.Create(ctx, desired, metav1.CreateOptions{})
			if err == nil {
				log.Info("Webhook configuration created", "name", name)
			}
			return err
		}
		if err != nil {
			return err
		}
		if current.GetDeletionTimestamp() != nil {
			return fmt.Errorf("configuration is being deleted")
		}

		// The API server may round-trip empty maps and slices as nil.
		have, want := webhooks(current), webhooks(desired)
		if equality.Semantic.DeepEqual(*have, *want) {
			return nil
		}
		*have = *want
		_, err = client.Update(ctx, current, metav1.UpdateOptions{})
		if err == nil {
			log.Info("Webhook configuration updated", "name", name)
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("reconcile webhook configuration %q: %w", name, err)
	}
	return nil
}

type builtinWebhookSpec struct {
	configKey  string
	name       string
	rule       admissionregistrationapi.Rule
	operations []admissionregistrationapi.OperationType
}

// builtinWebhookSpecs lists native entries in render order. The workload
// entry shares one override across the three apps kinds.
func builtinWebhookSpecs() []builtinWebhookSpec {
	createUpdate := []admissionregistrationapi.OperationType{
		admissionregistrationapi.Create, admissionregistrationapi.Update,
	}
	createOnly := []admissionregistrationapi.OperationType{admissionregistrationapi.Create}
	return []builtinWebhookSpec{
		{
			configKey:  "apps",
			name:       config.MutatingWorkloadWebhookName,
			rule:       workloadResourceWebhookRule(),
			operations: createUpdate,
		},
		{
			configKey:  "pod",
			name:       config.MutatingPodWebhookName,
			rule:       podResourceWebhookRule(),
			operations: createOnly,
		},
	}
}

func (wrc *Register) generateMutatingWebhookConfig(
	name string,
	clientConfig admissionregistrationapi.WebhookClientConfig,
	reinvocationPolicy admissionregistrationapi.ReinvocationPolicyType) *admissionregistrationapi.MutatingWebhookConfiguration {

	custom := wrc.customAdapterWebhooks(clientConfig, reinvocationPolicy)
	specs := builtinWebhookSpecs()
	webhooks := make([]admissionregistrationapi.MutatingWebhook, 0, len(specs)+len(custom))
	for _, spec := range specs {
		candidate := wrc.resolveWebhook(spec.configKey, spec.name, workload.WebhookOptions{})
		if candidate.disabled {
			continue
		}
		webhooks = append(webhooks, generateMutatingWebhook(
			candidate.name,
			clientConfig,
			spec.operations,
			spec.rule,
			candidate.settings,
			reinvocationPolicy,
		))
	}
	webhooks = append(webhooks, custom...)

	// Render admissionregistration/v1 defaults explicitly so a GET after
	// registration compares equal for both built-in and custom webhooks.
	for i := range webhooks {
		webhooks[i].MatchPolicy = ptr.To(admissionregistrationapi.Equivalent)
		webhooks[i].NamespaceSelector = &metav1.LabelSelector{}
		for j := range webhooks[i].Rules {
			webhooks[i].Rules[j].Scope = ptr.To(admissionregistrationapi.AllScopes)
		}
	}

	return &admissionregistrationapi.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
		},
		Webhooks: webhooks,
	}
}

func generateMutatingWebhook(
	name string,
	clientConfig admissionregistrationapi.WebhookClientConfig,
	operationTypes []admissionregistrationapi.OperationType,
	rule admissionregistrationapi.Rule,
	settings admissionSettings,
	reinvocationPolicy admissionregistrationapi.ReinvocationPolicyType,
) admissionregistrationapi.MutatingWebhook {

	selector := metav1.LabelSelector{
		MatchLabels: config.WebhookSelectorLabel,
	}
	sideEffect := admissionregistrationapi.SideEffectClassNoneOnDryRun

	return admissionregistrationapi.MutatingWebhook{
		Name:         name,
		ClientConfig: clientConfig,
		Rules: []admissionregistrationapi.RuleWithOperations{
			{
				Operations: operationTypes,
				Rule:       rule,
			},
		},
		FailurePolicy:           &settings.failurePolicy,
		ObjectSelector:          &selector,
		SideEffects:             &sideEffect,
		TimeoutSeconds:          &settings.timeoutSeconds,
		AdmissionReviewVersions: []string{"v1"},
		ReinvocationPolicy:      &reinvocationPolicy,
		MatchConditions:         settings.matchConditions,
	}
}

func workloadResourceWebhookRule() admissionregistrationapi.Rule {
	return admissionregistrationapi.Rule{
		Resources:   []string{"daemonsets", "deployments", "statefulsets"},
		APIGroups:   []string{"apps"},
		APIVersions: []string{"v1"},
	}
}

func podResourceWebhookRule() admissionregistrationapi.Rule {
	return admissionregistrationapi.Rule{
		Resources:   []string{"pods"},
		APIGroups:   []string{""},
		APIVersions: []string{"v1"},
	}
}

func (wrc *Register) generateValidatingWebhookConfig(name string, clientConfig admissionregistrationapi.WebhookClientConfig) *admissionregistrationapi.ValidatingWebhookConfiguration {
	failurePolicy := admissionregistrationapi.Ignore
	sideEffect := admissionregistrationapi.SideEffectClassNone
	timeoutSeconds := int32(wrc.timeoutSeconds)

	return &admissionregistrationapi.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
		},
		Webhooks: []admissionregistrationapi.ValidatingWebhook{
			{
				Name:         config.ValidatingPolicyWebhookName,
				ClientConfig: clientConfig,
				Rules: []admissionregistrationapi.RuleWithOperations{
					{
						Operations: []admissionregistrationapi.OperationType{admissionregistrationapi.Create, admissionregistrationapi.Update},
						Rule:       policyResourceWebhookRule(),
					},
				},
				FailurePolicy:           &failurePolicy,
				MatchPolicy:             ptr.To(admissionregistrationapi.Equivalent),
				NamespaceSelector:       &metav1.LabelSelector{},
				ObjectSelector:          &metav1.LabelSelector{},
				SideEffects:             &sideEffect,
				TimeoutSeconds:          &timeoutSeconds,
				AdmissionReviewVersions: []string{"v1"},
			},
		},
	}
}

func policyResourceWebhookRule() admissionregistrationapi.Rule {
	return admissionregistrationapi.Rule{
		Scope:       ptr.To(admissionregistrationapi.AllScopes),
		Resources:   []string{"varmorpolicies", "varmorclusterpolicies"},
		APIGroups:   []string{"crd.varmor.org"},
		APIVersions: []string{"v1beta1"},
	}
}

// Check returns an error if the webhooks of vArmor is not configured
func (wrc *Register) Check() error {
	_, err := wrc.mwcLister.Get(getResourceMutatingWebhookConfigName(wrc.inContainer))
	if err != nil {
		return err
	}

	_, err = wrc.vwcLister.Get(getPolicyValidatingWebhookConfigName(wrc.inContainer))
	return err
}

// ShouldRemoveVarmorResources determines whether vArmor webhook resources should be cleaned up.
// This function checks the current state of the vArmor manager deployment to decide if cleanup is needed.
//
// Returns:
//   - true: Cleanup should be performed in the following scenarios:
//     1. Running outside of container environment (development/debug mode)
//     2. vArmor manager deployment not found in the cluster
//     3. vArmor manager deployment is being terminated
//     4. vArmor manager deployment is scaled to zero replicas
//   - false: Cleanup should not be performed, typically when the manager is updating or running normally
func (wrc *Register) ShouldRemoveVarmorResources() bool {
	logger := wrc.log.WithName("shouldRemoveVarmorResources()")

	if !wrc.inContainer {
		return true
	}

	deploy, err := wrc.deploymentInterface.Get(context.Background(), config.ManagerName, metav1.GetOptions{})
	if err != nil {
		if k8errors.IsNotFound(err) {
			logger.Info("vArmor manager not found, cleanup webhook resources of vArmor")
			return true
		}

		logger.Error(err, "failed to get vArmor manager, not cleaning up webhook resources of vArmor")
		return false
	}

	if deploy.GetDeletionTimestamp() != nil {
		logger.Info("vArmor manager is terminating, cleanup webhook resources")
		return true
	}

	if *deploy.Spec.Replicas == 0 {
		logger.Info("vArmor manager is scaled to zero, cleanup webhook resources")
		return true
	}

	logger.Info("vArmor manager Pod is updating, won't clean up webhook resources")
	return false
}

// Remove removes the webhook configuration, secrets and leases
func (wrc *Register) Remove() {
	wrc.log.Info("cleaning up")
	wrc.removeWebhookConfigurations()
	wrc.removeSecrets()
	wrc.removeLeases()
}

func (wrc *Register) removeWebhookConfigurations() {
	logger := wrc.log

	configName := getResourceMutatingWebhookConfigName(wrc.inContainer)
	err := wrc.mutateInterface.Delete(context.Background(), configName, metav1.DeleteOptions{})
	if err != nil {
		if !k8errors.IsNotFound(err) {
			logger.Error(err, "failed to delete MutatingWebhookConfiguration", "name", configName)
		}
	} else {
		logger.Info("MutatingWebhookConfiguration deleted")
	}

	configName = getPolicyValidatingWebhookConfigName(wrc.inContainer)
	err = wrc.validateInterface.Delete(context.Background(), configName, metav1.DeleteOptions{})
	if err != nil {
		if !k8errors.IsNotFound(err) {
			logger.Error(err, "failed to delete ValidatingWebhookConfiguration", "name", configName)
		}
	} else {
		logger.Info("ValidatingWebhookConfiguration deleted")
	}
}

func (wrc *Register) removeSecrets() {
	logger := wrc.log.WithValues("removeSecrets()")

	certProps, err := varmortls.GetTLSCertProps(wrc.clientConfig)
	if err != nil {
		return
	}

	secretName := varmortls.GenerateRootCASecretName(certProps)
	err = wrc.secretInterface.Delete(context.Background(), secretName, metav1.DeleteOptions{})
	if err != nil {
		if k8errors.IsNotFound(err) {
			logger.Info("the secret of Root CA not found", "Secret", secretName)
		}
		logger.Error(err, "failed to delete the Root CA", "Secret", secretName)
	}

	secretName = varmortls.GenerateTLSPairSecretName(certProps)
	err = wrc.secretInterface.Delete(context.Background(), secretName, metav1.DeleteOptions{})
	if err != nil {
		if k8errors.IsNotFound(err) {
			logger.Info("the secret of TLS pair not found", "Secret", secretName)
		}
		logger.Error(err, "failed to delete the TLS pair", "Secret", secretName)
	}

	logger.Info("the secrets of webhook server deleted")
}

func (wrc *Register) removeLeases() {
	wrc.leaseInterface.DeleteCollection(context.Background(), metav1.DeleteOptions{}, metav1.ListOptions{})
}

// getResourceMutatingWebhookConfigName returns the mutating webhook configuration name.
func getResourceMutatingWebhookConfigName(inContainer bool) string {
	if !inContainer {
		return config.MutatingWebhookConfigurationDebugName
	}
	return config.MutatingWebhookConfigurationName
}

// getPolicyValidatingWebhookConfigName returns the validating webhook configuration name.
func getPolicyValidatingWebhookConfigName(inContainer bool) string {
	if !inContainer {
		return config.ValidatingWebhookConfigurationDebugName
	}
	return config.ValidatingWebhookConfigurationName
}
