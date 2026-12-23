// Copyright 2022-2023 vArmor Authors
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

// Package statusmanagerv1 implements version v1 of status manager to handle the status from agents.
package statusmanagerv1

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"go.opentelemetry.io/otel/metric"
	v1 "k8s.io/api/core/v1"
	k8errors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	appsv1 "k8s.io/client-go/kubernetes/typed/apps/v1"
	corev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/retry"
	"k8s.io/client-go/util/workqueue"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
	varmorprofile "github.com/bytedance/vArmor/internal/profile"
	statuscommon "github.com/bytedance/vArmor/internal/status/common"
	varmortypes "github.com/bytedance/vArmor/internal/types"
	varmorutils "github.com/bytedance/vArmor/internal/utils"
	varmorinterface "github.com/bytedance/vArmor/pkg/client/clientset/versioned/typed/varmor/v1beta1"
	varmormetrics "github.com/bytedance/vArmor/pkg/metrics"
)

type StatusManager struct {
	coreInterface       corev1.CoreV1Interface
	appsInterface       appsv1.AppsV1Interface
	varmorInterface     varmorinterface.CrdV1beta1Interface
	UpdateDesiredNumber int32
	desiredNumber       int32
	bpfExclusiveMode    bool
	// Use "namespace/VarmorPolicyName" or "VarmorClusterPolicyName" as key.
	// One VarmorPolicy/ClusterPolicyName object corresponds to one PolicyStatus
	policyStatuses     map[string]varmortypes.PolicyStatus
	policyStatusesLock sync.RWMutex
	// Use "namespace/VarmorPolicyName" or "VarmorClusterPolicyName" as key.
	// One VarmorPolicy/ClusterPolicyName object corresponds to one ModelingStatus
	modelingStatuses     map[string]varmortypes.ModelingStatus
	modelingStatusesLock sync.RWMutex
	nextModelingRound    uint64 // guarded by modelingStatusesLock
	ResetCh              chan string
	DeleteCh             chan string
	UpdateStatusCh       chan string
	UpdateModeCh         chan string
	statusQueue          workqueue.RateLimitingInterface
	dataQueue            workqueue.RateLimitingInterface
	statusUpdateCycle    time.Duration
	// Batch update throttling for large clusters
	// pendingUpdates tracks statusKeys that need to be updated and their last update time
	// Use "namespace/VarmorPolicyName" or "VarmorClusterPolicyName" as key.
	// One VarmorPolicy/ClusterPolicyName object corresponds to one PolicyStatus
	pendingUpdates     map[string]time.Time
	pendingUpdatesLock sync.RWMutex
	// statusUpdateWindow is the time window for batching status updates
	statusUpdateWindow time.Duration
	// batchWorkerTicker triggers periodic batch processing
	batchWorkerTicker  *time.Ticker
	debug              bool
	inContainer        bool
	log                logr.Logger
	metricsModule      *varmormetrics.MetricsModule
	profileSuccess     metric.Float64Counter
	profileFailure     metric.Float64Counter
	profileChangeCount metric.Float64Counter
	//profileStatusPerNode metric.Float64Gauge
}

// NewStatusManager creates a StatusManager instance to manage the status of all CRD objects.
func NewStatusManager(coreInterface corev1.CoreV1Interface,
	appsInterface appsv1.AppsV1Interface,
	varmorInterface varmorinterface.CrdV1beta1Interface,
	statusUpdateCycle time.Duration,
	debug bool,
	inContainer bool,
	bpfExclusiveMode bool,
	metricsModule *varmormetrics.MetricsModule,
	log logr.Logger) *StatusManager {

	m := StatusManager{
		coreInterface:      coreInterface,
		appsInterface:      appsInterface,
		varmorInterface:    varmorInterface,
		policyStatuses:     make(map[string]varmortypes.PolicyStatus),
		modelingStatuses:   make(map[string]varmortypes.ModelingStatus),
		ResetCh:            make(chan string, 50),
		DeleteCh:           make(chan string, 50),
		UpdateStatusCh:     make(chan string, 400),
		UpdateModeCh:       make(chan string, 50),
		statusQueue:        workqueue.NewNamedRateLimitingQueue(workqueue.DefaultControllerRateLimiter(), "status"),
		dataQueue:          workqueue.NewNamedRateLimitingQueue(workqueue.DefaultControllerRateLimiter(), "data"),
		statusUpdateCycle:  statusUpdateCycle,
		pendingUpdates:     make(map[string]time.Time),
		statusUpdateWindow: 0,
		batchWorkerTicker:  nil,
		metricsModule:      metricsModule,
		debug:              debug,
		inContainer:        inContainer,
		bpfExclusiveMode:   bpfExclusiveMode,
		log:                log,
	}

	if metricsModule.Enabled {
		m.profileSuccess = metricsModule.RegisterFloat64Counter("varmor_profile_processing_success", "Number of successful profile processing")
		m.profileFailure = metricsModule.RegisterFloat64Counter("varmor_profile_processing_failure", "Number of failed profile processing")
		m.profileChangeCount = metricsModule.RegisterFloat64Counter("varmor_profile_change_count", "Number of profile change")
		//m.profileStatusPerNode = metricsModule.RegisterFloat64Gauge("varmor_profile_status_per_node", "Profile status per node (1=success, 0=failure)")
	}

	if _, err := os.Stat(varmorconfig.ArmorProfileModelDataDirectory); os.IsNotExist(err) {
		os.MkdirAll(varmorconfig.ArmorProfileModelDataDirectory, os.ModePerm)
	}

	return &m
}

// retrieveDesiredNumber retrieve the desired number of agents.
func (m *StatusManager) retrieveDesiredNumber() error {
	if !m.inContainer {
		nodes, err := m.coreInterface.Nodes().List(context.Background(), metav1.ListOptions{ResourceVersion: "0"})
		if err != nil {
			return err
		}
		atomic.StoreInt32(&m.UpdateDesiredNumber, 0)
		atomic.StoreInt32(&m.desiredNumber, int32(len(nodes.Items)))
		return nil
	}

	retrieveAgentDsStatus := func() error {
		ds, err := m.appsInterface.DaemonSets(varmorconfig.Namespace).Get(context.Background(), varmorconfig.AgentName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		atomic.StoreInt32(&m.UpdateDesiredNumber, 0)
		atomic.StoreInt32(&m.desiredNumber, ds.Status.DesiredNumberScheduled)
		return nil
	}
	retriable := func(err error) bool {
		return err != nil
	}
	err := retry.OnError(retry.DefaultRetry, retriable, retrieveAgentDsStatus)
	return err
}

// retrieveNodeNameList retrieves the list of nodes where the agent is running.
func (m *StatusManager) retrieveNodeNameList() ([]string, error) {
	var nodes []string

	if !m.inContainer {
		nodeList, err := m.coreInterface.Nodes().List(context.Background(), metav1.ListOptions{ResourceVersion: "0"})
		if err != nil {
			return nil, err
		}
		for _, node := range nodeList.Items {
			nodes = append(nodes, node.Name)
		}
	} else {
		listOpt := metav1.ListOptions{
			LabelSelector:   varmortypes.AgentLabelSelector,
			ResourceVersion: "0",
		}
		podList, err := m.coreInterface.Pods(varmorconfig.Namespace).List(context.Background(), listOpt)
		if err != nil {
			return nil, err
		}
		for _, pod := range podList.Items {
			if pod.Status.Phase == v1.PodRunning {
				nodes = append(nodes, pod.Spec.NodeName)
			}
		}
	}

	return nodes, nil
}

// rebuildPolicyStatuses rebuild the policyStatuses and modelingStatuses cache from the existing ArmorProfile objects.
func (m *StatusManager) rebuildPolicyStatuses() error {
	m.policyStatusesLock.Lock()
	defer m.policyStatusesLock.Unlock()

	nsList, err := m.coreInterface.Namespaces().List(context.Background(), metav1.ListOptions{})
	if err != nil {
		return err
	}

	nodes, err := m.retrieveNodeNameList()
	if err != nil {
		return err
	}

	for _, ns := range nsList.Items {
		apList, err := m.varmorInterface.ArmorProfiles(ns.Name).List(context.Background(), metav1.ListOptions{})
		if err != nil {
			continue
		}

		for _, ap := range apList.Items {
			// Try to delete the zombie ArmorProfile objects
			if ap.DeletionTimestamp != nil {
				m.log.Info("remove the finalizers of zombie ArmorProfile", "namespace", ap.Namespace, "name", ap.Name)
				varmorutils.RemoveArmorProfileFinalizers(m.varmorInterface, ap.Namespace, ap.Name)
				continue
			}

			statusKey, err := generatePolicyStatusKeyWithArmorProfile(&ap)
			if err != nil {
				continue
			}

			var policyStatus varmortypes.PolicyStatus
			var modelingStatus varmortypes.ModelingStatus

			policyStatus.NodeMessages = make(map[string]string, m.desiredNumber)
			modelingStatus.NodeMessages = make(map[string]string, m.desiredNumber)
			modelingStatus.ModeSwitchRequested = ap.Spec.BehaviorModeling.Duration != 0 && !ap.Spec.BehaviorModeling.Enable

			// Only count the failed node that is still in the cluster
			for _, condition := range ap.Status.Conditions {
				if varmorutils.InStringArray(condition.NodeName, nodes) {
					policyStatus.FailedNumber += 1
					policyStatus.NodeMessages[condition.NodeName] = condition.Message

					if ap.Spec.BehaviorModeling.Duration != 0 {
						modelingStatus.FailedNumber += 1
						modelingStatus.NodeMessages[condition.NodeName] = condition.Message
					}
				}
			}

			// The node that has not failed must be successful.
			for _, node := range nodes {
				if _, ok := policyStatus.NodeMessages[node]; !ok {
					policyStatus.SuccessedNumber += 1
					policyStatus.NodeMessages[node] = string(varmor.ArmorProfileReady)

					if ap.Spec.BehaviorModeling.Duration != 0 {
						modelingStatus.CompletedNumber += 1
						modelingStatus.NodeMessages[node] = string(varmor.ArmorProfileModelReady)
					}
				}
			}

			// Cache status
			m.policyStatuses[statusKey] = policyStatus
			m.modelingStatuses[statusKey] = modelingStatus
		}
	}
	return nil
}

func (m *StatusManager) updateVarmorPolicyStatus(
	vp *varmor.VarmorPolicy,
	ready bool,
	phase varmor.VarmorPolicyPhase) error {

	// Nothing need to be updated.
	if vp.Status.Ready == ready && vp.Status.Phase == phase {
		return nil
	}

	var status v1.ConditionStatus
	var reason, message string

	if ready {
		status = v1.ConditionTrue
		reason = "AllAgentsReady"
	} else {
		status = v1.ConditionFalse
		reason = "Processing"
		if phase == varmor.VarmorPolicyError {
			reason = "Error"
			message = fmt.Sprintf("The agents failed processing the profile. Please refer to the status of ArmorProfile object (%s/%s) for more details.",
				vp.Namespace, vp.Status.ProfileName)
		}
	}

	return statuscommon.UpdateVarmorPolicyStatus(m.varmorInterface, vp, "", ready, phase, varmor.VarmorPolicyReady, status, reason, message)
}

func (m *StatusManager) updateVarmorClusterPolicyStatus(
	vcp *varmor.VarmorClusterPolicy,
	ready bool,
	phase varmor.VarmorPolicyPhase) error {

	// Nothing need to be updated.
	if vcp.Status.Ready == ready && vcp.Status.Phase == phase {
		return nil
	}

	var status v1.ConditionStatus
	var reason, message string

	if ready {
		status = v1.ConditionTrue
		reason = "AllAgentsReady"
	} else {
		status = v1.ConditionFalse
		reason = "Processing"
		if phase == varmor.VarmorPolicyError {
			reason = "Error"
			message = fmt.Sprintf("The agents failed processing the profile. Please refer to the status of ArmorProfile object (%s/%s) for more details.",
				varmorconfig.Namespace, vcp.Status.ProfileName)
		}
	}

	return statuscommon.UpdateVarmorClusterPolicyStatus(m.varmorInterface, vcp, "", ready, phase, varmor.VarmorPolicyReady, status, reason, message)
}

// updateAllCRStatus periodically reconcile all of the objects' statuses to avoid the interference from offline nodes
// and to force agents to update profile that do not meet the expectations.
func (m *StatusManager) updateAllCRStatus(logger logr.Logger) {
	// Update DesiredNumber
	err := m.retrieveDesiredNumber()
	if err != nil {
		logger.Error(err, "m.retrieveDesiredNumber() failed")
		return
	}

	// Get the list of nodes where the agents are running.
	nodes, err := m.retrieveNodeNameList()
	if err != nil {
		logger.Error(err, "m.retrieveNodeNameList()")
		return
	}

	var statusKeys []string
	var profiles []struct {
		namespace string
		apName    string
	}

	m.policyStatusesLock.Lock()
	for statusKey, policyStatus := range m.policyStatuses {
		statusKeys = append(statusKeys, statusKey)

		// Remove the offline nodes from PolicyStatus.NodeMessages
		policyStatus.FailedNumber = 0
		policyStatus.SuccessedNumber = 0
		for nodeName, message := range policyStatus.NodeMessages {
			if varmorutils.InStringArray(nodeName, nodes) {
				if message == string(varmor.ArmorProfileReady) {
					policyStatus.SuccessedNumber += 1
				} else {
					policyStatus.FailedNumber += 1
				}
			} else {
				delete(policyStatus.NodeMessages, nodeName)
			}
		}
		m.policyStatuses[statusKey] = policyStatus

		// Collect ArmorProfile objects that do not meet the expectations.
		if policyStatus.FailedNumber == 0 && policyStatus.SuccessedNumber != m.desiredNumber {
			namespace, vpName, err := cache.SplitMetaNamespaceKey(statusKey)
			if err != nil {
				logger.Error(err, "fatal error")
				continue
			} else {
				clusterScope := false
				if namespace == "" {
					clusterScope = true
					namespace = varmorconfig.Namespace
				}
				apName := varmorprofile.GenerateArmorProfileName(namespace, vpName, clusterScope)
				profiles = append(profiles, struct {
					namespace string
					apName    string
				}{namespace, apName})
			}
		}
	}
	m.policyStatusesLock.Unlock()

	// Schedule updates through batchWorker. This function runs in reconcileStatus,
	// so sending directly to its bounded channel can deadlock the sole consumer.
	now := time.Now()
	m.pendingUpdatesLock.Lock()
	for _, key := range statusKeys {
		m.pendingUpdates[key] = now
	}
	m.pendingUpdatesLock.Unlock()

	// Force agents to update profile that do not meet the expectations.
	for _, p := range profiles {
		logger.Info("force agents to update the ArmorProfile object", "namespace", p.namespace, "name", p.apName)
		err := retry.RetryOnConflict(retry.DefaultRetry,
			func() error {
				ap, err := m.varmorInterface.ArmorProfiles(p.namespace).Get(context.Background(), p.apName, metav1.GetOptions{})
				if err != nil {
					return err
				}
				if ap.Annotations == nil {
					ap.Annotations = make(map[string]string)
				}
				value := ap.Annotations[varmortypes.ReconcileAnnotation]
				counter, _ := strconv.Atoi(value)
				ap.Annotations[varmortypes.ReconcileAnnotation] = fmt.Sprintf("%d", counter+1)
				_, err = m.varmorInterface.ArmorProfiles(p.namespace).Update(context.Background(), ap, metav1.UpdateOptions{})
				return err
			})
		if err != nil {
			logger.Error(err, "failed to update the reconcile annotation of the ArmorProfile object")
		}
	}
}

// policyStatusSnapshot captures counters and the per-node failures used in the same API write.
func (m *StatusManager) policyStatusSnapshot(key string) (varmortypes.PolicyStatus, bool) {
	m.policyStatusesLock.RLock()
	defer m.policyStatusesLock.RUnlock()

	status, ok := m.policyStatuses[key]
	messages := status.NodeMessages
	status.NodeMessages = nil
	if status.FailedNumber > 0 {
		status.NodeMessages = make(map[string]string, status.FailedNumber)
		for node, message := range messages {
			if message != string(varmor.ArmorProfileReady) {
				status.NodeMessages[node] = message
			}
		}
	}
	return status, ok
}

func (m *StatusManager) conflictsWithBPFExclusiveMode(enforcer string) bool {
	return m.bpfExclusiveMode && varmortypes.GetEnforcerType(enforcer).ConflictsWithBPFExclusiveMode()
}

func (m *StatusManager) applyModelingMode(statusKey string, logger logr.Logger) error {
	namespace, vpName, err := cache.SplitMetaNamespaceKey(statusKey)
	if err != nil {
		return err
	}

	clusterScope := false
	if namespace == "" {
		clusterScope = true
		namespace = varmorconfig.Namespace
	}

	var vPolicy varmor.Policy
	if clusterScope {
		v, err := m.varmorInterface.VarmorClusterPolicies().Get(context.Background(), vpName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		vPolicy = v.Spec.Policy
	} else {
		v, err := m.varmorInterface.VarmorPolicies(namespace).Get(context.Background(), vpName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		vPolicy = v.Spec.Policy
	}

	// A queued completion can outlive the policy configuration that
	// started modeling. A conflicting policy must not publish a profile.
	if vPolicy.Mode != varmor.BehaviorModelingMode || m.conflictsWithBPFExclusiveMode(vPolicy.Enforcer) {
		return nil
	}
	apName := varmorprofile.GenerateArmorProfileName(namespace, vpName, clusterScope)
	profile, _, err := varmorprofile.GenerateProfile(nil, m.varmorInterface, vPolicy, apName, namespace, true, false, false, logger)
	if err != nil {
		return err
	}

	logger.Info("update ArmorProfile (complain mode --> enforce mode)", "namespace", namespace, "name", apName)
	err = retry.RetryOnConflict(retry.DefaultRetry,
		func() error {
			ap, err := m.varmorInterface.ArmorProfiles(namespace).Get(context.Background(), apName, metav1.GetOptions{})
			if err != nil {
				if k8errors.IsNotFound(err) {
					return nil
				}
				return err
			}
			if !ap.Spec.BehaviorModeling.Enable {
				return nil
			}
			// Reset policyStatus
			m.policyStatusesLock.Lock()
			if policyStatus, ok := m.policyStatuses[statusKey]; ok {
				policyStatus.FailedNumber = 0
				policyStatus.SuccessedNumber = 0
				policyStatus.NodeMessages = make(map[string]string, m.desiredNumber)
				m.policyStatuses[statusKey] = policyStatus
			}
			m.policyStatusesLock.Unlock()

			ap.Spec.Profile = *profile
			ap.Spec.BehaviorModeling.Enable = false
			_, err = m.varmorInterface.ArmorProfiles(ap.Namespace).Update(context.Background(), ap, metav1.UpdateOptions{})
			return err
		})
	return err
}

// reconcileStatus handles status update events in a loop to reconcile the status of all CRD objects
func (m *StatusManager) reconcileStatus(stopCh <-chan struct{}) {
	logger := m.log.WithName("reconcileStatus")

	ticker := time.NewTicker(m.statusUpdateCycle)
	defer ticker.Stop()

	// The model report is already durable. Retry just the mode write on a later
	// refresh if the API is temporarily unavailable, even if no agent reports again.
	retryMode := make(map[string]struct{})
	applyMode := func(key string) {
		m.modelingStatusesLock.RLock()
		requested := m.modelingStatuses[key].ModeSwitchRequested
		m.modelingStatusesLock.RUnlock()
		if requested {
			if err := m.applyModelingMode(key, logger); err != nil {
				logger.Error(err, "apply modeling mode")
				retryMode[key] = struct{}{}
				return
			}
		}
		delete(retryMode, key)
	}

	// Reconcile loop
	for {
		select {
		// Reset the specified status cache.
		case statusKey := <-m.ResetCh:
			delete(retryMode, statusKey)
			logger.V(2).Info("Reset the specified status cache", "key", statusKey)

			m.policyStatusesLock.Lock()
			if policyStatus, ok := m.policyStatuses[statusKey]; ok {
				policyStatus.SuccessedNumber = 0
				policyStatus.FailedNumber = 0
				policyStatus.NodeMessages = make(map[string]string, m.desiredNumber)
				m.policyStatuses[statusKey] = policyStatus
			}
			m.policyStatusesLock.Unlock()

			m.modelingStatusesLock.Lock()
			if _, ok := m.modelingStatuses[statusKey]; ok {
				m.nextModelingRound++
				m.modelingStatuses[statusKey] = varmortypes.ModelingStatus{Round: m.nextModelingRound}
			}
			m.modelingStatusesLock.Unlock()

		// Delete the specified status cache.
		case statusKey := <-m.DeleteCh:
			delete(retryMode, statusKey)
			logger.V(2).Info("Delete the specified status cache", "key", statusKey)

			m.policyStatusesLock.Lock()
			delete(m.policyStatuses, statusKey)
			m.policyStatusesLock.Unlock()

			m.modelingStatusesLock.Lock()
			delete(m.modelingStatuses, statusKey)
			m.modelingStatusesLock.Unlock()

			m.pendingUpdatesLock.Lock()
			delete(m.pendingUpdates, statusKey)
			m.pendingUpdatesLock.Unlock()

		// Update the specified object status.
		case statusKey := <-m.UpdateStatusCh:
			logger.V(2).Info("Update the specified object status", "key", statusKey)

			policyStatus, ok := m.policyStatusSnapshot(statusKey)
			if !ok {
				logger.Error(fmt.Errorf("m.policyStatuses[%s] doesn't exist", statusKey), "fatal error")
				break
			}

			namespace, vpName, err := cache.SplitMetaNamespaceKey(statusKey)
			if err != nil {
				logger.Error(err, "fatal error")
				break
			}

			clusterScope := false
			if namespace == "" {
				clusterScope = true
				namespace = varmorconfig.Namespace
			}

			// Reset DesiredNumber when ArmorProfile was created or updated.
			// The DesiredNumber used for determining the status of the policy,
			// and the status of VarmorPolicy will be set to READY when the
			// number of loaded profiles is equal with the number of agents.
			if atomic.LoadInt32(&m.UpdateDesiredNumber) == 1 {
				err = m.retrieveDesiredNumber()
				if err != nil {
					logger.Error(err, "m.retrieveDesiredNumber() failed")
				} else {
					logger.Info("DesiredNumber updated", "number", m.desiredNumber)
				}
			}

			// Update ArmorProfile/status
			apName := varmorprofile.GenerateArmorProfileName(namespace, vpName, clusterScope)
			logger.Info("1. update ArmorProfile/status", "namespace", namespace, "name", apName)
			ap, err := m.varmorInterface.ArmorProfiles(namespace).Get(context.Background(), apName, metav1.GetOptions{})
			if err != nil {
				logger.Error(err, "m.varmorInterface.ArmorProfiles().Get()")
				break
			}
			err = statuscommon.UpdateArmorProfileStatus(m.varmorInterface, ap, &policyStatus, m.desiredNumber)
			if err == statuscommon.ErrStatusTargetChanged {
				break
			}
			if err != nil {
				logger.Error(err, "UpdateArmorProfileStatus()")
				break
			}

			// State calculation
			var v interface{}
			var vSpec varmor.VarmorPolicySpec
			var vStatus varmor.VarmorPolicyStatus
			if clusterScope {
				v, err = m.varmorInterface.VarmorClusterPolicies().Get(context.Background(), vpName, metav1.GetOptions{})
				if err != nil {
					if !k8errors.IsNotFound(err) {
						logger.Error(err, "m.varmorInterface.VarmorClusterPolicies().Get()")
					}
					break
				}
				vSpec = v.(*varmor.VarmorClusterPolicy).Spec
				vStatus = v.(*varmor.VarmorClusterPolicy).Status
			} else {
				v, err = m.varmorInterface.VarmorPolicies(namespace).Get(context.Background(), vpName, metav1.GetOptions{})
				if err != nil {
					if !k8errors.IsNotFound(err) {
						logger.Error(err, "m.varmorInterface.VarmorPolicies().Get()")
					}
					break
				}
				vSpec = v.(*varmor.VarmorPolicy).Spec
				vStatus = v.(*varmor.VarmorPolicy).Status
			}
			// The policy can be recreated between the profile write and the policy GET.
			if owner := metav1.GetControllerOf(ap); owner != nil && owner.UID != v.(metav1.Object).GetUID() {
				break
			}
			// Agent reports describe the published profile. Leave a conflicting
			// policy's status to the controller, even before it records Forbidden.
			if m.conflictsWithBPFExclusiveMode(vSpec.Policy.Enforcer) {
				break
			}
			phase := varmor.VarmorPolicyProtecting
			complete := false
			if vSpec.Policy.Mode == varmor.BehaviorModelingMode && vSpec.Policy.ModelingOptions != nil {
				phase = varmor.VarmorPolicyModeling

				m.modelingStatusesLock.RLock()
				if modelingStatus, ok := m.modelingStatuses[statusKey]; ok {
					if modelingStatus.CompletedNumber >= m.desiredNumber {
						complete = true
					}
				} else {
					if vStatus.Phase == varmor.VarmorPolicyCompleted {
						createTime := ap.CreationTimestamp.Time
						if time.Now().After(createTime.Add(time.Duration(vSpec.Policy.ModelingOptions.Duration) * time.Minute)) {
							complete = true
						}
					}
				}
				m.modelingStatusesLock.RUnlock()

				if complete {
					phase = varmor.VarmorPolicyCompleted
				}
			}

			ready := false
			if policyStatus.SuccessedNumber >= m.desiredNumber {
				ready = true
			}
			if policyStatus.FailedNumber > 0 {
				phase = varmor.VarmorPolicyError
				ready = false
			}

			// Update VarmorPolicy/status or VarmorClusterPolicy/status
			if clusterScope {
				vcp := v.(*varmor.VarmorClusterPolicy)
				logger.Info("2. update VarmorClusterPolicy/status", "name", vcp.Name)
				err = m.updateVarmorClusterPolicyStatus(vcp, ready, phase)
				if err != nil && err != statuscommon.ErrStatusTargetChanged {
					logger.Error(err, "m.updateVarmorClusterPolicyStatus()")
				}
			} else {
				vp := v.(*varmor.VarmorPolicy)
				logger.Info("2. update VarmorPolicy/status", "namespace", vp.Namespace, "name", vp.Name)
				err = m.updateVarmorPolicyStatus(vp, ready, phase)
				if err != nil && err != statuscommon.ErrStatusTargetChanged {
					logger.Error(err, "m.updateVarmorPolicyStatus()")
				}
			}

		// Periodically update all of the objects' statuses to avoid the interference from offline nodes
		// and force agents to update the profile that do not meet the expectations.
		case <-ticker.C:
			logger.Info("periodically update all of the objects' statuses")
			m.updateAllCRStatus(logger)
			for key := range retryMode {
				applyMode(key)
			}

		// Update ArmorProfile for the BehaviorModeling mode.
		case statusKey := <-m.UpdateModeCh:
			applyMode(statusKey)

		// Break out the status reconcile loop.
		case <-stopCh:
			return
		}
	}
}

// batchWorker periodically batches status updates to reduce API server pressure.
// It runs on a ticker and processes all pending updates that have reached the time window.
func (m *StatusManager) batchWorker(stopCh <-chan struct{}) {
	logger := m.log.WithName("batchWorker")

	for {
		select {
		case <-m.batchWorkerTicker.C:
			var keysToUpdate []struct {
				key        string
				lastUpdate time.Time
			}
			// Collect statusKeys that have reached the update window
			m.pendingUpdatesLock.Lock()
			for key, lastUpdate := range m.pendingUpdates {
				keysToUpdate = append(keysToUpdate, struct {
					key        string
					lastUpdate time.Time
				}{key, lastUpdate})
				delete(m.pendingUpdates, key)
			}
			m.pendingUpdatesLock.Unlock()

			if len(keysToUpdate) == 0 {
				continue
			}

			logger.Info("batch updating status", "count", len(keysToUpdate), "window", m.statusUpdateWindow)

			// Send update signals to reconcileStatus
			for _, update := range keysToUpdate {
				select {
				case m.UpdateStatusCh <- update.key:
					logger.V(2).Info("sent update signal", "key", update.key)
				default:
					// Channel is full, log warning but don't block
					logger.Error(fmt.Errorf("UpdateStatusCh is full"), "putting back to pendingUpdatesudates", "key", update.key)
					m.pendingUpdatesLock.Lock()
					m.pendingUpdates[update.key] = update.lastUpdate
					m.pendingUpdatesLock.Unlock()
				}
			}
		// Break out the status reconcile loop.
		case <-stopCh:
			return
		}
	}
}

// Run begins syncing the status of VarmorPolicy & ArmorPolicy.
func (m *StatusManager) Run(stopCh <-chan struct{}) {

	defer utilruntime.HandleCrash()

	err := m.retrieveDesiredNumber()
	if err != nil {
		m.log.Error(err, "m.retrieveDesiredNumber() failed")
	} else {
		m.log.Info("DesiredNumber initialized", "number", m.desiredNumber)
	}

	err = m.rebuildPolicyStatuses()
	if err != nil {
		m.log.Error(err, "m.rebuildPolicyStatuses() failed")
	}
	m.log.V(2).Info("policyStatuses cache rebuilt", "length", len(m.policyStatuses), "content", m.policyStatuses)

	// Initialize status update window based on cluster size
	m.statusUpdateWindow = varmorutils.GenerateStatusUpdateWindow(int(m.desiredNumber))
	m.log.Info("Status update window configured", "window", m.statusUpdateWindow, "desiredNumber", m.desiredNumber)

	// Start batch worker for throttled status updates
	m.batchWorkerTicker = time.NewTicker(m.statusUpdateWindow)
	go m.reconcileStatus(stopCh)
	go wait.Until(m.statusWorker, time.Second, stopCh)
	go wait.Until(m.dataWorker, time.Second, stopCh)

	go m.batchWorker(stopCh)

	//go m.syncStatusMetricsLoop()
	<-stopCh
}

// CleanUp shutdown all queues.
func (m *StatusManager) CleanUp() {
	m.statusQueue.ShutDown()
	m.dataQueue.ShutDown()
	if m.batchWorkerTicker != nil {
		m.batchWorkerTicker.Stop()
	}
}
