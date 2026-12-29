// Copyright 2022 vArmor Authors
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

package statusmanagerv1

import (
	"fmt"
	"net/http"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorapm "github.com/bytedance/vArmor/internal/apm"
	apparmorprofile "github.com/bytedance/vArmor/internal/profile/apparmor"
	seccompprofile "github.com/bytedance/vArmor/internal/profile/seccomp"
	statuscommon "github.com/bytedance/vArmor/internal/status/common"
	varmortypes "github.com/bytedance/vArmor/internal/types"
)

// Data is the API interface that receives the behavior data from agents.
// The behavioral data is cached to a queue and then processed asynchronously.
func (m *StatusManager) Data(c *gin.Context) {
	logger := m.log.WithName("Data()")

	var data varmortypes.BehaviorData
	if err := c.ShouldBindJSON(&data); err != nil {
		logger.Error(err, "c.ShouldBindJSON() failed")
		c.JSON(http.StatusBadRequest, err)
		return
	}

	if key, err := generateModelingStatusKey(&data); err == nil {
		m.assignModelingRound(key, &data)
	}
	logger.V(2).Info("enqueue dynamicResult from agent")
	m.dataQueue.Add(data)

	c.Status(http.StatusOK)
}

func (m *StatusManager) assignModelingRound(key string, report *varmortypes.BehaviorData) {
	m.modelingStatusesLock.Lock()
	defer m.modelingStatusesLock.Unlock()
	status := m.modelingStatuses[key]
	if status.Round == 0 {
		m.nextModelingRound++
		status.Round = m.nextModelingRound
		m.modelingStatuses[key] = status
	}
	report.ManagerRound = status.Round
}

// recordModelingReport moves a node between the success and failure counts.
func recordModelingReport(status *varmortypes.ModelingStatus, report *varmortypes.BehaviorData) error {
	if report.Status != varmortypes.Succeeded && report.Status != varmortypes.Failed {
		return fmt.Errorf("invalid modeling status %q", report.Status)
	}
	if status.NodeMessages == nil {
		status.NodeMessages = make(map[string]string)
	}
	ready := string(varmor.ArmorProfileModelReady)
	previous, seen := status.NodeMessages[report.NodeName]
	if seen {
		if previous == ready {
			status.CompletedNumber--
		} else {
			status.FailedNumber--
		}
	}
	if report.Status == varmortypes.Succeeded {
		status.CompletedNumber++
		status.NodeMessages[report.NodeName] = ready
	} else {
		status.FailedNumber++
		message := report.Message
		if message == ready {
			message = "modeling failed: " + message
		}
		status.NodeMessages[report.NodeName] = message
	}
	return nil
}

// projectModelingReport computes the next status without exposing unpublished completion to reconcileStatus.
func (m *StatusManager) projectModelingReport(key string, report *varmortypes.BehaviorData) (varmortypes.ModelingStatus, error) {
	m.modelingStatusesLock.Lock()
	defer m.modelingStatusesLock.Unlock()
	current, ok := m.modelingStatuses[key]
	if report.ManagerRound != 0 && (!ok || current.Round != report.ManagerRound) {
		return current, nil
	}
	if !ok {
		m.modelingStatuses[key] = current
	}
	next := current
	next.NodeMessages = make(map[string]string, current.FailedNumber+1)
	if current.FailedNumber > 0 {
		for node, message := range current.NodeMessages {
			if message != string(varmor.ArmorProfileModelReady) {
				next.NodeMessages[node] = message
			}
		}
	}
	if message, ok := current.NodeMessages[report.NodeName]; ok {
		next.NodeMessages[report.NodeName] = message
	}
	err := recordModelingReport(&next, report)
	return next, err
}

// updateModelingStatus commits a report to the live node cache. The caller holds modelingStatusesLock.
func (m *StatusManager) updateModelingStatus(key string, report *varmortypes.BehaviorData) error {
	status := m.modelingStatuses[key]
	if err := recordModelingReport(&status, report); err != nil {
		return err
	}
	m.modelingStatuses[key] = status
	return nil
}

// syncData processes the behavior data asynchronously.
func (m *StatusManager) syncData(behaviorData varmortypes.BehaviorData) error {
	logger := m.log.WithName("syncData()")

	startTime := time.Now()
	logger.V(2).Info("started syncing data", "startTime", startTime)
	defer func() {
		logger.V(2).Info("finished syncing data", "processingTime", time.Since(startTime).String())
	}()

	logger.Info("1. sync behavior data from agent", "profile", behaviorData.ProfileName, "node", behaviorData.NodeName)

	// Capture the round before storage I/O so a reset invalidates this projection.
	statusKey, err := generateModelingStatusKey(&behaviorData)
	if err != nil {
		logger.Error(err, "generateModelingStatusKey()", "behavior data", behaviorData)
		return nil
	}
	modelingStatus, err := m.projectModelingReport(statusKey, &behaviorData)
	if err != nil {
		logger.Error(err, "projectModelingReport()")
		return nil
	}

	if behaviorData.ManagerRound != 0 && modelingStatus.Round != behaviorData.ManagerRound {
		return nil // The policy was deleted or its modeling round was reset while this item was queued.
	}

	// Merge the behavior data into the ArmorProfileModel object
	apm, err := varmorapm.RetrieveArmorProfileModel(m.varmorInterface, behaviorData.Namespace, behaviorData.ProfileName, true, logger)
	if err != nil {
		logger.Error(err, "varmorapm.RetrieveArmorProfileModel()")
		return err
	}
	oldDynamicResult := apm.Data.DynamicResult.DeepCopy()
	statuscommon.MergeAppArmorResult(apm, behaviorData.DynamicResult.AppArmor)
	statuscommon.MergeBpfResult(apm, behaviorData.DynamicResult.Bpf)
	statuscommon.MergeSeccompResult(apm, behaviorData.DynamicResult.Seccomp)
	if reflect.DeepEqual(oldDynamicResult, &apm.Data.DynamicResult) {
		logger.Info("2. no new behavior data to update to ArmorProfileModel", "profile", behaviorData.ProfileName, "node", behaviorData.NodeName)
	} else {
		// Update ArmorProfileModel object
		logger.Info("2. update new behavior data to ArmorProfileModel", "namespace", behaviorData.Namespace, "name", behaviorData.ProfileName)
		apm, err = varmorapm.PersistArmorProfileModel(m.varmorInterface, apm, logger)
		if err != nil {
			return fmt.Errorf("persist behavior model: %w", err)
		}
	}

	desired := atomic.LoadInt32(&m.desiredNumber)
	complete := modelingStatus.CompletedNumber >= desired && modelingStatus.FailedNumber == 0

	if complete {
		oldProfile := apm.Data.Profile.DeepCopy()

		logger.Info("3.1. all modellers completed")

		// Build the final AppArmor Profile
		if apm.Data.DynamicResult.AppArmor != nil {
			logger.Info("3.1.1. build AppArmor profile with behavior model")
			appArmorProfile, err := apparmorprofile.GenerateProfileWithBehaviorModel(apm.Data.DynamicResult.AppArmor, m.debug)
			if err != nil {
				logger.Info("apparmorprofile.GenerateProfileWithBehaviorModel() failed", "info", err)
			}
			apm.Data.Profile.AppArmor = appArmorProfile
		}

		if apm.Data.DynamicResult.Seccomp != nil {
			// Build the final Seccomp Profile
			logger.Info("3.1.2. build Seccomp profile with behavior model")
			seccompProfile, err := seccompprofile.GenerateProfileWithBehaviorModel(apm.Data.DynamicResult.Seccomp)
			if err != nil {
				logger.Info("seccompprofile.GenerateProfileWithBehaviorModel() failed", "info", err)
			}
			apm.Data.Profile.Seccomp = seccompProfile
		}

		// Update ArmorProfileModel object
		logger.Info("3.2. update profile to ArmorProfileModel", "namespace", behaviorData.Namespace, "name", behaviorData.ProfileName)
		apm.Data.Profile.Name = behaviorData.ProfileName
		profileChanged := !reflect.DeepEqual(oldProfile, &apm.Data.Profile)
		if profileChanged {
			apm, err = varmorapm.PersistArmorProfileModel(m.varmorInterface, apm, logger)
			if err != nil {
				return fmt.Errorf("persist final profile: %w", err)
			}
		}
	}

	// A reset or deletion while the model was being saved invalidates this round.
	m.modelingStatusesLock.RLock()
	active, ok := m.modelingStatuses[statusKey]
	m.modelingStatusesLock.RUnlock()
	if !ok || active.Round != modelingStatus.Round {
		return nil
	}

	// Update ArmorProfileModel/status
	logger.Info("4. update ArmorProfileModel/status", "namespace", behaviorData.Namespace, "name", behaviorData.ProfileName)
	// Set the data to empty before updating the status in case the data exceeds the limit.
	apm.Data = varmor.ArmorProfileModelData{}
	err = statuscommon.UpdateArmorProfileModelStatus(m.varmorInterface, apm, &modelingStatus, desired, complete)
	if err != nil {
		return fmt.Errorf("persist model status: %w", err)
	}

	m.modelingStatusesLock.Lock()
	current, exists := m.modelingStatuses[statusKey]
	if !exists || current.Round != modelingStatus.Round {
		m.modelingStatusesLock.Unlock()
		return nil
	}
	publishProfile := complete && !current.ModeSwitchRequested
	current.ModeSwitchRequested = complete
	m.modelingStatuses[statusKey] = current
	err = m.updateModelingStatus(statusKey, &behaviorData)
	m.modelingStatusesLock.Unlock()
	if err != nil {
		return err
	}
	if publishProfile {
		m.UpdateModeCh <- statusKey
	}

	return nil
}

func (m *StatusManager) handleDataErr(err error, data interface{}) {
	logger := m.log
	if err == nil {
		m.dataQueue.Forget(data)
		return
	}

	if m.dataQueue.NumRequeues(data) < maxRetries {
		logger.Error(err, "failed to sync data", "data", data)
		m.dataQueue.AddRateLimited(data)
		return
	}

	utilruntime.HandleError(err)
	logger.V(2).Info("dropping data out of dataQueue", "key", data)
	m.dataQueue.Forget(data)
}

func (m *StatusManager) processNextDataWorkItem() bool {
	data, quit := m.dataQueue.Get()
	if quit {
		return false
	}
	defer m.dataQueue.Done(data)

	err := m.syncData(data.(varmortypes.BehaviorData))
	m.handleDataErr(err, data)

	return true
}

func (m *StatusManager) dataWorker() {
	for m.processNextDataWorkItem() {
	}
}
