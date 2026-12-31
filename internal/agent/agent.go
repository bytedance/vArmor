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

// Package agent implements the function of vArmor agent
package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-logr/logr"
	k8errors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	// listerv1 "k8s.io/client-go/listers/core/v1"
	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorauditor "github.com/bytedance/vArmor/internal/auditor"
	varmorbehavior "github.com/bytedance/vArmor/internal/behavior"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
	apparmorprofile "github.com/bytedance/vArmor/internal/profile/apparmor"
	varmortypes "github.com/bytedance/vArmor/internal/types"
	varmorutils "github.com/bytedance/vArmor/internal/utils"
	varmorinterface "github.com/bytedance/vArmor/pkg/client/clientset/versioned/typed/varmor/v1beta1"
	varmorinformer "github.com/bytedance/vArmor/pkg/client/informers/externalversions/varmor/v1beta1"
	varmorapparmor "github.com/bytedance/vArmor/pkg/lsm/apparmor"
	varmorbpfenforcer "github.com/bytedance/vArmor/pkg/lsm/bpfenforcer"
	varmormetrics "github.com/bytedance/vArmor/pkg/metrics"
	varmorptracer "github.com/bytedance/vArmor/pkg/processtracer"
	varmorruntime "github.com/bytedance/vArmor/pkg/runtime"
	varmorseccomp "github.com/bytedance/vArmor/pkg/seccomp"
)

const maxRetries = 5

// bpfProfileEnforcer is the BPF lifecycle used by the agent. Keeping the
// boundary explicit allows status/retry tests without loading kernel programs.
type bpfProfileEnforcer interface {
	SaveAndApplyBpfProfile(string, varmor.ProfileMode, varmor.BpfContent) error
	DeleteBpfProfile(string) error
	IsBpfProfileExist(string) bool
	Run(<-chan struct{})
	Close()
}

type appArmorProfileStore interface {
	CleanupLearningProfiles(types.NamespacedName) (bool, error)
	Apply(types.NamespacedName, string, varmor.ProfileMode) error
	Remove(types.NamespacedName) error
	UnloadAll([]types.NamespacedName) error
}

type Agent struct {
	varmorInterface          varmorinterface.CrdV1beta1Interface
	apInformer               varmorinformer.ArmorProfileInformer
	apInformerSynced         cache.InformerSynced
	queue                    workqueue.RateLimitingInterface
	appArmorSupported        bool
	bpfLsmSupported          bool
	seccompSupported         bool
	appArmorStore            appArmorProfileStore
	seccompProfileDir        string
	bpfEnforcer              bpfProfileEnforcer
	auditor                  *varmorauditor.Auditor
	monitor                  *varmorruntime.RuntimeMonitor
	waitExistingApSync       sync.WaitGroup
	existingApCount          int
	processedApCount         int
	enableBehaviorModeling   bool
	enableBpfEnforcer        bool
	unloadAllAaProfiles      bool
	removeAllSeccompProfiles bool
	ptracer                  *varmorptracer.ProcessTracer
	modellers                map[string]*varmorbehavior.BehaviorModeller
	nodeName                 string
	ready                    int32
	debug                    bool
	inContainer              bool
	svcAddresses             map[string]string
	stopCh                   <-chan struct{}
	log                      logr.Logger
}

func NewAgent(
	varmorInterface varmorinterface.CrdV1beta1Interface,
	apInformer varmorinformer.ArmorProfileInformer,
	enableBehaviorModeling bool,
	enableBpfEnforcer bool,
	unloadAllAaProfiles bool,
	removeAllSeccompProfiles bool,
	svcAddresses map[string]string,
	debug bool,
	inContainer bool,
	auditLogPaths string,
	stopCh <-chan struct{},
	metricsModule *varmormetrics.MetricsModule,
	log logr.Logger,
) (*Agent, error) {

	var err error

	agent := Agent{
		varmorInterface:          varmorInterface,
		apInformer:               apInformer,
		apInformerSynced:         apInformer.Informer().HasSynced,
		queue:                    workqueue.NewNamedRateLimitingQueue(workqueue.DefaultControllerRateLimiter(), "agent"),
		seccompProfileDir:        varmorconfig.SeccompProfileDir,
		existingApCount:          0,
		processedApCount:         0,
		enableBehaviorModeling:   enableBehaviorModeling,
		enableBpfEnforcer:        enableBpfEnforcer,
		unloadAllAaProfiles:      unloadAllAaProfiles,
		removeAllSeccompProfiles: removeAllSeccompProfiles,
		modellers:                make(map[string]*varmorbehavior.BehaviorModeller),
		svcAddresses:             svcAddresses,
		debug:                    debug,
		inContainer:              inContainer,
		stopCh:                   stopCh,
		log:                      log,
	}

	if inContainer {
		// Initializes and rotates the token that is used for authenticating with the manager periodically.
		varmorutils.InitAndStartTokenRotation(5*time.Minute, log)
	}

	// Set up a readiness probe
	r := gin.New()
	r.Use(gin.Recovery(), varmorutils.GinLogger())
	r.SetTrustedProxies(nil)
	r.GET(varmorconfig.AgentReadinessPath, func(c *gin.Context) {
		if atomic.LoadInt32(&agent.ready) == 1 {
			c.String(http.StatusOK, "ok")
		} else {
			c.Status(http.StatusServiceUnavailable)
		}
	})

	go func() {
		if err := r.Run(fmt.Sprintf(":%d", varmorconfig.AgentReadinessPort)); err != nil {
			log.Error(err, "fatal error: agent service failed to start")
		}
	}()

	// Pre-checks
	agent.appArmorSupported, err = isLSMSupported("AppArmor")
	if err != nil {
		log.Info("the AppArmor LSM is not supported", "error", err)
	}
	if enableBpfEnforcer {
		agent.bpfLsmSupported, err = isLSMSupported("BPF")
		if err != nil {
			log.Info("the BPF LSM is not supported", "error", err)
		}
	} else {
		agent.bpfLsmSupported = false
		log.Info("the BPF enforcer is not enabled (use --enableBpfEnforcer to enable it)")
	}
	agent.seccompSupported, err = isSeccompSupported(varmorconfig.ServerVersion)
	if err != nil {
		log.Info("the Seccomp enforcer only supports Kubernetes v1.19 and above", "error", err)
	}

	if !agent.appArmorSupported && !agent.bpfLsmSupported && !agent.seccompSupported {
		log.Error(fmt.Errorf("no enforcer is supported in the environment"), "unsupported OS and Kubernetes")
		return nil, err
	}

	// Retrieve the node name where the agent is located.
	agent.nodeName, err = retrieveNodeName(inContainer)
	if err != nil {
		return nil, err
	}
	log.Info("NewAgent", "nodeName", agent.nodeName)

	// Initialize the runtime monitor
	log.Info("initialize the RuntimeMonitor")
	agent.monitor, err = varmorruntime.NewRuntimeMonitor(log.WithName("RUNTIME-MONITOR"))
	if err != nil {
		return nil, err
	}

	// AppArmor LSM initialization
	if agent.appArmorSupported {
		log.Info("initialize the AppArmor LSM")

		if inContainer {
			log.Info("setup the AppArmor feature ABI, abstractions, tunables and default profiles to /etc/apparmor.d")
			ret, err := exec.Command("cp", "-r", varmorconfig.PackagedAppArmorProfiles, "/etc/").CombinedOutput()
			if err != nil {
				log.Info(string(ret))
				return nil, err
			}
		}

		if err := varmorapparmor.CheckParser(); err != nil {
			return nil, fmt.Errorf("AppArmor requires the vArmor apparmor_parser with --profile-bundle: %w", err)
		}

		agent.appArmorStore = varmorapparmor.NewStore(varmorconfig.AppArmorProfileDir)
	}

	// BPF LSM initialization
	if agent.bpfLsmSupported {
		log.Info("initialize the BPF LSM")
		bpfEnforcer, err := varmorbpfenforcer.NewBpfEnforcer(log.WithName("BPF-ENFORCER"))
		if err != nil {
			return nil, err
		}

		agent.bpfEnforcer = bpfEnforcer

		// Subscribe BPF enforcer to the monitor
		agent.monitor.AddTaskNotifyChs("BPF-ENFORCER", &bpfEnforcer.TaskStartCh, &bpfEnforcer.TaskDeleteCh, &bpfEnforcer.TaskDeleteSyncCh)

		// Retrieve the count of existing ArmorProfile objects.
		apList, err := agent.varmorInterface.ArmorProfiles(metav1.NamespaceAll).List(context.Background(), metav1.ListOptions{ResourceVersion: "0"})
		if err != nil {
			return nil, err
		}
		agent.existingApCount = len(apList.Items)

		// Initialize the WaitGroup.
		if agent.existingApCount > 0 {
			agent.waitExistingApSync.Add(1)
		}
	}

	// Create an auditor to audit violation and behavior events for AppArmor, Seccomp and BPF enforcers
	alsSocketPath := varmorconfig.AuditNetworkProxySocketPath
	if !varmorconfig.NetworkProxyEnforcerEnabled {
		alsSocketPath = ""
	}
	agent.auditor, err = varmorauditor.NewAuditor(agent.nodeName,
		agent.appArmorSupported, agent.bpfLsmSupported, agent.enableBehaviorModeling,
		auditLogPaths, alsSocketPath, varmorconfig.AuditEventMetadata, log.WithName("AUDITOR"))
	if err != nil {
		return nil, err
	}

	// Subscribe auditor to the monitor
	agent.monitor.AddTaskNotifyChs("AUDITOR", &agent.auditor.TaskStartCh, &agent.auditor.TaskDeleteCh, &agent.auditor.TaskDeleteSyncCh)

	// [Experimental feature]
	//     Initialize the process tracer for BehaviorModeling mode.
	//     It only works with AppArmor and Seccomp enforcers for now.
	// TODO: Support BPF enforcer
	if agent.enableBehaviorModeling {
		log.Info("initialize the process tracer for BehaviorModeling mode")
		agent.ptracer, err = varmorptracer.NewProcessTracer(log.WithName("TRACER"))
		if err != nil {
			return nil, err
		}
	}

	return &agent, nil
}

func (agent *Agent) WaitForManagerReady() {
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
			DisableKeepAlives: true,
		},
		Timeout: 3 * time.Second,
	}

	url := fmt.Sprintf("https://%s%s", agent.svcAddresses[varmorconfig.StatusServiceName], "/healthz")
	for {
		resp, err := client.Get(url)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(2 * time.Second)
	}
}

func (agent *Agent) SetAgentReady() {
	atomic.StoreInt32(&agent.ready, 1)
}

func (agent *Agent) SetAgentUnready() {
	atomic.StoreInt32(&agent.ready, 0)
}

func (agent *Agent) enqueuePolicy(ap *varmor.ArmorProfile, logger logr.Logger) {
	key, err := cache.MetaNamespaceKeyFunc(ap)
	if err != nil {
		logger.Error(err, "cache.MetaNamespaceKeyFunc()")
		return
	}
	agent.queue.Add(key)
}

func (agent *Agent) addArmorProfile(obj interface{}) {
	logger := agent.log.WithName("AddFunc()")

	ap := obj.(*varmor.ArmorProfile)

	if ap.Name != ap.Spec.Profile.Name {
		// This shouldn't have happened.
		logger.Error(fmt.Errorf("the name of ArmorProfile should equal with its spec.profile.name"), "illegal object")
	} else {
		logger.V(2).Info("enqueue ArmorPolicy")
		agent.enqueuePolicy(ap, logger)
	}
}

func (agent *Agent) deleteArmorProfile(obj interface{}) {
	logger := agent.log.WithName("DeleteFunc()")

	// When the informer misses a delete, it delivers the last known state of
	// the object wrapped in a tombstone.
	if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = tombstone.Obj
	}
	ap, ok := obj.(*varmor.ArmorProfile)
	if !ok {
		logger.Error(fmt.Errorf("unexpected object type %T", obj), "illegal object")
		return
	}

	if ap.Name != ap.Spec.Profile.Name {
		// This shouldn't have happened.
		logger.Error(fmt.Errorf("the name of ArmorProfile should equal with its spec.profile.name"), "illegal object")
	} else {
		logger.V(2).Info("enqueue ArmorPolicy")
		agent.enqueuePolicy(ap, logger)
	}
}

func (agent *Agent) updateArmorProfile(oldObj interface{}, newObj interface{}) {
	logger := agent.log.WithName("UpdateFunc()")

	oldAp := oldObj.(*varmor.ArmorProfile)
	newAp := newObj.(*varmor.ArmorProfile)

	var oldReconcile, newReconcile int
	if oldAp.Annotations != nil {
		value := oldAp.Annotations[varmortypes.ReconcileAnnotation]
		oldReconcile, _ = strconv.Atoi(value)
	}
	if newAp.Annotations != nil {
		value := newAp.Annotations[varmortypes.ReconcileAnnotation]
		newReconcile, _ = strconv.Atoi(value)
	}

	if reflect.DeepEqual(newAp.Spec, oldAp.Spec) && newReconcile == oldReconcile {
		logger.V(2).Info("Nothing need to be updated")
	} else if newAp.Name != newAp.Spec.Profile.Name {
		// This shouldn't have happened.
		logger.Error(fmt.Errorf("new and old objects should have same spec.profile.name"), "illegal object")
	} else {
		logger.V(2).Info("enqueue ArmorPolicy")
		agent.enqueuePolicy(newAp, logger)
	}
}

func (agent *Agent) sendStatus(ap *varmor.ArmorProfile, status varmortypes.Status, message string) error {
	s := varmortypes.ProfileStatus{
		Namespace:   ap.Namespace,
		ProfileName: ap.Name,
		NodeName:    agent.nodeName,
		Status:      status,
		Message:     message,
	}
	reqBody, _ := json.Marshal(&s)
	address := agent.svcAddresses[varmorconfig.StatusServiceName]
	return varmorutils.HTTPSPostWithRetryAndToken(address, varmorconfig.StatusSyncPath, reqBody, agent.inContainer)
}

func (agent *Agent) selectEnforcer(ap *varmor.ArmorProfile) (varmortypes.Enforcer, error) {
	e := varmortypes.GetEnforcerType(ap.Spec.Profile.Enforcer)

	if (e&varmortypes.AppArmor != 0) && !agent.appArmorSupported {
		return e, fmt.Errorf("the AppArmor LSM feature is not supported by the host, or the AppArmor enforcer has been disabled in vArmor")
	}

	if (e&varmortypes.BPF != 0) && !agent.bpfLsmSupported {
		return e, fmt.Errorf("the BPF LSM feature is not supported by the host, or the BPF enforcer has not been enabled in vArmor")
	}

	if (e&varmortypes.Seccomp != 0) && !agent.seccompSupported {
		return e, fmt.Errorf("the Seccomp enforcer needs Kubernetes v1.19 and above")
	}

	if e&varmortypes.Unknown != 0 {
		return e, fmt.Errorf("unknown enforcer")
	}

	return e, nil
}

// policyIdentityFromArmorProfile derives the authoritative identity of the
// VarmorPolicy or VarmorClusterPolicy that owns the given ArmorProfile. The
// identity is read from the ArmorProfile's controller OwnerReference (set when
// the manager creates the ArmorProfile) rather than by string-parsing the
// profile name, which is ambiguous because both namespace and name may contain
// "-". For a cluster-scoped VarmorClusterPolicy the policy namespace is left
// empty, because an ArmorProfile owned by a cluster policy carries the vArmor
// install namespace, not a policy namespace. It is a pure function so it can be
// unit-tested in isolation and keeps the auditor free of internal dependencies.
func policyIdentityFromArmorProfile(ap *varmor.ArmorProfile) varmorauditor.PolicyIdentity {
	id := varmorauditor.PolicyIdentity{}
	if len(ap.OwnerReferences) > 0 {
		owner := ap.OwnerReferences[0]
		id.Kind = owner.Kind
		id.Name = owner.Name
	}
	if id.Kind == "VarmorPolicy" {
		id.Namespace = ap.Namespace
	}
	return id
}

func (agent *Agent) applyAppArmor(ap *varmor.ArmorProfile) error {
	// The manager supplies the root. Recheck the live object, since the
	// queued event may have referred to an earlier version.
	if ap.Name != ap.Spec.Profile.Name {
		return fmt.Errorf("AppArmor profile name does not match ArmorProfile name")
	}
	key := types.NamespacedName{Namespace: ap.Namespace, Name: ap.Name}
	if err := agent.appArmorStore.Apply(key, ap.Spec.Profile.AppArmor, ap.Spec.Profile.Mode); err != nil {
		return err
	}
	if completedAppArmorModel(ap) {
		busy, err := agent.appArmorStore.CleanupLearningProfiles(key)
		if err != nil {
			agent.log.Error(err, "deferred AppArmor learning profile cleanup", "key", key.String())
		}
		if busy || err != nil {
			agent.queue.AddAfter(learningCleanup{NamespacedName: key, uid: ap.UID, generation: ap.Generation}, time.Minute)
		}
	}
	return nil
}

// Duration can survive later policy changes. Only the manager's completed
// modeling template triggers cleanup, including on restart.
func completedAppArmorModel(ap *varmor.ArmorProfile) bool {
	modeling := ap.Spec.BehaviorModeling
	profile := ap.Spec.Profile
	return modeling.Duration > 0 && !modeling.Enable && ap.DeletionTimestamp.IsZero() &&
		profile.Name == ap.Name && profile.Mode == varmor.ProfileModeEnforce &&
		varmortypes.GetEnforcerType(profile.Enforcer)&varmortypes.AppArmor != 0 &&
		profile.AppArmor == apparmorprofile.GenerateAlwaysAllowProfile(ap.Name)
}

// Recheck busy tasks once without replaying the policy or any other enforcer.
type learningCleanup struct {
	types.NamespacedName
	uid        types.UID
	generation int64
}

func (agent *Agent) recheckLearningProfiles(item learningCleanup) error {
	ap, err := agent.varmorInterface.ArmorProfiles(item.Namespace).Get(context.Background(), item.Name, metav1.GetOptions{})
	if k8errors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if ap.UID != item.uid || ap.Generation != item.generation || !completedAppArmorModel(ap) {
		return nil
	}
	_, err = agent.appArmorStore.CleanupLearningProfiles(item.NamespacedName)
	return err
}

// handleCreateOrUpdateArmorProfile load or reload AppArmor Profile for containers.
func (agent *Agent) handleCreateOrUpdateArmorProfile(ap *varmor.ArmorProfile, key string) error {
	logger := agent.log.WithName("handleCreateOrUpdateArmorProfile()")

	logger.Info("ArmorProfile created or updated", "namespace", ap.Namespace, "name", ap.Name,
		"labels", ap.Labels, "profile name", ap.Spec.Profile.Name, "profile mode", ap.Spec.Profile.Mode)

	// Register the authoritative policy identity so the auditor can attribute
	// violation events (keyed by the profile name) to the owning policy.
	agent.auditor.UpsertPolicyIdentity(ap.Name, policyIdentityFromArmorProfile(ap))

	defer func() {
		if !agent.bpfLsmSupported || agent.existingApCount <= agent.processedApCount {
			return
		}
		agent.processedApCount += 1
		if agent.existingApCount == agent.processedApCount {
			agent.waitExistingApSync.Done()
		}
	}()

	enforcer, err := agent.selectEnforcer(ap)
	if err != nil {
		// If the enforcer is not supported, we should send a failed status to the manager.
		logger.Info("send a failed status to the manager", "error", err.Error())
		return agent.sendStatus(ap, varmortypes.Failed, err.Error())
	}

	// [Experimental feature] For BehaviorModeling mode,
	// only works with AppArmor/Seccomp/AppArmorSeccomp enforcer for now.
	if agent.enableBehaviorModeling {
		createTime := ap.CreationTimestamp.Time
		Duration := time.Duration(ap.Spec.BehaviorModeling.Duration) * time.Minute

		modeller, exist := agent.modellers[key]
		if exist && modeller.IsModeling() {
			modeller.UpdateDuration(Duration)
		} else {
			if time.Now().Before(createTime.Add(Duration)) {
				// Create a new modeller and start modeling for the ArmorProfile object.
				modeller = varmorbehavior.NewBehaviorModeller(
					agent.auditor,
					agent.ptracer,
					agent.monitor,
					agent.nodeName,
					ap.Namespace,
					ap.Name,
					ap.Spec.Profile.Enforcer,
					createTime,
					Duration,
					agent.stopCh,
					agent.svcAddresses,
					agent.debug,
					agent.inContainer,
					agent.log.WithName("BEHAVIOR-MODELLER"))
				agent.modellers[key] = modeller
				modeller.Run()
			}
		}
	}

	var errorMessages []string

	// AppArmor
	if (enforcer & varmortypes.AppArmor) != 0 {
		if err := agent.applyAppArmor(ap); err != nil {
			logger.Error(err, "apply AppArmor profile", "name", ap.Name)
			errorMessages = append(errorMessages, "apply AppArmor profile: "+err.Error())
		}
	}

	// BPF
	if (enforcer & varmortypes.BPF) != 0 {
		// Save and apply BPF profile.
		logger.Info(fmt.Sprintf("saving and applying the BPF profile '%s (%s)' to Node/%s", ap.Spec.Profile.Name, ap.Spec.Profile.Mode, agent.nodeName))
		err := agent.bpfEnforcer.SaveAndApplyBpfProfile(ap.Spec.Profile.Name, ap.Spec.Profile.Mode, *ap.Spec.Profile.Bpf)
		if err != nil {
			logger.Error(err, "SaveAndApplyBpfProfile()")
			errorMessages = append(errorMessages, "SaveAndApplyBpfProfile(): "+err.Error())
		}
	} else if agent.bpfLsmSupported && agent.bpfEnforcer.IsBpfProfileExist(ap.Spec.Profile.Name) {
		// Remove BPF profile if the policy no longer uses the BPF enforcer.
		logger.Info(fmt.Sprintf("unloading the BPF profile '%s' from Node/%s's kernel", ap.Spec.Profile.Name, agent.nodeName))
		err := agent.bpfEnforcer.DeleteBpfProfile(ap.Spec.Profile.Name)
		if err != nil {
			logger.Error(err, "DeleteBpfProfile()")
			errorMessages = append(errorMessages, "DeleteBpfProfile(): "+err.Error())
		}
	}

	// Seccomp
	if (enforcer & varmortypes.Seccomp) != 0 {
		// Save Seccomp profile.
		logger.Info(fmt.Sprintf("saving the Seccomp profile '%s (%s)' to Node/%s", ap.Spec.Profile.Name, ap.Spec.Profile.Mode, agent.nodeName))
		profilePath := filepath.Join(agent.seccompProfileDir, ap.Spec.Profile.Name)
		err := varmorseccomp.SaveSeccompProfile(profilePath, ap.Spec.Profile.Seccomp)
		if err != nil {
			logger.Error(err, "SaveSeccompProfile()")
			errorMessages = append(errorMessages, "SaveSeccompProfile(): "+err.Error())
		}
	}

	logger.Info("send a status to the manager")
	if len(errorMessages) > 0 {
		combinedErr := strings.Join(errorMessages, "; ")
		return agent.sendStatus(ap, varmortypes.Failed, combinedErr)
	} else {
		return agent.sendStatus(ap, varmortypes.Succeeded, string(varmor.ArmorProfileReady))
	}
}

func (agent *Agent) handleDeleteArmorProfile(namespace, name, key string) {
	logger := agent.log.WithName("handleDeleteArmorProfile()")

	logger.Info("ArmorProfile deleted", "namespace", namespace, "name", name)

	// Drop the policy identity registered for this profile name.
	agent.auditor.DeletePolicyIdentity(name)

	if !agent.appArmorSupported && !agent.bpfLsmSupported {
		return
	}

	if modeller, ok := agent.modellers[key]; ok {
		modeller.ModellerStopCh <- true
		delete(agent.modellers, key)
	}

	// BPF
	if agent.bpfLsmSupported && agent.bpfEnforcer.IsBpfProfileExist(name) {
		logger.Info(fmt.Sprintf("unloading the BPF profile ('%s') from Node/%s's kernel", name, agent.nodeName))
		err := agent.bpfEnforcer.DeleteBpfProfile(name)
		if err != nil {
			logger.Error(err, "DeleteBpfProfile()")
		}
	}

	if agent.appArmorSupported {
		// Retry only the AppArmor removal. Replaying this entire event can
		// delete a newly created Seccomp or BPF profile with the same name.
		profile := types.NamespacedName{Namespace: namespace, Name: name}
		if err := agent.appArmorStore.Remove(profile); err != nil {
			agent.handleErr(err, profile)
		}
	}

	// Seccomp
	profilePath := filepath.Join(agent.seccompProfileDir, name)
	if varmorseccomp.SeccompProfileExist(profilePath) {
		logger.Info(fmt.Sprintf("removing the Seccomp profile ('%s') from Node/%s", name, agent.nodeName))
		err := varmorseccomp.RemoveSeccompProfile(profilePath)
		if err != nil {
			logger.Error(err, "RemoveSeccompProfile()")
		}
	}
}

func (agent *Agent) syncProfile(key string) error {
	logger := agent.log.WithName("syncProfile()")

	startTime := time.Now()
	logger.V(2).Info("started syncing profile", "key", key, "startTime", startTime)
	defer func() {
		logger.V(2).Info("finished syncing profile", "key", key, "processingTime", time.Since(startTime).String())
	}()

	namespace, name, err := cache.SplitMetaNamespaceKey(key)
	if err != nil {
		logger.Error(err, "cache.SplitMetaNamespaceKey()")
		return err
	}

	ap, err := agent.varmorInterface.ArmorProfiles(namespace).Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		if k8errors.IsNotFound(err) {
			// ArmorProfile delete event
			logger.V(2).Info("processing ArmorProfile delete event")
			agent.handleDeleteArmorProfile(namespace, name, key)
			return nil
		} else {
			logger.Error(err, "agent.varmorInterface.ArmorProfiles().Get()")
			return err
		}
	} else {
		// ArmorProfile create or update event
		logger.V(2).Info("processing ArmorProfile create or update event")
		return agent.handleCreateOrUpdateArmorProfile(ap, key)
	}
}

func (agent *Agent) handleErr(err error, key interface{}) {
	logger := agent.log
	if err == nil {
		agent.queue.Forget(key)
		return
	}

	if agent.queue.NumRequeues(key) < maxRetries {
		logger.V(2).Error(err, "failed to sync profile", "key", key)
		agent.queue.AddRateLimited(key)
		return
	}

	utilruntime.HandleError(err)
	logger.Error(err, "max retries exceeded, dropping profile out of queue", "key", key)
	agent.queue.Forget(key)
}

// Retry only the failed AppArmor delete. A new AP may have reused the key.
func (agent *Agent) retryAppArmorDelete(key types.NamespacedName) error {
	_, err := agent.varmorInterface.ArmorProfiles(key.Namespace).Get(context.Background(), key.Name, metav1.GetOptions{})
	if !k8errors.IsNotFound(err) {
		return err
	}
	return agent.appArmorStore.Remove(key)
}

func (agent *Agent) processNextWorkItem() bool {
	key, quit := agent.queue.Get()
	if quit {
		return false
	}
	defer agent.queue.Done(key)
	var err error
	switch item := key.(type) {
	case learningCleanup:
		if cleanupErr := agent.recheckLearningProfiles(item); cleanupErr != nil {
			agent.log.Error(cleanupErr, "AppArmor learning profile cleanup deferred until next sync", "key", item.String())
		}
	case types.NamespacedName:
		err = agent.retryAppArmorDelete(item)
	case string:
		err = agent.syncProfile(item)
	}
	agent.handleErr(err, key)

	return true
}

func (agent *Agent) worker() {
	for agent.processNextWorkItem() {
	}
}

func (agent *Agent) Run(workers int, stopCh <-chan struct{}) {
	logger := agent.log
	logger.Info("starting")

	defer utilruntime.HandleCrash()

	if !cache.WaitForCacheSync(stopCh, agent.apInformerSynced) {
		logger.Error(fmt.Errorf("failed to sync informer cache"), "cache.WaitForCacheSync()")
		return
	}

	agent.apInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    agent.addArmorProfile,
		DeleteFunc: agent.deleteArmorProfile,
		UpdateFunc: agent.updateArmorProfile,
	})

	for i := 0; i < workers; i++ {
		go wait.Until(agent.worker, time.Second, stopCh)
	}

	// Run bpf enforcer if BPF LSM is supported.
	if agent.bpfLsmSupported {
		go agent.bpfEnforcer.Run(stopCh)
	}

	// Run auditor to record violation behaviors
	go agent.auditor.Run(stopCh)

	// Run runtime monitor to watch container events and send them to subscribers
	go agent.monitor.Run(stopCh)

	// Wait for all existing ArmorProfile objects have been processed.
	if agent.existingApCount > 0 {
		agent.waitExistingApSync.Wait()
		// Gather all existing target containers and send them to subscribers
		err := agent.monitor.CollectExistingTargetContainers()
		if err != nil {
			logger.Error(err, "CollectExistingTargetContainers() failed")
		}
	}

	<-stopCh
}

func (agent *Agent) unloadAppArmorProfiles() {
	// Use the informer snapshot, never a global scan of kernel profiles.
	var keys []types.NamespacedName
	for _, obj := range agent.apInformer.Informer().GetStore().List() {
		ap := obj.(*varmor.ArmorProfile)
		if ap.Name == ap.Spec.Profile.Name && varmortypes.GetEnforcerType(ap.Spec.Profile.Enforcer)&varmortypes.AppArmor != 0 {
			keys = append(keys, types.NamespacedName{Namespace: ap.Namespace, Name: ap.Name})
		}
	}
	if err := agent.appArmorStore.UnloadAll(keys); err != nil {
		agent.log.Error(err, "unload AppArmor profiles")
	}
}

func (agent *Agent) CleanUp() {
	agent.log.Info("cleaning up")
	agent.SetAgentUnready()
	agent.queue.ShutDown()
	agent.monitor.Close()
	agent.auditor.Close()

	if agent.enableBehaviorModeling {
		agent.ptracer.Close()
	}

	if agent.appArmorSupported && agent.unloadAllAaProfiles {
		agent.unloadAppArmorProfiles()
	}

	if agent.removeAllSeccompProfiles {
		agent.log.WithName("SECCOMP-ENFORCER").Info("remove all Seccomp profiles")
		varmorseccomp.RemoveAllSeccompProfiles(agent.seccompProfileDir)
	}

	if agent.bpfLsmSupported {
		agent.bpfEnforcer.Close()
	}
}
