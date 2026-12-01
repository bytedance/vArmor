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

// Package policycacher caches the VarmorPolicy and VarmorClusterPolicy objects for the admission webhook
package policycacher

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/retry"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	varmorconfig "github.com/bytedance/vArmor/internal/config"
	varmorprofile "github.com/bytedance/vArmor/internal/profile"
	varmortypes "github.com/bytedance/vArmor/internal/types"
	varmorinterface "github.com/bytedance/vArmor/pkg/client/clientset/versioned/typed/varmor/v1beta1"
	varmorinformer "github.com/bytedance/vArmor/pkg/client/informers/externalversions/varmor/v1beta1"
	varmorlister "github.com/bytedance/vArmor/pkg/client/listers/varmor/v1beta1"
)

type PolicyCacher struct {
	profiles                 varmorinterface.ArmorProfilesGetter
	mutex                    sync.RWMutex
	vcpInformer              varmorinformer.VarmorClusterPolicyInformer
	vcpLister                varmorlister.VarmorClusterPolicyLister
	vcpInformerSynced        cache.InformerSynced
	vpInformer               varmorinformer.VarmorPolicyInformer
	vpLister                 varmorlister.VarmorPolicyLister
	vpInformerSynced         cache.InformerSynced
	ClusterPolicyTargets     map[string]varmor.Target
	ClusterPolicyEnforcer    map[string]string
	ClusterPolicyMode        map[string]varmor.VarmorPolicyMode
	ClusterPolicyProxyConfig map[string]*varmor.NetworkProxyConfig
	PolicyTargets            map[string]varmor.Target
	PolicyEnforcer           map[string]string
	PolicyMode               map[string]varmor.VarmorPolicyMode
	PolicyProxyConfig        map[string]*varmor.NetworkProxyConfig
	// Before a disabled update, remember the active enforcer for validating recovery.
	// Informer keys are "namespace/name" for policies and "name" for cluster policies.
	enforcerBeforeDisable map[string]string
	log                   logr.Logger
}

func NewPolicyCacher(
	profiles varmorinterface.ArmorProfilesGetter,
	vcpInformer varmorinformer.VarmorClusterPolicyInformer,
	vpInformer varmorinformer.VarmorPolicyInformer,
	log logr.Logger) (*PolicyCacher, error) {

	cacher := PolicyCacher{
		profiles:                 profiles,
		vcpInformer:              vcpInformer,
		vcpLister:                vcpInformer.Lister(),
		vcpInformerSynced:        vcpInformer.Informer().HasSynced,
		vpInformer:               vpInformer,
		vpLister:                 vpInformer.Lister(),
		vpInformerSynced:         vpInformer.Informer().HasSynced,
		ClusterPolicyTargets:     make(map[string]varmor.Target),
		ClusterPolicyEnforcer:    make(map[string]string),
		ClusterPolicyMode:        make(map[string]varmor.VarmorPolicyMode),
		ClusterPolicyProxyConfig: make(map[string]*varmor.NetworkProxyConfig),
		PolicyTargets:            make(map[string]varmor.Target),
		PolicyEnforcer:           make(map[string]string),
		PolicyMode:               make(map[string]varmor.VarmorPolicyMode),
		PolicyProxyConfig:        make(map[string]*varmor.NetworkProxyConfig),
		enforcerBeforeDisable:    make(map[string]string),
		log:                      log,
	}

	return &cacher, nil
}

func (c *PolicyCacher) addVarmorClusterPolicy(obj interface{}) {
	logger := c.log.WithName("addVarmorClusterPolicy()")
	vcp := obj.(*varmor.VarmorClusterPolicy)
	key, err := cache.MetaNamespaceKeyFunc(vcp)
	if err != nil {
		logger.Error(err, "cache.MetaNamespaceKeyFunc()")
		return
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.ClusterPolicyTargets[key] = vcp.Spec.DeepCopy().Target
	delete(c.enforcerBeforeDisable, key)
	c.ClusterPolicyEnforcer[key] = vcp.Spec.Policy.Enforcer
	c.ClusterPolicyMode[key] = vcp.Spec.Policy.Mode
	c.ClusterPolicyProxyConfig[key] = vcp.Spec.Policy.DeepCopy().NetworkProxyConfig
}

func (c *PolicyCacher) updateVarmorClusterPolicy(oldObj, newObj interface{}) {
	logger := c.log.WithName("updateVarmorClusterPolicy()")
	vcp := newObj.(*varmor.VarmorClusterPolicy)
	// A relist can report a replacement under the same key as an update.
	if oldObj.(*varmor.VarmorClusterPolicy).UID != vcp.UID {
		c.addVarmorClusterPolicy(vcp)
		return
	}
	key, err := cache.MetaNamespaceKeyFunc(vcp)
	if err != nil {
		logger.Error(err, "cache.MetaNamespaceKeyFunc()")
		return
	}
	if err := c.restoreEnforcerBeforeDisable(c.ClusterPolicyEnforcer, key, vcp, vcp.Spec.Policy.Enforcer); err != nil {
		logger.Error(err, "failed to recover enforcer from ArmorProfile", "policy", key)
		return
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if !c.updateEnforcer(c.ClusterPolicyEnforcer, key, vcp.Spec.Policy.Enforcer) {
		return
	}
	c.ClusterPolicyMode[key] = vcp.Spec.Policy.Mode
	// Handle nil transitions explicitly, then update only mutable proxy
	// config fields (MITM, Resources). ProxyUID, ProxyPort, ProxyAdminPort
	// are immutable after creation and must not be overwritten — they are
	// baked into each Pod's iptables rules at init time.
	newProxyConfig := vcp.Spec.Policy.NetworkProxyConfig
	cachedProxyConfig := c.ClusterPolicyProxyConfig[key]
	switch {
	case cachedProxyConfig == nil && newProxyConfig != nil:
		// Proxy config was added during the update: cache a full copy.
		c.ClusterPolicyProxyConfig[key] = newProxyConfig.DeepCopy()
	case cachedProxyConfig != nil && newProxyConfig == nil:
		// Proxy config was removed during the update: drop the cached entry.
		c.ClusterPolicyProxyConfig[key] = nil
	default:
		updateProxyConfigMutableFields(cachedProxyConfig, newProxyConfig)
	}
}

func (c *PolicyCacher) deleteVarmorClusterPolicy(obj interface{}) {
	logger := c.log.WithName("deleteVarmorClusterPolicy()")
	vcp := obj.(*varmor.VarmorClusterPolicy)
	key, err := cache.MetaNamespaceKeyFunc(vcp)
	if err != nil {
		logger.Error(err, "cache.MetaNamespaceKeyFunc()")
		return
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	delete(c.ClusterPolicyTargets, key)
	delete(c.enforcerBeforeDisable, key)
	delete(c.ClusterPolicyEnforcer, key)
	delete(c.ClusterPolicyMode, key)
	delete(c.ClusterPolicyProxyConfig, key)
}

func (c *PolicyCacher) addVarmorPolicy(obj interface{}) {
	logger := c.log.WithName("addVarmorPolicy()")
	vp := obj.(*varmor.VarmorPolicy)
	key, err := cache.MetaNamespaceKeyFunc(vp)
	if err != nil {
		logger.Error(err, "cache.MetaNamespaceKeyFunc()")
		return
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.PolicyTargets[key] = vp.Spec.DeepCopy().Target
	delete(c.enforcerBeforeDisable, key)
	c.PolicyEnforcer[key] = vp.Spec.Policy.Enforcer
	c.PolicyMode[key] = vp.Spec.Policy.Mode
	c.PolicyProxyConfig[key] = vp.Spec.Policy.DeepCopy().NetworkProxyConfig
}

func (c *PolicyCacher) updateVarmorPolicy(oldObj, newObj interface{}) {
	logger := c.log.WithName("updateVarmorPolicy()")
	vp := newObj.(*varmor.VarmorPolicy)
	// A relist can report a replacement under the same key as an update.
	if oldObj.(*varmor.VarmorPolicy).UID != vp.UID {
		c.addVarmorPolicy(vp)
		return
	}
	key, err := cache.MetaNamespaceKeyFunc(vp)
	if err != nil {
		logger.Error(err, "cache.MetaNamespaceKeyFunc()")
		return
	}
	if err := c.restoreEnforcerBeforeDisable(c.PolicyEnforcer, key, vp, vp.Spec.Policy.Enforcer); err != nil {
		logger.Error(err, "failed to recover enforcer from ArmorProfile", "policy", key)
		return
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if !c.updateEnforcer(c.PolicyEnforcer, key, vp.Spec.Policy.Enforcer) {
		return
	}
	c.PolicyMode[key] = vp.Spec.Policy.Mode
	// Handle nil transitions explicitly, then update only mutable proxy
	// config fields (MITM, Resources). ProxyUID, ProxyPort, ProxyAdminPort
	// are immutable after creation and must not be overwritten.
	newProxyConfig := vp.Spec.Policy.NetworkProxyConfig
	cachedProxyConfig := c.PolicyProxyConfig[key]
	switch {
	case cachedProxyConfig == nil && newProxyConfig != nil:
		// Proxy config was added during the update: cache a full copy.
		c.PolicyProxyConfig[key] = newProxyConfig.DeepCopy()
	case cachedProxyConfig != nil && newProxyConfig == nil:
		// Proxy config was removed during the update: drop the cached entry.
		c.PolicyProxyConfig[key] = nil
	default:
		updateProxyConfigMutableFields(cachedProxyConfig, newProxyConfig)
	}
}

func (c *PolicyCacher) deleteVarmorPolicy(obj interface{}) {
	logger := c.log.WithName("deleteVarmorPolicy()")
	vp := obj.(*varmor.VarmorPolicy)
	key, err := cache.MetaNamespaceKeyFunc(vp)
	if err != nil {
		logger.Error(err, "cache.MetaNamespaceKeyFunc()")
		return
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	delete(c.PolicyTargets, key)
	delete(c.enforcerBeforeDisable, key)
	delete(c.PolicyEnforcer, key)
	delete(c.PolicyMode, key)
	delete(c.PolicyProxyConfig, key)
}

// restoreEnforcerBeforeDisable recovers a cold cache's baseline before a disabled
// policy becomes eligible for matching. Each informer delivers events in order
// to its handler, so the same policy cannot change in the cache during the GET.
func (c *PolicyCacher) restoreEnforcerBeforeDisable(enforcers map[string]string, key string, policy metav1.Object, candidate string) error {
	if varmorconfig.NetworkProxyEnforcerEnabled {
		return nil
	}
	c.mutex.RLock()
	current := enforcers[key]
	_, known := c.enforcerBeforeDisable[key]
	c.mutex.RUnlock()
	if known || !varmorconfig.NetworkProxyPolicyDisabled(current) || varmorconfig.NetworkProxyPolicyDisabled(candidate) {
		return nil
	}

	namespace := policy.GetNamespace()
	clusterScope := namespace == ""
	if clusterScope {
		namespace = varmorconfig.Namespace
	}
	name := varmorprofile.GenerateArmorProfileName(namespace, policy.GetName(), clusterScope)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var ap *varmor.ArmorProfile
	err := retry.OnError(retry.DefaultBackoff, func(err error) bool {
		return ctx.Err() == nil && !apierrors.IsNotFound(err)
	}, func() error {
		var err error
		ap, err = c.profiles.ArmorProfiles(namespace).Get(ctx, name, metav1.GetOptions{})
		return err
	})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		// Keep the entry disabled. The next policy update or informer resync retries.
		return err
	}
	// Match the policy controller's ownership check so a recreated policy
	// cannot inherit a previous owner's enforcer.
	if len(ap.OwnerReferences) == 1 && ap.OwnerReferences[0].UID == policy.GetUID() {
		c.mutex.Lock()
		c.enforcerBeforeDisable[key] = ap.Spec.Profile.Enforcer
		c.mutex.Unlock()
	}
	return nil
}

// updateEnforcer returns whether the rest of the cache entry should be updated.
// The caller holds the write lock.
func (c *PolicyCacher) updateEnforcer(enforcers map[string]string, key, candidate string) bool {
	current, exists := enforcers[key]
	if varmorconfig.NetworkProxyPolicyDisabled(candidate) {
		if exists && !varmorconfig.NetworkProxyPolicyDisabled(current) {
			c.enforcerBeforeDisable[key] = current
		}
		// Hide this policy from matching, retaining the last active mode and proxy config.
		enforcers[key] = candidate
		return false
	}

	if varmorconfig.NetworkProxyPolicyDisabled(current) {
		current, exists = c.enforcerBeforeDisable[key]
	}
	next := varmortypes.GetEnforcerType(candidate)
	if next == varmortypes.Unknown {
		return false
	}
	if exists {
		previous := varmortypes.GetEnforcerType(current)
		if previous == varmortypes.Unknown || !varmortypes.RetainsRequiredEnforcers(previous, next) {
			return false
		}
	}

	delete(c.enforcerBeforeDisable, key)
	enforcers[key] = candidate
	return true
}

// updateProxyConfigMutableFields selectively updates only the mutable fields
// (MITM, Resources) of the cached NetworkProxyConfig from the new spec.
// Immutable fields (ProxyUID, ProxyPort, ProxyAdminPort) are preserved from
// the original add-time snapshot.
func updateProxyConfigMutableFields(cached *varmor.NetworkProxyConfig, updated *varmor.NetworkProxyConfig) {
	if cached == nil || updated == nil {
		return
	}
	if updated.MITM != nil {
		cached.MITM = updated.MITM.DeepCopy()
	} else {
		cached.MITM = nil
	}
	if updated.Resources != nil {
		cached.Resources = updated.Resources.DeepCopy()
	} else {
		cached.Resources = nil
	}
}

// PolicyEntry provides one consistent view for the duration of a target iteration callback.
type PolicyEntry struct {
	Target      varmor.Target
	Enforcer    string
	Mode        varmor.VarmorPolicyMode
	ProxyConfig *varmor.NetworkProxyConfig
}

// SnapshotClusterPolicyEnforcers returns copies of the cluster-scoped enforcer
// and mode maps taken under the read lock. Callers can iterate the returned
// maps without holding the lock, which avoids racing the informer handlers that
// mutate ClusterPolicyEnforcer / ClusterPolicyMode (add/update/delete). This is
// preferred over exposing the maps directly: the propagator's per-entry work
// performs blocking apiserver I/O, which must not run while the cacher lock is
// held. It is safe to call from multiple goroutines.
func (c *PolicyCacher) SnapshotClusterPolicyEnforcers() (map[string]string, map[string]varmor.VarmorPolicyMode) {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	enforcers := make(map[string]string, len(c.ClusterPolicyEnforcer))
	for k, v := range c.ClusterPolicyEnforcer {
		enforcers[k] = v
	}
	modes := make(map[string]varmor.VarmorPolicyMode, len(c.ClusterPolicyMode))
	for k, v := range c.ClusterPolicyMode {
		modes[k] = v
	}
	return enforcers, modes
}

// RangeClusterPolicyTargets iterates over all cluster-scoped policy targets.
// It is safe to call from multiple goroutines. The lock is held during iteration,
// so the callback should not block for long.
func (c *PolicyCacher) RangeClusterPolicyTargets(fn func(key string, entry PolicyEntry) bool) {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	for key, target := range c.ClusterPolicyTargets {
		enforcer := c.ClusterPolicyEnforcer[key]
		if varmorconfig.NetworkProxyPolicyDisabled(enforcer) {
			continue
		}
		if !fn(key, PolicyEntry{Target: target, Enforcer: enforcer, Mode: c.ClusterPolicyMode[key], ProxyConfig: c.ClusterPolicyProxyConfig[key]}) {
			break
		}
	}
}

// RangePolicyTargets iterates over all namespace-scoped policy targets.
// It is safe to call from multiple goroutines. The lock is held during iteration,
// so the callback should not block for long.
func (c *PolicyCacher) RangePolicyTargets(fn func(key string, entry PolicyEntry) bool) {
	c.mutex.RLock()
	defer c.mutex.RUnlock()
	for key, target := range c.PolicyTargets {
		enforcer := c.PolicyEnforcer[key]
		if varmorconfig.NetworkProxyPolicyDisabled(enforcer) {
			continue
		}
		if !fn(key, PolicyEntry{Target: target, Enforcer: enforcer, Mode: c.PolicyMode[key], ProxyConfig: c.PolicyProxyConfig[key]}) {
			break
		}
	}
}

func (c *PolicyCacher) Run(stopCh <-chan struct{}) {
	logger := c.log
	logger.Info("starting")

	defer utilruntime.HandleCrash()

	if !cache.WaitForCacheSync(stopCh, c.vcpInformerSynced) {
		logger.Error(fmt.Errorf("failed to sync informer cache"), "cache.WaitForCacheSync()")
		return
	}

	if !cache.WaitForCacheSync(stopCh, c.vpInformerSynced) {
		logger.Error(fmt.Errorf("failed to sync informer cache"), "cache.WaitForCacheSync()")
		return
	}

	c.vcpInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    c.addVarmorClusterPolicy,
		UpdateFunc: c.updateVarmorClusterPolicy,
		DeleteFunc: c.deleteVarmorClusterPolicy,
	})

	c.vpInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    c.addVarmorPolicy,
		UpdateFunc: c.updateVarmorPolicy,
		DeleteFunc: c.deleteVarmorPolicy,
	})
}
