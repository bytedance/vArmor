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

// Package status implements token cache for manager
package status

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
)

const (
	// Reuse successful reviews across policy rollouts, but recheck denials sooner.
	positiveTokenCacheTTL     = 6 * time.Hour
	negativeTokenCacheTTL     = 10 * time.Minute
	tokenCacheCleanupInterval = 5 * time.Minute
)

// TokenCacheEntry stores the authentication result and expiration time for a token.
type TokenCacheEntry struct {
	authenticated bool
	expires       time.Time
}

// TokenCache provides a thread-safe cache for token validation results with TTL.
// It uses SHA256 hash of the token as the cache key to avoid storing raw tokens in memory.
type TokenCache struct {
	cache   sync.Map // key: token SHA256 hash, value: *TokenCacheEntry
	log     logr.Logger
	metrics *TokenCacheMetrics
}

// TokenCacheMetrics tracks cache performance metrics.
type TokenCacheMetrics struct {
	hits   uint64
	misses uint64
	evicts uint64
}

// NewTokenCache creates a cache for completed agent authentication decisions.
func NewTokenCache(log logr.Logger) *TokenCache {
	return &TokenCache{
		log:     log,
		metrics: &TokenCacheMetrics{},
	}
}

// Get retrieves the cached authentication result for a token.
// Returns (authenticated, found) where:
//   - authenticated is true if the token was previously validated successfully
//   - found is true if the token exists in cache and has not expired
func (tc *TokenCache) Get(token string) (bool, bool) {
	return tc.getByKey(hashToken(token))
}

func (tc *TokenCache) getByKey(key string) (bool, bool) {
	allowed, found := tc.lookup(key)
	if found {
		tc.RecordHit()
	} else {
		tc.RecordMiss()
	}
	return allowed, found
}

// lookup rechecks a hashed key without counting another request.
func (tc *TokenCache) lookup(key string) (bool, bool) {
	if tc == nil {
		return false, false
	}
	value, ok := tc.cache.Load(key)
	if !ok {
		return false, false
	}

	entry := value.(*TokenCacheEntry)
	if time.Now().Before(entry.expires) {
		return entry.authenticated, true
	}

	// An expired entry requires a new TokenReview even before the next cleanup.
	if tc.cache.CompareAndDelete(key, entry) {
		tc.RecordEvict()
	}
	return false, false
}

// Set starts a fixed lifetime for this decision. Cache hits never extend it.
func (tc *TokenCache) Set(token string, authenticated bool) {
	tc.setByKey(hashToken(token), authenticated)
}

func (tc *TokenCache) setByKey(key string, authenticated bool) {
	if tc == nil {
		return
	}

	ttl := negativeTokenCacheTTL
	if authenticated {
		ttl = positiveTokenCacheTTL
	}
	entry := &TokenCacheEntry{
		authenticated: authenticated,
		expires:       time.Now().Add(ttl),
	}
	tc.cache.Store(key, entry)
}

// Delete removes a token from the cache.
func (tc *TokenCache) Delete(token string) {
	if tc == nil {
		return
	}

	key := hashToken(token)
	tc.cache.Delete(key)
}

// StartCleanup reclaims expired entries that are no longer requested.
func (tc *TokenCache) StartCleanup(stopCh <-chan struct{}) {
	if tc == nil {
		return
	}

	go func() {
		ticker := time.NewTicker(tokenCacheCleanupInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				tc.cleanup()
			case <-stopCh:
				return
			}
		}
	}()

	tc.log.Info("token cache cleanup started", "interval", tokenCacheCleanupInterval)
}

// cleanup removes all expired entries from the cache.
func (tc *TokenCache) cleanup() {
	now := time.Now()
	var evictedCount uint64

	tc.cache.Range(func(key, value interface{}) bool {
		entry := value.(*TokenCacheEntry)
		if !now.Before(entry.expires) && tc.cache.CompareAndDelete(key, entry) {
			evictedCount++
			tc.RecordEvict()
		}
		return true
	})

	if evictedCount > 0 {
		tc.log.V(2).Info("token cache cleanup", "evicted", evictedCount)
	}
}

// hashToken computes the SHA256 hash of a token for use as a cache key.
// This avoids storing raw tokens in memory for security.
func hashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

// RecordHit increments the cache hit counter.
func (tc *TokenCache) RecordHit() {
	if tc != nil && tc.metrics != nil {
		atomic.AddUint64(&tc.metrics.hits, 1)
	}
}

// RecordMiss increments the cache miss counter.
func (tc *TokenCache) RecordMiss() {
	if tc != nil && tc.metrics != nil {
		atomic.AddUint64(&tc.metrics.misses, 1)
	}
}

// RecordEvict increments the cache evict counter.
func (tc *TokenCache) RecordEvict() {
	if tc != nil && tc.metrics != nil {
		atomic.AddUint64(&tc.metrics.evicts, 1)
	}
}

// GetMetrics returns a copy of the current metrics.
func (tc *TokenCache) GetMetrics() TokenCacheMetrics {
	if tc == nil || tc.metrics == nil {
		return TokenCacheMetrics{}
	}

	return TokenCacheMetrics{
		hits:   atomic.LoadUint64(&tc.metrics.hits),
		misses: atomic.LoadUint64(&tc.metrics.misses),
		evicts: atomic.LoadUint64(&tc.metrics.evicts),
	}
}

// Size returns the approximate number of entries in the cache.
func (tc *TokenCache) Size() int {
	if tc == nil {
		return 0
	}

	size := 0
	tc.cache.Range(func(_, _ interface{}) bool {
		size++
		return true
	})
	return size
}
