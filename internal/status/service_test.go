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

package status

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authnv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

const (
	agentUsername = "system:serviceaccount:security:varmor-agent"
	podNameKey    = "authentication.kubernetes.io/pod-name"
	podUIDKey     = "authentication.kubernetes.io/pod-uid"
)

func validAgentReview() authnv1.TokenReviewStatus {
	return authnv1.TokenReviewStatus{
		Authenticated: true,
		Audiences:     []string{"varmor-manager"},
		User: authnv1.UserInfo{
			Username: agentUsername,
			Extra: map[string]authnv1.ExtraValue{
				podNameKey: {"agent-abcde"},
				podUIDKey:  {"pod-uid"},
			},
		},
	}
}

func TestIsAgentToken(t *testing.T) {
	valid := validAgentReview()
	require.True(t, isAgentToken(valid, agentUsername))
	require.False(t, isAgentToken(valid, ""))
	valid.Audiences = []string{"another", "varmor-manager"}
	require.True(t, isAgentToken(valid, agentUsername))

	for name, change := range map[string]func(*authnv1.TokenReviewStatus){
		"unauthenticated":  func(s *authnv1.TokenReviewStatus) { s.Authenticated = false },
		"no audience":      func(s *authnv1.TokenReviewStatus) { s.Audiences = nil },
		"wrong audience":   func(s *authnv1.TokenReviewStatus) { s.Audiences = []string{"varmor-manager-other"} },
		"wrong namespace":  func(s *authnv1.TokenReviewStatus) { s.User.Username = "system:serviceaccount:other:varmor-agent" },
		"wrong account":    func(s *authnv1.TokenReviewStatus) { s.User.Username = "system:serviceaccount:security:custom-agent" },
		"manager account":  func(s *authnv1.TokenReviewStatus) { s.User.Username = "system:serviceaccount:security:varmor-manager" },
		"unbound":          func(s *authnv1.TokenReviewStatus) { s.User.Extra = nil },
		"missing pod name": func(s *authnv1.TokenReviewStatus) { delete(s.User.Extra, podNameKey) },
		"missing pod UID":  func(s *authnv1.TokenReviewStatus) { delete(s.User.Extra, podUIDKey) },
		"empty pod name":   func(s *authnv1.TokenReviewStatus) { s.User.Extra[podNameKey] = []string{""} },
		"empty pod UID":    func(s *authnv1.TokenReviewStatus) { s.User.Extra[podUIDKey] = []string{""} },
		"multiple names":   func(s *authnv1.TokenReviewStatus) { s.User.Extra[podNameKey] = []string{"a", "b"} },
		"multiple UIDs":    func(s *authnv1.TokenReviewStatus) { s.User.Extra[podUIDKey] = []string{"a", "b"} },
	} {
		t.Run(name, func(t *testing.T) {
			s := validAgentReview()
			change(&s)
			assert.False(t, isAgentToken(s, agentUsername))
		})
	}
}

func TestCheckAgentToken(t *testing.T) {
	client := fake.NewSimpleClientset()
	client.PrependReactor("create", "tokenreviews", func(action ktesting.Action) (bool, runtime.Object, error) {
		review := action.(ktesting.CreateAction).GetObject().(*authnv1.TokenReview)
		assert.Equal(t, []string{"varmor-manager"}, review.Spec.Audiences)
		review.Status = validAgentReview()
		switch review.Spec.Token {
		case "other":
			review.Status.User.Username = "system:serviceaccount:security:other"
		case "incomplete":
			review.Status.Error = "could not check token"
		case "unavailable":
			return true, nil, errors.New("review failed")
		case "valid":
		default:
			t.Error("unexpected token")
			return true, nil, errors.New("unexpected token")
		}
		return true, review, nil
	})

	cache := NewTokenCache(logr.Discard())
	router := gin.New()
	check := CheckAgentToken(client.AuthenticationV1(), true, agentUsername, cache)
	ok := func(c *gin.Context) {
		assert.Empty(t, c.Request.Header.Values("Token"))
		c.Status(http.StatusNoContent)
	}
	router.POST("/report", check, ok)
	router.POST("/local", CheckAgentToken(nil, false, "", nil), ok)
	send := func(path, token string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("Token", token)
		router.ServeHTTP(w, req)
		return w.Code
	}
	require.Equal(t, http.StatusNoContent, send("/local", ""))
	require.Equal(t, http.StatusNoContent, send("/local", "local-token"))
	require.Equal(t, http.StatusUnauthorized, send("/report", ""))
	require.Empty(t, client.Actions())
	for range 2 {
		require.Equal(t, http.StatusUnauthorized, send("/report", "other"))
		require.Equal(t, http.StatusNoContent, send("/report", "valid"))
	}
	require.Len(t, client.Actions(), 2, "cache both complete decisions")
	require.Equal(t, http.StatusUnauthorized, send("/report", "incomplete"))
	require.Equal(t, 2, cache.Size(), "incomplete review must not be cached")
	require.Equal(t, http.StatusInternalServerError, send("/report", "unavailable"))
	_, found := cache.Get("unavailable")
	require.False(t, found, "a failed review is not an authentication decision")
}

func TestTokenCacheConcurrentHits(t *testing.T) {
	cache := NewTokenCache(logr.Discard())
	cache.Set("valid", true)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			allowed, found := cache.Get("valid")
			assert.True(t, allowed && found)
		})
	}
	wg.Wait()
	assert.Equal(t, uint64(16), cache.GetMetrics().hits)
}

func TestCheckAgentToken_RechecksExpiredDecisions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := fake.NewSimpleClientset()
		allowed := true
		client.PrependReactor("create", "tokenreviews", func(action ktesting.Action) (bool, runtime.Object, error) {
			status := validAgentReview()
			status.Authenticated = allowed
			return true, &authnv1.TokenReview{Status: status}, nil
		})
		cache := NewTokenCache(logr.Discard())
		router := gin.New()
		router.POST("/report", CheckAgentToken(client.AuthenticationV1(), true, agentUsername, cache),
			func(c *gin.Context) { c.Status(http.StatusNoContent) })
		check := func(wantCode, wantReviews int) {
			t.Helper()
			req := httptest.NewRequest(http.MethodPost, "/report", nil)
			req.Header.Set("Token", "agent-token")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			require.Equal(t, wantCode, w.Code)
			require.Len(t, client.Actions(), wantReviews)
		}

		// A cache hit must not extend either lifetime. No cleanup loop runs here.
		check(http.StatusNoContent, 1)
		allowed = false
		time.Sleep(6*time.Hour - time.Nanosecond)
		check(http.StatusNoContent, 1)
		time.Sleep(time.Nanosecond)
		check(http.StatusUnauthorized, 2)

		allowed = true
		time.Sleep(10*time.Minute - time.Nanosecond)
		check(http.StatusUnauthorized, 2)
		time.Sleep(time.Nanosecond)
		check(http.StatusNoContent, 3)
		require.Equal(t, TokenCacheMetrics{hits: 2, misses: 3, evicts: 2}, cache.GetMetrics())
	})
}

func TestTokenCache_BackgroundCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache := NewTokenCache(logr.Discard())
		stop := make(chan struct{})
		defer close(stop)
		cache.StartCleanup(stop)
		synctest.Wait()
		cache.Set("allowed", true)
		cache.Set("denied", false)
		time.Sleep(time.Minute)
		cache.Set("later denial", false)

		// Observe resident entries without calling Get, which also evicts.
		time.Sleep(9 * time.Minute)
		synctest.Wait()
		require.Equal(t, 2, cache.Size())
		time.Sleep(5*time.Minute - time.Nanosecond)
		require.Equal(t, 2, cache.Size())
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		require.Equal(t, 1, cache.Size())
		require.Equal(t, uint64(2), cache.GetMetrics().evicts)
		allowed, found := cache.Get("allowed")
		require.True(t, found && allowed)
	})
}

func TestTokenCache_ConcurrentCleanupAndRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache := NewTokenCache(logr.Discard())
		const agents = 1000
		for i := range agents {
			cache.Set(strconv.Itoa(i), false)
		}
		time.Sleep(10 * time.Minute)

		// Sweep expired denials while new reviews replace them with approvals.
		go cache.cleanup()
		for i := range agents {
			cache.Set(strconv.Itoa(i), true)
		}
		synctest.Wait()
		for i := range agents {
			allowed, found := cache.Get(strconv.Itoa(i))
			require.True(t, found && allowed, "lost refreshed decision for agent %d", i)
		}
	})
}
