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
	"sync"
	"testing"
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
	agentUsername = "system:serviceaccount:security:custom-agent"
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
		"wrong namespace":  func(s *authnv1.TokenReviewStatus) { s.User.Username = "system:serviceaccount:other:custom-agent" },
		"wrong account":    func(s *authnv1.TokenReviewStatus) { s.User.Username = "system:serviceaccount:security:other" },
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
		require.Equal(t, []string{"varmor-manager"}, review.Spec.Audiences)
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
			t.Fatalf("unexpected token")
		}
		return true, review, nil
	})

	cache := NewTokenCache(time.Minute, logr.Discard())
	router := gin.New()
	check := CheckAgentToken(client.AuthenticationV1(), true, agentUsername, cache)
	ok := func(c *gin.Context) { c.Status(http.StatusNoContent) }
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
	cache := NewTokenCache(time.Minute, logr.Discard())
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
