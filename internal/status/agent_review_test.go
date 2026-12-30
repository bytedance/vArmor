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
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	authnv1 "k8s.io/api/authentication/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	authnclientv1 "k8s.io/client-go/kubernetes/typed/authentication/v1"
)

// Use a context-aware stub so overlapping requests are not serialized by the
// client-go fake's reactor lock.
type reviewStub struct {
	authnclientv1.AuthenticationV1Interface
	authnclientv1.TokenReviewInterface
	create func(context.Context, string) (*authnv1.TokenReview, error)
}

func (s *reviewStub) TokenReviews() authnclientv1.TokenReviewInterface { return s }

func (s *reviewStub) Create(ctx context.Context, tr *authnv1.TokenReview, _ metav1.CreateOptions) (*authnv1.TokenReview, error) {
	return s.create(ctx, tr.Spec.Token)
}

func reportSender(client *reviewStub, cache *TokenCache) func(context.Context, string, string) int {
	router := gin.New()
	check := CheckAgentToken(client, true, agentUsername, cache)
	for _, path := range []string{"/status", "/data"} {
		router.POST(path, check, func(c *gin.Context) { c.Status(http.StatusNoContent) })
	}
	return func(ctx context.Context, path, token string) int {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, path, nil)
		req.Header.Set("Token", token)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w.Code
	}
}

func TestCheckAgentToken_SharedReview(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		cache := NewTokenCache(logr.Discard())
		send := reportSender(&reviewStub{create: func(ctx context.Context, token string) (*authnv1.TokenReview, error) {
			calls.Add(1)
			if token == "other" {
				return &authnv1.TokenReview{}, nil
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				return &authnv1.TokenReview{Status: validAgentReview()}, nil
			}
		}}, cache)
		first, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan int, 1)
		go func() { done <- send(first, "/status", "same") }()
		synctest.Wait()
		const followers = 32
		results := make(chan int, followers)
		for range followers {
			go func() { results <- send(t.Context(), "/data", "same") }()
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		require.Len(t, done, 1)
		require.Equal(t, http.StatusRequestTimeout, <-done)
		require.Empty(t, results)
		require.Equal(t, int32(1), calls.Load())
		require.Equal(t, http.StatusUnauthorized, send(t.Context(), "/status", "other"))
		close(release)
		for range followers {
			require.Equal(t, http.StatusNoContent, <-results)
		}
		require.Equal(t, http.StatusNoContent, send(t.Context(), "/status", "same"))
		require.Equal(t, int32(2), calls.Load())
		require.Equal(t, 2, cache.Size())
		require.Equal(t, TokenCacheMetrics{hits: 1, misses: followers + 2}, cache.GetMetrics())
	})
}

func TestCheckAgentToken_CancelDuringBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		cache := NewTokenCache(logr.Discard())
		send := reportSender(&reviewStub{create: func(context.Context, string) (*authnv1.TokenReview, error) {
			calls.Add(1)
			return nil, errors.New("unavailable")
		}}, cache)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan int, 1)
		go func() { done <- send(ctx, "/status", "token") }()
		synctest.Wait()
		require.Equal(t, int32(1), calls.Load())
		cancel()
		synctest.Wait()
		require.Len(t, done, 1)
		require.Equal(t, http.StatusRequestTimeout, <-done)
		require.Equal(t, http.StatusRequestTimeout, send(ctx, "/data", "token"))
		time.Sleep(3 * time.Second)
		require.Equal(t, int32(1), calls.Load())
		require.Zero(t, cache.Size())
	})
}

func TestCheckAgentToken_AbandonedReview(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var calls atomic.Int32
		cache := NewTokenCache(logr.Discard())
		send := reportSender(&reviewStub{create: func(ctx context.Context, token string) (*authnv1.TokenReview, error) {
			if calls.Add(1) == 1 {
				<-ctx.Done()
				<-release // A late success must not overwrite the next denial.
				return &authnv1.TokenReview{Status: validAgentReview()}, nil
			}
			return &authnv1.TokenReview{}, nil
		}}, cache)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan int, 1)
		go func() { done <- send(ctx, "/status", "token") }()
		synctest.Wait()
		cancel()
		synctest.Wait()
		require.Len(t, done, 1)
		require.Equal(t, http.StatusRequestTimeout, <-done)
		require.Equal(t, http.StatusUnauthorized, send(t.Context(), "/data", "token"))
		close(release)
		synctest.Wait()
		require.Equal(t, http.StatusUnauthorized, send(t.Context(), "/status", "token"))
		require.Equal(t, int32(2), calls.Load())
	})
}

func TestCheckAgentToken_SharedFailures(t *testing.T) {
	for _, tc := range []struct {
		name               string
		err                error
		wantCode, attempts int
	}{
		{"denied", nil, http.StatusUnauthorized, 1},
		{"unavailable", errors.New("unavailable"), http.StatusInternalServerError, 3},
		{"throttled", apierrors.NewTooManyRequests("busy", 0), http.StatusInternalServerError, 3},
		{"forbidden", apierrors.NewForbidden(schema.GroupResource{Resource: "tokenreviews"}, "", errors.New("denied")), http.StatusInternalServerError, 1},
		{"unauthorized", apierrors.NewUnauthorized("manager credentials rejected"), http.StatusInternalServerError, 1},
		{"bad request", apierrors.NewBadRequest("malformed review"), http.StatusInternalServerError, 1},
		{"invalid", apierrors.NewInvalid(schema.GroupKind{Kind: "TokenReview"}, "", nil), http.StatusInternalServerError, 1},
		{"cancelled", context.Canceled, http.StatusInternalServerError, 1},
		{"deadline", context.DeadlineExceeded, http.StatusInternalServerError, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls atomic.Int32
				cache := NewTokenCache(logr.Discard())
				cache.Set("token", true)
				time.Sleep(positiveTokenCacheTTL)
				release := make(chan struct{})
				send := reportSender(&reviewStub{create: func(context.Context, string) (*authnv1.TokenReview, error) {
					calls.Add(1)
					<-release
					return &authnv1.TokenReview{}, tc.err
				}}, cache)
				results := make(chan int, 2)
				for _, path := range []string{"/data", "/status"} {
					go func() { results <- send(t.Context(), path, "token") }()
				}
				synctest.Wait()
				close(release)
				require.Equal(t, tc.wantCode, <-results)
				require.Equal(t, tc.wantCode, <-results)
				require.EqualValues(t, tc.attempts, calls.Load())
				allowed, found := cache.Get("token")
				require.False(t, allowed)
				require.Equal(t, tc.err == nil, found)
			})
		})
	}
}

func TestCheckAgentToken_SharedTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		cache := NewTokenCache(logr.Discard())
		send := reportSender(&reviewStub{create: func(ctx context.Context, token string) (*authnv1.TokenReview, error) {
			if calls.Add(1) == 1 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return &authnv1.TokenReview{Status: validAgentReview()}, nil
		}}, cache)
		start := time.Now()
		require.Equal(t, http.StatusInternalServerError, send(t.Context(), "/status", "token"))
		require.Equal(t, agentReviewTimeout, time.Since(start))
		require.Zero(t, cache.Size())
		require.Equal(t, http.StatusNoContent, send(t.Context(), "/status", "token"))
		require.Equal(t, int32(2), calls.Load())
	})
}

func TestCheckAgentToken_EmptyReview(t *testing.T) {
	cache := NewTokenCache(logr.Discard())
	send := reportSender(&reviewStub{create: func(context.Context, string) (*authnv1.TokenReview, error) {
		return nil, nil
	}}, cache)
	require.Equal(t, http.StatusInternalServerError, send(t.Context(), "/status", "token"))
	require.Zero(t, cache.Size())
}
