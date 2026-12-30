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
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	authnv1 "k8s.io/api/authentication/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	authnclientv1 "k8s.io/client-go/kubernetes/typed/authentication/v1"
)

// Bound the entire retry sequence below the status server's 35s write timeout.
const agentReviewTimeout = 30 * time.Second

// Both report routes share one group. A cancelled request stops waiting without
// cancelling a TokenReview that other reports still need.
type agentTokenReviews struct {
	client   authnclientv1.TokenReviewInterface
	username string
	cache    *TokenCache

	mu      sync.Mutex
	pending map[string]*reviewWaiters
	group   singleflight.Group
}

type reviewWaiters struct {
	ctx    context.Context
	cancel context.CancelFunc
	count  int
}

func (r *agentTokenReviews) check(ctx context.Context, token string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	key := hashToken(token)
	if allowed, found := r.cache.getByKey(key); found {
		return allowed, nil
	}

	// Register and leave under the same lock so a new caller cannot join an
	// abandoned flight. Never hold the lock during the API call or backoff.
	r.mu.Lock()
	w := r.pending[key]
	if w == nil {
		shared, cancel := context.WithCancel(context.Background())
		w = &reviewWaiters{ctx: shared, cancel: cancel}
		r.pending[key] = w
	}
	w.count++
	result := r.group.DoChan(key, func() (any, error) {
		// Another review may have finished between the initial miss and DoChan.
		if allowed, found := r.cache.lookup(key); found {
			return allowed, nil
		}
		return r.review(w.ctx, key, token)
	})
	r.mu.Unlock()

	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		w.count--
		if w.count == 0 {
			w.cancel()
			delete(r.pending, key)
			r.group.Forget(key)
		}
	}()

	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case res := <-result:
		return res.Val == true, res.Err
	}
}

func (r *agentTokenReviews) review(parent context.Context, key, token string) (bool, error) {
	ctx, cancel := context.WithTimeout(parent, agentReviewTimeout)
	defer cancel()
	backoff := wait.Backoff{Steps: 3, Duration: 500 * time.Millisecond, Factor: 2, Jitter: 0.1}
	var result *authnv1.TokenReview
	err := wait.ExponentialBackoffWithContext(ctx, backoff, func(ctx context.Context) (bool, error) {
		var err error
		result, err = r.client.Create(ctx, &authnv1.TokenReview{
			Spec: authnv1.TokenReviewSpec{Token: token, Audiences: []string{managerAudience}},
		}, metav1.CreateOptions{})
		// A rejected review request is a Manager error, not an Agent denial.
		// Retrying the same request cannot fix credentials, RBAC or validation.
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
			apierrors.IsUnauthorized(err) || apierrors.IsForbidden(err) ||
			apierrors.IsBadRequest(err) || apierrors.IsInvalid(err) {
			return false, err
		}
		return err == nil, nil
	})
	if err != nil {
		return false, err
	}
	if result == nil {
		return false, errors.New("empty TokenReview response")
	}
	// An incomplete review must not turn into a cached denial.
	if result.Status.Error != "" {
		return false, nil
	}

	allowed := isAgentToken(result.Status, r.username)
	// Serialize publication with last-waiter cancellation. A late response
	// from a forgotten flight must not overwrite a newer decision.
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	r.cache.setByKey(key, allowed)
	return allowed, nil
}
