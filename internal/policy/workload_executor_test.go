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

package policy

import (
	"context"
	"strconv"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
)

func TestWorkloadUpdateExecutor_PolicyLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newWorkloadUpdateExecutor(t.Context())
		const key = "demo/web"
		add, cleanup := make(chan struct{}), make(chan struct{})
		var events []string
		e.submit(key, func(context.Context) {
			events = append(events, "add")
			<-add
		})
		synctest.Wait()
		e.submit(key, func(context.Context) {
			events = append(events, "delete")
			<-cleanup
		})
		e.submit(key, func(context.Context) { events = append(events, "recreate") })
		other := make(chan struct{})
		e.submit("other/web", func(context.Context) { close(other) })
		synctest.Wait()
		require.Equal(t, []string{"add"}, events)
		select {
		case <-other:
		default:
			t.Fatal("another policy was blocked by the pending batch")
		}

		close(add)
		synctest.Wait()
		require.Equal(t, []string{"add", "delete"}, events)
		// Submissions during cleanup must join the existing queue.
		e.submit(key, func(context.Context) { events = append(events, "last") })
		synctest.Wait()
		require.Equal(t, []string{"add", "delete"}, events)
		close(cleanup)
		synctest.Wait()
		require.Equal(t, []string{"add", "delete", "recreate", "last"}, events)
		require.Empty(t, e.pending)
	})
}

func TestWorkloadUpdateExecutor_ReleaseKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newWorkloadUpdateExecutor(t.Context())
		var counts [256]int
		for i := range counts {
			for range 3 {
				e.submit(strconv.Itoa(i), func(context.Context) { counts[i]++ })
			}
		}
		synctest.Wait()
		for _, count := range counts {
			require.Equal(t, 3, count)
		}
		require.Empty(t, e.pending)
	})
}

func TestWorkloadUpdateExecutor_LeadershipLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		e := newWorkloadUpdateExecutor(ctx)
		var started, stopped bool
		e.submit("policy", func(ctx context.Context) {
			started = true
			<-ctx.Done()
			stopped = true
		})
		synctest.Wait()
		require.True(t, started)
		unexpected := func(context.Context) { t.Error("ran a task after cancellation") }
		e.submit("policy", unexpected)
		cancel()
		e.submit("other", unexpected)
		synctest.Wait()
		require.True(t, stopped)
		require.Empty(t, e.pending)
	})
}

func TestWorkloadUpdateExecutor_ConcurrentSubmissions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newWorkloadUpdateExecutor(t.Context())
		// Each producer has a known submission order. Their interleaving
		// can vary as the worker drains the queue and releases the key.
		const producers, updates = 8, 100
		var next [producers]int
		for i := range producers {
			go func() {
				for j := range updates {
					e.submit("demo/web", func(context.Context) {
						if next[i] != j {
							t.Errorf("producer %d ran update %d, want %d", i, j, next[i])
						}
						next[i]++
					})
				}
			}()
		}
		synctest.Wait()
		for _, n := range next {
			require.Equal(t, updates, n)
		}
		require.Empty(t, e.pending)
	})
}
