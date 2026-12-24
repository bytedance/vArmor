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
	"sync"
)

// Each controller owns an executor for its leadership term. A key stays
// present while its worker is running, even when no other tasks are queued.
type workloadUpdateExecutor struct {
	ctx     context.Context
	mu      sync.Mutex
	pending map[string][]func(context.Context)
}

func newWorkloadUpdateExecutor(ctx context.Context) *workloadUpdateExecutor {
	return &workloadUpdateExecutor{ctx: ctx, pending: make(map[string][]func(context.Context))}
}

func (e *workloadUpdateExecutor) submit(key string, task func(context.Context)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ctx.Err() != nil {
		return
	}

	// Enqueue before returning to the controller so scheduling cannot
	// reorder submissions. Only the first submission starts a worker.
	queue, running := e.pending[key]
	e.pending[key] = append(queue, task)
	if !running {
		go e.run(key)
	}
}

func (e *workloadUpdateExecutor) run(key string) {
	for {
		e.mu.Lock()
		queue := e.pending[key]
		if len(queue) == 0 || e.ctx.Err() != nil {
			delete(e.pending, key)
			e.mu.Unlock()
			return
		}
		task := queue[0]
		queue[0] = nil // Release completed closures as the queue drains.
		e.pending[key] = queue[1:]
		e.mu.Unlock()

		task(e.ctx)
	}
}
