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

package apparmor

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/types"
)

// CleanupLearningProfiles runs only after a completed modeling policy was
// successfully applied. Never use the global "unknown profiles" difference.
// Removing a direct child recursively removes its nested learning profiles.
// The result reports whether any learning profiles are still in use.
func (s *Store) CleanupLearningProfiles(key types.NamespacedName) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !validKey(key) {
		return false, errors.New("invalid learning profile cleanup request")
	}
	candidates, err := learningCandidates(s.securityFS, key.Name)
	if err != nil || len(candidates) == 0 {
		return false, err
	}
	if err := excludeDeclared(s.securityFS, key.Name, candidates); err != nil || len(candidates) == 0 {
		return false, err
	}
	before := len(candidates)
	if err := excludeInUse(s.procFS, key.Name, candidates); err != nil {
		return false, err
	}
	var errs []error
	for name := range candidates {
		if err := s.write(".remove", []byte(name+"\x00")); err != nil {
			errs = append(errs, fmt.Errorf("remove AppArmor learning profile: %w", err))
		}
	}
	return len(candidates) < before, errors.Join(errs...)
}

// aa_new_learning_profile creates complain children named null-<base> or
// null-<hex>. Only consider direct children of this exact, enforcing root.
func learningCandidates(fs, root string) (map[string]bool, error) {
	f, err := os.Open(filepath.Join(fs, "profiles"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names := make(map[string]bool)
	enforcing := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line == root+" (enforce)" {
			enforcing = true
			continue
		}
		name, ok := strings.CutSuffix(line, " (complain)")
		if !ok {
			continue
		}
		base, ok := strings.CutPrefix(name, root+"//null-")
		if !ok || base == "" || strings.Contains(base, "//") || strings.ContainsAny(base, "\x00\r\n") {
			continue
		}
		names[name] = true
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if !enforcing {
		return nil, errors.New("cannot confirm enforcing AppArmor root")
	}
	return names, nil
}

// Explicitly loaded profiles have apparmorfs policy directories. Kernel-created
// learning profiles appear in the flat profiles list without those directories.
// Protect entire explicit subtrees, including a user-defined null-* child.
func excludeDeclared(fs, root string, candidates map[string]bool) error {
	base := filepath.Join(fs, "policy/profiles")
	entries, err := os.ReadDir(base)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		id, ok := strings.CutPrefix(entry.Name(), root+".")
		if !ok {
			continue
		}
		if _, err := strconv.ParseUint(id, 10, 64); err != nil {
			continue
		}
		dir := filepath.Join(base, entry.Name())
		name, err := os.ReadFile(filepath.Join(dir, "name"))
		if err != nil {
			return err
		}
		if string(name) != root+"\n" {
			continue
		}
		children, err := os.ReadDir(filepath.Join(dir, "profiles"))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		for _, child := range children {
			data, err := os.ReadFile(filepath.Join(dir, "profiles", child.Name(), "name"))
			if err != nil {
				return err
			}
			local, ok := strings.CutSuffix(string(data), "\n")
			if !ok || local == "" || strings.ContainsAny(local, "\x00\r\n") {
				return errors.New("invalid AppArmor child name")
			}
			delete(candidates, root+"//"+local)
			delete(candidates, local)
		}
		return nil
	}
	return errors.New("AppArmor root missing from policy directory")
}

// Removing a profile can unconfine tasks that are still attached to it.
// Inspect threads, not just group leaders, using the agent's host PID view.
// A read error other than a disappearing task aborts the entire cleanup.
func excludeInUse(proc, root string, candidates map[string]bool) error {
	processes, err := os.ReadDir(proc)
	if err != nil {
		return err
	}
	attr := "attr/apparmor/current"
	if _, err := os.Stat(filepath.Join(proc, "self", attr)); os.IsNotExist(err) {
		attr = "attr/current"
	} else if err != nil {
		return err
	}
	seenTask := false
	prefix := root + "//null-"
	for _, process := range processes {
		if _, err := strconv.ParseUint(process.Name(), 10, 64); err != nil {
			continue
		}
		pid := filepath.Join(proc, process.Name())
		dir := filepath.Join(pid, "task")
		threads, err := os.ReadDir(dir)
		if os.IsNotExist(err) {
			if _, statErr := os.Stat(pid); os.IsNotExist(statErr) {
				continue
			}
		}
		if err != nil {
			return err
		}
		for _, thread := range threads {
			path := filepath.Join(dir, thread.Name())
			data, err := os.ReadFile(filepath.Join(path, attr))
			if os.IsNotExist(err) {
				if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
					continue
				}
			}
			if err != nil {
				return err
			}
			label := strings.TrimSpace(string(data))
			if label == "" {
				return errors.New("empty AppArmor task label")
			}
			seenTask = true
			if !strings.Contains(label, prefix) {
				continue
			}
			for name := range candidates {
				if strings.Contains(label, name) {
					delete(candidates, name)
				}
			}
			if len(candidates) == 0 {
				return nil
			}
		}
	}
	if !seenTask {
		return errors.New("no AppArmor tasks visible")
	}
	return nil
}
