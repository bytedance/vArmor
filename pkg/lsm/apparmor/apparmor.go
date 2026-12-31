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

// Package apparmor interacts with the AppArmor LSM
package apparmor

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
)

// Store serializes kernel changes, source publication and shutdown. The
// profile directory and generated root names are reserved for this agent.
type Store struct {
	dir, securityFS, procFS string
	mu                      sync.Mutex
	closed                  bool
}

func NewStore(dir string) *Store {
	return &Store{dir: dir, securityFS: "/sys/kernel/security/apparmor", procFS: "/proc"}
}

func validKey(key types.NamespacedName) bool {
	return len(validation.IsDNS1123Label(key.Namespace)) == 0 &&
		len(key.Name) <= 63 && len(validation.IsDNS1123Subdomain(key.Name)) == 0 &&
		(strings.HasPrefix(key.Name, "varmor-"+key.Namespace+"-") ||
			strings.HasPrefix(key.Name, "varmor-cluster-"+key.Namespace+"-"))
}

// Reject links and special files without reading stored policy text.
func regularFile(path string) (bool, error) {
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("invalid AppArmor profile file %q", path)
	}
	return true, nil
}

func stage(dir string, content []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".varmor-tmp-")
	if err != nil {
		return "", err
	}
	_, writeErr := f.Write(content)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return "", errors.Join(err, os.Remove(f.Name()))
	}
	return f.Name(), nil
}

// write performs exactly one securityfs transaction, like libapparmor's
// write_policy_buffer with set_load. Never retry a short write as a new policy.
func (s *Store) write(op string, data []byte) error {
	f, err := os.OpenFile(filepath.Join(s.securityFS, op), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	n, err := unix.Write(int(f.Fd()), data)
	closeErr := f.Close()
	if op == ".remove" && errors.Is(err, unix.ENOENT) {
		return closeErr
	}
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return errors.Join(err, closeErr)
}

// Apply compiles once and submits only the validated bundle's raw policy.
func (s *Store) Apply(key types.NamespacedName, content string, mode varmor.ProfileMode) error {
	if !validKey(key) {
		return errors.New("invalid AppArmor profile key")
	}
	source, err := render(content)
	if err != nil {
		return err
	}
	policy, err := compile(source, mode)
	if err != nil {
		return err
	}
	return s.commit(key, source, policy)
}

func (s *Store) commit(key types.NamespacedName, source, policy []byte) error {
	policy, count, err := unpackBundle(policy, key.Name)
	if err != nil {
		return err
	}
	if count > 1 {
		support, err := os.ReadFile(filepath.Join(s.securityFS, "features/policy/set_load"))
		if err != nil || strings.TrimSpace(string(support)) != "yes" {
			return errors.New("AppArmor subprofiles require atomic policy set_load")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("AppArmor store is closed")
	}
	path := filepath.Join(s.dir, key.Name)
	if _, err := regularFile(path); err != nil {
		return err
	}
	tmp, err := stage(s.dir, source)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	// Like apparmor_parser -r, .replace creates a missing root as well.
	if err := s.write(".replace", policy); err != nil {
		return fmt.Errorf("replace AppArmor profile %s: %w", key, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("AppArmor applied but publishing source failed: %w", err)
	}
	return nil
}

// Remove deletes the exact root and its descendants. A delete event can
// also refer to an AP that never used AppArmor. Never parse a saved file
// to choose kernel targets.
func (s *Store) Remove(key types.NamespacedName) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.remove(key)
}

func (s *Store) remove(key types.NamespacedName) error {
	if !validKey(key) {
		return errors.New("invalid AppArmor profile key")
	}
	path := filepath.Join(s.dir, key.Name)
	if exists, err := regularFile(path); err != nil || !exists {
		return err
	}
	if err := s.write(".remove", []byte(key.Name+"\x00")); err != nil {
		return fmt.Errorf("remove AppArmor root %s: %w", key, err)
	}
	return os.Remove(path)
}

// UnloadAll stops new commits and removes only the supplied AppArmor roots.
func (s *Store) UnloadAll(keys []types.NamespacedName) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	var errs []error
	for _, key := range keys {
		if err := s.remove(key); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
