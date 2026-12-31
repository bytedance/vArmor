//go:build linux && apparmorintegration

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
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
)

// Run only on a disposable AppArmor node with MAC_ADMIN. The random root has
// no executable attachment. Test both a reused hostPath and lost files.
func TestStore_KernelLifecycle(t *testing.T) {
	dir, err := os.MkdirTemp(t.TempDir(), "varmor-test-")
	require.NoError(t, err)
	s := NewStore(dir)
	key := types.NamespacedName{Namespace: "test", Name: filepath.Base(dir)}
	source := fmt.Sprintf("profile %s { profile child { profile deep {} } ^hat {} }", key.Name)
	list := func() string { return "\n" + string(readFile(t, filepath.Join(s.securityFS, "profiles"))) }
	require.NotContains(t, list(), "\n"+key.Name+" ")
	t.Cleanup(func() { require.NoError(t, s.write(".remove", []byte(key.Name+"\x00"))) })
	require.NoError(t, s.Apply(key, source, varmor.ProfileModeEnforce))
	check := func(mode string) {
		t.Helper()
		profiles := list()
		for _, suffix := range []string{"", "//child", "//child//deep", "//hat"} {
			require.Contains(t, profiles, "\n"+key.Name+suffix+" ("+mode+")\n")
		}
	}
	check("enforce")
	// Recreating the pod on the same node preserves the source directory.
	s = NewStore(dir)
	require.Error(t, s.Apply(key, source+"\nprofile "+key.Name+"-extra {}", varmor.ProfileModeComplain))
	check("enforce")
	require.Equal(t, source, string(readFile(t, filepath.Join(dir, key.Name))))
	require.NoError(t, s.Remove(key))
	require.NotContains(t, list(), "\n"+key.Name)
	require.NoFileExists(t, filepath.Join(dir, key.Name))

	require.NoError(t, s.Apply(key, source, varmor.ProfileModeEnforce))
	writeFile(t, filepath.Join(dir, key.Name), []byte("stale source"))
	require.NoError(t, s.Apply(key, source, varmor.ProfileModeComplain))
	check("complain")
	require.NoError(t, os.Remove(filepath.Join(dir, key.Name)))
	s = NewStore(dir)
	require.NoError(t, s.Apply(key, source, varmor.ProfileModeEnforce))
	check("enforce")
	writeFile(t, filepath.Join(dir, key.Name), []byte("invalid local file"))
	require.NoError(t, s.Remove(key))
	require.False(t, strings.Contains(list(), "\n"+key.Name))
}

// TestStore_KernelLearningCleanup requires aa-exec and a full host PID view.
func TestStore_KernelLearningCleanup(t *testing.T) {
	dir, err := os.MkdirTemp(t.TempDir(), "varmor-test-")
	require.NoError(t, err)
	s := NewStore(dir)
	key := types.NamespacedName{Namespace: "test", Name: filepath.Base(dir)}
	list := func() string { return "\n" + string(readFile(t, filepath.Join(s.securityFS, "profiles"))) }
	require.NotContains(t, list(), "\n"+key.Name+" ")
	t.Cleanup(func() { require.NoError(t, s.write(".remove", []byte(key.Name+"\x00"))) })
	source := fmt.Sprintf("profile %s {}", key.Name)
	require.NoError(t, s.Apply(key, source, varmor.ProfileModeComplain))
	// Keep a task attached while switching modes. Wait for the echo so
	// the exec transition has completed before inspecting its label.
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "aa-exec", "-i", "-p", key.Name, "--", "/bin/cat")
	input, err := cmd.StdinPipe()
	require.NoError(t, err)
	output, err := cmd.StdoutPipe()
	require.NoError(t, err)
	cmd.Stderr = os.Stderr
	require.NoError(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	const marker = "ready\n"
	_, err = io.WriteString(input, marker)
	require.NoError(t, err)
	buf := make([]byte, len(marker))
	_, err = io.ReadFull(output, buf)
	require.NoError(t, err)
	require.Equal(t, marker, string(buf))
	prefix := "\n" + key.Name + "//null-"
	require.Contains(t, list(), prefix)
	s = NewStore(dir)
	require.NoError(t, s.Apply(key, source, varmor.ProfileModeEnforce))
	if strings.Contains(list(), prefix) {
		busy, err := s.CleanupLearningProfiles(key)
		require.NoError(t, err)
		require.True(t, busy)
		require.Contains(t, list(), prefix, "learning profile still in use")
	} else {
		t.Log("kernel already removed learning profiles during replacement")
	}
	require.NoError(t, input.Close())
	require.NoError(t, cmd.Wait())
	busy, err := s.CleanupLearningProfiles(key)
	require.NoError(t, err)
	require.False(t, busy)
	require.NotContains(t, list(), prefix)
	require.Contains(t, list(), "\n"+key.Name+" (enforce)\n")
	declared := fmt.Sprintf("profile %s { profile null-explicit flags=(complain) {} }", key.Name)
	require.NoError(t, s.Apply(key, declared, varmor.ProfileModeEnforce))
	busy, err = s.CleanupLearningProfiles(key)
	require.NoError(t, err)
	require.False(t, busy)
	require.Contains(t, list(), prefix+"explicit (complain)\n")
}
