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
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
)

var testKey = types.NamespacedName{Namespace: "test", Name: testRoot}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, data, 0600))
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s := NewStore(t.TempDir())
	s.securityFS = t.TempDir()
	for _, op := range []string{".replace", ".remove"} {
		writeFile(t, filepath.Join(s.securityFS, op), nil)
	}
	return s
}

func TestStore_ProfileKeys(t *testing.T) {
	for _, name := range []string{"varmor-test-ns-demo.policy", "varmor-cluster-test-ns-demo.policy"} {
		key := types.NamespacedName{Namespace: "test-ns", Name: name}
		require.True(t, validKey(key))
		key.Namespace = "other"
		require.False(t, validKey(key))
	}
}

func TestStore_Lifecycle(t *testing.T) {
	s := newTestStore(t)
	path := filepath.Join(s.dir, testRoot)
	policy := record(testRoot)
	require.NoError(t, s.commit(testKey, []byte("v1"), testFrame(testRoot)))
	target := filepath.Join(s.securityFS, ".replace")
	require.Equal(t, policy, readFile(t, target))
	require.Equal(t, "v1", string(readFile(t, path)))
	files, err := os.ReadDir(s.dir)
	require.NoError(t, err)
	require.Len(t, files, 1)
	require.Equal(t, testRoot, files[0].Name())
	restarted := NewStore(s.dir)
	restarted.securityFS = s.securityFS
	s = restarted
	writeFile(t, target, nil)
	require.Error(t, s.commit(testKey, []byte("invalid"), testFrame(testRoot, "unrelated")))
	require.Empty(t, readFile(t, target))
	require.Equal(t, "v1", string(readFile(t, path)))
	require.NoError(t, os.Remove(target))
	require.Error(t, s.commit(testKey, []byte("failure"), testFrame(testRoot)))
	require.Equal(t, "v1", string(readFile(t, path)))
	writeFile(t, target, nil)
	tree := append(policy, record(testRoot+"//child")...)
	require.ErrorContains(t, s.commit(testKey, []byte("v2"), testFrame(testRoot, testRoot+"//child")), "set_load")
	require.NoError(t, os.MkdirAll(filepath.Join(s.securityFS, "features/policy"), 0700))
	writeFile(t, filepath.Join(s.securityFS, "features/policy/set_load"), []byte("yes\n"))
	require.NoError(t, s.commit(testKey, []byte("v2"), testFrame(testRoot, testRoot+"//child")))
	require.Equal(t, tree, readFile(t, target))
	require.Equal(t, "v2", string(readFile(t, path)))

	// A corrupted source must not select any additional unload targets.
	writeFile(t, path, []byte("profile other {}"))
	target = filepath.Join(s.securityFS, ".remove")
	require.NoError(t, os.Remove(target))
	require.Error(t, s.Remove(testKey))
	require.FileExists(t, path)
	writeFile(t, target, nil)
	require.NoError(t, s.Remove(testKey))
	require.Equal(t, []byte(testRoot+"\x00"), readFile(t, target))
	require.NoFileExists(t, path)
	require.NoError(t, s.Remove(testKey))
}

func TestStore_RejectBeforePublish(t *testing.T) {
	s := newTestStore(t)
	require.NoError(t, os.Remove(filepath.Join(s.securityFS, ".replace")))
	require.Error(t, s.commit(testKey, []byte("v1"), testFrame(testRoot)))
	require.Error(t, s.Apply(testKey, "{{", varmor.ProfileModeEnforce))
	require.Error(t, s.Apply(testKey, "anything", "invalid"))
	for _, name := range []string{"../bad", "varmor-test-../bad", "varmor-test-demo//child", "varmor-other-demo", "other", strings.Repeat("varmor-test-demo", 5)} {
		key := types.NamespacedName{Namespace: "test", Name: name}
		require.Error(t, s.Apply(key, "anything", varmor.ProfileModeEnforce))
		require.Error(t, s.Remove(key))
		_, err := s.CleanupLearningProfiles(key)
		require.Error(t, err)
	}
	entries, err := os.ReadDir(s.dir)
	require.NoError(t, err)
	require.Empty(t, entries)
	out := boundedBuffer{limit: maxProfileSize}
	_, err = out.Write(make([]byte, maxProfileSize+1))
	require.ErrorIs(t, err, errTooLarge)
}

func TestStore_UnloadAll(t *testing.T) {
	s := newTestStore(t)
	foreign := filepath.Join(s.dir, "varmor-other-demo")
	writeFile(t, foreign, []byte("unrelated"))
	target := filepath.Join(s.securityFS, ".remove")
	require.NoError(t, s.Remove(testKey))
	require.Empty(t, readFile(t, target))
	link := types.NamespacedName{Namespace: "test", Name: "varmor-test-link"}
	require.NoError(t, os.Symlink(foreign, filepath.Join(s.dir, link.Name)))
	require.Error(t, s.commit(link, []byte("new"), testFrame(link.Name)))
	require.Empty(t, readFile(t, filepath.Join(s.securityFS, ".replace")))
	require.NoError(t, s.commit(testKey, []byte("old"), testFrame(testRoot)))
	require.Error(t, s.UnloadAll([]types.NamespacedName{link, testKey}))
	require.NoFileExists(t, filepath.Join(s.dir, testRoot))
	require.Equal(t, "unrelated", string(readFile(t, foreign)))
	require.Equal(t, []byte(testRoot+"\x00"), readFile(t, target))
	require.ErrorContains(t, s.commit(testKey, []byte("new"), testFrame(testRoot)), "closed")
}

func TestStore_ConcurrentShutdown(t *testing.T) {
	s := newTestStore(t)
	var wg sync.WaitGroup
	var applied, unloaded error
	wg.Go(func() { applied = s.commit(testKey, []byte("v1"), testFrame(testRoot)) })
	wg.Go(func() { unloaded = s.UnloadAll([]types.NamespacedName{testKey}) })
	wg.Wait()
	require.NoError(t, unloaded)
	require.NoFileExists(t, filepath.Join(s.dir, testRoot))
	if applied != nil {
		require.ErrorContains(t, applied, "closed")
		require.Empty(t, readFile(t, filepath.Join(s.securityFS, ".replace")))
	} else {
		require.Equal(t, []byte(testRoot+"\x00"), readFile(t, filepath.Join(s.securityFS, ".remove")))
	}
}

func fixtureParser(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	parser := filepath.Join(dir, "apparmor_parser")
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("FIXTURE", dir)
	writeFile(t, filepath.Join(dir, "policy"), testFrame(testRoot))
	require.NoError(t, os.WriteFile(parser, []byte(`#!/bin/sh
echo "$@" >>"$FIXTURE/calls"
cat >"$FIXTURE/source"
echo "private diagnostic" >&2
cat "$FIXTURE/policy"
exit "$RESULT"
`), 0700))
	t.Setenv("RESULT", "0")
	return dir
}

func TestStore_CompilerBoundary(t *testing.T) {
	s := newTestStore(t)
	dir := fixtureParser(t)
	require.NoError(t, s.Apply(testKey, "profile "+testRoot+" {}", varmor.ProfileModeComplain))
	require.Equal(t, record(testRoot), readFile(t, filepath.Join(s.securityFS, ".replace")))
	require.Equal(t, readFile(t, filepath.Join(dir, "source")), readFile(t, filepath.Join(s.dir, testRoot)))
	writeFile(t, filepath.Join(s.securityFS, ".replace"), nil)
	t.Setenv("RESULT", "1")
	err := s.Apply(testKey, "changed", varmor.ProfileModeEnforce)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "private diagnostic")
	require.Equal(t, "profile "+testRoot+" {}", string(readFile(t, filepath.Join(s.dir, testRoot))))
	require.Empty(t, readFile(t, filepath.Join(s.securityFS, ".replace")))
	require.Equal(t, []string{"-KQ -j0 --profile-bundle -C", "-KQ -j0 --profile-bundle"}, strings.Split(strings.TrimSpace(string(readFile(t, filepath.Join(dir, "calls")))), "\n"))
	require.False(t, bytes.Contains(readFile(t, filepath.Join(s.dir, testRoot)), []byte("private diagnostic")))
}

func TestStore_RealParser(t *testing.T) {
	useParser(t)
	s := newTestStore(t)
	path := filepath.Join(s.dir, testRoot)
	writeFile(t, path, []byte("broken old source"))
	candidate := "profile " + testRoot + " { /tmp/new r, profile added {} }"
	require.NoError(t, os.MkdirAll(filepath.Join(s.securityFS, "features/policy"), 0700))
	writeFile(t, filepath.Join(s.securityFS, "features/policy/set_load"), []byte("yes"))
	require.NoError(t, s.Apply(testKey, candidate, varmor.ProfileModeComplain))
	target := filepath.Join(s.securityFS, ".replace")
	require.Contains(t, string(readFile(t, target)), testRoot+"//added")
	writeFile(t, target, nil)
	require.Error(t, s.Apply(testKey, candidate+"\nprofile other {}", varmor.ProfileModeEnforce))
	require.Empty(t, readFile(t, target))
	require.Equal(t, candidate, string(readFile(t, path)))
	require.NoError(t, s.Remove(testKey))
	require.Equal(t, []byte(testRoot+"\x00"), readFile(t, filepath.Join(s.securityFS, ".remove")))
}
