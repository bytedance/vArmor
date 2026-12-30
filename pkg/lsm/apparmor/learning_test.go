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
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func learningFixture(t *testing.T) *Store {
	t.Helper()
	s := newTestStore(t)
	s.procFS = t.TempDir()
	require.NoError(t, s.commit(testKey, []byte("current"), testFrame(testRoot)))
	dir := filepath.Join(s.securityFS, "policy/profiles", testRoot+".17")
	require.NoError(t, os.MkdirAll(dir, 0700))
	writeFile(t, filepath.Join(dir, "name"), []byte(testRoot+"\n"))
	writeFile(t, filepath.Join(s.securityFS, "profiles"), []byte(testRoot+" (enforce)\n"+testRoot+"//null-/bin/old (complain)\n"))
	return s
}

func addTask(t *testing.T, s *Store, tid, attr, label string) {
	t.Helper()
	file := filepath.Join(s.procFS, "123/task", tid, attr)
	require.NoError(t, os.MkdirAll(filepath.Dir(file), 0700))
	writeFile(t, file, []byte(label+"\n"))
}

func TestCleanupLearningProfiles_Scope(t *testing.T) {
	s := learningFixture(t)
	profiles := testRoot + " (enforce)\n" +
		testRoot + "//null-/bin/old (complain)\n" +
		testRoot + "//null-/bin/old//null-/bin/nested (complain)\n" +
		testRoot + "//null-/bin/live (complain)\n" +
		testRoot + "//null-/bin/explicit (complain)\n" +
		testRoot + "//null-helper (complain)\n" +
		testRoot + "//null-/bin/enforced (enforce)\n" +
		testRoot + "//child_0 (complain)\n" +
		testRoot + "//child_0//null-/bin/tool (complain)\n" +
		testRoot + "-other//null-/bin/foreign (complain)\n" +
		"other//null-/bin/old (complain)\n"
	writeFile(t, filepath.Join(s.securityFS, "profiles"), []byte(profiles))
	for dir, name := range map[string]string{"null-helper.3": "null-helper", "null-binexplicit.4": "null-/bin/explicit"} {
		child := filepath.Join(s.securityFS, "policy/profiles", testRoot+".17/profiles", dir)
		require.NoError(t, os.MkdirAll(child, 0700))
		writeFile(t, filepath.Join(child, "name"), []byte(name+"\n"))
	}
	addTask(t, s, "123", "attr/current", "unconfined")
	addTask(t, s, "124", "attr/current", testRoot+"//null-/bin/live//null-/bin/nested (complain)")
	names, err := learningCandidates(s.securityFS, testRoot)
	require.NoError(t, err)
	require.Equal(t, map[string]bool{testRoot + "//null-/bin/old": true, testRoot + "//null-/bin/live": true, testRoot + "//null-/bin/explicit": true, testRoot + "//null-helper": true}, names)
	require.NoError(t, excludeDeclared(s.securityFS, testRoot, names))
	require.NoError(t, excludeInUse(s.procFS, testRoot, names))
	require.Equal(t, map[string]bool{testRoot + "//null-/bin/old": true}, names)
	// A fresh agent can clean a completed model without a local ledger.
	restarted := NewStore(s.dir)
	restarted.securityFS, restarted.procFS = s.securityFS, s.procFS
	busy, err := restarted.CleanupLearningProfiles(testKey)
	require.NoError(t, err)
	require.True(t, busy)
	require.Equal(t, testRoot+"//null-/bin/old\x00", string(readFile(t, filepath.Join(s.securityFS, ".remove"))))
	require.Equal(t, "current", string(readFile(t, filepath.Join(s.dir, testRoot))))
}

func TestCleanupLearningProfiles_KeepBusyUntilNextSync(t *testing.T) {
	s := learningFixture(t)
	require.NoError(t, os.MkdirAll(filepath.Join(s.procFS, "self/attr/apparmor"), 0700))
	writeFile(t, filepath.Join(s.procFS, "self/attr/apparmor/current"), []byte("unconfined\n"))
	addTask(t, s, "123", "attr/apparmor/current", testRoot+"//null-/bin/old (complain)")
	busy, err := s.CleanupLearningProfiles(testKey)
	require.NoError(t, err)
	require.True(t, busy)
	require.Empty(t, readFile(t, filepath.Join(s.securityFS, ".remove")))
	addTask(t, s, "123", "attr/apparmor/current", "unconfined")
	busy, err = s.CleanupLearningProfiles(testKey)
	require.NoError(t, err)
	require.False(t, busy)
	require.Equal(t, testRoot+"//null-/bin/old\x00", string(readFile(t, filepath.Join(s.securityFS, ".remove"))))
}

func TestCleanupLearningProfiles_FailClosed(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *Store){
		"active modeling": func(t *testing.T, s *Store) {
			writeFile(t, filepath.Join(s.securityFS, "profiles"), []byte(testRoot+" (complain)\n"+testRoot+"//null-/bin/old (complain)\n"))
		},
		"missing policy view": func(t *testing.T, s *Store) { s.securityFS = filepath.Join(s.securityFS, "missing") },
		"missing root directory": func(t *testing.T, s *Store) {
			require.NoError(t, os.Rename(filepath.Join(s.securityFS, "policy"), filepath.Join(s.securityFS, "inaccessible")))
		},
		"missing task directory": func(t *testing.T, s *Store) {
			addTask(t, s, "123", "attr/current", "unconfined")
			require.NoError(t, os.Mkdir(filepath.Join(s.procFS, "1"), 0700))
		},
		"unreadable task": func(t *testing.T, s *Store) {
			require.NoError(t, os.MkdirAll(filepath.Join(s.procFS, "1/task/1"), 0700))
		},
		"missing tasks": func(t *testing.T, s *Store) {},
		"empty label": func(t *testing.T, s *Store) {
			addTask(t, s, "123", "attr/current", "")
		},
		"unknown proc mount": func(t *testing.T, s *Store) { s.procFS = filepath.Join(s.procFS, "missing") },
		"closed":             func(t *testing.T, s *Store) { s.closed = true },
	} {
		t.Run(name, func(t *testing.T) {
			s := learningFixture(t)
			target := filepath.Join(s.securityFS, ".remove")
			change(t, s)
			_, err := s.CleanupLearningProfiles(testKey)
			require.Error(t, err)
			require.Empty(t, readFile(t, target))
		})
	}
}

// Isolate userspace traversal costs using regular files, never host tasks.
func BenchmarkExcludeInUse(b *testing.B) {
	proc := b.TempDir()
	for i := 0; i < 1000; i++ {
		dir := filepath.Join(proc, strconv.Itoa(i/10+1), "task", strconv.Itoa(i+1), "attr")
		require.NoError(b, os.MkdirAll(dir, 0700))
		require.NoError(b, os.WriteFile(filepath.Join(dir, "current"), []byte("unconfined\n"), 0600))
	}
	candidates := map[string]bool{testRoot + "//null-/bin/old": true}
	b.ReportAllocs()
	for b.Loop() {
		if err := excludeInUse(proc, testRoot, candidates); err != nil {
			b.Fatal(err)
		}
	}
}
