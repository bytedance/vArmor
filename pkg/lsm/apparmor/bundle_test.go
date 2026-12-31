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
	"encoding/binary"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
)

// Store fixtures deliberately use opaque bytes instead of encoding kernel ABI.
func record(name string) []byte { return []byte("raw:" + name + "\x00") }

func testFrame(names ...string) []byte {
	b := []byte("AAB1")
	for _, name := range names {
		raw := record(name)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(raw)))
		b = append(b, 0)
		b = append(b, name...)
		b = append(b, 0)
		b = append(b, raw...)
	}
	return append(b, 0, 0, 0, 0)
}

func TestBundleBoundary(t *testing.T) {
	root := testRoot
	child := root + "//child"
	good := testFrame(root, child)
	for i := 0; i < len(good); i++ {
		raw, n, err := unpackBundle(bytes.Clone(good[:i]), root)
		require.Error(t, err, i)
		require.Nil(t, raw)
		require.Zero(t, n)
	}
	ns := bytes.Replace(good, []byte("\x00"+child+"\x00"), []byte("qa\x00"+child+"\x00"), 1)
	bad := [][]byte{
		nil, record(root), testFrame(), testFrame(root, root), testFrame(root, "other"),
		testFrame(child), testFrame(root, child, child), testFrame(root, root+"-2"),
		testFrame(root, child+"//deep"), testFrame(root, root+"//"), testFrame(root, root+"//&peer"),
		testFrame(root, child+"\n"), testFrame(root, child+"\r"), testFrame(root, child+"\x00b"),
		testFrame(root, child, "child//deep"), ns, append(bytes.Clone(good), 0), append(bytes.Clone(good), good...),
	}
	for i := range []byte("AAB1") {
		b := bytes.Clone(good)
		b[i] ^= 1
		bad = append(bad, b)
	}
	for _, n := range []uint32{0, 1, 0xffffffff, maxProfileSize + 1} {
		b := bytes.Clone(good)
		binary.LittleEndian.PutUint32(b[4:], n)
		bad = append(bad, b)
	}
	for i, b := range bad {
		raw, count, err := unpackBundle(b, root)
		require.Error(t, err, "case %d", i)
		require.Nil(t, raw)
		require.Zero(t, count)
	}
	raw, n, err := unpackBundle(good, root)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, append(record(root), record(child)...), raw)
	out := boundedBuffer{limit: maxBundleSize}
	_, err = out.Write(make([]byte, maxBundleSize+1))
	require.ErrorIs(t, err, errTooLarge)
}

func TestBundleSize(t *testing.T) {
	for _, size := range []int{maxProfileSize, maxProfileSize + 1} {
		b := make([]byte, 0, 14+len(testRoot)+size)
		b = append(b, "AAB1"...)
		b = binary.LittleEndian.AppendUint32(b, uint32(size))
		b = append(b, 0)
		b = append(b, testRoot...)
		b = append(b, 0)
		b = b[:len(b)+size+4]
		raw, count, err := unpackBundle(b, testRoot)
		if size > maxProfileSize {
			require.Error(t, err)
			require.Nil(t, raw)
			require.Zero(t, count)
		} else {
			require.NoError(t, err)
			require.Len(t, raw, size)
			require.Equal(t, 1, count)
		}
	}
}

func TestBundleStore(t *testing.T) {
	s := newTestStore(t)
	dir := fixtureParser(t)
	path := filepath.Join(dir, "policy")
	apply := func() error { return s.Apply(testKey, "profile "+testRoot+" {}", varmor.ProfileModeEnforce) }
	writeFile(t, path, testFrame(testRoot, testRoot+"//child"))
	require.ErrorContains(t, apply(), "set_load")
	require.Empty(t, readFile(t, filepath.Join(s.securityFS, ".replace")))
	writeFile(t, path, testFrame(testRoot))
	t.Setenv("RESULT", "1")
	require.Error(t, apply())
	require.Empty(t, readFile(t, filepath.Join(s.securityFS, ".replace")))
	t.Setenv("RESULT", "0")
	require.NoError(t, apply())
	require.Equal(t, record(testRoot), readFile(t, filepath.Join(s.securityFS, ".replace")))
	writeFile(t, filepath.Join(s.securityFS, ".replace"), nil)
	for _, bad := range [][]byte{testFrame(testRoot, "other"), record(testRoot), testFrame(testRoot)[:20]} {
		writeFile(t, path, bad)
		require.Error(t, apply())
		require.Empty(t, readFile(t, filepath.Join(s.securityFS, ".replace")))
	}
}

func TestCheckParser_RequiresCompleteTree(t *testing.T) {
	dir := fixtureParser(t)
	const root = "varmor-parser-check"
	path := filepath.Join(dir, "policy")
	for _, data := range [][]byte{
		nil, record(root), testFrame(root),
		testFrame(root, root+"//child", "child//leaf"),
		testFrame(root, root+"//child", root+"//leaf"),
		testFrame(root, root+"//child", root+"//child//wrong"),
	} {
		writeFile(t, path, data)
		require.Error(t, CheckParser())
	}
	writeFile(t, path, testFrame(root, root+"//child", root+"//child//leaf"))
	require.NoError(t, CheckParser())
	t.Setenv("RESULT", "1")
	require.Error(t, CheckParser())
}

func FuzzBundleReader(f *testing.F) {
	f.Add(testFrame(testRoot))
	f.Add(testFrame(testRoot, testRoot+"//child"))
	f.Add([]byte("AAB1"))
	f.Fuzz(func(t *testing.T, src []byte) {
		raw, count, err := unpackBundle(bytes.Clone(src), testRoot)
		if err != nil {
			if raw != nil || count != 0 {
				t.Fatal("partial result")
			}
			return
		}
		if len(raw) == 0 || len(raw) > maxProfileSize || count < 1 {
			t.Fatal("invalid success")
		}
		if _, _, err := unpackBundle(append(bytes.Clone(src), 1), testRoot); err == nil {
			t.Fatal("trailing data")
		}
	})
}
