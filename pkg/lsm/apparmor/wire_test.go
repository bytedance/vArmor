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
	"testing"

	"github.com/stretchr/testify/require"
)

// AppArmor 3.1 through 5.0 parser_interface.c, enum sd_code. Only walk the serialized
// envelope. Rule payloads (including DFAs) are opaque, length-delimited data.
const (
	sdU16      = 1
	sdU32      = 2
	sdU64      = 3
	sdName     = 4
	sdString   = 5
	sdBlob     = 6
	sdStruct   = 7
	sdEnd      = 8
	sdArray    = 11
	sdArrayEnd = 12
)

type policyReader []byte

func (r *policyReader) take(n int) ([]byte, bool) {
	if n < 0 || n > len(*r) {
		return nil, false
	}
	b := (*r)[:n]
	*r = (*r)[n:]
	return b, true
}

func (r *policyReader) tag(t byte) bool {
	if len(*r) == 0 || (*r)[0] != t {
		return false
	}
	*r = (*r)[1:]
	return true
}

func (r *policyReader) str(t byte) ([]byte, bool) {
	if !r.tag(t) {
		return nil, false
	}
	size, ok := r.take(2)
	if !ok {
		return nil, false
	}
	b, ok := r.take(int(binary.LittleEndian.Uint16(size)))
	if !ok || len(b) < 2 || b[len(b)-1] != 0 || bytes.IndexByte(b[:len(b)-1], 0) >= 0 {
		return nil, false
	}
	return b[:len(b)-1], true
}

func (r *policyReader) field(name string, t byte) bool {
	key, ok := r.str(sdName)
	return ok && string(key) == name && r.tag(t)
}

// optionalField only advances on a complete match.
func (r *policyReader) optionalField(name string, t byte) bool {
	next := *r
	if !next.field(name, t) {
		return false
	}
	*r = next
	return true
}

func (r *policyReader) skip(n int) bool {
	_, ok := r.take(n)
	return ok
}

func (r *policyReader) numbers(t byte, n int) bool {
	for range n {
		if !r.tag(t) || !r.skip(1<<t) {
			return false
		}
	}
	return true
}

func (r *policyReader) blob() bool {
	size, ok := r.take(4)
	return ok && r.skip(int(binary.LittleEndian.Uint32(size)))
}

// Array counts are not byte sizes. Each net_allowed_af item has three u16s.
func (r *policyReader) array(t byte, width int) bool {
	size, ok := r.take(2)
	if !ok {
		return false
	}
	count := int(binary.LittleEndian.Uint16(size))
	if t == sdString {
		for range count {
			if !r.tag(sdString) {
				return false
			}
			// Execution tables can contain embedded NULs.
			n, ok := r.take(2)
			if !ok || !r.skip(int(binary.LittleEndian.Uint16(n))) {
				return false
			}
		}
	} else if !r.numbers(t, count*width) {
		return false
	}
	return r.tag(sdArrayEnd)
}

func (r *policyReader) u32(expected uint32) bool {
	b, ok := r.take(4)
	return ok && binary.LittleEndian.Uint32(b) == expected
}

// A permission table belongs to the following DFA. Its wire version
// and record width are independent of the outer profile version.
func (r *policyReader) dfa(file bool) bool {
	if r.optionalField("perms", sdStruct) {
		if !r.field("version", sdU32) || !r.u32(1) || !r.tag(sdArray) ||
			!r.array(sdU32, 14) || !r.tag(sdEnd) {
			return false
		}
		if file && r.optionalField("permsv", sdU32) && !r.u32(3) {
			return false
		}
	}
	return r.field("aadfa", sdBlob) && r.blob()
}

func (r *policyReader) hasDFA() bool {
	p := *r
	return p.optionalField("perms", sdStruct) || p.optionalField("aadfa", sdBlob)
}

func (r *policyReader) xtable() bool {
	return !r.optionalField("xtable", sdStruct) ||
		(r.tag(sdArray) && r.array(sdString, 1) && r.tag(sdEnd))
}

func (r *policyReader) optionalString(name string) bool {
	p := *r
	key, ok := p.str(sdName)
	if !ok || string(key) != name {
		return true
	}
	if _, ok = p.str(sdString); !ok {
		return false
	}
	*r = p
	return true
}

// Follow sd_serialize_profile in order. An unexpected field (notably
// "rename") must fail closed, even if all other names look legitimate.
func (r *policyReader) body() bool {
	if r.hasDFA() && !(r.dfa(false) && r.numbers(sdU32, 1)) {
		return false
	}
	if !r.optionalString("disconnected") || !r.optionalString("disconnected_ipc") ||
		(r.optionalField("kill", sdU32) && !r.skip(4)) ||
		(r.optionalField("error", sdU32) && !r.skip(4)) {
		return false
	}
	if !r.field("flags", sdStruct) || !r.numbers(sdU32, 3) || !r.tag(sdEnd) {
		return false
	}
	if r.optionalField("path_flags", sdU32) && !r.skip(4) {
		return false
	}
	if !r.numbers(sdU32, 4) || !r.field("caps64", sdStruct) || !r.numbers(sdU32, 4) || !r.tag(sdEnd) {
		return false
	}
	if r.optionalField("identity", sdArray) && !r.array(sdString, 1) {
		return false
	}
	if r.optionalField("xattrs", sdStruct) && !(r.tag(sdArray) && r.array(sdString, 1) && r.tag(sdEnd)) {
		return false
	}
	if r.optionalField("rlimits", sdStruct) && !(r.numbers(sdU32, 1) && r.tag(sdArray) && r.array(sdU64, 1) && r.tag(sdEnd)) {
		return false
	}
	if r.optionalField("net_allowed_af", sdArray) && !r.array(sdU16, 3) {
		return false
	}
	if r.optionalField("policydb", sdStruct) && !(r.dfa(false) && r.xtable() && r.tag(sdEnd)) {
		return false
	}
	if r.hasDFA() && !r.dfa(true) {
		return false
	}
	if !r.xtable() {
		return false
	}
	return r.tag(sdEnd)
}

// checkBundle compares each AAB1 identity and boundary against an independent
// walk of the native policy. Keep changes to the native format in tests only.
func checkBundle(t *testing.T, bundle []byte) []byte {
	t.Helper()
	data, ok := bytes.CutPrefix(bundle, []byte("AAB1"))
	require.True(t, ok)
	var raw []byte
	for {
		require.GreaterOrEqual(t, len(data), 4)
		size := binary.LittleEndian.Uint32(data)
		data = data[4:]
		if size == 0 {
			require.Empty(t, data)
			require.NotEmpty(t, raw)
			return raw
		}
		ns, rest, ok := bytes.Cut(data, []byte{0})
		require.True(t, ok)
		name, rest, ok := bytes.Cut(rest, []byte{0})
		require.True(t, ok)
		r := policyReader(rest)
		require.True(t, r.field("version", sdU32) && r.skip(4))
		if len(ns) > 0 {
			key, ok := r.str(sdName)
			require.True(t, ok)
			require.Equal(t, "namespace", string(key))
			value, ok := r.str(sdString)
			require.True(t, ok)
			require.Equal(t, ns, value)
		}
		require.True(t, r.field("profile", sdStruct))
		value, ok := r.str(sdString)
		require.True(t, ok)
		require.Equal(t, name, value)
		require.True(t, r.body())
		require.Equal(t, int(size), len(rest)-len(r))
		raw = append(raw, rest[:size]...)
		data = r
	}
}
