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
	"errors"
	"math"
	"strings"
)

// Each AAB1 record repeats its name and namespace from the raw policy.
// Allow for the envelope without reducing the 16 MiB raw policy limit.
const maxBundleSize = 2*maxProfileSize + 8

var errBundle = errors.New("invalid or unsupported AppArmor profile bundle")

// unpackBundle consumes a private stdout buffer from the packaged parser.
// AAB1 contains (LE32 size, namespace NUL, name NUL, raw policy) records
// and a final zero size. The parser emits each parent before its children.
// Compact in place, returning no bytes until the whole set is authorized.
// The startup probe also requires the exact names of its nested profiles.
func unpackBundle(buf []byte, root string, required ...string) ([]byte, int, error) {
	data, ok := bytes.CutPrefix(buf, []byte("AAB1"))
	if !ok || root == "" || len(buf) > maxBundleSize {
		return nil, 0, errBundle
	}
	raw := buf[:0]
	seen := make(map[string]bool)
	for len(data) >= 4 {
		size := binary.LittleEndian.Uint32(data)
		data = data[4:]
		if size == 0 {
			if len(data) != 0 || !seen[root] {
				return nil, 0, errBundle
			}
			for _, name := range required {
				if !seen[name] {
					return nil, 0, errBundle
				}
			}
			return raw[:len(raw):len(raw)], len(seen), nil
		}
		// The namespace must be empty on every record, including hats.
		if len(data) == 0 || data[0] != 0 {
			return nil, 0, errors.New("missing or nonempty AppArmor namespace")
		}
		label, payload, ok := bytes.Cut(data[1:], []byte{0})
		if !ok || len(label) == 0 || len(label) >= math.MaxUint16 ||
			size <= uint32(len(label)) || size > uint32(len(payload)) {
			return nil, 0, errBundle
		}
		if size > uint32(maxProfileSize-len(raw)) {
			return nil, 0, errTooLarge
		}
		name := string(label)
		if seen[name] || strings.ContainsAny(name, "\r\n") {
			return nil, 0, errors.New("invalid or duplicate AppArmor profile")
		}
		if name != root {
			i := strings.LastIndex(name, "//")
			// An absolute child path starts with a third slash.
			if i > 0 && name[i-1] == '/' {
				i--
			}
			if i < 1 || !seen[name[:i]] || len(name) == i+2 || name[i+2] == '&' {
				return nil, 0, errors.New("AppArmor profile outside expected tree or missing parent")
			}
		}
		seen[name] = true
		raw = append(raw, payload[:size]...)
		data = payload[size:]
	}
	return nil, 0, errBundle
}
