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
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	generator "github.com/bytedance/vArmor/internal/profile/apparmor"
)

const testRoot = "varmor-test-demo"

// Opt in with VARMOR_TEST_APPARMOR_PARSER pointing to a real parser (or a
// wrapper selecting a test parser.conf). These cases never load kernel policy.
func useParser(t testing.TB) {
	t.Helper()
	parser := os.Getenv("VARMOR_TEST_APPARMOR_PARSER")
	if parser == "" {
		t.Skip("set VARMOR_TEST_APPARMOR_PARSER for compiler tests")
	}
	path, err := exec.LookPath(parser)
	require.NoError(t, err)
	path, err = filepath.Abs(path)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.Symlink(path, filepath.Join(dir, "apparmor_parser")))
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

func TestCompile_RealParser(t *testing.T) {
	useParser(t)
	require.NoError(t, CheckParser())
	// The image build supplies the same revision without our patch.
	reference := os.Getenv("VARMOR_TEST_UPSTREAM_PARSER")
	if reference == "" {
		reference = "apparmor_parser"
	}
	inc := filepath.Join(t.TempDir(), "profiles")
	require.NoError(t, os.WriteFile(inc, []byte("profile other {}\n"), 0600))
	root := "profile " + testRoot + " {}\n"
	for _, tc := range []struct {
		name, source string
		count        int
	}{
		{"AlwaysAllow", generator.GenerateAlwaysAllowProfile(testRoot), 1},
		{"RuntimeDefault", generator.GenerateRuntimeDefaultProfile(testRoot), 1},
		{"BehaviorModeling", generator.GenerateBehaviorModelingProfile(testRoot), 1},
		{"EnhanceProtect", generator.GenerateEnhanceProtectProfile(&varmor.EnhanceProtect{AppArmorRawRules: []varmor.AppArmorRawRules{{Targets: []string{"/bin/cat"}, Rules: "deny /tmp/secret r,"}}}, testRoot), 2},
		{"disk rules", generator.GenerateEnhanceProtectProfile(&varmor.EnhanceProtect{
			HardeningRules: []string{"disallow-debug-disk-device", "disallow-mount-disk-device"},
		}, testRoot), 1},
		{"DefenseInDepth", generator.GenerateDefenseInDepthProfile(nil, root, testRoot), 1},
		{"hat and child", "profile " + testRoot + " { profile child {} ^hat {} }", 3},
		{"hat and nested child", "profile " + testRoot + " { profile child { profile deep {} } ^hat {} }", 4},
		{"quoted path child", "profile " + testRoot + " { profile \"/usr/bin/tool\" {} }", 2},
		{"attachment", "profile " + testRoot + " /opt/test/** { /tmp/foo r, }", 1},
		{"transition reference", "profile " + testRoot + " { /bin/cat px -> other, }", 1},
		{"rules", "profile " + testRoot + " { /tmp/{a,b} r, set rlimit nofile <= 1024, network inet stream, }", 1},
		{"flattened child", root + "profile " + testRoot + "//worker {}", 2},
		{"missing parent", root + "profile " + testRoot + "//a//b {}", 0},
		{"additional root", root + "profile other {}", 0},
		{"include", root + "#include \"" + inc + "\"\n", 0},
		{"namespace", "profile :ns:" + testRoot + " {}", 0},
		{"child namespace", "profile " + testRoot + " { profile :qa:worker {} }", 0},
		{"namespace reference", "profile " + testRoot + " { /bin/tool px -> :peer:target, }", 1},
		{"quoted line break", "profile " + testRoot + " { profile \"line one\nline two\" {} }", 0},
		{"mismatched custom", generator.GenerateDefenseInDepthProfile(nil, "profile other {}", testRoot), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, err := render(tc.source)
			require.NoError(t, err)
			for _, mode := range []varmor.ProfileMode{varmor.ProfileModeEnforce, varmor.ProfileModeComplain} {
				buf, err := compile(src, mode)
				require.NoError(t, err)
				want := checkBundle(t, buf)
				args := []string{"-KS", "-j0"}
				if mode == varmor.ProfileModeComplain {
					args = append(args, "-C")
				}
				cmd := exec.Command(reference, args...)
				cmd.Stdin = bytes.NewReader(src)
				stock, err := cmd.Output()
				require.NoError(t, err)
				require.Equal(t, stock, want)

				buf, count, err := unpackBundle(buf, testRoot)
				if tc.count == 0 {
					require.Error(t, err)
					continue
				}
				require.NoError(t, err)
				require.Equal(t, tc.count, count)
				require.Equal(t, want, buf)
				if binary.LittleEndian.Uint32(buf[12:])&1023 > 5 {
					require.Equal(t, mode == varmor.ProfileModeComplain, buf[13]&8 != 0)
				}
			}
		})
	}
	_, err := compile([]byte("invalid"), varmor.ProfileModeEnforce)
	require.Error(t, err)
}

func BenchmarkRuntimeDefault(b *testing.B) {
	useParser(b)
	source := []byte(generator.GenerateRuntimeDefaultProfile(testRoot))
	policy, err := compile(source, varmor.ProfileModeEnforce)
	require.NoError(b, err)
	b.Run("Validate", func(b *testing.B) {
		for b.Loop() {
			if _, _, err := unpackBundle(bytes.Clone(policy), testRoot); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Compile", func(b *testing.B) {
		for b.Loop() {
			if _, err := compile(source, varmor.ProfileModeEnforce); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("CompileAndValidate", func(b *testing.B) {
		for b.Loop() {
			policy, err := compile(source, varmor.ProfileModeEnforce)
			if err != nil {
				b.Fatal(err)
			}
			if _, _, err := unpackBundle(policy, testRoot); err != nil {
				b.Fatal(err)
			}
		}
	})
}
