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
	"context"
	"errors"
	"fmt"
	"os/exec"
	"text/template"
	"time"

	varmor "github.com/bytedance/vArmor/apis/varmor/v1beta1"
	lsmutils "github.com/bytedance/vArmor/pkg/lsm/utils"
)

const maxProfileSize = 16 << 20

var errTooLarge = errors.New("AppArmor profile exceeds size limit")

type boundedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.limit-b.buf.Len() {
		return 0, errTooLarge
	}
	return b.buf.Write(p)
}

func render(content string) ([]byte, error) {
	tmpl, err := template.New("apparmor_profile").Parse(content)
	if err != nil {
		return nil, errors.New("could not parse AppArmor template")
	}
	devices, err := lsmutils.RetrieveDiskDeviceList()
	if err != nil {
		return nil, err
	}
	out := boundedBuffer{limit: maxProfileSize}
	data := struct{ DiskDevices []string }{DiskDevices: devices}
	if err := tmpl.Execute(&out, data); err != nil {
		if errors.Is(err, errTooLarge) {
			return nil, errTooLarge
		}
		return nil, errors.New("could not render AppArmor template")
	}
	return out.buf.Bytes(), nil
}

// CheckParser verifies the installed parser and its configuration without
// loading policy. Older parsers may omit ancestors from nested profile names.
func CheckParser() error {
	const root = "varmor-parser-check"
	buf, err := compile([]byte("profile "+root+" { profile child { profile leaf {} } }"), varmor.ProfileModeEnforce)
	if err != nil {
		return err
	}
	_, count, err := unpackBundle(buf, root, root+"//child", root+"//child//leaf")
	if err != nil {
		return err
	}
	if count != 3 {
		return errors.New("incomplete AppArmor profile tree")
	}
	return nil
}

func compile(source []byte, mode varmor.ProfileMode) ([]byte, error) {
	args := []string{"-KQ", "-j0", "--profile-bundle"}
	switch mode {
	case varmor.ProfileModeComplain:
		args = append(args, "-C")
	case varmor.ProfileModeEnforce:
	default:
		return nil, fmt.Errorf("unsupported AppArmor mode %q", mode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "apparmor_parser", args...)
	cmd.Stdin = bytes.NewReader(source)
	// Leave stderr disconnected. Parser diagnostics may contain raw policy.
	out := boundedBuffer{limit: maxBundleSize}
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("apparmor_parser compile: %w", err)
	}
	return out.buf.Bytes(), nil
}
