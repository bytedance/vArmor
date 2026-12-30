#!/usr/bin/env bash

# Copyright 2026 vArmor Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -euo pipefail

# Keep the checkout, build and tests unprivileged. Only the finished
# compiler, configuration and includes are needed when running the agent.
root=$PWD
if [[ -e bin/apparmor && ! -f bin/apparmor/apparmor.commit ]]; then
    echo "Refusing to replace unmanaged bin/apparmor" >&2
    exit 1
fi
mkdir -p bin
work=$(mktemp -d "$root/bin/.apparmor.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
out=$work/local
mkdir "$out"
(
    git init -q "$work/src"
    cd "$work/src"
    git fetch --quiet --depth=1 --no-tags https://gitlab.com/apparmor/apparmor.git "$1"
    git checkout -q --detach FETCH_HEAD
    git rev-parse HEAD > "$out/apparmor.commit"
    git apply --whitespace=error "$root/cmd/varmor/profile-bundle.patch"

    (
        cd libraries/libapparmor
        sh autogen.sh
        ./configure --disable-man-pages
        make
    )
    make -C parser apparmor_parser
    make -C profiles local
    cp parser/apparmor_parser "$out/parser"
    cp parser/parser.conf "$out/"
    cp -r profiles/apparmor.d "$out/"
    cp "$root/config/apparmor.d/abi/varmor" "$out/apparmor.d/abi/"
)

# Resolve symlinks so tests and sudo use the same private configuration.
cat > "$out/apparmor_parser" <<'WRAPPER'
#!/bin/sh
set -eu
base=$(dirname "$(readlink -f "$0")")
exec "$base/parser" --config-file "$base/parser.conf" -b "$base/apparmor.d" \
    --policy-features "$base/apparmor.d/abi/varmor" "$@"
WRAPPER
chmod +x "$out/apparmor_parser"

VARMOR_TEST_APPARMOR_PARSER="$out/apparmor_parser" \
    go test -count=1 -run '^(TestCompile_RealParser|TestStore_RealParser)$' ./pkg/lsm/apparmor

if [[ -e bin/apparmor ]]; then
    mv bin/apparmor "$work/previous"
fi
if ! mv -T "$out" bin/apparmor; then
    if [[ -d "$work/previous" ]]; then
        mv -T "$work/previous" bin/apparmor
    fi
    exit 1
fi
echo "[+] Built bin/apparmor/apparmor_parser"
