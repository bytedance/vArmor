#!/usr/bin/env python3
# Copyright 2026 vArmor Authors. SPDX-License-Identifier: Apache-2.0
"""Build a portable slim (default) or full skill ZIP from an explicit file list."""
import argparse
from pathlib import Path
import tempfile
import zipfile


SKILL_NAME = 'varmor-zero-day-response'
RUNTIME_FILES = (
    'LICENSE',
    'README.md',
    'README.zh_CN.md',
    'SKILL.md',
    'agents/openai.yaml',
    'install.py',
    'references/intelligence.md',
    'references/sources.json',
    'references/environment.md',
    'references/queries.md',
    'references/policy.md',
    'references/preflight.md',
    'references/deploy.md',
    'references/observation.md',
    'references/schedule.md',
    'scripts/changes.py',
    'scripts/guard.py',
    'scripts/builtins.json',
    'scripts/mitigation.py',
    'scripts/window.py',
)
DEVELOPMENT_FILES = ('.gitignore', 'package.py', 'tests/test_response.py')


def build_package(source, output, full=False):
    source = Path(source).resolve()
    # Keep an output symlink visible instead of resolving and overwriting its target.
    output = Path(output).absolute()
    if output.suffix.lower() != '.zip':
        raise ValueError('output must use the .zip extension')
    selected = RUNTIME_FILES + (DEVELOPMENT_FILES if full else ())
    entries = {}
    for relative in selected:
        path = source / relative
        if any(item.is_symlink() for item in (path, *path.parents) if item != source and source in item.parents):
            raise ValueError('refusing to package a symlink: ' + relative)
        if not path.is_file():
            raise ValueError('required package file is missing: ' + relative)
        if output.resolve() == path.resolve():
            raise ValueError('output would overwrite a source file: ' + relative)
        content = path.read_bytes()
        entries[relative] = content
    if output.is_symlink():
        raise ValueError('refusing to overwrite an output symlink: ' + str(output))
    output.parent.mkdir(parents=True, exist_ok=True)
    # Replace an older ZIP only after every required input was checked and read.
    with tempfile.NamedTemporaryFile(dir=output.parent, suffix='.zip', delete=False) as temporary:
        temporary_path = Path(temporary.name)
    try:
        with zipfile.ZipFile(temporary_path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for relative, content in sorted(entries.items()):
                info = zipfile.ZipInfo(SKILL_NAME + '/' + relative, date_time=(1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(info, content)
        temporary_path.replace(output)
    finally:
        temporary_path.unlink(missing_ok=True)
    return len(entries)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--full', action='store_true', help='include packaging, and regression tools')
    parser.add_argument('--output', type=Path, help='output ZIP path; default: dist/varmor-zero-day-response-{skill,full}.zip')
    args = parser.parse_args()
    source = Path(__file__).resolve().parent
    filename = SKILL_NAME + ('-full.zip' if args.full else '-skill.zip')
    output = args.output or source / 'dist' / filename
    try:
        count = build_package(source, output, args.full)
    except (OSError, ValueError) as error:
        parser.exit(1, 'Packaging failed: ' + str(error) + '\n')
    print(f'Created {output.absolute()} ({count} files; {"full" if args.full else "slim"})')


if __name__ == '__main__':
    main()
