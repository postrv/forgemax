#!/usr/bin/env python3
"""Run upstream Deno Core and serde_v8 suites in a disposable package workspace."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess

from prepare import DENO_REVISION, HERE, PACKAGES, fork_name, set_key, verified

UTILITY_FILES = {
    'Cargo.toml': '4a49929c7d6975056ebc100b800eebb05eb191c1dfe52b5a4406e890c80f3828',
    'lib.rs': 'a05ac69bfebfe46d42ed6d43878df655cc7cfcc368b19b2843046020d325d7db',
}


def prepare_tests(packages, tests):
    tests.mkdir(parents=True, exist_ok=True)
    if any(tests.iterdir()):
        raise ValueError(f'test workspace must be empty: {tests}')
    for name in ('v8', *PACKAGES):
        crate = fork_name(name)
        # The upstream located_script_name test asserts file!() starts with libs/core.
        relative = 'libs/core' if name == 'deno_core' else crate
        shutil.copytree(packages / crate, tests / relative)
    workspace = (packages / 'Cargo.toml').read_text().replace('"forgemax-deno-core"', '"libs/core"')
    (tests / 'Cargo.toml').write_text(workspace)
    # Production dependencies start from Forge's candidate lock. These two
    # upstream suites add their own development dependencies in this copy.
    shutil.copyfile(HERE.parents[1] / 'Cargo.lock', tests / 'Cargo.lock')
    utility = tests / 'serde_v8_utilities'
    utility.mkdir()
    for name, checksum in UTILITY_FILES.items():
        url = f'https://raw.githubusercontent.com/denoland/deno/{DENO_REVISION}/libs/serde_v8/utilities/{name}'
        (utility / name).write_bytes(verified(url, checksum))
    with (tests / 'Cargo.toml').open('a') as manifest:
        manifest.write('\n[workspace.dependencies.v8]\npackage = "forgemax-deno-v8"\n'
                       'path = "forgemax-deno-v8"\nversion = "=0.6.0"\n'
                       'default-features = false\nfeatures = ["simdutf"]\n')
    with (tests / 'forgemax-serde-v8/Cargo.toml').open('a') as manifest:
        manifest.write('\n[dev-dependencies.serde_v8_utilities]\npath = "../serde_v8_utilities"\n')
    # These crates are used solely by the examples and benchmarks. Cargo would
    # otherwise build the complete TypeScript transpiler to run the core unit tests.
    core_manifest = tests / 'libs/core/Cargo.toml'
    core = core_manifest.read_text()
    core = set_key(core, 'dependencies.v8', 'path', '../../forgemax-deno-v8')
    core = set_key(core, 'dependencies.serde_v8', 'path', '../../forgemax-serde-v8')
    for unused in ('bencher', 'criterion', 'deno_ast', 'unicycle'):
        core, count = re.subn(r'^\[dev-dependencies\.' + unused + r'\]\n.*?(?=^\[|\Z)', '', core, flags=re.S | re.M)
        if count != 1:
            raise ValueError(f'expected {unused} in the upstream test manifest')
    core_manifest.write_text(core)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('packages', type=Path, help='workspace produced by prepare.py')
    parser.add_argument('tests', type=Path, help='new directory for the isolated test run')
    args = parser.parse_args()
    if not shutil.which('deno'):
        raise SystemExit('Install Deno 2.9.9 on PATH for the upstream async-stub check')
    prepare_tests(args.packages, args.tests)
    env = os.environ | {'DENO_NO_UPDATE_CHECK': '1'}
    cargo = ['cargo', 'test', '--manifest-path', str(args.tests / 'Cargo.toml')]
    # libtest runs in the crate directory, as expected by the upstream fixtures.
    # The libuv TTY unit tests each expect to own the process-wide saved termios.
    subprocess.run(cargo + ['-p', 'forgemax-deno-core', '--lib', '--', '--test-threads=1'],
                   env=env, check=True)
    subprocess.run(cargo + ['--locked', '-p', 'forgemax-serde-v8', '--test', 'de',
                            '--test', 'ser', '--test', 'magic'], env=env, check=True)


if __name__ == '__main__':
    main()
