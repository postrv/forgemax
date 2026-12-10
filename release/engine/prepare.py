#!/usr/bin/env python3
"""Stage the four crates needed for registry installs of Forge's qualified V8."""

import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import shutil
import tarfile
import urllib.request

HERE = Path(__file__).resolve().parent
FORGE_REPO = 'https://github.com/postrv/forgemax'
ENGINE_REPO = 'https://github.com/postrv/rusty_v8'
DENO_REVISION = '093d4e3accc89ed4d0125c724f3c41173db0feaf'
DENO_LICENSE_HASH = 'f62497fffecc0852960c8d3e6934b9db86d16396e9b604072e923892cae3a588'
PACKAGES = {
    'deno_v8': ('0.6.0', 'e0198c60938e5d4ab69a4fb10089726c5a6a2bfd1160e92322ce400c95fac47c'),
    'serde_v8': ('0.323.0', '6349532f5adb72d8cac5d7b3dc8a894d8be494ca079bc174337189c227581cf7'),
    'deno_core': ('0.414.0', '6d4e15856ece38597e21e95e1e4f76e078c01d9e9ea5f20f93c4cdfde8ae8812'),
}
TARGETS = ('x86_64-unknown-linux-gnu', 'x86_64-pc-windows-msvc',
           'aarch64-apple-darwin', 'x86_64-apple-darwin')


def fork_name(name):
    return 'forgemax-' + name.replace('_', '-')


def verified(url, expected, local=None):
    if not re.fullmatch('[0-9a-f]{64}', expected):
        raise ValueError(f'invalid SHA-256 for {url}')
    if local is None:
        with urllib.request.urlopen(url, timeout=90) as response:
            data = response.read()
    else:
        data = local.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f'SHA-256 mismatch for {local or url}')
    return data


def unpack(data, directory, keep):
    # Only regular files under the archive root, with no link or traversal semantics.
    with tarfile.open(fileobj=io.BytesIO(data), mode='r|gz') as archive:
        for member in archive:
            path = PurePosixPath(member.name)
            if path.is_absolute() or '..' in path.parts or '\\' in member.name:
                raise ValueError(f'invalid archive member: {member.name}')
            relative = Path(*path.parts[1:])
            if any(PureWindowsPath(part).drive for part in path.parts):
                raise ValueError(f'drive-qualified archive member: {member.name}')
            if member.isfile() and keep(relative):
                output = directory / relative
                output.parent.mkdir(parents=True, exist_ok=True)
                with output.open('xb') as dest:
                    shutil.copyfileobj(archive.extractfile(member), dest)


def set_key(manifest, section, key, value):
    """Change one scalar in a digest-pinned, normalized Cargo manifest."""
    match = re.search(r'^\[' + re.escape(section) + r'\]\n(.*?)(?=^\[|\Z)', manifest, re.M | re.S)
    if not match:
        raise ValueError(f'missing [{section}]')
    contents = match.group(1)
    entry = f'{key} = {json.dumps(value)}\n'
    contents, count = re.subn('^' + re.escape(key) + r' = .*\n', lambda _: entry, contents, flags=re.M)
    if not count:
        contents = entry + contents
    return manifest[:match.start(1)] + contents + manifest[match.end(1):]


def stage_deno(name, version, digest, root, license_text):
    crate = fork_name(name)
    directory = root / crate
    data = verified(f'https://static.crates.io/crates/{name}/{name}-{version}.crate', digest)
    unpack(data, directory, lambda p: p.name not in {'Cargo.toml.orig', 'Cargo.lock', '.cargo_vcs_info.json'})
    (directory / 'LICENSE.md').write_bytes(license_text)
    file = directory / 'Cargo.toml'
    manifest = file.read_text()
    manifest = set_key(manifest, 'package', 'name', crate)
    manifest = set_key(manifest, 'package', 'repository', FORGE_REPO)
    dependencies = {
        'deno_v8': [('rusty_v8', 'v8', '158.1.0')],
        'serde_v8': [('v8', 'deno_v8', PACKAGES['deno_v8'][0])],
        'deno_core': [('v8', 'deno_v8', PACKAGES['deno_v8'][0]),
                      ('serde_v8', 'serde_v8', PACKAGES['serde_v8'][0])],
    }
    for alias, dependency, dependency_version in dependencies[name]:
        section = 'dependencies.' + alias
        manifest = set_key(manifest, section, 'package', fork_name(dependency))
        manifest = set_key(manifest, section, 'version', '=' + dependency_version)
        manifest = set_key(manifest, section, 'path', '../' + fork_name(dependency))
    source = (f'\n[package.metadata.forgemax-upstream]\nname = "{name}"\nversion = "{version}"\n'
              f'revision = "{DENO_REVISION}"\ncrate-sha256 = "{digest}"\n')
    file.write_text(manifest + source)


def wrapper_runtime_manifest(manifest):
    # Both [dependencies.alias] and target-specific dependencies are allowed.
    sections = []
    for table in re.finditer(r'^\[([^\n]+)\]\n.*?(?=^\[|\Z)', manifest, re.M | re.S):
        name = table.group(1)
        if name == 'features' or re.fullmatch(r'(?:target\..+\.)?dependencies(?:\..+)?', name):
            sections.append(table.group(0))
    if not any(table.startswith('[features]') for table in sections):
        raise ValueError('wrapper manifest lacks a feature table')
    return '\n'.join(sections)


def stage_engine(pins, directory, assets):
    revision = pins['wrapper_revision']
    if not re.fullmatch('[0-9a-f]{40}', revision):
        raise ValueError('expected a full commit for the native wrapper sources')
    wrapper = verified(f'https://codeload.github.com/postrv/rusty_v8/tar.gz/{revision}',
                       pins['wrapper_source_sha256'])
    unpack(wrapper, directory, lambda p: (p.parts[0] == 'src' and p.suffix == '.rs')
           or p.as_posix() in ('LICENSE', 'Cargo.toml'))
    manifest = (directory / 'Cargo.toml').read_text()
    # Keep the features and runtime dependencies of the exact qualified wrapper.
    manifest = (HERE / 'v8-manifest.toml').read_text() + '\n' + wrapper_runtime_manifest(manifest)
    (directory / 'Cargo.toml').write_text(manifest)
    shutil.copyfile(HERE / 'build.rs', directory / 'build.rs')
    base = f'{ENGINE_REPO}/releases/download/{pins["tag"]}'
    (directory / 'artifact-base-url.txt').write_text(base + '\n')
    notice = 'THIRD_PARTY_NOTICES'
    notice_bytes = verified(f'{base}/{notice}', pins['sha256'][notice], assets / notice if assets else None)
    (directory / notice).write_bytes(notice_bytes)
    expected = {notice}
    for target in TARGETS:
        binding = f'src_binding_release_{target}.rs'
        archive = (f'rusty_v8_release_{target}.lib.gz' if 'windows' in target
                   else f'librusty_v8_release_{target}.a.gz')
        expected.update((archive, binding))
        binding_bytes = verified(f'{base}/{binding}', pins['sha256'][binding], assets / binding if assets else None)
        (directory / 'bindings').mkdir(exist_ok=True)
        (directory / 'bindings' / binding).write_bytes(binding_bytes)
    if set(pins['sha256']) != expected or not all(re.fullmatch('[0-9a-f]{64}', d) for d in pins['sha256'].values()):
        raise ValueError('expected native notices and one archive and binding digest per supported target')
    (directory / 'assets.sha256').write_text(''.join(f'{digest}  {name}\n' for name, digest in sorted(pins['sha256'].items())))
    (directory / 'SOURCE.json').write_text(json.dumps(pins, sort_keys=True, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='new staging directory, outside the source checkout')
    parser.add_argument('--assets', type=Path, help='directory with the four generated bindings and THIRD_PARTY_NOTICES')
    parser.add_argument('--pins', type=Path, default=HERE / 'pins.json', help='qualified source and asset digests')
    args = parser.parse_args()
    pins = json.loads(args.pins.read_text())
    root = args.directory.resolve()
    root.mkdir(parents=True, exist_ok=True)
    if any(root.iterdir()):
        raise ValueError(f'staging directory must be empty: {root}')
    license_text = verified(f'https://raw.githubusercontent.com/denoland/deno/{DENO_REVISION}/LICENSE.md', DENO_LICENSE_HASH)
    stage_engine(pins, root / fork_name('v8'), args.assets)
    for name, (version, checksum) in PACKAGES.items():
        stage_deno(name, version, checksum, root, license_text)
    names = [fork_name(n) for n in ('v8', *PACKAGES)]
    (root / 'Cargo.toml').write_text('[workspace]\nresolver = "2"\nmembers = ' + json.dumps(names) + '\n')
    (root / 'patch.toml').write_text('[patch.crates-io]\n' + ''.join(
        f'{n} = {{ path = {json.dumps((root / n).as_posix())} }}\n' for n in names))
    print(root / 'Cargo.toml')


if __name__ == '__main__':
    main()
