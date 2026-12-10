#!/usr/bin/env python3
"""Verify a newly published or previously uploaded library against the staged sources."""
import hashlib
import io
from pathlib import Path
import sys
import tarfile
import time
import urllib.error
import urllib.request


def contents(data):
    result = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode='r|gz') as archive:
        for entry in archive:
            if entry.isdir():
                continue
            if not entry.isfile():
                raise ValueError(f'invalid crate entry {entry.name}')
            path = entry.name.split('/', 1)[1]
            # Cargo generates these for each packaging environment. These are libraries.
            if path in ('Cargo.lock', '.cargo_vcs_info.json'):
                continue
            if path in result:
                raise ValueError(f'duplicate crate entry {path}')
            result[path] = hashlib.sha256(archive.extractfile(entry).read()).hexdigest()
    return result


def main(name, version, staged_path):
    url = f'https://static.crates.io/crates/{name}/{name}-{version}.crate'
    expected = contents(Path(staged_path).read_bytes())
    for attempt in range(5):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                uploaded = response.read()
            break
        except urllib.error.HTTPError as error:
            if error.code not in (403, 404, 429, 500, 502, 503, 504) or attempt == 4:
                raise
            time.sleep(5 * (attempt + 1))
    observed = contents(uploaded)
    if observed != expected:
        differences = sorted(k for k in expected.keys() | observed.keys() if expected.get(k) != observed.get(k))
        raise ValueError(f'{name} {version} registry content differs: {differences}')
    print(f'{name} {version} registry SHA-256 {hashlib.sha256(uploaded).hexdigest()}')


if __name__ == '__main__':
    main(*sys.argv[1:])
