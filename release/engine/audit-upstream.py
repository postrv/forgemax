"""Check the upstream registry identities of Forge's four repackaged Rust crates."""

from pathlib import Path
import subprocess
import tomllib

from prepare import PACKAGES, fork_name


def main():
    lock = Path(__file__).resolve().parents[2] / "Cargo.lock"
    packages = tomllib.loads(lock.read_text())["package"]
    audit_lock = ["version = 4"]
    for upstream in ("v8", *PACKAGES):
        name = fork_name(upstream)
        versions = [package["version"] for package in packages if package["name"] == name]
        if len(versions) != 1:
            raise SystemExit(f"Expected one locked version of {name}, found {versions}")
        audit_lock.extend([
            "[[package]]",
            f'name = "{upstream}"',
            f'version = "{versions[0]}"',
            'source = "registry+https://github.com/rust-lang/crates.io-index"',
        ])
    subprocess.run(
        ["cargo", "audit", "--no-fetch", "--deny", "unsound", "--file", "-"],
        input="\n".join(audit_lock) + "\n",
        text=True,
        check=True,
    )


if __name__ == "__main__":
    main()
