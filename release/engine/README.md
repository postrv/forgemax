# Packaging the Forge V8 engine

`pins.json` identifies the exact Rust wrapper and native release used by Forge. The four supported targets share a source revision and have individual archive and generated-binding digests. The packaged build script verifies the compressed native archive before linking. Each registry package includes its upstream license. The engine package also carries the notices from the native build.

From the repository root, stage the packages in a new directory outside the checkout. This uses Python 3 and Cargo. `cargo` builds of the published package use the system `curl` to fetch the native archive.

```sh
stage=$(mktemp -d)
python3 release/engine/prepare.py "$stage"
cargo package --manifest-path "$stage/Cargo.toml" --workspace --no-verify
```

During prerelease qualification, pass `--assets /path/to/artifacts` to read all four generated bindings and `THIRD_PARTY_NOTICES` from the native build. Set `RUSTY_V8_ARCHIVE` to the compressed native archive for the target to test that input before publishing it. Both sources use the digests in `pins.json`.

Use a disposable Forge checkout for staging. Resolve its lockfile against the local packages, then build the gateway, worker and test server before running the integration tests.

```sh
cargo --config "$stage/patch.toml" update --workspace
cargo --config "$stage/patch.toml" build --workspace --locked
cargo --config "$stage/patch.toml" test --workspace --locked
```

With Deno 2.9.9 on `PATH`, run the upstream core unit tests and the serde_v8 deserializer, serializer, and magic-type integration tests against the same engine. The runner recreates the source layout needed by core's location test and restores Deno's pinned serde test helper in its own workspace.

```sh
python3 release/engine/test-upstream.py "$stage" "$(mktemp -d)"
```

The engine publication workflow invokes `ENGINE_STAGE="$stage" bash .github/scripts/publish-crates.sh --engine`. The script publishes the four packages in dependency order and compares the registry sources with the staged archives. After publication, run `cargo update --workspace` in Forge without the staging configuration to record registry source identities and checksums. Qualify the resulting lockfile and plain Cargo installations before tagging Forge.
