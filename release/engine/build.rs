// Build script for the registry package. Only the native artifacts from the
// qualified postrv/rusty_v8 build can be linked here.
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

const DIGESTS: &str = include_str!("assets.sha256");
const BASE_URL: &str = include_str!("artifact-base-url.txt");

fn verify(path: &Path, filename: &str) -> io::Result<()> {
    let expected = DIGESTS
        .lines()
        .filter_map(|line| line.split_once("  "))
        .find_map(|(sum, name)| (name == filename).then_some(sum))
        .ok_or_else(|| io::Error::other(format!("no qualified V8 artifact for {filename}")))?;
    let mut reader = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = [0; 65536];
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hash.update(&buf[..read]);
    }
    let actual: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if actual != expected {
        return Err(io::Error::other(format!(
            "SHA-256 mismatch for {filename}: {}",
            path.display()
        )));
    }
    Ok(())
}

fn native_archive(filename: &str, out: &Path) -> io::Result<PathBuf> {
    if let Some(path) = env::var_os("RUSTY_V8_ARCHIVE") {
        let path = PathBuf::from(path);
        println!("cargo::rerun-if-changed={}", path.display());
        verify(&path, filename)?;
        return Ok(path);
    }
    let archive = out.join(filename);
    if !archive.exists() {
        let url = format!("{}/{filename}", BASE_URL.trim_end());
        let tmp = archive.with_extension("download");
        let status = Command::new("curl")
            .args([
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--retry",
                "3",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--output",
            ])
            .arg(&tmp)
            .arg(&url)
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "curl could not download {url} ({status})"
            )));
        }
        verify(&tmp, filename)?;
        fs::rename(tmp, &archive)?;
    } else {
        verify(&archive, filename)?;
    }
    Ok(archive)
}

fn requested(name: &str) -> bool {
    println!("cargo::rerun-if-env-changed={name}");
    matches!(env::var(name).as_deref(), Ok("1" | "true" | "yes"))
}

fn main() -> io::Result<()> {
    let target = env::var("TARGET").expect("Cargo TARGET");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    let windows = target.ends_with("-windows-msvc");
    let manifest =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo manifest directory"));
    for name in ["RUSTY_V8_ARCHIVE", "RUSTY_V8_SRC_BINDING_PATH", "DOCS_RS"] {
        println!("cargo::rerun-if-env-changed={name}");
    }
    for mode in [
        "V8_FORCE_DEBUG",
        "V8_FROM_SOURCE",
        "CARGO_FEATURE_V8_ENABLE_MULTI_CAGE",
        "CARGO_FEATURE_V8_ENABLE_POINTER_COMPRESSION",
        "CARGO_FEATURE_V8_ENABLE_SANDBOX",
        "CARGO_FEATURE_V8_ENABLE_V8_CHECKS",
    ] {
        if requested(mode) {
            return Err(io::Error::other(format!(
                "{mode} needs a separately qualified native build"
            )));
        }
    }
    for key in ["GN_ARGS", "EXTRA_GN_ARGS", "CARGO_ENCODED_RUSTFLAGS"] {
        println!("cargo::rerun-if-env-changed={key}");
        let value = env::var(key).unwrap_or_default();
        let unsupported = if key == "CARGO_ENCODED_RUSTFLAGS" {
            value.contains("sanitizer=")
        } else {
            !value.trim().is_empty()
        };
        if unsupported {
            return Err(io::Error::other(format!(
                "{key} requests a different native build"
            )));
        }
    }
    let binding_name = format!("src_binding_release_{target}.rs");
    let binding = env::var_os("RUSTY_V8_SRC_BINDING_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("bindings").join(&binding_name));
    verify(&binding, &binding_name)?;
    println!(
        "cargo::rustc-env=RUSTY_V8_SRC_BINDING_PATH={}",
        binding.canonicalize()?.display()
    );
    println!("cargo::rerun-if-changed={}", binding.display());
    println!("cargo::rerun-if-changed=assets.sha256");
    println!("cargo::rerun-if-changed=artifact-base-url.txt");
    if env::var_os("DOCS_RS").is_some() {
        return Ok(());
    }
    let (filename, lib) = if windows {
        (
            format!("rusty_v8_release_{target}.lib.gz"),
            "forgemax_rusty_v8.lib",
        )
    } else {
        (
            format!("librusty_v8_release_{target}.a.gz"),
            "libforgemax_rusty_v8.a",
        )
    };
    let archive = native_archive(&filename, &out)?;
    let mut decoder = GzDecoder::new(File::open(archive)?);
    io::copy(&mut decoder, &mut File::create(out.join(lib))?)?;
    println!("cargo::rustc-link-search=native={}", out.display());
    println!("cargo::rustc-link-lib=static=forgemax_rusty_v8");
    if windows {
        println!("cargo::rustc-link-lib=dylib=winmm");
        println!("cargo::rustc-link-lib=dylib=dbghelp");
        let features = env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
        let crt = if features.split(',').any(|f| f == "crt-static") {
            "libcpmt"
        } else {
            "msvcprt"
        };
        println!("cargo::rustc-link-lib=dylib={crt}");
    } else if env::var_os("CARGO_FEATURE_USE_CUSTOM_LIBCXX").is_none() {
        let default = if target.ends_with("apple-darwin") {
            "c++"
        } else {
            "stdc++"
        };
        let stdlib = env::var("CXXSTDLIB").unwrap_or_else(|_| default.to_owned());
        println!("cargo::rerun-if-env-changed=CXXSTDLIB");
        if !stdlib.is_empty() {
            println!("cargo::rustc-link-lib=dylib={stdlib}");
        }
    }
    Ok(())
}
