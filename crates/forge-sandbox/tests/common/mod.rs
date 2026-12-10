use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

pub fn ensure_worker_binary() -> &'static Path {
    static WORKER: OnceLock<PathBuf> = OnceLock::new();
    WORKER.get_or_init(|| {
        // Cargo 1.93 puts tests in deps/, while newer Cargo uses build/<crate>/<hash>/out/.
        let test = std::env::current_exe().expect("locate running integration test");
        let profile = test
            .ancestors()
            .find(|dir| dir.ends_with("deps") || dir.ends_with("build"))
            .and_then(Path::parent)
            .and_then(Path::file_name)
            .expect("locate Cargo test profile");
        let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .parent()
            .expect("Cargo target directory");
        let worker = target
            .join(profile)
            .join(format!("forgemax-worker{}", std::env::consts::EXE_SUFFIX));
        if worker.is_file() {
            return worker;
        }
        let profile = if profile == "debug" {
            "dev".as_ref()
        } else {
            profile
        };
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let output = Command::new(cargo)
            .args([
                "build",
                "--locked",
                "-p",
                "forge-sandbox-worker",
                "--bin",
                "forgemax-worker",
                "--message-format=json",
                "--profile",
            ])
            .arg(profile)
            .arg("--target-dir")
            .arg(target)
            .stderr(std::process::Stdio::inherit())
            .output()
            .expect("run cargo build for the worker fixture");
        assert!(output.status.success(), "failed to build forgemax-worker");
        // Cargo reports the executable even if a configured build target adds a target directory.
        String::from_utf8(output.stdout)
            .expect("Cargo JSON output is UTF-8")
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|message| {
                message["reason"] == "compiler-artifact"
                    && message["target"]["name"] == "forgemax-worker"
            })
            .find_map(|message| message["executable"].as_str().map(PathBuf::from))
            .filter(|path| path.is_file())
            .expect("Cargo did not produce the forgemax-worker executable")
    })
}
