use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

pub fn ensure_worker_binary() -> &'static Path {
    static WORKER: OnceLock<PathBuf> = OnceLock::new();
    WORKER.get_or_init(|| {
        // Cargo puts integration test executables in the profile's deps directory.
        let test = std::env::current_exe().expect("locate running integration test");
        let profile_dir = test
            .parent()
            .and_then(Path::parent)
            .expect("locate Cargo profile directory");
        let worker = profile_dir.join(format!("forgemax-worker{}", std::env::consts::EXE_SUFFIX));
        if !worker.is_file() {
            let profile = profile_dir
                .file_name()
                .and_then(|p| p.to_str())
                .expect("Cargo profile name");
            let profile = if profile == "debug" { "dev" } else { profile };
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            let status = Command::new(cargo)
                .args([
                    "build",
                    "--locked",
                    "-p",
                    "forge-sandbox-worker",
                    "--bin",
                    "forgemax-worker",
                    "--profile",
                    profile,
                ])
                .arg("--target-dir")
                .arg(profile_dir.parent().expect("Cargo target directory"))
                .status()
                .expect("run cargo build for the worker fixture");
            assert!(status.success(), "failed to build worker fixture");
        }
        assert!(
            worker.is_file(),
            "missing worker fixture: {}",
            worker.display()
        );
        worker
    })
}
