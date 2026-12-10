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
        if !worker.is_file() {
            let profile = if profile == "debug" {
                "dev".as_ref()
            } else {
                profile
            };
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
                ])
                .arg(profile)
                .arg("--target-dir")
                .arg(target)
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
