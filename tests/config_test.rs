use std::process::Command;

use tempfile::TempDir;

#[test]
fn check_config_flag_validates_with_cli_flag_and_env_override() {
    let bin = env!("CARGO_BIN_EXE_snared");
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    std::fs::write(&cfg_path, include_str!("../config.example.toml")).unwrap();

    // Validate using --config flag
    let out = Command::new(bin)
        .args(["--config", cfg_path.to_str().unwrap(), "--check-config"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected success, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Configuration valid:"));
    assert!(stdout.contains("mode=0660"));

    // Validate using SNARED_CONFIG env var
    let out_env = Command::new(bin)
        .arg("--check-config")
        .env("SNARED_CONFIG", &cfg_path)
        .output()
        .unwrap();
    assert!(
        out_env.status.success(),
        "expected success via SNARED_CONFIG, stderr: {}",
        String::from_utf8_lossy(&out_env.stderr)
    );
}

#[test]
fn check_config_flag_fails_with_clear_error_on_invalid_config() {
    let bin = env!("CARGO_BIN_EXE_snared");
    let tmp = TempDir::new().unwrap();
    let bad_path = tmp.path().join("bad.toml");
    std::fs::write(
        &bad_path,
        r#"
[server]
socket_mode = "0999"
"#,
    )
    .unwrap();

    let out = Command::new(bin)
        .args(["--config", bad_path.to_str().unwrap(), "--check-config"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("server.socket_mode"),
        "stderr was: {stderr}"
    );
}
