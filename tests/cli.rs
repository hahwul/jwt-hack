use std::process::Command;

#[test]
fn bare_invocation_prints_root_help_even_with_a_bad_default_config() {
    let dir = tempfile::tempdir().unwrap();
    let config_dir = dir.path().join("jwt-hack");
    std::fs::create_dir(&config_dir).unwrap();
    std::fs::write(config_dir.join("config.toml"), "default_algorithm =").unwrap();

    let mut command = Command::new(env!("CARGO_BIN_EXE_jwt-hack"));
    command.env("XDG_CONFIG_HOME", dir.path());
    let bare = command.output().unwrap();
    let help = command.arg("--help").output().unwrap();

    assert!(bare.status.success(), "{:?}", bare);
    assert!(help.status.success(), "{:?}", help);
    assert_eq!(bare.stdout, help.stdout);
    assert_eq!(bare.stderr, help.stderr);
    assert!(String::from_utf8_lossy(&bare.stdout).contains("Usage: jwt-hack"));
    assert_eq!(
        String::from_utf8_lossy(&bare.stderr)
            .matches("JSON Web Token Hack Toolkit")
            .count(),
        1
    );
}

#[test]
fn shell_requires_a_terminal_and_leaves_piped_stdout_empty() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_jwt-hack"))
        .env("XDG_CONFIG_HOME", dir.path())
        .arg("shell")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires an interactive terminal"));
}

#[test]
fn payload_help_lists_supported_targets() {
    let output = Command::new(env!("CARGO_BIN_EXE_jwt-hack"))
        .arg("payload")
        .arg("--help")
        .output()
        .unwrap();

    assert!(output.status.success());
    let help = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for target in [
        "jwk_embed_ec",
        "dup_key",
        "nested",
        "jws_json",
        "jwk_embed_oct",
        "alg_family_swap",
        "none_sig",
        "header_quirks",
        "kid_wildcard",
    ] {
        assert!(help.contains(target), "missing {target} from payload help");
    }
}

#[test]
fn payload_cli_accepts_jwe_for_jwe_target() {
    let dir = tempfile::tempdir().unwrap();
    let token = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIn0..ZHVtbXlfaXZfMTIzNDU2.eyJzdWIiOiJ0ZXN0In0.ZHVtbXlfdGFn";
    let output = Command::new(env!("CARGO_BIN_EXE_jwt-hack"))
        .env("XDG_CONFIG_HOME", dir.path())
        .args(["payload", token, "--target", "jwe"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("JWE / CBC Oracle Probe"));
    assert!(stdout.contains(token), "expected the baseline JWE token");
}

#[cfg(unix)]
#[test]
fn native_config_path_reaches_config_loader() {
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir().unwrap();
    let config = dir
        .path()
        .join(std::ffi::OsStr::from_bytes(b"config-\xff.toml"));
    let output = Command::new(env!("CARGO_BIN_EXE_jwt-hack"))
        .arg("--config")
        .arg(config)
        .arg("version")
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("Failed to read config file"), "{stderr}");
}
