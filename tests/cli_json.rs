use std::process::Command;

#[test]
fn json_mode_returns_a_structured_config_error() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "default_algorithm =").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_jwt-hack"))
        .args(["--json", "--config"])
        .arg(config)
        .arg("version")
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let error: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(error["success"], false);
    let message = error["error"].as_str().unwrap();
    assert!(message.contains("Failed to parse config file"), "{message}");
    assert!(output.stderr.is_empty());
}

#[test]
fn encode_accepts_hyphen_prefixed_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "").unwrap();

    for secret in ["-9test-key", "--help"] {
        let output = Command::new(env!("CARGO_BIN_EXE_jwt-hack"))
            .args(["--json", "--config"])
            .arg(&config)
            .args(["encode", "--secret", secret, r#"{"sub":"test"}"#])
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let token = result["token"].as_str().unwrap();
        assert!(jwt_hack::jwt::verify(token, secret).unwrap());
    }
}

#[test]
fn verify_accepts_hyphen_prefixed_secrets() {
    let dir = tempfile::tempdir().unwrap();
    for secret in ["-9test-key", "--help"] {
        let token = jwt_hack::jwt::encode(&serde_json::json!({}), secret, "HS256").unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_jwt-hack"))
            .env("XDG_CONFIG_HOME", dir.path())
            .args(["--json", "verify", &token, "--secret", secret])
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["valid"], true);
    }
}

#[test]
fn payload_json_rejects_unknown_targets() {
    let dir = tempfile::tempdir().unwrap();
    let token =
        jwt_hack::jwt::encode(&serde_json::json!({"sub":"test"}), "secret", "HS256").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_jwt-hack"))
        .env("XDG_CONFIG_HOME", dir.path())
        .args(["--json", "payload", &token, "--target", "none,typo"])
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["success"], false);
    assert!(result["error"]
        .as_str()
        .unwrap()
        .contains("Unknown payload target(s): typo"));
}

#[test]
fn payload_json_routes_jwe_inputs_to_jwe_probes() {
    let dir = tempfile::tempdir().unwrap();
    let token = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIn0..ZHVtbXlfaXZfMTIzNDU2.eyJzdWIiOiJ0ZXN0In0.ZHVtbXlfdGFn";
    let output = Command::new(env!("CARGO_BIN_EXE_jwt-hack"))
        .env("XDG_CONFIG_HOME", dir.path())
        .args(["--json", "payload", token, "--target", "jwe"])
        .output()
        .unwrap();

    assert!(output.status.success());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["success"], true);
    assert!(result["payloads"]
        .as_array()
        .unwrap()
        .iter()
        .any(|payload| payload == token));

    let incompatible = Command::new(env!("CARGO_BIN_EXE_jwt-hack"))
        .env("XDG_CONFIG_HOME", dir.path())
        .args(["--json", "payload", token, "--target", "none"])
        .output()
        .unwrap();
    assert_eq!(incompatible.status.code(), Some(1));
    let error: serde_json::Value = serde_json::from_slice(&incompatible.stdout).unwrap();
    assert!(error["error"].as_str().unwrap().contains("only the `jwe`"));
}
