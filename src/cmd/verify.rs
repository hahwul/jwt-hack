use anyhow::{anyhow, Result};
use std::fs;
use std::path::PathBuf;

use crate::jwt::{self, VerifyKeyData, VerifyOptions};
use crate::utils;

/// Validates a JWT token's signature and optionally checks its expiration time
pub fn execute(
    token: &str,
    secret: Option<&str>,
    private_key_path: Option<&PathBuf>,
    validate_exp: bool,
) {
    match verify_token(token, secret, private_key_path, validate_exp) {
        Ok(is_valid) => {
            if is_valid {
                utils::log_success("Token is valid.");
            } else {
                utils::log_error("Token is invalid.".to_string());
            }
        }
        Err(e) => {
            utils::log_error(format!("JWT Verification Error: {e}"));
            if let Some(jwt_error) = e.downcast_ref::<jwt::JwtError>() {
                match jwt_error {
                    jwt::JwtError::InvalidSignature => {
                        utils::log_error(
                            "This could be due to an incorrect secret or key.".to_string(),
                        );
                    }
                    jwt::JwtError::ExpiredSignature => {
                        utils::log_error(
                            "The token has expired. Check the 'exp' claim.".to_string(),
                        );
                    }
                    jwt::JwtError::ImmatureSignature => {
                        utils::log_error(
                            "The token is not yet valid. Check the 'nbf' claim.".to_string(),
                        );
                    }
                    jwt::JwtError::InvalidAlgorithm => {
                        utils::log_error("The token's algorithm does not match the expected algorithm or the key provided.".to_string());
                    }
                    _ => {
                        utils::log_error(
                            "An unknown error occurred during JWT verification.".to_string(),
                        );
                    }
                }
            } else {
                let err_msg = e.to_string().to_lowercase();
                if err_msg.contains("invalid signature") {
                    utils::log_error(
                        "This could be due to an incorrect secret or key.".to_string(),
                    );
                } else if err_msg.contains("expired") {
                    utils::log_error("The token has expired. Check the 'exp' claim.".to_string());
                } else if err_msg.contains("immature") || err_msg.contains("not yet valid") {
                    utils::log_error(
                        "The token is not yet valid. Check the 'nbf' claim.".to_string(),
                    );
                } else if err_msg.contains("algorithm") {
                    utils::log_error("The token's algorithm does not match the expected algorithm or the key provided.".to_string());
                } else {
                    utils::log_error(
                        "An unknown error occurred during JWT verification.".to_string(),
                    );
                }
            }
            utils::log_error("e.g jwt-hack verify {JWT_CODE} --secret={YOUR_SECRET}".to_string());
            utils::log_error(
                "or with RSA/ECDSA: jwt-hack verify {JWT_CODE} --private-key=key.pem".to_string(),
            );
        }
    }
}

pub fn execute_json(
    token: &str,
    secret: Option<&str>,
    private_key_path: Option<&PathBuf>,
    validate_exp: bool,
) -> Result<serde_json::Value> {
    let valid = verify_token(token, secret, private_key_path, validate_exp)?;
    Ok(serde_json::json!({
        "success": true,
        "valid": valid,
        "validate_exp": validate_exp
    }))
}

fn verify_token(
    token: &str,
    secret: Option<&str>,
    private_key_path: Option<&PathBuf>,
    validate_exp: bool,
) -> Result<bool> {
    let key_data: VerifyKeyData;
    let validate_nbf = false;

    let private_key_content: String; // Needs to live long enough

    // A compact JWE carries ciphertext. JWT decoding expects a JSON payload.
    if jwt::detect_token_type(token) == jwt::TokenType::Jwe {
        return Err(anyhow!(
            "This is a JWE (encrypted, 5-segment) token, which carries no signature to verify. Use `jwt-hack decode` to inspect it."
        ));
    }

    // Allow inspection of unsigned tokens only when the caller supplies no key.
    let is_none_alg = jwt::decode(token)?
        .header
        .get("alg")
        .and_then(|v| v.as_str())
        .map(|a| a.eq_ignore_ascii_case("none"))
        .unwrap_or(false);

    if let Some(pk_path) = private_key_path {
        if is_none_alg {
            return Err(anyhow!("Token uses the 'none' algorithm and carries no signature; it cannot be verified against the provided private key."));
        }
        private_key_content = fs::read_to_string(pk_path)
            .map_err(|e| anyhow!("Failed to read private key from {:?}: {}", pk_path, e))?;
        key_data = VerifyKeyData::PublicKeyPem(&private_key_content);
    } else if let Some(s) = secret {
        if is_none_alg {
            return Err(anyhow!("Token uses the 'none' algorithm and carries no signature; it cannot be verified against the provided secret."));
        }
        key_data = VerifyKeyData::Secret(s);
    } else if is_none_alg {
        // No key provided: allow inspection of the unsigned 'none' token.
        key_data = VerifyKeyData::Secret("");
    } else {
        return Err(anyhow!("No secret or private key provided for a token that is not using 'none' algorithm. Please provide --secret or --private-key."));
    }

    let options = VerifyOptions {
        key_data,
        validate_exp, // Controls expiration time validation
        validate_nbf, // Controls not-before time validation
        leeway: 0,    // Time leeway in seconds for validation
    };

    jwt::verify_with_options(token, &options)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use serde_json::json;
    use std::fs::File;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn test_execute() {
        let claims = json!({
            "sub": "test_user"
        });
        let token = jwt::encode(&claims, "", "HS256").expect("Failed to create test token");

        let result = std::panic::catch_unwind(|| {
            execute(&token, None, None, false);
        });

        assert!(result.is_ok(), "execute() panicked with valid token");
    }

    #[test]
    fn test_execute_with_secret() {
        let secret = "test_secret";
        let claims = json!({"sub": "test_user"});

        let options = jwt::EncodeOptions {
            algorithm: "HS256",
            key_data: jwt::KeyData::Secret(secret),
            header_params: None,
            compress_payload: false,
        };
        let token =
            jwt::encode_with_options(&claims, &options).expect("Failed to create test token");

        let result = std::panic::catch_unwind(|| {
            execute(&token, Some(secret), None, false);
        });

        assert!(
            result.is_ok(),
            "execute() panicked with valid token and secret"
        );
    }

    #[test]
    fn test_verify_token_with_secret() {
        let secret = "test_secret";
        let claims = json!({"sub": "test_user"});

        let options = jwt::EncodeOptions {
            algorithm: "HS256",
            key_data: jwt::KeyData::Secret(secret),
            header_params: None,
            compress_payload: false,
        };
        let token =
            jwt::encode_with_options(&claims, &options).expect("Failed to create test token");

        let result = verify_token(&token, Some(secret), None, false);
        assert!(
            result.is_ok(),
            "verify_token failed with valid token and secret"
        );
        assert!(
            result.unwrap(),
            "Token verification should succeed with correct secret"
        );

        let result = verify_token(&token, Some("wrong_secret"), None, false);
        assert!(
            result.is_ok(),
            "verify_token should not error with wrong secret"
        );
        assert!(
            !result.unwrap(),
            "Token verification should fail with incorrect secret"
        );
    }

    #[test]
    fn test_verify_token_none_algorithm() {
        let claims = json!({"sub": "test_user"});

        let options = jwt::EncodeOptions {
            algorithm: "none",
            key_data: jwt::KeyData::None,
            header_params: None,
            compress_payload: false,
        };
        let token =
            jwt::encode_with_options(&claims, &options).expect("Failed to create test token");

        let result = verify_token(&token, None, None, false);
        assert!(
            result.is_ok(),
            "verify_token failed with 'none' algorithm token"
        );
        assert!(
            result.unwrap(),
            "Token with 'none' algorithm should verify without secret"
        );
    }

    #[test]
    fn test_verify_token_none_algorithm_with_secret_is_rejected() {
        let claims = json!({"sub": "admin"});
        let options = jwt::EncodeOptions {
            algorithm: "none",
            key_data: jwt::KeyData::None,
            header_params: None,
            compress_payload: false,
        };
        let token =
            jwt::encode_with_options(&claims, &options).expect("Failed to create none token");

        let result = verify_token(&token, Some("any-secret"), None, false);
        assert!(
            result.is_err(),
            "none token with an explicit secret must not be accepted as valid"
        );

        let result = verify_token(&token, None, None, false);
        assert!(matches!(result, Ok(true)));
    }

    #[test]
    fn test_verify_token_with_expiration() {
        let now = Utc::now();

        let claims = json!({
            "sub": "test_user",
            "exp": (now - Duration::hours(1)).timestamp()
        });

        let token = jwt::encode(&claims, "", "HS256").expect("Failed to create test token");

        let result = verify_token(&token, None, None, true);
        assert!(
            result.is_err() || (result.is_ok() && !result.unwrap()),
            "Expired token should fail validation when validate_exp is true"
        );
    }

    #[test]
    fn test_verify_token_with_private_key() {
        let dir = tempdir().expect("Failed to create temp directory");
        let private_key_path = dir.path().join("private_key.pem");

        let sample_key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADALBgkqhkiG9w0BAQEEggSpMIIEpQIBAAKCAQEAn\n-----END PRIVATE KEY-----";
        File::create(&private_key_path)
            .expect("Failed to create temp file")
            .write_all(sample_key.as_bytes())
            .expect("Failed to write to temp file");

        let token = "header.payload.signature";

        let result = verify_token(token, None, Some(&private_key_path), false);

        assert!(
            result.is_err(),
            "verify_token with invalid key should return an error"
        );

        dir.close().expect("Failed to clean up temp directory");
    }

    #[test]
    fn test_execute_json_valid() {
        let claims = json!({"sub": "test"});
        let secret = "s";
        let options = jwt::EncodeOptions {
            algorithm: "HS256",
            key_data: jwt::KeyData::Secret(secret),
            header_params: None,
            compress_payload: false,
        };
        let token = jwt::encode_with_options(&claims, &options).expect("token");

        let value = execute_json(&token, Some(secret), None, false).expect("json verify");
        assert_eq!(value.get("success").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(value.get("valid").and_then(|v| v.as_bool()), Some(true));
    }

    #[test]
    fn test_verify_jwe_token_reports_a_clear_error() {
        let jwe = jwt::encode_jwe(
            r#"{"a":1}"#,
            jwt::JweKeyManagement::Direct("01234567890123456789012345678901"),
            jwt::JweContentEncryption::A256GCM,
        )
        .expect("jwe");

        let err = verify_token(&jwe, Some("s"), None, false).expect_err("must error");
        assert!(
            err.to_string().contains("JWE"),
            "error should name the token type, got: {err}"
        );
    }

    #[test]
    fn test_verify_compressed_token_end_to_end() {
        // `encode --compress` then `verify` must agree, including --validate-exp.
        let exp = Utc::now().timestamp() + 3600;
        let options = jwt::EncodeOptions {
            algorithm: "HS256",
            key_data: jwt::KeyData::Secret("s3cret"),
            header_params: None,
            compress_payload: true,
        };
        let token = jwt::encode_with_options(&json!({"sub": "a", "exp": exp}), &options)
            .expect("compressed token");

        assert!(verify_token(&token, Some("s3cret"), None, false).expect("verify"));
        assert!(verify_token(&token, Some("s3cret"), None, true).expect("verify with exp"));
        assert!(!verify_token(&token, Some("wrong"), None, false).expect("wrong secret"));
    }

    #[test]
    fn test_verify_accepts_the_private_key_the_help_text_advertises() {
        // `--private-key` is documented as taking a private key; RS256 previously
        // reported a perfectly valid token as invalid.
        let dir = tempdir().expect("tempdir");
        let private_path = dir.path().join("rsa_private.pem");
        let private_pem = include_str!("../jwt/test_rsa_2048_private.pem");
        std::fs::write(&private_path, private_pem).expect("write key");

        let options = jwt::EncodeOptions {
            algorithm: "RS256",
            key_data: jwt::KeyData::PrivateKeyPem(private_pem),
            header_params: None,
            compress_payload: false,
        };
        let token = jwt::encode_with_options(&json!({"sub": "x"}), &options).expect("token");

        assert!(
            verify_token(&token, None, Some(&private_path), false).expect("verify"),
            "verifying with the signing private key must succeed"
        );
    }
}
