// ABOUTME: UCAN token validation and pubkey extraction with Schnorr signature verification

use anyhow::{anyhow, Result};
use axum::http::HeaderMap;
use keycast_core::repositories::oauth_device::DEVICE_TOKEN_ORIGIN;
use std::env;
use ucan::crypto::did::{DidParser, SECP256K1_MAGIC_BYTES};
use ucan::crypto::KeyMaterial;
use ucan::Ucan;

use super::did::did_to_nostr_pubkey;
use super::key_material::NostrVerifyKeyMaterial;

fn server_pubkey() -> Result<String> {
    let server_nsec =
        env::var("SERVER_NSEC").map_err(|_| anyhow!("SERVER_NSEC must be set and valid"))?;

    nostr_sdk::Keys::parse(&server_nsec)
        .map_err(|_| anyhow!("SERVER_NSEC must be set and valid"))
        .map(|keys| keys.public_key().to_hex())
}

/// Create a DidParser configured for Nostr secp256k1 keys with Schnorr verification
fn create_nostr_did_parser() -> DidParser {
    DidParser::new(&[(
        SECP256K1_MAGIC_BYTES,
        nostr_key_constructor as fn(Vec<u8>) -> anyhow::Result<Box<dyn KeyMaterial>>,
    )])
}

/// Constructor function for DidParser - creates a verify-only KeyMaterial from public key bytes
fn nostr_key_constructor(key_bytes: Vec<u8>) -> anyhow::Result<Box<dyn KeyMaterial>> {
    Ok(Box::new(NostrVerifyKeyMaterial::from_bytes(&key_bytes)?))
}

/// Validate UCAN token from Authorization header with cryptographic signature verification.
///
/// Returns: (user_pubkey_hex, redirect_origin, bunker_pubkey, ucan)
/// redirect_origin identifies which app/authorization this token is for
/// bunker_pubkey uniquely identifies the authorization for direct cache lookup (optional)
pub async fn validate_ucan_token(
    auth_header: &str,
    expected_tenant_id: i64,
) -> Result<(String, String, Option<String>, Ucan)> {
    validate_ucan_token_for_purpose(auth_header, expected_tenant_id, false).await
}

/// A TV credential can authenticate only a TV session operation.
pub(crate) async fn validate_device_ucan(
    auth_header: &str,
    expected_tenant_id: i64,
) -> Result<(String, String)> {
    let (pubkey, _, _, ucan) =
        validate_ucan_token_for_purpose(auth_header, expected_tenant_id, true).await?;
    let session = ucan
        .facts()
        .iter()
        .find_map(|fact| fact.get("device_session").and_then(|value| value.as_str()))
        .ok_or_else(|| anyhow!("Missing device session"))?;

    Ok((pubkey, uuid::Uuid::parse_str(session)?.to_string()))
}

async fn validate_ucan_token_for_purpose(
    auth_header: &str,
    expected_tenant_id: i64,
    device_only: bool,
) -> Result<(String, String, Option<String>, Ucan)> {
    // Extract token from "Bearer <token>"
    let token = auth_header
        .strip_prefix("Bearer ")
        .ok_or_else(|| anyhow!("Invalid Authorization header format"))?;

    // Decode UCAN from token string (does not verify signature)
    let ucan = Ucan::try_from_token_string(token)?;

    // Check the issuer's format first: check_signature expects a well-formed DID.
    let issuer_pubkey = did_to_nostr_pubkey(ucan.issuer())?;

    // Verify signature cryptographically using Schnorr (BIP-340)
    let mut did_parser = create_nostr_did_parser();
    ucan.check_signature(&mut did_parser)
        .await
        .map_err(|e| anyhow!("UCAN signature verification failed: {}", e))?;

    tracing::debug!(
        "UCAN Schnorr signature verified for issuer: {}",
        ucan.issuer()
    );

    // Validate expiry
    if ucan.is_expired() {
        return Err(anyhow!("Token expired"));
    }

    let facts: &Vec<serde_json::Value> = ucan.facts();

    // Extract redirect_origin from facts (required)
    let redirect_origin = facts
        .iter()
        .find_map(|fact| fact.get("redirect_origin").and_then(|v| v.as_str()))
        .map(String::from)
        .ok_or_else(|| anyhow!("UCAN missing required redirect_origin fact"))?;

    if (redirect_origin == DEVICE_TOKEN_ORIGIN) != device_only {
        return Err(anyhow!("UCAN is not valid for this purpose"));
    }

    // Extract bunker_pubkey from facts (optional - for direct cache lookup)
    let bunker_pubkey = facts
        .iter()
        .find_map(|fact| fact.get("bunker_pubkey").and_then(|v| v.as_str()))
        .map(String::from);

    // Validate tenant_id from facts - always required
    {
        // Look for tenant_id in facts array
        let mut found_tenant = false;
        for fact in facts {
            if let Some(tenant_value) = fact.get("tenant_id") {
                if let Some(tenant_int) = tenant_value.as_i64() {
                    if tenant_int != expected_tenant_id {
                        return Err(anyhow!(
                            "Tenant mismatch: token issued for tenant {} but validated against tenant {}",
                            tenant_int,
                            expected_tenant_id
                        ));
                    }
                    found_tenant = true;
                    break;
                }
            }
        }

        if !found_tenant {
            return Err(anyhow::anyhow!(
                "UCAN missing tenant_id fact — tokens must include tenant_id for tenant {}",
                expected_tenant_id
            ));
        }
    }

    // Extract user pubkey from audience DID (works for both user-signed and server-signed)
    let user_pubkey = did_to_nostr_pubkey(ucan.audience())?;

    // Verify issuer is either the user (self-issued) or server (delegated)
    let issuer_pubkey_hex = issuer_pubkey.to_hex();
    let user_pubkey_hex = user_pubkey.to_hex();
    if device_only || issuer_pubkey_hex != user_pubkey_hex {
        let server_pubkey = server_pubkey()?;
        if issuer_pubkey_hex != server_pubkey {
            return Err(anyhow!(
                "Invalid UCAN issuer: must be signed by user ({}) or server ({}), got {}",
                user_pubkey_hex,
                server_pubkey,
                issuer_pubkey_hex
            ));
        }
    }

    Ok((user_pubkey_hex, redirect_origin, bunker_pubkey, ucan))
}

/// Extract user pubkey, redirect_origin, and bunker_pubkey from UCAN in Authorization header
pub async fn extract_user_from_ucan(
    headers: &HeaderMap,
    expected_tenant_id: i64,
) -> Result<(String, String, Option<String>)> {
    let auth_header = headers
        .get("Authorization")
        .ok_or_else(|| anyhow!("Missing Authorization header"))?
        .to_str()
        .map_err(|_| anyhow!("Invalid Authorization header"))?;

    let (pubkey, redirect_origin, bunker_pubkey, _ucan) =
        validate_ucan_token(auth_header, expected_tenant_id).await?;

    Ok((pubkey, redirect_origin, bunker_pubkey))
}

/// Check if a UCAN was issued by the server (server-signed)
pub fn is_server_signed(ucan: &Ucan) -> bool {
    match (
        super::did::did_to_nostr_pubkey(ucan.issuer()),
        server_pubkey(),
    ) {
        (Ok(issuer_pubkey), Ok(server_pubkey)) => issuer_pubkey.to_hex() == server_pubkey,
        _ => false,
    }
}

/// Check if a validated UCAN is an access token issued to a connected app.
///
/// `/oauth/token` signs access tokens with the server key and names the authorization in
/// `bunker_pubkey`. Such a token acts within that authorization's policy, so routes that
/// need the person's own sign-in refuse it. First-party authorizations are the exception.
/// Sessions are signed by the account's own key or carry no `bunker_pubkey`, so any new
/// token for an app must carry it.
pub fn is_third_party_access_token(ucan: &Ucan) -> bool {
    let fact = |name: &str| ucan.facts().iter().find_map(|fact| fact.get(name));
    let is_user_signed = ucan.issuer() == ucan.audience();
    let is_first_party = fact("first_party")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);

    fact("bunker_pubkey").is_some() && !is_user_signed && !is_first_party
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ucan_auth::{nostr_pubkey_to_did, NostrKeyMaterial};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use nostr_sdk::Keys;
    use ucan::builder::UcanBuilder;

    fn ensure_server_nsec() -> Keys {
        if std::env::var("SERVER_NSEC").is_err() {
            let fake = "0".repeat(63) + "1";
            std::env::set_var("SERVER_NSEC", &fake);
        }
        let nsec = std::env::var("SERVER_NSEC").unwrap();
        Keys::parse(&nsec).expect("SERVER_NSEC must be valid")
    }

    #[tokio::test]
    async fn test_ucan_generation_and_validation() {
        let _server_keys = ensure_server_nsec();

        // Generate test keys
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let user_did = nostr_pubkey_to_did(&pubkey);

        // Create key material
        let key_material = NostrKeyMaterial::from_keys(keys.clone());

        // Build UCAN with required facts including redirect_origin
        let facts = serde_json::json!({
            "tenant_id": 1,
            "email": "test@example.com",
            "redirect_origin": "https://test.example.com"
        });

        let ucan = UcanBuilder::default()
            .issued_by(&key_material)
            .for_audience(&user_did)
            .with_lifetime(3600)
            .with_fact(facts)
            .build()
            .unwrap()
            .sign()
            .await
            .unwrap();

        let token = ucan.encode().unwrap();

        // Validate the token (now with signature verification!)
        let auth_header = format!("Bearer {}", token);
        let (extracted_pubkey, redirect_origin, bunker_pubkey, _) =
            validate_ucan_token(&auth_header, 1).await.unwrap();

        assert_eq!(extracted_pubkey, pubkey.to_hex());
        assert_eq!(redirect_origin, "https://test.example.com");
        assert!(bunker_pubkey.is_none()); // No bunker_pubkey in test facts
    }

    #[tokio::test]
    async fn test_ucan_expired_token() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let user_did = nostr_pubkey_to_did(&pubkey);
        let key_material = NostrKeyMaterial::from_keys(keys);

        // Create token that expired 1 hour ago (set expiration in the past)
        use ucan::time::now;
        let expired_time = now() - 3600; // 1 hour ago

        let ucan = UcanBuilder::default()
            .issued_by(&key_material)
            .for_audience(&user_did)
            .with_expiration(expired_time)
            .build()
            .unwrap()
            .sign()
            .await
            .unwrap();

        let token = ucan.encode().unwrap();
        let auth_header = format!("Bearer {}", token);
        let result = validate_ucan_token(&auth_header, 0).await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("expired"));
    }

    #[tokio::test]
    async fn test_ucan_tenant_validation() {
        let _server_keys = ensure_server_nsec();

        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let user_did = nostr_pubkey_to_did(&pubkey);
        let key_material = NostrKeyMaterial::from_keys(keys);

        // Create token with tenant_id = 1 and redirect_origin
        let facts = serde_json::json!({
            "tenant_id": 1,
            "email": "test@example.com",
            "redirect_origin": "https://test.example.com"
        });

        let ucan = UcanBuilder::default()
            .issued_by(&key_material)
            .for_audience(&user_did)
            .with_lifetime(3600)
            .with_fact(facts)
            .build()
            .unwrap()
            .sign()
            .await
            .unwrap();

        let token = ucan.encode().unwrap();
        let auth_header = format!("Bearer {}", token);

        // Should succeed with correct tenant_id
        assert!(validate_ucan_token(&auth_header, 1).await.is_ok());

        // Should fail with different tenant_id
        let result = validate_ucan_token(&auth_header, 2).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("mismatch"));
    }

    #[tokio::test]
    async fn test_ucan_missing_bearer_prefix() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let user_did = nostr_pubkey_to_did(&pubkey);
        let key_material = NostrKeyMaterial::from_keys(keys);

        let facts = serde_json::json!({
            "redirect_origin": "https://test.example.com"
        });

        let ucan = UcanBuilder::default()
            .issued_by(&key_material)
            .for_audience(&user_did)
            .with_lifetime(3600)
            .with_fact(facts)
            .build()
            .unwrap()
            .sign()
            .await
            .unwrap();

        let token = ucan.encode().unwrap();

        // Missing "Bearer " prefix
        let result = validate_ucan_token(&token, 0).await;
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Authorization header format"));
    }

    #[tokio::test]
    async fn test_ucan_invalid_token_format() {
        let result = validate_ucan_token("Bearer invalid-token-string", 0).await;
        assert!(result.is_err());
    }

    /// Re-encode a signed token with its payload `iss` replaced, keeping the
    /// original header and signature.
    async fn token_with_issuer(issuer: &str) -> String {
        let keys = Keys::generate();
        let user_did = nostr_pubkey_to_did(&keys.public_key());
        let key_material = NostrKeyMaterial::from_keys(keys);
        let ucan = UcanBuilder::default()
            .issued_by(&key_material)
            .for_audience(&user_did)
            .with_lifetime(3600)
            .with_fact(serde_json::json!({
                "tenant_id": 1,
                "redirect_origin": "https://test.example.com"
            }))
            .build()
            .unwrap()
            .sign()
            .await
            .unwrap();
        let token = ucan.encode().unwrap();
        let parts: Vec<&str> = token.split('.').collect();

        let mut payload: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        payload["iss"] = serde_json::Value::String(issuer.to_string());
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());

        format!("{}.{}.{}", parts[0], payload, parts[2])
    }

    #[tokio::test]
    async fn malformed_issuer_did_is_rejected() {
        let wrong_key_type = format!(
            "did:key:z{}",
            bs58::encode(
                [0xed, 0x01]
                    .iter()
                    .chain([7u8; 32].iter())
                    .copied()
                    .collect::<Vec<_>>()
            )
            .into_string()
        );
        let issuers = [
            "did:key:z".to_string(),
            "did:key:z2".to_string(),
            format!("did:key:z{}", bs58::encode([0xe7]).into_string()),
            format!("did:key:z{}", bs58::encode([0xe7, 0x01]).into_string()),
            wrong_key_type,
            "did:web:example.com".to_string(),
        ];

        for issuer in issuers {
            let token = token_with_issuer(&issuer).await;
            let result = validate_ucan_token(&format!("Bearer {token}"), 1).await;
            assert!(result.is_err(), "issuer {issuer:?} must be rejected");
        }
    }

    #[tokio::test]
    async fn only_app_tokens_without_first_party_status_are_third_party() {
        let account = Keys::generate();
        let server = Keys::generate();
        let app = serde_json::json!("0".repeat(64));
        for (kind, issuer, facts, expected) in [
            (
                "app token",
                &server,
                serde_json::json!({"bunker_pubkey": app}),
                true,
            ),
            (
                "app token marked not first-party",
                &server,
                serde_json::json!({"bunker_pubkey": app, "first_party": false}),
                true,
            ),
            (
                "app token with a malformed first-party fact",
                &server,
                serde_json::json!({"bunker_pubkey": app, "first_party": "true"}),
                true,
            ),
            (
                "app token with a malformed bunker fact",
                &server,
                serde_json::json!({"bunker_pubkey": 1}),
                true,
            ),
            (
                "first-party token",
                &server,
                serde_json::json!({"bunker_pubkey": app, "first_party": true}),
                false,
            ),
            (
                "server-signed session",
                &server,
                serde_json::json!({}),
                false,
            ),
            (
                "session signed by the account",
                &account,
                serde_json::json!({"bunker_pubkey": app}),
                false,
            ),
        ] {
            let ucan = UcanBuilder::default()
                .issued_by(&NostrKeyMaterial::from_keys(issuer.clone()))
                .for_audience(&nostr_pubkey_to_did(&account.public_key()))
                .with_lifetime(3600)
                .with_fact(facts)
                .build()
                .unwrap()
                .sign()
                .await
                .unwrap();
            assert_eq!(is_third_party_access_token(&ucan), expected, "{kind}");
        }
    }

    #[tokio::test]
    async fn test_extract_user_from_ucan_missing_header() {
        let headers = axum::http::HeaderMap::new();
        let result = extract_user_from_ucan(&headers, 0).await;

        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Missing Authorization"));
    }

    #[tokio::test]
    async fn test_ucan_self_issued() {
        // Test that issuer and audience are the same (self-issued)
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let user_did = nostr_pubkey_to_did(&pubkey);
        let key_material = NostrKeyMaterial::from_keys(keys);

        let ucan = UcanBuilder::default()
            .issued_by(&key_material)
            .for_audience(&user_did)
            .with_lifetime(3600)
            .build()
            .unwrap()
            .sign()
            .await
            .unwrap();

        // Verify issuer == audience (self-issued pattern)
        assert_eq!(ucan.issuer(), ucan.audience());
        assert_eq!(ucan.issuer(), &user_did);
    }

    #[tokio::test]
    async fn test_ucan_tampered_signature_rejected() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let user_did = nostr_pubkey_to_did(&pubkey);
        let key_material = NostrKeyMaterial::from_keys(keys);

        let facts = serde_json::json!({
            "redirect_origin": "https://test.example.com"
        });

        let ucan = UcanBuilder::default()
            .issued_by(&key_material)
            .for_audience(&user_did)
            .with_lifetime(3600)
            .with_fact(facts)
            .build()
            .unwrap()
            .sign()
            .await
            .unwrap();

        let token = ucan.encode().unwrap();

        // Tamper with the signature (flip a bit in the signature part)
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "JWT should have 3 parts");

        let mut sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("valid base64");
        sig_bytes[0] ^= 0x01; // Flip one bit
        let tampered_sig = URL_SAFE_NO_PAD.encode(&sig_bytes);
        let tampered_token = format!("{}.{}.{}", parts[0], parts[1], tampered_sig);

        let auth_header = format!("Bearer {}", tampered_token);
        let result = validate_ucan_token(&auth_header, 0).await;

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("signature verification failed"),
            "Should reject tampered signature"
        );
    }

    #[tokio::test]
    async fn test_schnorr_signature_is_64_bytes() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let user_did = nostr_pubkey_to_did(&pubkey);
        let key_material = NostrKeyMaterial::from_keys(keys);

        let ucan = UcanBuilder::default()
            .issued_by(&key_material)
            .for_audience(&user_did)
            .with_lifetime(3600)
            .build()
            .unwrap()
            .sign()
            .await
            .unwrap();

        let token = ucan.encode().unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("valid base64");

        // Schnorr signatures are always 64 bytes
        assert_eq!(sig_bytes.len(), 64, "Schnorr signature should be 64 bytes");
    }

    /// Helper to build a signed UCAN token with specified tenant_id
    async fn build_ucan_with_tenant(tenant_id: i64) -> (String, Keys) {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let user_did = nostr_pubkey_to_did(&pubkey);
        let key_material = NostrKeyMaterial::from_keys(keys.clone());

        let facts = serde_json::json!({
            "tenant_id": tenant_id,
            "email": "test@example.com",
            "redirect_origin": "https://test.example.com"
        });

        let ucan = UcanBuilder::default()
            .issued_by(&key_material)
            .for_audience(&user_did)
            .with_lifetime(3600)
            .with_fact(facts)
            .build()
            .unwrap()
            .sign()
            .await
            .unwrap();

        let token = ucan.encode().unwrap();
        (format!("Bearer {}", token), keys)
    }

    #[tokio::test]
    async fn test_tenant_1_token_rejected_by_tenant_2() {
        let _server_keys = ensure_server_nsec();

        // Create a token for tenant 1
        let (auth_header, _keys) = build_ucan_with_tenant(1).await;

        // Validate against tenant 1 - should succeed
        assert!(
            validate_ucan_token(&auth_header, 1).await.is_ok(),
            "Token for tenant 1 should be accepted by tenant 1"
        );

        // Validate against tenant 2 - should fail with tenant mismatch
        let result = validate_ucan_token(&auth_header, 2).await;
        assert!(
            result.is_err(),
            "Token for tenant 1 should be rejected by tenant 2"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("Tenant mismatch"),
            "Error should mention tenant mismatch, got: {}",
            err_msg
        );
    }

    #[tokio::test]
    async fn test_tenant_2_token_rejected_by_tenant_1() {
        let _server_keys = ensure_server_nsec();

        // Create a token for tenant 2
        let (auth_header, _keys) = build_ucan_with_tenant(2).await;

        // Validate against tenant 2 - should succeed
        assert!(
            validate_ucan_token(&auth_header, 2).await.is_ok(),
            "Token for tenant 2 should be accepted by tenant 2"
        );

        // Validate against tenant 1 - should fail
        let result = validate_ucan_token(&auth_header, 1).await;
        assert!(
            result.is_err(),
            "Token for tenant 2 should be rejected by tenant 1"
        );
        assert!(
            result.unwrap_err().to_string().contains("Tenant mismatch"),
            "Error should mention tenant mismatch"
        );
    }

    #[tokio::test]
    async fn test_tenant_mismatch_includes_tenant_ids_in_error() {
        let _server_keys = ensure_server_nsec();

        // Create a token for tenant 5
        let (auth_header, _keys) = build_ucan_with_tenant(5).await;

        // Validate against tenant 10 - error should include both IDs
        let result = validate_ucan_token(&auth_header, 10).await;
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("5") && err_msg.contains("10"),
            "Error should mention both tenant IDs, got: {}",
            err_msg
        );
    }
}
