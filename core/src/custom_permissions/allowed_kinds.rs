use crate::{
    custom_permissions::PermissionDisplay,
    traits::CustomPermission,
    types::permission::{Permission, PermissionError},
};
use async_trait::async_trait;
use nostr_sdk::{PublicKey, UnsignedEvent};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct AllowedKindsConfig {
    pub allowed_kinds: Option<Vec<u16>>,
    /// Refuse all decryption, so an app can send private messages but never read
    /// them. Decryption is allowed when this is absent. Stored only when true, so
    /// other configs keep the shape that existing readers expect.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deny_decrypt: bool,
}

pub struct AllowedKinds {
    config: AllowedKindsConfig,
}

impl AllowedKinds {
    /// Returns the set of allowed kinds, or None if all kinds are allowed
    pub fn allowed_kinds(&self) -> Option<&Vec<u16>> {
        self.config.allowed_kinds.as_ref()
    }
}

/// Event kind categories for DM-related kinds
const DM_KINDS: [u16; 4] = [4, 13, 44, 1059];
const PROFILE_KIND: u16 = 0;

/// Map a Nostr event kind to a user-friendly description
fn kind_to_friendly_name(kind: u16) -> &'static str {
    match kind {
        0 => "Update your profile",
        1 => "Post notes",
        3 => "Manage your contact list",
        4 => "Send and read private messages",
        7 => "React to posts",
        22 => "Upload videos",
        44 => "Send and read private messages",
        1059 => "Send and read private messages",
        1111 => "Post comments",
        9735 => "Send zaps",
        10002 => "Set your relay list",
        10011 => "Update your linked accounts",
        30023 => "Write long-form articles",
        _ => "Other actions",
    }
}

#[async_trait]
impl CustomPermission for AllowedKinds {
    fn from_permission(
        permission: &Permission,
    ) -> Result<Box<dyn CustomPermission>, PermissionError> {
        let parsed_config: AllowedKindsConfig = serde_json::from_value(permission.config.0.clone())
            .map_err(|e| PermissionError::InvalidConfig(e.to_string()))?;

        Ok(Box::new(Self {
            config: parsed_config,
        }))
    }

    fn identifier(&self) -> &'static str {
        "allowed_kinds"
    }

    fn can_sign(&self, event: &UnsignedEvent) -> bool {
        match &self.config.allowed_kinds {
            None => true,
            Some(kinds) => kinds.contains(&event.kind.into()),
        }
    }

    fn can_sign_creator_binding(&self, _payload: &[u8]) -> bool {
        match &self.config.allowed_kinds {
            None => true,
            Some(kinds) => kinds.contains(&PROFILE_KIND),
        }
    }

    // We don't get event info from these requests, so we must always allow
    fn can_encrypt(
        &self,
        _plaintext: &str,
        _sender_pubkey: &PublicKey,
        _recipient_pubkey: &PublicKey,
    ) -> bool {
        true
    }
    // We don't get event info from these requests, so this is all or nothing
    fn can_decrypt(
        &self,
        _ciphertext: &str,
        _sender_pubkey: &PublicKey,
        _recipient_pubkey: &PublicKey,
    ) -> bool {
        !self.config.deny_decrypt
    }

    fn display(&self) -> PermissionDisplay {
        let mut display = match &self.config.allowed_kinds {
            None if self.config.deny_decrypt => PermissionDisplay {
                icon: "✏️",
                title: "What this app can do",
                description: "Can perform all actions on your behalf".to_string(),
            },
            None => PermissionDisplay {
                icon: "✏️",
                title: "Full access",
                description: "Can perform all actions on your behalf".to_string(),
            },
            Some(kinds) => {
                // Group kinds into user-friendly descriptions, deduplicating
                let mut abilities: Vec<&'static str> = Vec::new();
                let mut seen: HashSet<&'static str> = HashSet::new();

                // Check for DM capability (any DM kind)
                let can_dm = kinds.iter().any(|k| DM_KINDS.contains(k));
                if can_dm {
                    let desc = if self.config.deny_decrypt {
                        "Send private messages"
                    } else {
                        "Send and read private messages"
                    };
                    if seen.insert(desc) {
                        abilities.push(desc);
                    }
                }

                // Add other abilities, skipping DM kinds (already handled)
                for kind in kinds {
                    if DM_KINDS.contains(kind) {
                        continue;
                    }
                    let desc = kind_to_friendly_name(*kind);
                    if seen.insert(desc) {
                        abilities.push(desc);
                    }
                }

                if abilities.is_empty() {
                    abilities.push("Limited actions");
                }

                PermissionDisplay {
                    icon: "✏️",
                    title: "What this app can do",
                    description: abilities.join(", "),
                }
            }
        };
        if self.config.deny_decrypt {
            display
                .description
                .push_str(". Cannot read private messages");
        }
        display
    }
}

#[test]
fn test_default() {
    let config = AllowedKindsConfig::default();
    assert!(config.allowed_kinds.is_none());
}

#[test]
fn test_kind_1111_comment_can_sign_and_display() {
    let perm = AllowedKinds {
        config: AllowedKindsConfig {
            allowed_kinds: Some(vec![1, 1111]),
            ..Default::default()
        },
    };
    let pubkey = nostr_sdk::Keys::generate().public_key();
    let comment = UnsignedEvent::new(
        pubkey,
        nostr_sdk::Timestamp::now(),
        nostr_sdk::Kind::from(1111),
        Vec::new(),
        "hello",
    );
    let deletion = UnsignedEvent::new(
        pubkey,
        nostr_sdk::Timestamp::now(),
        nostr_sdk::Kind::from(5),
        Vec::new(),
        "",
    );

    assert!(perm.can_sign(&comment));
    assert!(!perm.can_sign(&deletion));
    assert_eq!(perm.display().description, "Post notes, Post comments");
}

#[cfg(test)]
mod deny_decrypt_tests {
    use super::*;
    use crate::types::permission::JsonConfig;
    use chrono::Utc;
    use nostr_sdk::Keys;

    fn permission(config: serde_json::Value) -> Result<Box<dyn CustomPermission>, PermissionError> {
        let now = Utc::now();
        Permission {
            id: 1,
            identifier: "allowed_kinds_test".to_string(),
            config: JsonConfig(config),
            created_at: now,
            updated_at: now,
        }
        .to_custom_permission()
    }

    #[test]
    fn deny_decrypt_refuses_reading_but_not_sending() {
        let permission =
            permission(serde_json::json!({"allowed_kinds": [13, 1111], "deny_decrypt": true}))
                .unwrap();
        let (us, them) = (Keys::generate().public_key(), Keys::generate().public_key());

        assert!(permission.can_encrypt("hello", &us, &them));
        assert!(!permission.can_decrypt("ciphertext", &them, &us));
        // Messages to oneself, such as sent copies, are private messages too.
        assert!(!permission.can_decrypt("ciphertext", &us, &us));
    }

    #[test]
    fn decryption_stays_allowed_unless_denied() {
        let (us, them) = (Keys::generate().public_key(), Keys::generate().public_key());
        for config in [
            serde_json::json!({"allowed_kinds": [1]}),
            serde_json::json!({"allowed_kinds": [1], "deny_decrypt": false}),
            serde_json::json!({}),
        ] {
            assert!(permission(config)
                .unwrap()
                .can_decrypt("ciphertext", &them, &us));
        }
    }

    // New teams store the default config, and the web app reads it back.
    #[test]
    fn deny_decrypt_is_stored_only_when_true() {
        assert_eq!(
            serde_json::to_value(AllowedKindsConfig::default()).unwrap(),
            serde_json::json!({"allowed_kinds": null})
        );
        assert_eq!(
            serde_json::to_value(AllowedKindsConfig {
                allowed_kinds: Some(vec![13]),
                deny_decrypt: true,
            })
            .unwrap(),
            serde_json::json!({"allowed_kinds": [13], "deny_decrypt": true})
        );
    }

    // A typo in the value must not quietly leave decryption allowed.
    #[test]
    fn a_deny_decrypt_that_is_not_true_or_false_is_rejected() {
        for value in [
            serde_json::json!("true"),
            serde_json::json!(1),
            serde_json::json!(null),
        ] {
            assert!(permission(serde_json::json!({"deny_decrypt": value})).is_err());
        }
    }

    #[test]
    fn consent_text_never_claims_reading_when_denied() {
        for (config, expected) in [
            (
                serde_json::json!({"allowed_kinds": [13, 1111], "deny_decrypt": true}),
                "Send private messages, Post comments. Cannot read private messages",
            ),
            (
                serde_json::json!({"allowed_kinds": [4, 13], "deny_decrypt": true}),
                "Send private messages. Cannot read private messages",
            ),
            (
                serde_json::json!({"deny_decrypt": true}),
                "Can perform all actions on your behalf. Cannot read private messages",
            ),
            (
                serde_json::json!({"allowed_kinds": [4, 1111]}),
                "Send and read private messages, Post comments",
            ),
        ] {
            assert_eq!(permission(config).unwrap().display().description, expected);
        }
        assert_ne!(
            permission(serde_json::json!({"deny_decrypt": true}))
                .unwrap()
                .display()
                .title,
            "Full access"
        );
    }
}
