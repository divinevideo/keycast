// ABOUTME: Policy for what a suspended or banned ("restricted") account may do with NIP-17 DMs.
// ABOUTME: Pure decision functions; the only conversation a restricted account keeps is with Divine moderation.

//! A restricted (suspended or banned) account may still read and answer NIP-17
//! messages exchanged with Divine's moderation account, and nothing else.
//!
//! This module only decides; callers (`nip17_unwrap_batch` / `nip17_wrap_batch`)
//! apply it when the account is restricted. Active accounts never reach it.
//!
//! The moderation key is deliberately its own constant and is NOT the verified
//! minor pin ([`crate::verified_minor_dm`]), which also lists Divine HQ: a
//! restricted account gets the moderation conversation only.

use nostr_sdk::{Kind, PublicKey, Tag, UnsignedEvent};
use once_cell::sync::Lazy;
use std::collections::HashSet;

/// Divine's moderation account (same value as divine-mobile
/// `kModerationPubkeyHex` and divine-web `DIVINE_MODERATION_PUBKEY`). No
/// environment override, like the minor pin: widening this is deploy-gated.
pub const DIVINE_MODERATION_PUBKEYS: [&str; 1] =
    ["8fd5eb6d8f362163bc00a5ab6b4a3167dbf32d00ec4efdbcf43b3c9514433b7e"];

static MODERATION_KEYS: Lazy<[PublicKey; 1]> = Lazy::new(|| {
    [PublicKey::from_hex(DIVINE_MODERATION_PUBKEYS[0])
        .expect("moderation pubkey constant must be valid hex")]
});

/// The parsed moderation pubkeys. Production callers pass this to the policy
/// functions; tests pass a key they hold.
pub fn moderation_pubkeys() -> &'static [PublicKey] {
    MODERATION_KEYS.as_slice()
}

/// Why a restricted account's send was refused. For server-side logs only;
/// callers return one uniform error to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestrictedDmDenied {
    /// The rumor is not kind 14 (kind 15 file messages are refused).
    RumorKind,
    /// The rumor author is not the account itself.
    Author,
    /// The `p` tags plus the author are not exactly {user, one moderation key}
    /// (or a `p` tag is malformed).
    PTags,
    /// A tag outside the `p` / `e` / `subject` / `batch` allowlist; carries the
    /// tag name.
    ForbiddenTag(String),
    /// The recipient list is empty or has a pubkey outside {moderation, user}.
    Recipient,
    /// The account is itself a moderation key, so "its conversation with
    /// moderation" would be every conversation.
    ModerationAccount,
}

impl std::fmt::Display for RestrictedDmDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let reason = match self {
            RestrictedDmDenied::RumorKind => "rumor is not kind 14".to_string(),
            RestrictedDmDenied::Author => "rumor author is not the account".to_string(),
            RestrictedDmDenied::PTags => "p tags are not the moderation conversation".to_string(),
            RestrictedDmDenied::ForbiddenTag(name) => format!("tag not allowed: {name:?}"),
            RestrictedDmDenied::Recipient => "recipient outside moderation and self".to_string(),
            RestrictedDmDenied::ModerationAccount => "account is a moderation key".to_string(),
        };
        write!(f, "restricted DM gate: {reason}")
    }
}

/// Parse every `p` tag. `None` if any is malformed (missing or non-hex value).
fn parse_p_tags(tags: &[Tag]) -> Option<Vec<PublicKey>> {
    let mut out = Vec::new();
    for tag in tags {
        let s = tag.as_slice();
        if s.first().map(String::as_str) == Some("p") {
            out.push(PublicKey::from_hex(s.get(1)?).ok()?);
        }
    }
    Some(out)
}

/// Are the participants (rumor `author` plus every `p` tag) exactly {user, one
/// moderation key}? Duplicates do not matter; a third party anywhere does.
/// Callers must already have refused a `user` that is itself a moderation key.
fn is_moderation_conversation(
    moderation: &[PublicKey],
    user: &PublicKey,
    author: &PublicKey,
    p_tags: &[PublicKey],
) -> bool {
    let participants: HashSet<&PublicKey> = std::iter::once(author).chain(p_tags.iter()).collect();
    moderation
        .iter()
        .any(|m| participants.len() == 2 && participants.contains(user) && participants.contains(m))
}

/// May a restricted `user` be handed this unwrapped rumor?
///
/// Call after the unwrap's own checks (outer and seal signatures, rumor author
/// equals seal signer). Allowed only when the seal is kind 13, the rumor is a
/// kind 14 whose id is present and correct, every `p` tag is well formed, and
/// the participants (rumor author plus `p` tags) are exactly {user, a
/// moderation key}. That admits moderation's messages and the user's own copies
/// of replies to moderation; it refuses group messages that include moderation
/// and the user's copies of messages to anyone else. A `user` that is itself a
/// moderation key is refused outright.
pub fn restricted_may_read(
    moderation: &[PublicKey],
    user: &PublicKey,
    seal_kind: Kind,
    sender: &PublicKey,
    rumor: &UnsignedEvent,
) -> bool {
    if moderation.contains(user) {
        return false;
    }
    if seal_kind != Kind::Seal || rumor.kind != Kind::PrivateDirectMessage {
        return false;
    }
    // A rumor with no id cannot be checked, so it is refused.
    if rumor.id.is_none() || rumor.verify_id().is_err() {
        return false;
    }
    if *sender != rumor.pubkey {
        return false;
    }
    let Some(p_tags) = parse_p_tags(rumor.tags.as_slice()) else {
        return false;
    };
    is_moderation_conversation(moderation, user, &rumor.pubkey, &p_tags)
}

/// May a restricted `user` wrap and send this rumor to `recipients`?
///
/// Refused if the user is itself a moderation key, and otherwise unless the
/// rumor is kind 14 authored by the user, every `p` tag is well formed and the
/// participants (author plus `p` tags) are exactly {user, one moderation key},
/// its tags are only `p`, `e`, `subject` and `batch`, and `recipients` is a
/// non-empty subset of {moderation, user}.
///
/// The participant rule is the one [`restricted_may_read`] uses, so the shapes
/// Divine clients build pass: divine-mobile sends `p` = [moderation] plus a
/// `["batch", <id>]` tag, divine-web sends `p` = [user, moderation]. Since the
/// author is the user, moderation can only enter the set through a `p` tag, so
/// moderation is always among the `p` tags. Report-shaped tags stay refused:
/// moderation-service files those as reports.
pub fn restricted_may_send(
    moderation: &[PublicKey],
    user: &PublicKey,
    rumor: &UnsignedEvent,
    recipients: &[PublicKey],
) -> Result<(), RestrictedDmDenied> {
    if moderation.contains(user) {
        return Err(RestrictedDmDenied::ModerationAccount);
    }
    if rumor.kind != Kind::PrivateDirectMessage {
        return Err(RestrictedDmDenied::RumorKind);
    }
    if rumor.pubkey != *user {
        return Err(RestrictedDmDenied::Author);
    }
    let p_tags = parse_p_tags(rumor.tags.as_slice()).ok_or(RestrictedDmDenied::PTags)?;
    if !is_moderation_conversation(moderation, user, &rumor.pubkey, &p_tags) {
        return Err(RestrictedDmDenied::PTags);
    }
    for tag in rumor.tags.as_slice() {
        let name = tag.as_slice().first().map(String::as_str).unwrap_or("");
        if !matches!(name, "p" | "e" | "subject" | "batch") {
            return Err(RestrictedDmDenied::ForbiddenTag(name.to_string()));
        }
    }
    if recipients.is_empty()
        || recipients
            .iter()
            .any(|r| r != user && !moderation.contains(r))
    {
        return Err(RestrictedDmDenied::Recipient);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_sdk::{EventBuilder, Keys, Kind, PublicKey, Tag, TagKind, Tags, UnsignedEvent};

    const DIVINE_HQ: &str = "c4a39f1291291d452405cd8ddd798c4a29a3858c52cd0d843f1f6852cf17682e";

    fn rumor(kind: u16, author: &PublicKey, tags: Vec<Tag>) -> UnsignedEvent {
        let mut r = EventBuilder::new(Kind::from(kind), "hello").build(*author);
        // Set tags directly: the builder drops a `p` tag naming the author, and
        // these tests need that shape.
        r.tags = Tags::from_list(tags);
        r.id = None;
        r.ensure_id();
        r
    }

    fn p(pk: &PublicKey) -> Tag {
        Tag::public_key(*pk)
    }

    fn named(name: &str, value: &str) -> Tag {
        Tag::custom(TagKind::custom(name), [value.to_string()])
    }

    struct Parties {
        moderation: Keys,
        user: Keys,
        third: Keys,
    }

    fn parties() -> Parties {
        Parties {
            moderation: Keys::generate(),
            user: Keys::generate(),
            third: Keys::generate(),
        }
    }

    fn read(x: &Parties, seal_kind: Kind, sender: &PublicKey, r: &UnsignedEvent) -> bool {
        restricted_may_read(
            &[x.moderation.public_key()],
            &x.user.public_key(),
            seal_kind,
            sender,
            r,
        )
    }

    #[test]
    fn read_allows_moderation_message_to_user() {
        let x = parties();
        let m = x.moderation.public_key();
        let r = rumor(14, &m, vec![p(&x.user.public_key())]);
        assert!(read(&x, Kind::Seal, &m, &r));
    }

    #[test]
    fn read_allows_users_own_copy_of_reply_to_moderation() {
        let x = parties();
        let u = x.user.public_key();
        let r = rumor(14, &u, vec![p(&x.moderation.public_key())]);
        assert!(read(&x, Kind::Seal, &u, &r));
    }

    #[test]
    fn read_refuses_group_including_moderation() {
        let x = parties();
        let (m, u, t) = (
            x.moderation.public_key(),
            x.user.public_key(),
            x.third.public_key(),
        );
        let a = rumor(14, &m, vec![p(&u), p(&t)]);
        assert!(!read(&x, Kind::Seal, &m, &a));
        let b = rumor(14, &t, vec![p(&u), p(&m)]);
        assert!(!read(&x, Kind::Seal, &t, &b));
    }

    #[test]
    fn read_refuses_self_copy_to_someone_else() {
        let x = parties();
        let u = x.user.public_key();
        let r = rumor(14, &u, vec![p(&x.third.public_key())]);
        assert!(!read(&x, Kind::Seal, &u, &r));
    }

    #[test]
    fn read_refuses_third_party_message() {
        let x = parties();
        let t = x.third.public_key();
        let r = rumor(14, &t, vec![p(&x.user.public_key())]);
        assert!(!read(&x, Kind::Seal, &t, &r));
    }

    #[test]
    fn read_refuses_conversation_between_third_party_and_moderation() {
        let x = parties();
        let (m, t) = (x.moderation.public_key(), x.third.public_key());
        let r = rumor(14, &t, vec![p(&m)]);
        assert!(!read(&x, Kind::Seal, &t, &r));
        let r2 = rumor(14, &m, vec![p(&t)]);
        assert!(!read(&x, Kind::Seal, &m, &r2));
    }

    #[test]
    fn read_refuses_sender_that_is_not_rumor_author() {
        let x = parties();
        let m = x.moderation.public_key();
        let r = rumor(14, &m, vec![p(&x.user.public_key())]);
        assert!(!read(&x, Kind::Seal, &x.third.public_key(), &r));
    }

    #[test]
    fn read_refuses_kind_15_and_bad_seal_kind() {
        let x = parties();
        let m = x.moderation.public_key();
        let u = x.user.public_key();
        let file = rumor(15, &m, vec![p(&u)]);
        assert!(!read(&x, Kind::Seal, &m, &file));
        let ok = rumor(14, &m, vec![p(&u)]);
        assert!(!read(&x, Kind::TextNote, &m, &ok));
    }

    #[test]
    fn read_refuses_malformed_p_tag() {
        let x = parties();
        let m = x.moderation.public_key();
        let r = rumor(14, &m, vec![p(&x.user.public_key()), named("p", "not-hex")]);
        assert!(!read(&x, Kind::Seal, &m, &r));
        let only_bad = rumor(14, &m, vec![named("p", "zz")]);
        assert!(!read(&x, Kind::Seal, &m, &only_bad));
    }

    #[test]
    fn read_refuses_rumor_with_wrong_id() {
        let x = parties();
        let m = x.moderation.public_key();
        let mut r = rumor(14, &m, vec![p(&x.user.public_key())]);
        r.id = Some(nostr_sdk::EventId::all_zeros());
        assert!(!read(&x, Kind::Seal, &m, &r));
    }

    #[test]
    fn read_refuses_rumor_with_no_id() {
        let x = parties();
        let m = x.moderation.public_key();
        let mut r = rumor(14, &m, vec![p(&x.user.public_key())]);
        r.id = None;
        assert!(!read(&x, Kind::Seal, &m, &r));
    }

    fn send(
        x: &Parties,
        r: &UnsignedEvent,
        recipients: &[PublicKey],
    ) -> Result<(), RestrictedDmDenied> {
        restricted_may_send(
            &[x.moderation.public_key()],
            &x.user.public_key(),
            r,
            recipients,
        )
    }

    fn plain_reply(x: &Parties) -> UnsignedEvent {
        rumor(
            14,
            &x.user.public_key(),
            vec![
                p(&x.moderation.public_key()),
                named("e", &"a".repeat(64)),
                named("subject", "Re: your account"),
            ],
        )
    }

    #[test]
    fn send_allows_plain_reply_to_moderation() {
        let x = parties();
        let (m, u) = (x.moderation.public_key(), x.user.public_key());
        let r = plain_reply(&x);
        assert_eq!(send(&x, &r, &[m, u]), Ok(()));
        assert_eq!(send(&x, &r, &[m]), Ok(()));
        assert_eq!(send(&x, &r, &[u]), Ok(()));
    }

    #[test]
    fn send_refuses_third_party_recipient() {
        let x = parties();
        let (m, t) = (x.moderation.public_key(), x.third.public_key());
        let r = plain_reply(&x);
        assert_eq!(send(&x, &r, &[m, t]), Err(RestrictedDmDenied::Recipient));
        assert_eq!(send(&x, &r, &[t]), Err(RestrictedDmDenied::Recipient));
    }

    #[test]
    fn send_refuses_empty_recipients() {
        let x = parties();
        assert_eq!(
            send(&x, &plain_reply(&x), &[]),
            Err(RestrictedDmDenied::Recipient)
        );
    }

    #[test]
    fn send_refuses_p_tag_beyond_moderation() {
        let x = parties();
        let (m, u, t) = (
            x.moderation.public_key(),
            x.user.public_key(),
            x.third.public_key(),
        );
        let extra = rumor(14, &u, vec![p(&m), p(&t)]);
        assert_eq!(send(&x, &extra, &[m]), Err(RestrictedDmDenied::PTags));
        // Naming the user alongside moderation is the web shape and is allowed
        // (see send_allows_web_shape); the user alone, or the user with a third
        // party, is still refused.
        let self_only = rumor(14, &u, vec![p(&u)]);
        assert_eq!(send(&x, &self_only, &[m]), Err(RestrictedDmDenied::PTags));
        let self_and_third = rumor(14, &u, vec![p(&u), p(&m), p(&t)]);
        assert_eq!(
            send(&x, &self_and_third, &[m]),
            Err(RestrictedDmDenied::PTags)
        );
        let none = rumor(14, &u, vec![]);
        assert_eq!(send(&x, &none, &[m]), Err(RestrictedDmDenied::PTags));
        let wrong = rumor(14, &u, vec![p(&t)]);
        assert_eq!(send(&x, &wrong, &[m]), Err(RestrictedDmDenied::PTags));
        let bad = rumor(14, &u, vec![p(&m), named("p", "nothex")]);
        assert_eq!(send(&x, &bad, &[m]), Err(RestrictedDmDenied::PTags));
    }

    /// divine-mobile's 1:1 send: `p` = [moderation] plus a `["batch", <id>]` tag.
    #[test]
    fn send_allows_mobile_shape() {
        let x = parties();
        let (m, u) = (x.moderation.public_key(), x.user.public_key());
        let r = rumor(14, &u, vec![p(&m), named("batch", "3f9c2a71b8d04e65")]);
        assert_eq!(send(&x, &r, &[m, u]), Ok(()));
        assert_eq!(send(&x, &r, &[m]), Ok(()));
    }

    /// divine-web's send: `p` = [sender, ...recipients], so [user, moderation].
    #[test]
    fn send_allows_web_shape() {
        let x = parties();
        let (m, u) = (x.moderation.public_key(), x.user.public_key());
        let r = rumor(14, &u, vec![p(&u), p(&m)]);
        assert_eq!(send(&x, &r, &[m, u]), Ok(()));
        assert_eq!(send(&x, &r, &[m]), Ok(()));
    }

    /// The account's own copy alone (recipients = [user]) is allowed, with an
    /// `e` reply reference and a `subject`.
    #[test]
    fn send_allows_self_copy_with_e_and_subject() {
        let x = parties();
        let (m, u) = (x.moderation.public_key(), x.user.public_key());
        let r = rumor(
            14,
            &u,
            vec![
                p(&m),
                named("e", &"d".repeat(64)),
                named("subject", "Appeal"),
            ],
        );
        assert_eq!(send(&x, &r, &[u]), Ok(()));
    }

    /// If the restricted account is itself a moderation key, the
    /// "conversation with moderation" is any conversation, so both rules refuse.
    #[test]
    fn read_refuses_when_user_is_moderation() {
        let x = parties();
        let (m, t) = (x.moderation.public_key(), x.third.public_key());
        let r = rumor(14, &t, vec![p(&m)]);
        assert!(!restricted_may_read(&[m], &m, Kind::Seal, &t, &r));
        let own = rumor(14, &m, vec![p(&t)]);
        assert!(!restricted_may_read(&[m], &m, Kind::Seal, &m, &own));
    }

    #[test]
    fn send_refuses_when_user_is_moderation() {
        let x = parties();
        let (m, t) = (x.moderation.public_key(), x.third.public_key());
        let r = rumor(14, &m, vec![p(&t)]);
        assert_eq!(
            restricted_may_send(&[m], &m, &r, &[m]),
            Err(RestrictedDmDenied::ModerationAccount)
        );
        let to_self = rumor(14, &m, vec![p(&m)]);
        assert_eq!(
            restricted_may_send(&[m], &m, &to_self, &[m]),
            Err(RestrictedDmDenied::ModerationAccount)
        );
    }

    #[test]
    fn send_refuses_report_tags() {
        let x = parties();
        let (m, u) = (x.moderation.public_key(), x.user.public_key());
        for (name, value) in [
            ("report_type", "spam".to_string()),
            ("sha256", "b".repeat(64)),
            ("reported_pubkey", "c".repeat(64)),
            ("l", "NS".to_string()),
        ] {
            let r = rumor(14, &u, vec![p(&m), named(name, &value)]);
            assert_eq!(
                send(&x, &r, &[m]),
                Err(RestrictedDmDenied::ForbiddenTag(name.to_string())),
                "tag {name}"
            );
        }
    }

    #[test]
    fn send_refuses_kind_15() {
        let x = parties();
        let (m, u) = (x.moderation.public_key(), x.user.public_key());
        let r = rumor(15, &u, vec![p(&m)]);
        assert_eq!(send(&x, &r, &[m]), Err(RestrictedDmDenied::RumorKind));
    }

    #[test]
    fn send_refuses_other_author() {
        let x = parties();
        let (m, t) = (x.moderation.public_key(), x.third.public_key());
        let r = rumor(14, &t, vec![p(&m)]);
        assert_eq!(send(&x, &r, &[m]), Err(RestrictedDmDenied::Author));
    }

    #[test]
    fn moderation_pubkey_is_not_divine_hq() {
        let hq = PublicKey::from_hex(DIVINE_HQ).unwrap();
        assert!(!moderation_pubkeys().contains(&hq));
        assert_eq!(moderation_pubkeys().len(), 1);
        assert_eq!(
            moderation_pubkeys()[0].to_hex(),
            "8fd5eb6d8f362163bc00a5ab6b4a3167dbf32d00ec4efdbcf43b3c9514433b7e"
        );
    }
}
