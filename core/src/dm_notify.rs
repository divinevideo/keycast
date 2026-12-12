// ABOUTME: The NIP-98 proof a DM sender gives a Divine relay to alert the recipient of one gift wrap
// ABOUTME: Signed with the wrap's own ephemeral key, which only exists while Keycast builds the wrap

use nostr_sdk::{Event, EventBuilder, Keys, Kind, Tag, Timestamp, Url};
use sha2::{Digest, Sha256};

/// Environment variable listing the hosts a notify proof may name, comma-separated.
///
/// Unset or empty means no proof is ever signed.
pub const DM_NOTIFY_ALLOWED_HOSTS_ENV: &str = "DM_NOTIFY_ALLOWED_HOSTS";

/// The only path a notify proof may name: the relay's DM alert endpoint.
pub const DM_NOTIFY_PATH: &str = "/api/dm/notify";

/// Longest notify URL accepted, in bytes.
const MAX_NOTIFY_URL_BYTES: usize = 2048;

/// The Divine relay hosts Keycast may sign a notify proof for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotifyHostAllowlist {
    hosts: Vec<String>,
    rejected: Vec<String>,
}

impl NotifyHostAllowlist {
    /// Parses a comma-separated host list. Entries are trimmed and lowercased;
    /// empty entries are skipped.
    ///
    /// An entry that is not a bare ASCII (or punycode) host, such as
    /// `https://host`, `host:443`, `host/`, `host.` or a Unicode name, could
    /// never match a parsed URL's host. It is left out and listed by
    /// [`Self::rejected`] so startup can warn about it.
    pub fn parse(value: &str) -> Self {
        let (hosts, rejected) = value
            .split(',')
            .map(|host| host.trim().to_ascii_lowercase())
            .filter(|host| !host.is_empty())
            .partition(|host| is_bare_ascii_host(host));
        Self { hosts, rejected }
    }

    /// Reads [`DM_NOTIFY_ALLOWED_HOSTS_ENV`]. Unset means an empty allowlist.
    pub fn from_env() -> Self {
        std::env::var(DM_NOTIFY_ALLOWED_HOSTS_ENV)
            .map(|value| Self::parse(&value))
            .unwrap_or_default()
    }

    /// Whether no host is allowed, so no proof can be signed.
    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    /// How many hosts are allowed.
    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    /// Configured entries left out because they are not bare ASCII hosts.
    pub fn rejected(&self) -> &[String] {
        &self.rejected
    }

    fn allows(&self, host: &str) -> bool {
        self.hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    }
}

fn is_bare_ascii_host(host: &str) -> bool {
    !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// A validated request to sign a notify proof for one recipient wrap.
///
/// Carries the recipient's push ticket, a secret: its `Debug` never prints
/// it, and it is not `Clone`, so the ticket is moved rather than copied on its
/// way to the signer.
pub struct NotifyTarget {
    url: String,
    ticket: String,
}

impl std::fmt::Debug for NotifyTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NotifyTarget(<redacted>)")
    }
}

impl NotifyTarget {
    /// Accepts `url` and `ticket` only when the URL is `https`, carries no
    /// credentials, names an allowlisted host on the default port, and has the
    /// path [`DM_NOTIFY_PATH`] with no query or fragment; and the ticket is 64
    /// lowercase hex characters. Anything else is `None`, never an error that
    /// could echo the ticket.
    pub fn validate(url: &str, ticket: &str, allowlist: &NotifyHostAllowlist) -> Option<Self> {
        if url.len() > MAX_NOTIFY_URL_BYTES || !is_lowercase_hex_64(ticket) {
            return None;
        }
        // Parsed only to check it. The proof names `url` exactly as given:
        // the relay compares `u` byte for byte, and a reserialized URL is
        // normalized.
        let parsed = Url::parse(url).ok()?;
        let host = parsed.host_str()?;
        // `port()` is `None` for an explicit `:443` too, which the relay's
        // exact `u` check then decides.
        let acceptable = parsed.scheme() == "https"
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.port().is_none()
            && parsed.path() == DM_NOTIFY_PATH
            && parsed.query().is_none()
            && parsed.fragment().is_none()
            && allowlist.allows(host);
        acceptable.then(|| Self {
            url: url.to_string(),
            ticket: ticket.to_string(),
        })
    }
}

fn is_lowercase_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The exact bytes of a notify request body:
/// `{"wrapId":"<64 hex>","ticket":"<64 hex>"}`, in that key order, with no
/// whitespace. Matches mobile's `dmNotifyBody`.
pub fn notify_body(wrap_id: &str, ticket: &str) -> String {
    format!(r#"{{"wrapId":"{wrap_id}","ticket":"{ticket}"}}"#)
}

/// The NIP-98 `payload` value for `body`: lowercase hex SHA-256 of its bytes.
pub fn payload_hash(body: &str) -> String {
    hex::encode(Sha256::digest(body.as_bytes()))
}

/// Signs the kind-27235 proof for `wrap` with `ephemeral`, the key that
/// signed the wrap. `created_at` is the signing time, never the wrap's
/// backdated one, so the relay's maximum proof age is not spent early.
///
/// `None` when `ephemeral` is not the key that signed `wrap`, or signing
/// fails. The cause is not reported, so nothing can echo the ticket.
pub fn sign_notify_proof(
    ephemeral: &Keys,
    wrap: &Event,
    target: &NotifyTarget,
    created_at: Timestamp,
) -> Option<Event> {
    if ephemeral.public_key() != wrap.pubkey {
        return None;
    }
    let payload = payload_hash(&notify_body(&wrap.id.to_hex(), &target.ticket));
    let tags = [
        Tag::parse(["u", target.url.as_str()]).ok()?,
        Tag::parse(["method", "POST"]).ok()?,
        Tag::parse(["payload", payload.as_str()]).ok()?,
    ];
    EventBuilder::new(Kind::HttpAuth, "")
        .tags(tags)
        .custom_created_at(created_at)
        .sign_with_keys(ephemeral)
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr_sdk::JsonUtil;

    const WRAP_ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TICKET: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    /// Shared with mobile's `dm_notify` tests: `printf '%s' "$BODY" | shasum -a 256`.
    const PINNED_BODY: &str = r#"{"wrapId":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","ticket":"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"}"#;
    const PINNED_PAYLOAD: &str = "8d420144c06ce29a9c785a23a33d42e298fa5d73c9ecec91f1afb8094c8afa25";
    const NOTIFY_URL: &str = "https://relay.divine.video/api/dm/notify";

    fn allowlist() -> NotifyHostAllowlist {
        NotifyHostAllowlist::parse("relay.divine.video, Staging-Relay.divine.video ,")
    }

    fn target() -> NotifyTarget {
        NotifyTarget::validate(NOTIFY_URL, TICKET, &allowlist()).expect("valid target")
    }

    fn wrap_signed_by(keys: &Keys) -> Event {
        EventBuilder::new(Kind::GiftWrap, "ciphertext")
            .sign_with_keys(keys)
            .unwrap()
    }

    #[test]
    fn body_matches_the_pinned_mobile_vector_byte_for_byte() {
        assert_eq!(notify_body(WRAP_ID, TICKET), PINNED_BODY);
        assert_eq!(payload_hash(PINNED_BODY), PINNED_PAYLOAD);
    }

    #[test]
    fn allowlist_parses_trimmed_lowercase_hosts_and_skips_empty_entries() {
        assert_eq!(
            allowlist().hosts,
            vec![
                "relay.divine.video".to_string(),
                "staging-relay.divine.video".to_string()
            ]
        );
        assert_eq!(allowlist().len(), 2);
        assert!(allowlist().rejected().is_empty());
        assert!(NotifyHostAllowlist::parse("").is_empty());
        assert!(NotifyHostAllowlist::parse(" , ").is_empty());
    }

    #[test]
    fn allowlist_leaves_out_entries_that_are_not_bare_ascii_hosts() {
        let parsed = NotifyHostAllowlist::parse(
            "https://relay.divine.video,relay.divine.video:443,relay.divine.video/,\
             relay.divine.video.,rélay.divine.video,ok.divine.video",
        );

        assert_eq!(parsed.hosts, vec!["ok.divine.video".to_string()]);
        assert_eq!(
            parsed.rejected(),
            [
                "https://relay.divine.video",
                "relay.divine.video:443",
                "relay.divine.video/",
                "relay.divine.video.",
                "rélay.divine.video",
            ]
        );
        assert!(NotifyTarget::validate(NOTIFY_URL, TICKET, &parsed).is_none());
    }

    #[test]
    fn allowlist_accepts_a_punycode_host_that_a_unicode_url_parses_to() {
        let parsed = NotifyHostAllowlist::parse("xn--rlay-bpa.divine.video");

        assert!(NotifyTarget::validate(
            "https://rélay.divine.video/api/dm/notify",
            TICKET,
            &parsed
        )
        .is_some());
    }

    #[test]
    fn accepts_an_https_url_on_an_allowlisted_host() {
        assert!(NotifyTarget::validate(NOTIFY_URL, TICKET, &allowlist()).is_some());
        assert!(NotifyTarget::validate(
            "https://STAGING-RELAY.divine.video/api/dm/notify",
            TICKET,
            &allowlist()
        )
        .is_some());
    }

    #[test]
    fn rejects_urls_that_are_not_https_on_an_allowlisted_host() {
        let rejected = [
            "http://relay.divine.video/api/dm/notify",
            "wss://relay.divine.video/api/dm/notify",
            "https://relay.divine.video.evil.com/api/dm/notify",
            "https://evil.com/api/dm/notify?host=relay.divine.video",
            "https://relay.divine.video@evil.com/api/dm/notify",
            "https://user:pass@relay.divine.video/api/dm/notify",
            "https://user@relay.divine.video/api/dm/notify",
            "https://evil.com/relay.divine.video",
            "https://relay.divine.video/api/dm/other",
            "https://relay.divine.video/api/dm/notify/",
            "https://relay.divine.video/",
            "https://relay.divine.video",
            "https://relay.divine.video/api/dm/notify?x=1",
            "https://relay.divine.video/api/dm/notify#x",
            "https://relay.divine.video:8443/api/dm/notify",
            "relay.divine.video/api/dm/notify",
            "not a url",
            "",
        ];
        for url in rejected {
            assert!(
                NotifyTarget::validate(url, TICKET, &allowlist()).is_none(),
                "{url} must be rejected"
            );
        }
        let too_long = format!(
            "https://relay.divine.video/{}/../api/dm/notify",
            "a".repeat(MAX_NOTIFY_URL_BYTES)
        );
        assert!(NotifyTarget::validate(&too_long, TICKET, &allowlist()).is_none());
    }

    #[test]
    fn an_empty_allowlist_rejects_every_url() {
        assert!(
            NotifyTarget::validate(NOTIFY_URL, TICKET, &NotifyHostAllowlist::default()).is_none()
        );
    }

    #[test]
    fn rejects_a_malformed_ticket() {
        let rejected = [
            String::new(),
            TICKET[..63].to_string(),
            format!("{TICKET}0"),
            TICKET.to_uppercase(),
            format!("{}g", &TICKET[..63]),
            format!(" {}", &TICKET[..63]),
        ];
        for ticket in rejected {
            assert!(
                NotifyTarget::validate(NOTIFY_URL, &ticket, &allowlist()).is_none(),
                "ticket {ticket:?} must be rejected"
            );
        }
    }

    #[test]
    fn debug_never_prints_the_ticket_or_url() {
        let printed = format!("{:?}", target());
        assert!(!printed.contains(TICKET));
        assert!(!printed.contains("relay.divine.video"));
    }

    #[test]
    fn proof_is_the_mobile_template_signed_by_the_wrap_key() {
        let ephemeral = Keys::generate();
        let wrap = wrap_signed_by(&ephemeral);
        let created_at = Timestamp::from(1_765_000_000);

        let proof = sign_notify_proof(&ephemeral, &wrap, &target(), created_at).expect("signed");

        proof.verify().expect("proof verifies");
        assert_eq!(proof.pubkey, wrap.pubkey);
        assert_eq!(proof.kind, Kind::HttpAuth);
        assert_eq!(proof.kind.as_u16(), 27235);
        assert_eq!(proof.content, "");
        assert_eq!(proof.created_at, created_at);

        let expected_payload = payload_hash(&notify_body(&wrap.id.to_hex(), TICKET));
        let json: serde_json::Value = serde_json::from_str(&proof.as_json()).unwrap();
        assert_eq!(
            json["tags"],
            serde_json::json!([
                ["u", NOTIFY_URL],
                ["method", "POST"],
                ["payload", expected_payload],
            ])
        );
    }

    #[test]
    fn proof_names_the_url_exactly_as_given() {
        // The relay compares `u` byte for byte with its public URL, so a
        // normalizing re-serialization must never reach the proof.
        let url = "https://RELAY.divine.video:443/api/dm/notify";
        let target = NotifyTarget::validate(url, TICKET, &allowlist()).expect("valid target");
        let ephemeral = Keys::generate();
        let wrap = wrap_signed_by(&ephemeral);

        let proof = sign_notify_proof(&ephemeral, &wrap, &target, Timestamp::now()).unwrap();

        let json: serde_json::Value = serde_json::from_str(&proof.as_json()).unwrap();
        assert_eq!(json["tags"][0], serde_json::json!(["u", url]));
    }

    #[test]
    fn proof_is_refused_for_a_key_that_did_not_sign_the_wrap() {
        let wrap = wrap_signed_by(&Keys::generate());

        assert!(sign_notify_proof(&Keys::generate(), &wrap, &target(), Timestamp::now()).is_none());
    }
}
