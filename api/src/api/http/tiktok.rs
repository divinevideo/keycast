// ABOUTME: Optional TikTok Login Kit for existing Keycast accounts with a recovery address.
// ABOUTME: Browser-only authorization codes. No publishing tokens, badge grants or email matching.
use super::{
    approval_page::approval_page,
    auth::browser_session_user,
    html_safety::escape_html,
    oauth::{extract_origin, AuthorizeRequest},
    routes::AuthState,
    social_login::session_cookie,
};
use crate::{api::tenant::TenantExtractor, social_identity::sha256_hex, PrefixedRedis};
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Form, Json,
};
use keycast_core::{bcrypt_admission::BcryptWorkload, repositories::UserRepository};
use rand::Rng;
use reqwest::Url;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const ROOT: &str = "/api/oauth/tiktok";
const COOKIE: &str = "__Host-keycast-tiktok";
const TTL: u64 = 600;
const BUSY: Failure = (
    StatusCode::SERVICE_UNAVAILABLE,
    "Sign-in is unavailable. Please try again later.",
);
const EXPIRED: Failure = (
    StatusCode::BAD_REQUEST,
    "This request expired. Please start again.",
);
const DENIED: Failure = (
    StatusCode::FORBIDDEN,
    "Sign in to Divine and confirm your email first.",
);
type Failure = (StatusCode, &'static str);
type Result<T> = std::result::Result<T, Failure>;

struct Config {
    origin: String,
    client: String,
    secret: String,
}
impl Config {
    fn load(domain: &str) -> Option<Self> {
        let origin = std::env::var("TIKTOK_LOGIN_ORIGIN").ok()?;
        let client = std::env::var("TIKTOK_LOGIN_CLIENT_KEY").ok()?;
        let secret = std::env::var("TIKTOK_LOGIN_CLIENT_SECRET").ok()?;
        if origin != format!("https://{domain}")
            || client.is_empty()
            || secret.is_empty()
            || std::env::var("TIKTOK_LOGIN_ENABLED").as_deref() != Ok("true")
        {
            return None;
        }
        Some(Self {
            origin,
            client,
            secret,
        })
    }
    fn callback(&self) -> String {
        format!("{}{ROOT}/callback", self.origin)
    }
    fn check_origin(&self, headers: &HeaderMap) -> Result<()> {
        if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&self.origin) {
            return Err(EXPIRED);
        }
        Ok(())
    }
    fn authorize(&self, state: &str) -> String {
        let mut url = Url::parse("https://www.tiktok.com/v2/auth/authorize/").unwrap();
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("scope", "user.info.basic"),
            ("client_key", self.client.as_str()),
            ("redirect_uri", &self.callback()),
            ("state", state),
        ]);
        url.into()
    }
}

pub fn available(domain: &str) -> bool {
    Config::load(domain).is_some()
}

pub async fn status(tenant: TenantExtractor) -> Json<serde_json::Value> {
    Json(serde_json::json!({"enabled": available(&tenant.0.domain)}))
}

fn config(tenant: &TenantExtractor) -> Result<Config> {
    Config::load(&tenant.0.domain).ok_or((StatusCode::NOT_FOUND, "TikTok sign-in is unavailable."))
}

fn page(title: &str, form_leaves: bool, content: &str) -> Response {
    approval_page(
        StatusCode::OK,
        title,
        form_leaves,
        &format!(
            "<strong>Divine</strong><h1>{}</h1>{content}",
            escape_html(title)
        ),
    )
}

async fn owner(auth: &AuthState, headers: &HeaderMap, tenant: i64) -> Result<String> {
    let user = browser_session_user(headers, tenant).await.ok_or(DENIED)?;
    let account = UserRepository::new(auth.state.db.clone())
        .get_account_status(&user, tenant)
        .await
        .map_err(|_| BUSY)?
        .ok_or(DENIED)?;
    if !account.status.is_active()
        || account.email_verified != Some(true)
        || account.email.is_none()
    {
        return Err(DENIED);
    }
    Ok(user)
}

pub async fn manage(
    tenant: TenantExtractor,
    State(auth): State<AuthState>,
    headers: HeaderMap,
) -> Result<Response> {
    config(&tenant)?;
    let tid = tenant.0.id;
    if browser_session_user(&headers, tid).await.is_none() {
        return Ok(Redirect::to("/login?redirect=%2Fapi%2Foauth%2Ftiktok").into_response());
    }
    let user = owner(&auth, &headers, tid).await?;
    let linked: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM user_identities WHERE provider='tiktok' AND tenant_id=$1 AND user_pubkey=$2)")
        .bind(tid).bind(&user).fetch_one(&auth.state.db).await.map_err(|_| BUSY)?;
    let (action, label) = if linked {
        ("unlink", "Remove TikTok sign-in")
    } else {
        ("link", "Add TikTok sign-in")
    };
    Ok(page(
        "Sign in with TikTok",
        !linked,
        &format!(
            r#"<p>Divine account <code>{user}</code></p><p>This only changes how you sign in. Your public profile and sharing permissions stay the same.</p>
<form method="post" action="{ROOT}/start"><input type="hidden" name="account" value="{user}"><label>Confirm your Divine password <input type="password" required autocomplete="current-password" name="password"></label><p></p><button name="action" value="{action}">{label}</button></form>"#
        ),
    ))
}

#[derive(Deserialize)]
pub struct Start {
    action: String,
    account: Option<String>,
    password: Option<String>,
    query: Option<String>,
}
#[derive(Serialize, Deserialize)]
enum Intent {
    Login { query: String, origin: String },
    Link { user: String },
    Confirm { user: String, subject: String },
}

fn nonce() -> String {
    hex::encode(rand::thread_rng().gen::<[u8; 32]>())
}
fn key(tid: i64, client: &str, cookie: &str, state: &str) -> String {
    format!(
        "tiktok:login:{tid}:{}",
        sha256_hex(&format!("{client}:{cookie}:{state}"))
    )
}
async fn remember(redis: &PrefixedRedis, id: &str, intent: &Intent) -> Result<()> {
    redis
        .setex(id, TTL, &serde_json::to_string(intent).map_err(|_| BUSY)?)
        .await
        .map_err(|_| BUSY)
}

async fn consume(redis: &PrefixedRedis, id: &str) -> Result<Intent> {
    let data = redis.get(id).await.map_err(|_| BUSY)?.ok_or(EXPIRED)?;
    if !redis
        .set_nx_ex(&format!("{id}:used"), TTL, "1")
        .await
        .map_err(|_| BUSY)?
    {
        return Err(EXPIRED);
    }
    redis.del(id).await.map_err(|_| BUSY)?;
    serde_json::from_str(&data).map_err(|_| EXPIRED)
}

fn flow_cookie(headers: &HeaderMap) -> Result<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|s| s.split(';'))
        .filter_map(|p| p.trim().split_once('='))
        .find_map(|(k, v)| {
            (k == COOKIE && v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())).then_some(v)
        })
        .ok_or(EXPIRED)
}

fn login_intent(query: String) -> Result<Intent> {
    if query.len() > 8192 || query.contains(['#', '\r', '\n']) || !query.starts_with('?') {
        return Err(EXPIRED);
    }
    let Query(params) = Query::<AuthorizeRequest>::try_from_uri(
        &format!("/api/oauth/authorize{query}")
            .parse()
            .map_err(|_| EXPIRED)?,
    )
    .map_err(|_| EXPIRED)?;
    if params.byok_pubkey.is_some() || params.client_id.trim().is_empty() {
        return Err(EXPIRED);
    }
    let origin = extract_origin(&params.redirect_uri).map_err(|_| EXPIRED)?;
    Ok(Intent::Login { query, origin })
}

pub async fn start(
    tenant: TenantExtractor,
    State(auth): State<AuthState>,
    headers: HeaderMap,
    Form(form): Form<Start>,
) -> Result<Response> {
    let cfg = config(&tenant)?;
    cfg.check_origin(&headers)?;
    let tid = tenant.0.id;
    let intent = match form.action.as_str() {
        "login" => login_intent(form.query.ok_or(EXPIRED)?)?,
        "link" | "unlink" => {
            let user = owner(&auth, &headers, tid).await?;
            if form.account.as_deref() != Some(&user) {
                return Err(EXPIRED);
            }
            // Adding an alternative login is a credential change. Require the same
            // password check as the account security screen, even with a valid cookie.
            let (_, hash) = UserRepository::new(auth.state.db.clone())
                .get_credentials(&user, tid)
                .await
                .map_err(|_| BUSY)?
                .ok_or(DENIED)?;
            let hash = hash.ok_or((
                StatusCode::FORBIDDEN,
                "Set a password in Account & Security first.",
            ))?;
            let valid = auth
                .state
                .bcrypt
                .verify(
                    BcryptWorkload::Account,
                    SecretString::from(form.password.ok_or(EXPIRED)?),
                    hash,
                )
                .await
                .map_err(|_| BUSY)?;
            if !valid {
                return Err((StatusCode::FORBIDDEN, "Please check your Divine password."));
            }
            if form.action == "unlink" {
                sqlx::query("DELETE FROM user_identities WHERE tenant_id=$1 AND user_pubkey=$2 AND provider='tiktok'")
                    .bind(tid).bind(user).execute(&auth.state.db).await.map_err(|_|BUSY)?;
                return Ok(Redirect::to(ROOT).into_response());
            }
            Intent::Link { user }
        }
        _ => return Err(EXPIRED),
    };
    let cookie = nonce();
    let state = nonce();
    let redis = auth.state.redis.as_ref().ok_or(BUSY)?;
    remember(redis, &key(tid, &cfg.client, &cookie, &state), &intent).await?;
    Ok((
        [
            (
                header::SET_COOKIE,
                format!("{COOKIE}={cookie}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={TTL}"),
            ),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        Redirect::to(&cfg.authorize(&state)),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct Callback {
    state: String,
    code: Option<String>,
    error: Option<String>,
}
#[derive(Deserialize)]
struct Grant {
    access_token: String,
    open_id: String,
    scope: String,
}
#[derive(Deserialize)]
struct Profile {
    data: ProfileData,
}
#[derive(Deserialize)]
struct ProfileData {
    user: Account,
}
#[derive(Deserialize)]
struct Account {
    open_id: String,
    display_name: String,
}

fn subject(client: &str, grant: &Grant, account: &Account) -> Result<String> {
    if grant.open_id.is_empty()
        || grant.open_id != account.open_id
        || !grant
            .scope
            .split(',')
            .any(|s| s.trim() == "user.info.basic")
    {
        return Err(EXPIRED);
    }
    Ok(format!("{client}:{}", account.open_id))
}

async fn exchange(cfg: &Config, code: &str) -> Result<(String, String)> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| BUSY)?;
    let grant = client
        .post("https://open.tiktokapis.com/v2/oauth/token/")
        .form(&[
            ("client_key", &cfg.client[..]),
            ("client_secret", &cfg.secret),
            ("code", code),
            ("grant_type", "authorization_code"),
            ("redirect_uri", &cfg.callback()),
        ])
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|_| BUSY)?
        .json::<Grant>()
        .await
        .map_err(|_| EXPIRED)?;
    let account = client
        .get("https://open.tiktokapis.com/v2/user/info/?fields=open_id,display_name")
        .bearer_auth(&grant.access_token)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|_| BUSY)?
        .json::<Profile>()
        .await
        .map_err(|_| EXPIRED)?
        .data
        .user;
    Ok((
        subject(&cfg.client, &grant, &account)?,
        account.display_name,
    ))
}

pub async fn callback(
    tenant: TenantExtractor,
    State(auth): State<AuthState>,
    headers: HeaderMap,
    Query(cb): Query<Callback>,
) -> Result<Response> {
    let cfg = config(&tenant)?;
    let cookie = flow_cookie(&headers)?;
    let tid = tenant.0.id;
    let redis = auth.state.redis.as_ref().ok_or(BUSY)?;
    let intent = consume(redis, &key(tid, &cfg.client, cookie, &cb.state)).await?;
    if cb.error.is_some() {
        return Ok(page(
            "Sign-in cancelled",
            false,
            "You can close this window and return to Divine.",
        ));
    }
    let (subject, name) = exchange(&cfg, &cb.code.ok_or(EXPIRED)?).await?;
    match intent {
        Intent::Link { user } => {
            if owner(&auth, &headers, tid).await? != user {
                return Err(EXPIRED);
            }
            let ticket = nonce();
            remember(
                redis,
                &key(tid, &cfg.client, cookie, &ticket),
                &Intent::Confirm {
                    user: user.clone(),
                    subject,
                },
            )
            .await?;
            Ok(page(
                "Allow TikTok sign-in?",
                false,
                &format!(
                    r#"<p>Anyone who controls <strong>{}</strong> on TikTok will be able to sign in to Divine account <code>{user}</code>.</p>
<p>This will keep your profile and sharing settings unchanged.</p>
<form method="post" action="{ROOT}/confirm"><input type="hidden" name="ticket" value="{ticket}"><button>Allow sign-in</button></form><p><a href="{ROOT}">Cancel</a></p>"#,
                    escape_html(&name)
                ),
            ))
        }
        Intent::Login { query, origin } => {
            let user: Option<String> = sqlx::query_scalar(
                "UPDATE user_identities SET last_login_at=NOW()
                WHERE tenant_id=$1 AND provider='tiktok' AND subject=$2 RETURNING user_pubkey",
            )
            .bind(tid)
            .bind(subject)
            .fetch_optional(&auth.state.db)
            .await
            .map_err(|_| BUSY)?;
            let Some(user) = user else {
                return Ok(page(
                    "Sign in to Divine first",
                    false,
                    &format!(
                        r#"<p>After you sign in, add TikTok in Account &amp; Security.</p><a href="/api/oauth/authorize{}">Return to Divine sign-in</a>"#,
                        escape_html(&query)
                    ),
                ));
            };
            let session = session_cookie(&auth, tid, &user, &origin)
                .await
                .map_err(|_| BUSY)?;
            Ok((
                [
                    (header::SET_COOKIE, session),
                    (header::CACHE_CONTROL, "no-store".to_owned()),
                    (header::REFERRER_POLICY, "no-referrer".to_owned()),
                ],
                Redirect::to(&format!("/api/oauth/authorize{query}")),
            )
                .into_response())
        }
        Intent::Confirm { .. } => Err(EXPIRED),
    }
}

#[derive(Deserialize)]
pub struct Confirm {
    ticket: String,
}
pub async fn confirm(
    tenant: TenantExtractor,
    State(auth): State<AuthState>,
    headers: HeaderMap,
    Form(form): Form<Confirm>,
) -> Result<Response> {
    let cfg = config(&tenant)?;
    cfg.check_origin(&headers)?;
    let tid = tenant.0.id;
    let id = key(tid, &cfg.client, flow_cookie(&headers)?, &form.ticket);
    let Intent::Confirm { user, subject } =
        consume(auth.state.redis.as_ref().ok_or(BUSY)?, &id).await?
    else {
        return Err(EXPIRED);
    };
    if user != owner(&auth, &headers, tid).await? {
        return Err(EXPIRED);
    }
    let inserted = sqlx::query(
        "INSERT INTO user_identities (tenant_id,user_pubkey,provider,subject)
        SELECT tenant_id,pubkey,'tiktok',$3 FROM users WHERE tenant_id=$1 AND pubkey=$2
          AND email_verified AND email IS NOT NULL AND status='active'
        ON CONFLICT DO NOTHING",
    )
    .bind(tid)
    .bind(&user)
    .bind(subject)
    .execute(&auth.state.db)
    .await
    .map_err(|_| BUSY)?;
    if inserted.rows_affected() != 1 {
        return Err((
            StatusCode::CONFLICT,
            "Could not add TikTok. Check your existing sign-in methods.",
        ));
    }
    Ok(Redirect::to(ROOT).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config {
            origin: "https://login.example.org".into(),
            client: "client".into(),
            secret: "private".into(),
        }
    }

    #[test]
    fn requests_only_login_scope_and_never_exposes_secret() {
        let url = Url::parse(&cfg().authorize("state")).unwrap();
        assert_eq!(url.host_str(), Some("www.tiktok.com"));
        let params = url
            .query_pairs()
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(params["scope"], "user.info.basic");
        assert_eq!(
            params["redirect_uri"],
            "https://login.example.org/api/oauth/tiktok/callback"
        );
        assert!(!url.as_str().contains("private"));
    }
    #[test]
    fn forms_preserve_the_post_origin_without_sending_the_callback_query() {
        for form_leaves in [true, false] {
            let response = page("Sign in with TikTok", form_leaves, "");
            // Browsers send Origin: null on a form POST under no-referrer.
            assert_eq!(response.headers()[header::REFERRER_POLICY], "strict-origin");
            let policy = response.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap();
            assert_eq!(policy.contains("form-action 'self'"), !form_leaves);
        }
    }

    #[test]
    fn requires_same_origin_and_browser_binding() {
        let mut headers = HeaderMap::new();
        assert!(cfg().check_origin(&headers).is_err());
        assert!(flow_cookie(&headers).is_err());
        headers.insert(header::ORIGIN, "https://login.example.org".parse().unwrap());
        headers.insert(
            header::COOKIE,
            format!("{COOKIE}={}", nonce()).parse().unwrap(),
        );
        assert!(cfg().check_origin(&headers).is_ok());
        let cookie = flow_cookie(&headers).unwrap();
        let k = key(1, "a", cookie, "state");
        assert_ne!(k, key(2, "a", cookie, "state"));
        assert_ne!(k, key(1, "b", cookie, "state"));
        assert_ne!(k, key(1, "a", &nonce(), "state"));
    }
    #[test]
    fn login_only_resumes_the_authorize_page() {
        let q = "?client_id=example&redirect_uri=https%3A%2F%2Fexample.org%2Freturn";
        assert!(login_intent(q.into()).is_ok());
        assert!(login_intent(format!("{q}&byok_pubkey=example")).is_err());
        assert!(login_intent("https://example.org/".into()).is_err());
    }
    #[test]
    fn binds_subject_to_app_and_matching_id_never_display_name() {
        let mut grant = Grant {
            access_token: "fixture".into(),
            open_id: "stable".into(),
            scope: "user.info.basic".into(),
        };
        let mut account = Account {
            open_id: "stable".into(),
            display_name: "one".into(),
        };
        assert_eq!(subject("app", &grant, &account).unwrap(), "app:stable");
        account.display_name = "changed".into();
        assert_eq!(subject("app", &grant, &account).unwrap(), "app:stable");
        assert_ne!(subject("other", &grant, &account).unwrap(), "app:stable");
        grant.open_id = "different".into();
        assert!(subject("app", &grant, &account).is_err());
    }
}
