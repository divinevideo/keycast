// ABOUTME: Email service abstraction for sending verification and password reset emails
// ABOUTME: Supports SendGrid for production and captured email in development/testing

use async_trait::async_trait;
use serde::Serialize;
use std::env;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

use crate::brand::BRAND_NAME;

/// Minimal HTML-escaping for interpolating untrusted text into email HTML bodies.
/// Defense-in-depth: callers already pass normalized emails (no `<`/`>`), but the
/// senders must not assume that.
fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// Captured email for testing/inspection
#[derive(Debug, Clone, Serialize)]
pub struct CapturedEmail {
    pub to: String,
    pub subject: String,
    pub verification_url: Option<String>,
    pub reset_url: Option<String>,
    /// 6-digit in-app verification PIN, when one was issued alongside the link (keycast#262).
    pub pin: Option<String>,
}

/// Build the HTML body of a verification email.
///
/// When `pin` is present (headless registrations, keycast#262), the body shows a 6-digit code the
/// user can type in the app — a second transport for the same proof, for contexts where the link
/// can't open the app (sandboxed in-app browsers, a different device, a mangled link).
fn verification_email_html(verification_url: &str, pin: Option<&str>) -> String {
    let pin_block = match pin {
        Some(pin) => format!(
            r#"<p style="color: #666; font-size: 14px; margin-top: 30px;">
                    Or enter this verification code in the app:
                </p>
                <p style="font-size: 28px; font-weight: bold; letter-spacing: 4px; color: #00B488; margin: 8px 0;">{pin}</p>"#,
            pin = html_escape(pin)
        ),
        None => String::new(),
    };
    format!(
        r#"
            <html>
            <body style="font-family: sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
                <h1 style="color: #00B488;">Verify your {brand} email</h1>
                <p>Thanks for signing up! Please verify your email address by clicking the button below:</p>
                <div style="margin: 30px 0;">
                    <a href="{url}"
                       style="background: #00B488; color: #fff; padding: 12px 24px; text-decoration: none; border-radius: 4px; display: inline-block; font-weight: bold;">
                        Verify Email Address
                    </a>
                </div>
                <p style="color: #666; font-size: 14px;">
                    Or copy and paste this link into your browser:<br>
                    <a href="{url}" style="color: #00B488;">{url}</a>
                </p>
                {pin_block}
                <p style="color: #666; font-size: 14px; margin-top: 30px;">
                    If you didn't sign up for {brand}, you can safely ignore this email.
                </p>
            </body>
            </html>
            "#,
        url = verification_url,
        brand = BRAND_NAME,
        pin_block = pin_block,
    )
}

/// Build the plain-text body of a verification email (see [`verification_email_html`]).
fn verification_email_text(verification_url: &str, pin: Option<&str>) -> String {
    let pin_block = match pin {
        Some(pin) => format!("\n\nOr enter this verification code in the app: {pin}"),
        None => String::new(),
    };
    format!(
        "Thanks for signing up! Please verify your email address by clicking this link:\n\n{url}{pin_block}\n\nIf you didn't sign up for {brand}, you can safely ignore this email.",
        url = verification_url,
        pin_block = pin_block,
        brand = BRAND_NAME
    )
}

fn build_verification_url(base_url: &str, verification_token: &str) -> String {
    format!("{base_url}/verify-email?token={verification_token}")
}

fn build_claim_confirmation_url(base_url: &str, confirm_token: &str) -> String {
    format!("{base_url}/api/claim/confirm?token={confirm_token}")
}

/// Shared shell for action emails (a titled body with one primary button and a
/// copy-paste fallback link). New emails build on this; shipped bodies are left
/// as-is to preserve their exact rendered output.
fn action_email_html(
    title: &str,
    intro: &str,
    button_label: &str,
    url: &str,
    footer: &str,
) -> String {
    format!(
        r#"
        <html>
        <body style="font-family: sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
            <h1 style="color: #00B488;">{title}</h1>
            <p>{intro}</p>
            <div style="margin: 30px 0;">
                <a href="{url}" style="background: #00B488; color: #fff; padding: 12px 24px; text-decoration: none; border-radius: 4px; display: inline-block; font-weight: bold;">{button_label}</a>
            </div>
            <p style="color: #666; font-size: 14px;">Or copy and paste this link into your browser:<br>
                <a href="{url}" style="color: #00B488;">{url}</a></p>
            <p style="color: #666; font-size: 14px; margin-top: 30px;">{footer}</p>
        </body>
        </html>
        "#,
    )
}

fn action_email_text(intro: &str, url: &str, footer: &str) -> String {
    format!("{intro}\n\n{url}\n\n{footer}")
}

/// Trait for email sending - allows swapping implementations for testing
#[async_trait]
pub trait EmailSender: Send + Sync {
    /// Send the verification email. `pin`, when present, is the 6-digit in-app code emailed
    /// alongside the link (keycast#262).
    async fn send_verification_email(
        &self,
        to_email: &str,
        verification_token: &str,
        pin: Option<&str>,
    ) -> Result<(), EmailSendError>;
    async fn send_password_reset_email(
        &self,
        to_email: &str,
        reset_token: &str,
    ) -> Result<(), EmailSendError>;

    /// Send a claim link email for a preloaded Vine account.
    async fn send_claim_email(&self, to_email: &str, claim_url: &str)
        -> Result<(), EmailSendError>;

    /// Send a confirmation link that finishes a staged account claim.
    async fn send_claim_confirmation(
        &self,
        to_email: &str,
        confirm_token: &str,
    ) -> Result<(), EmailSendError>;

    /// Send a confirmation link to the proposed NEW address during an email change.
    /// The implementation builds the URL from its configured base URL (mirrors
    /// `send_password_reset_email`), so handlers pass only the token.
    async fn send_email_change_confirmation(
        &self,
        to_new_email: &str,
        confirm_token: &str,
    ) -> Result<(), EmailSendError>;

    /// Send a security notification to the user's CURRENT (old) address during an email change.
    /// Includes both a confirm link (approve the change) and a cancel link (reject it).
    async fn send_email_change_notification(
        &self,
        to_old_email: &str,
        new_email: &str,
        confirm_token: &str,
        cancel_token: &str,
    ) -> Result<(), EmailSendError>;

    /// Tell the account owner that a sign-in provider (Google, Apple) was linked to their
    /// account, so an unexpected link does not go unnoticed. `provider_name` is the display name.
    async fn send_social_account_linked(
        &self,
        to_email: &str,
        provider_name: &str,
    ) -> Result<(), EmailSendError>;

    async fn send_social_mailbox_code(&self, email: &str, code: &str)
        -> Result<(), EmailSendError>;

    /// Get captured emails (only available in dev/test mode)
    fn get_captured_emails(&self) -> Vec<CapturedEmail> {
        vec![]
    }

    /// Clear captured emails (only available in dev/test mode)
    fn clear_captured_emails(&self) {
        // No-op by default
    }
}

/// Stable terminal categories for email-provider calls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EmailProviderOutcome {
    Accepted,
    Rejected,
    RateLimited,
    TimedOut,
    Unavailable,
}

impl EmailProviderOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::RateLimited => "rate_limited",
            Self::TimedOut => "timed_out",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Redacted email-provider error suitable for logs and audit reason codes.
#[derive(Debug, Error)]
pub enum EmailSendError {
    #[error("email provider rejected the request")]
    Rejected,
    #[error("email provider rate limited the request")]
    RateLimited,
    #[error("email provider request timed out")]
    TimedOut,
    #[error("email provider is unavailable")]
    Unavailable,
}

impl EmailSendError {
    #[must_use]
    pub const fn outcome(&self) -> EmailProviderOutcome {
        match self {
            Self::Rejected => EmailProviderOutcome::Rejected,
            Self::RateLimited => EmailProviderOutcome::RateLimited,
            Self::TimedOut => EmailProviderOutcome::TimedOut,
            Self::Unavailable => EmailProviderOutcome::Unavailable,
        }
    }
}

/// Development email sender that captures messages for testing.
pub struct DevEmailSender {
    base_url: String,
    captured: Arc<Mutex<Vec<CapturedEmail>>>,
}

impl DevEmailSender {
    pub fn new() -> Self {
        let base_url = env::var("BASE_URL")
            .or_else(|_| env::var("APP_URL"))
            .unwrap_or_else(|_| "http://localhost:5173".to_string());

        tracing::info!("===========================================");
        tracing::info!("  EMAIL SERVICE: Development Mode");
        tracing::info!("  Emails will be captured in memory");
        tracing::info!("  Base URL: {}", base_url);
        tracing::info!("===========================================");

        Self {
            base_url,
            captured: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Get a clone of the captured emails storage for sharing with tests
    pub fn captured_emails(&self) -> Arc<Mutex<Vec<CapturedEmail>>> {
        self.captured.clone()
    }
}

impl Default for DevEmailSender {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl EmailSender for DevEmailSender {
    async fn send_social_mailbox_code(
        &self,
        email: &str,
        code: &str,
    ) -> Result<(), EmailSendError> {
        if let Ok(mut captured) = self.captured.lock() {
            captured.push(CapturedEmail {
                to: email.to_string(),
                subject: social_mailbox_code_subject(code),
                verification_url: None,
                reset_url: None,
                pin: Some(code.to_string()),
            });
        }
        Ok(())
    }
    async fn send_verification_email(
        &self,
        to_email: &str,
        verification_token: &str,
        pin: Option<&str>,
    ) -> Result<(), EmailSendError> {
        // This public path is claimed by the mobile apps and also verifies server-side when a
        // browser keeps the link instead of handing it to the app (keycast#360).
        let verification_url = build_verification_url(&self.base_url, verification_token);

        tracing::info!("");
        tracing::info!("==================================================");
        tracing::info!("  VERIFICATION EMAIL");
        tracing::info!("==================================================");
        tracing::info!("  Subject: Verify your {} email address", BRAND_NAME);
        tracing::info!("==================================================");
        tracing::info!("");

        // Capture for testing
        if let Ok(mut captured) = self.captured.lock() {
            captured.push(CapturedEmail {
                to: to_email.to_string(),
                subject: format!("Verify your {} email address", BRAND_NAME),
                verification_url: Some(verification_url),
                reset_url: None,
                pin: pin.map(str::to_string),
            });
        }

        Ok(())
    }

    async fn send_password_reset_email(
        &self,
        to_email: &str,
        reset_token: &str,
    ) -> Result<(), EmailSendError> {
        let reset_url = format!(
            "{}/reset-password?token={}&email={}",
            self.base_url,
            reset_token,
            urlencoding::encode(to_email),
        );

        tracing::info!("");
        tracing::info!("==================================================");
        tracing::info!("  PASSWORD RESET EMAIL");
        tracing::info!("==================================================");
        tracing::info!("  Subject: Reset your {} password", BRAND_NAME);
        tracing::info!("==================================================");
        tracing::info!("");

        // Capture for testing
        if let Ok(mut captured) = self.captured.lock() {
            captured.push(CapturedEmail {
                to: to_email.to_string(),
                subject: format!("Reset your {} password", BRAND_NAME),
                verification_url: None,
                reset_url: Some(reset_url),
                pin: None,
            });
        }

        Ok(())
    }

    async fn send_claim_email(
        &self,
        to_email: &str,
        claim_url: &str,
    ) -> Result<(), EmailSendError> {
        tracing::info!("");
        tracing::info!("==================================================");
        tracing::info!("  VINE CLAIM EMAIL");
        tracing::info!("==================================================");
        tracing::info!(
            "  Subject: Your Vine account on {} is ready to claim",
            BRAND_NAME
        );
        tracing::info!("");
        tracing::info!("==================================================");
        tracing::info!("");

        if let Ok(mut captured) = self.captured.lock() {
            captured.push(CapturedEmail {
                to: to_email.to_string(),
                subject: format!("Your Vine account on {} is ready to claim", BRAND_NAME),
                verification_url: Some(claim_url.to_string()),
                reset_url: None,
                pin: None,
            });
        }

        Ok(())
    }

    async fn send_claim_confirmation(
        &self,
        to_email: &str,
        confirm_token: &str,
    ) -> Result<(), EmailSendError> {
        let confirm_url = build_claim_confirmation_url(&self.base_url, confirm_token);

        tracing::info!("");
        tracing::info!("==================================================");
        tracing::info!("  CLAIM CONFIRMATION EMAIL");
        tracing::info!("==================================================");
        tracing::info!(
            "  Subject: Confirm your email to claim your {} account",
            BRAND_NAME
        );
        tracing::info!("");
        tracing::info!("==================================================");
        tracing::info!("");

        if let Ok(mut captured) = self.captured.lock() {
            captured.push(CapturedEmail {
                to: to_email.to_string(),
                subject: format!("Confirm your email to claim your {} account", BRAND_NAME),
                verification_url: Some(confirm_url),
                reset_url: None,
                pin: None,
            });
        }

        Ok(())
    }

    async fn send_email_change_confirmation(
        &self,
        to_new_email: &str,
        confirm_token: &str,
    ) -> Result<(), EmailSendError> {
        let confirm_url = format!(
            "{}/confirm-email-change?token={}",
            self.base_url, confirm_token
        );
        if let Ok(mut captured) = self.captured.lock() {
            captured.push(CapturedEmail {
                to: to_new_email.to_string(),
                subject: format!("Confirm your new {} email address", BRAND_NAME),
                verification_url: Some(confirm_url),
                reset_url: None,
                pin: None,
            });
        }

        Ok(())
    }

    async fn send_email_change_notification(
        &self,
        to_old_email: &str,
        _new_email: &str,
        confirm_token: &str,
        cancel_token: &str,
    ) -> Result<(), EmailSendError> {
        let confirm_url = format!(
            "{}/confirm-email-change?token={}",
            self.base_url, confirm_token
        );
        let cancel_url = format!(
            "{}/cancel-email-change?token={}",
            self.base_url, cancel_token
        );
        if let Ok(mut captured) = self.captured.lock() {
            captured.push(CapturedEmail {
                to: to_old_email.to_string(),
                subject: format!("Confirm the email change on your {} account", BRAND_NAME),
                // Store the confirm link for test inspection; cancel link goes in reset_url.
                verification_url: Some(confirm_url),
                reset_url: Some(cancel_url),
                pin: None,
            });
        }

        Ok(())
    }

    async fn send_social_account_linked(
        &self,
        to_email: &str,
        provider_name: &str,
    ) -> Result<(), EmailSendError> {
        let reset_url = format!("{}/forgot-password", self.base_url);
        if let Ok(mut captured) = self.captured.lock() {
            captured.push(CapturedEmail {
                to: to_email.to_string(),
                subject: social_account_linked_subject(provider_name),
                verification_url: None,
                reset_url: Some(reset_url),
                pin: None,
            });
        }

        Ok(())
    }

    fn get_captured_emails(&self) -> Vec<CapturedEmail> {
        self.captured
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn clear_captured_emails(&self) {
        if let Ok(mut captured) = self.captured.lock() {
            captured.clear();
        }
    }
}

// SendGrid API types
#[derive(Debug, Serialize)]
struct SendGridEmail {
    personalizations: Vec<Personalization>,
    from: EmailAddress,
    subject: String,
    content: Vec<Content>,
    tracking_settings: TrackingSettings,
}

#[derive(Debug, Serialize)]
struct TrackingSettings {
    click_tracking: ClickTracking,
    open_tracking: OpenTracking,
}

#[derive(Debug, Serialize)]
struct ClickTracking {
    enable: bool,
}

#[derive(Debug, Serialize)]
struct OpenTracking {
    enable: bool,
}

#[derive(Debug, Serialize)]
struct Personalization {
    to: Vec<EmailAddress>,
}

#[derive(Debug, Serialize)]
struct EmailAddress {
    email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Debug, Serialize)]
struct Content {
    #[serde(rename = "type")]
    content_type: String,
    value: String,
}

/// Production email sender using SendGrid API
pub struct SendGridEmailSender {
    api_key: String,
    from_email: String,
    from_name: String,
    base_url: String,
    client: reqwest::Client,
}

impl SendGridEmailSender {
    pub fn new(api_key: String) -> Result<Self, String> {
        let from_email =
            env::var("FROM_EMAIL").unwrap_or_else(|_| "noreply@divine.video".to_string());
        let from_name = env::var("FROM_NAME").unwrap_or_else(|_| BRAND_NAME.to_string());
        let base_url = env::var("BASE_URL")
            .or_else(|_| env::var("APP_URL"))
            .unwrap_or_else(|_| "http://localhost:5173".to_string());

        tracing::info!("Email service initialized with SendGrid");

        let connect_timeout = duration_from_env("EMAIL_PROVIDER_CONNECT_TIMEOUT_MS", 3_000);
        let request_timeout = duration_from_env("EMAIL_PROVIDER_REQUEST_TIMEOUT_MS", 10_000);
        let client = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .build()
            .map_err(|error| format!("failed to build email HTTP client: {error}"))?;

        Ok(Self {
            api_key,
            from_email,
            from_name,
            base_url,
            client,
        })
    }

    async fn send_email(
        &self,
        to_email: &str,
        subject: &str,
        html_content: &str,
        text_content: &str,
    ) -> Result<(), EmailSendError> {
        // Check if emails are disabled (useful for load testing)
        if env::var("DISABLE_EMAILS").is_ok() {
            tracing::info!("Emails disabled via DISABLE_EMAILS env var, skipping provider call");
            return Ok(());
        }

        let email = SendGridEmail {
            personalizations: vec![Personalization {
                to: vec![EmailAddress {
                    email: to_email.to_string(),
                    name: None,
                }],
            }],
            from: EmailAddress {
                email: self.from_email.clone(),
                name: Some(self.from_name.clone()),
            },
            subject: subject.to_string(),
            content: vec![
                Content {
                    content_type: "text/plain".to_string(),
                    value: text_content.to_string(),
                },
                Content {
                    content_type: "text/html".to_string(),
                    value: html_content.to_string(),
                },
            ],
            // Disable tracking for security-sensitive emails (verification, password reset)
            // to prevent tokens from passing through SendGrid's redirect servers
            tracking_settings: TrackingSettings {
                click_tracking: ClickTracking { enable: false },
                open_tracking: OpenTracking { enable: false },
            },
        };

        let response = self
            .client
            .post("https://api.sendgrid.com/v3/mail/send")
            .header("Authorization", format!("Bearer {}", self.api_key))
            .header("Content-Type", "application/json")
            .json(&email)
            .send()
            .await
            .map_err(|error| {
                if error.is_timeout() {
                    EmailSendError::TimedOut
                } else {
                    EmailSendError::Unavailable
                }
            })?;

        if response.status().is_success() {
            tracing::info!("Email provider accepted request");
            Ok(())
        } else {
            let status = response.status();
            tracing::warn!(status = status.as_u16(), "Email provider rejected request");
            if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                Err(EmailSendError::RateLimited)
            } else if status.is_client_error() {
                Err(EmailSendError::Rejected)
            } else {
                Err(EmailSendError::Unavailable)
            }
        }
    }
}

fn duration_from_env(name: &str, default_ms: u64) -> Duration {
    Duration::from_millis(
        env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .filter(|value| *value > 0)
            .unwrap_or(default_ms),
    )
}

#[async_trait]
impl EmailSender for SendGridEmailSender {
    async fn send_social_mailbox_code(
        &self,
        email: &str,
        code: &str,
    ) -> Result<(), EmailSendError> {
        self.send_email(
            email,
            &social_mailbox_code_subject(code),
            &social_mailbox_code_html(code),
            &social_mailbox_code_text(code),
        )
        .await
    }
    async fn send_verification_email(
        &self,
        to_email: &str,
        verification_token: &str,
        pin: Option<&str>,
    ) -> Result<(), EmailSendError> {
        // This public path is claimed by the mobile apps and also verifies server-side when a
        // browser keeps the link instead of handing it to the app (keycast#360).
        let verification_url = build_verification_url(&self.base_url, verification_token);

        let subject = format!("Verify your {} email address", BRAND_NAME);
        let html_content = verification_email_html(&verification_url, pin);
        let text_content = verification_email_text(&verification_url, pin);

        self.send_email(to_email, &subject, &html_content, &text_content)
            .await
    }

    async fn send_password_reset_email(
        &self,
        to_email: &str,
        reset_token: &str,
    ) -> Result<(), EmailSendError> {
        let reset_url = format!(
            "{}/reset-password?token={}&email={}",
            self.base_url,
            reset_token,
            urlencoding::encode(to_email),
        );

        let subject = format!("Reset your {} password", BRAND_NAME);
        let html_content = format!(
            r#"
            <html>
            <body style="font-family: sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
                <h1 style="color: #00B488;">Reset your {brand} password</h1>
                <p>We received a request to reset your password. Click the button below to set a new password:</p>
                <div style="margin: 30px 0;">
                    <a href="{url}"
                       style="background: #00B488; color: #fff; padding: 12px 24px; text-decoration: none; border-radius: 4px; display: inline-block; font-weight: bold;">
                        Reset Password
                    </a>
                </div>
                <p style="color: #666; font-size: 14px;">
                    Or copy and paste this link into your browser:<br>
                    <a href="{url}" style="color: #00B488;">{url}</a>
                </p>
                <p style="color: #666; font-size: 14px; margin-top: 30px;">
                    This link will expire in 1 hour. If you didn't request a password reset, you can safely ignore this email.
                </p>
            </body>
            </html>
            "#,
            url = reset_url,
            brand = BRAND_NAME
        );

        let text_content = format!(
            "We received a request to reset your password. Click this link to set a new password:\n\n{url}\n\nThis link will expire in 1 hour. If you didn't request a password reset, you can safely ignore this email.",
            url = reset_url
        );

        self.send_email(to_email, &subject, &html_content, &text_content)
            .await
    }

    async fn send_claim_email(
        &self,
        to_email: &str,
        claim_url: &str,
    ) -> Result<(), EmailSendError> {
        let subject = format!("Your Vine account on {} is ready to claim", BRAND_NAME);
        let html_content = format!(
            r#"
            <html>
            <body style="font-family: sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
                <h1 style="color: #00B488;">Your Vine account is ready!</h1>
                <p>Your Vine account has been migrated to {brand}. Click the button below to claim it and set up your login:</p>
                <div style="margin: 30px 0;">
                    <a href="{url}"
                       style="background: #00B488; color: #fff; padding: 12px 24px; text-decoration: none; border-radius: 4px; display: inline-block; font-weight: bold;">
                        Claim Your Account
                    </a>
                </div>
                <p style="color: #666; font-size: 14px;">
                    Or copy and paste this link into your browser:<br>
                    <a href="{url}" style="color: #00B488;">{url}</a>
                </p>
                <p style="color: #666; font-size: 14px; margin-top: 30px;">
                    This link will expire in 14 days. If you didn't request this, you can safely ignore this email.
                </p>
            </body>
            </html>
            "#,
            url = claim_url,
            brand = BRAND_NAME
        );

        let text_content = format!(
            "Your Vine account has been migrated to {brand}. Click this link to claim it:\n\n{url}\n\nThis link will expire in 14 days. If you didn't request this, you can safely ignore this email.",
            url = claim_url, brand = BRAND_NAME
        );

        self.send_email(to_email, &subject, &html_content, &text_content)
            .await
    }

    async fn send_claim_confirmation(
        &self,
        to_email: &str,
        confirm_token: &str,
    ) -> Result<(), EmailSendError> {
        let confirm_url = build_claim_confirmation_url(&self.base_url, confirm_token);
        let subject = format!("Confirm your email to claim your {} account", BRAND_NAME);
        let intro = format!(
            "Confirm this email address to finish claiming your {} account.",
            BRAND_NAME
        );
        let footer = "This link will expire in 24 hours. If you didn't request this, you can safely ignore this email.";
        let html = action_email_html(
            "Confirm your email",
            &intro,
            "Confirm Email",
            &confirm_url,
            footer,
        );
        let text = action_email_text(&intro, &confirm_url, footer);
        self.send_email(to_email, &subject, &html, &text).await
    }

    async fn send_email_change_confirmation(
        &self,
        to_new_email: &str,
        confirm_token: &str,
    ) -> Result<(), EmailSendError> {
        let confirm_url = format!(
            "{}/confirm-email-change?token={}",
            self.base_url, confirm_token
        );
        let subject = format!("Confirm your new {} email address", BRAND_NAME);
        let html_content = format!(
            r#"
            <html>
            <body style="font-family: sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
                <h1 style="color: #00B488;">Confirm your new email</h1>
                <p>You requested to use this address for your {brand} account. Click the button below to confirm it. The change only takes effect after both your old and new addresses confirm.</p>
                <div style="margin: 30px 0;">
                    <a href="{url}"
                       style="background: #00B488; color: #fff; padding: 12px 24px; text-decoration: none; border-radius: 4px; display: inline-block; font-weight: bold;">
                        Confirm New Email
                    </a>
                </div>
                <p style="color: #666; font-size: 14px;">
                    Or copy and paste this link into your browser:<br>
                    <a href="{url}" style="color: #00B488;">{url}</a>
                </p>
                <p style="color: #666; font-size: 14px; margin-top: 30px;">
                    This link will expire in 24 hours. If you didn't request this, you can safely ignore this email.
                </p>
            </body>
            </html>
            "#,
            url = confirm_url,
            brand = BRAND_NAME
        );

        let text_content = format!(
            "You requested to use this address for your {brand} account. Confirm it by clicking this link:\n\n{url}\n\nThe change only takes effect after both your old and new addresses confirm. This link will expire in 24 hours. If you didn't request this, you can safely ignore this email.",
            url = confirm_url, brand = BRAND_NAME
        );

        self.send_email(to_new_email, &subject, &html_content, &text_content)
            .await
    }

    async fn send_email_change_notification(
        &self,
        to_old_email: &str,
        new_email: &str,
        confirm_token: &str,
        cancel_token: &str,
    ) -> Result<(), EmailSendError> {
        let confirm_url = format!(
            "{}/confirm-email-change?token={}",
            self.base_url, confirm_token
        );
        let cancel_url = format!(
            "{}/cancel-email-change?token={}",
            self.base_url, cancel_token
        );
        // Escape the new address for the HTML context (defense-in-depth; callers normalize it).
        let new_email_html = html_escape(new_email);
        let subject = format!("Confirm the email change on your {} account", BRAND_NAME);
        let html_content = format!(
            r#"
            <html>
            <body style="font-family: sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
                <h1 style="color: #00B488;">Email change requested</h1>
                <p>Someone requested to change the email address on your {brand} account to <strong>{new_email}</strong>. The change only takes effect after you confirm here <em>and</em> the new address is verified.</p>
                <div style="margin: 30px 0;">
                    <a href="{confirm_url}"
                       style="background: #00B488; color: #fff; padding: 12px 24px; text-decoration: none; border-radius: 4px; display: inline-block; font-weight: bold;">
                        Confirm Change
                    </a>
                </div>
                <p style="margin: 20px 0;">
                    <strong>Didn't request this?</strong> Cancel it immediately and consider changing your password:
                </p>
                <div style="margin: 20px 0;">
                    <a href="{cancel_url}"
                       style="background: #b00020; color: #fff; padding: 10px 20px; text-decoration: none; border-radius: 4px; display: inline-block; font-weight: bold;">
                        Cancel Change
                    </a>
                </div>
                <p style="color: #666; font-size: 14px; margin-top: 30px;">
                    These links will expire in 24 hours.
                </p>
            </body>
            </html>
            "#,
            new_email = new_email_html,
            confirm_url = confirm_url,
            cancel_url = cancel_url,
            brand = BRAND_NAME
        );

        let text_content = format!(
            "Someone requested to change the email address on your {brand} account to {new_email}.\n\nConfirm the change:\n{confirm_url}\n\nDidn't request this? Cancel it immediately and consider changing your password:\n{cancel_url}\n\nThese links will expire in 24 hours.",
            new_email = new_email, confirm_url = confirm_url, cancel_url = cancel_url, brand = BRAND_NAME
        );

        self.send_email(to_old_email, &subject, &html_content, &text_content)
            .await
    }

    async fn send_social_account_linked(
        &self,
        to_email: &str,
        provider_name: &str,
    ) -> Result<(), EmailSendError> {
        let reset_url = format!("{}/forgot-password", self.base_url);
        let provider_html = html_escape(provider_name);
        let subject = social_account_linked_subject(provider_name);
        let html_content = format!(
            r#"
            <html>
            <body style="font-family: sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
                <h1 style="color: #00B488;">{provider} sign-in added</h1>
                <p>You can now sign in to your {brand} account with {provider}. Your account, your posts and your key stay exactly as they were.</p>
                <p style="margin: 20px 0;">
                    <strong>Wasn't you?</strong> Reset your password right away and let the {brand} team know.
                </p>
                <div style="margin: 20px 0;">
                    <a href="{reset_url}"
                       style="background: #b00020; color: #fff; padding: 10px 20px; text-decoration: none; border-radius: 4px; display: inline-block; font-weight: bold;">
                        Reset Password
                    </a>
                </div>
            </body>
            </html>
            "#,
            provider = provider_html,
            reset_url = reset_url,
            brand = BRAND_NAME
        );
        let text_content = format!(
            "You can now sign in to your {brand} account with {provider}. Your account, your posts and your key stay exactly as they were.\n\nWasn't you? Reset your password right away and let the {brand} team know:\n{reset_url}",
            provider = provider_name, reset_url = reset_url, brand = BRAND_NAME
        );

        self.send_email(to_email, &subject, &html_content, &text_content)
            .await
    }
}

/// Subject of the "sign-in provider linked" notification.
fn social_account_linked_subject(provider_name: &str) -> String {
    format!("{provider_name} sign-in was added to your {BRAND_NAME} account")
}

/// Subject of the Google/Apple sign-in code email. The code leads, so mail apps can offer to
/// copy or fill it straight from the notification.
fn social_mailbox_code_subject(code: &str) -> String {
    format!("{code} is your {BRAND_NAME} sign-in code")
}

fn social_mailbox_code_html(code: &str) -> String {
    format!(
        r#"
        <html>
        <body style="font-family: sans-serif; max-width: 600px; margin: 0 auto; padding: 20px;">
            <h1 style="color: #00B488;">Here's your sign-in code</h1>
            <p>Enter it in {brand} to finish signing in.</p>
            <div style="margin: 30px 0;">
                <span style="display: inline-block; background: #D0FBCB; color: #07241B; border-radius: 8px; padding: 14px 16px 14px 24px; font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 32px; font-weight: bold; letter-spacing: 8px;">{code}</span>
            </div>
            <p style="color: #666; font-size: 14px;">It works for 5 minutes, and only for the sign-in you just started.</p>
            <p style="color: #666; font-size: 14px; margin-top: 30px;">Didn't try to sign in? Ignore this email and don't share the code with anyone. Your account stays as it is.</p>
        </body>
        </html>
        "#,
        brand = BRAND_NAME,
        code = html_escape(code),
    )
}

fn social_mailbox_code_text(code: &str) -> String {
    format!(
        "Your {brand} sign-in code is {code}.\n\nEnter it in {brand} to finish signing in. It works for 5 minutes, and only for the sign-in you just started.\n\nDidn't try to sign in? Ignore this email and don't share the code with anyone. Your account stays as it is.",
        brand = BRAND_NAME,
    )
}

/// Create the appropriate email sender based on environment
/// - If SENDGRID_API_KEY is set and non-empty: use SendGrid (production)
/// - If running in production without SENDGRID_API_KEY and without DISABLE_EMAILS: fail with error
/// - Otherwise (development): use DevEmailSender as fallback
pub fn create_email_sender() -> Result<Arc<dyn EmailSender>, String> {
    if let Ok(api_key) = env::var("SENDGRID_API_KEY") {
        if !api_key.is_empty() {
            return Ok(Arc::new(SendGridEmailSender::new(api_key)?));
        }
    }

    let env_mode = env::var("RUST_ENV")
        .or_else(|_| env::var("NODE_ENV"))
        .unwrap_or_else(|_| "development".to_string());
    if env_mode == "production"
        && env::var("DISABLE_EMAILS")
            .ok()
            .filter(|v| v == "true")
            .is_none()
    {
        return Err(
            "SENDGRID_API_KEY required in production (set DISABLE_EMAILS=true to override)"
                .to_string(),
        );
    }

    tracing::warn!("SENDGRID_API_KEY not set - using development email sender");
    Ok(Arc::new(DevEmailSender::new()))
}

/// Validate production email configuration without constructing a provider client.
pub fn validate_email_configuration() -> Result<(), String> {
    if env::var("SENDGRID_API_KEY")
        .ok()
        .is_some_and(|value| !value.is_empty())
    {
        return Ok(());
    }
    let env_mode = env::var("RUST_ENV")
        .or_else(|_| env::var("NODE_ENV"))
        .unwrap_or_else(|_| "development".to_string());
    if env_mode == "production"
        && env::var("DISABLE_EMAILS")
            .ok()
            .filter(|value| value == "true")
            .is_none()
    {
        return Err(
            "SENDGRID_API_KEY required in production (set DISABLE_EMAILS=true to override)"
                .to_string(),
        );
    }
    Ok(())
}

/// Legacy EmailService for backward compatibility during migration
/// TODO: Remove once all usages are migrated to the trait
pub struct EmailService {
    inner: Arc<dyn EmailSender>,
}

impl EmailService {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            inner: create_email_sender()?,
        })
    }

    pub async fn send_verification_email(
        &self,
        to_email: &str,
        verification_token: &str,
        pin: Option<&str>,
    ) -> Result<(), EmailSendError> {
        self.inner
            .send_verification_email(to_email, verification_token, pin)
            .await
    }

    pub async fn send_password_reset_email(
        &self,
        to_email: &str,
        reset_token: &str,
    ) -> Result<(), EmailSendError> {
        self.inner
            .send_password_reset_email(to_email, reset_token)
            .await
    }

    pub async fn send_claim_email(
        &self,
        to_email: &str,
        claim_url: &str,
    ) -> Result<(), EmailSendError> {
        self.inner.send_claim_email(to_email, claim_url).await
    }

    pub async fn send_claim_confirmation(
        &self,
        to_email: &str,
        confirm_token: &str,
    ) -> Result<(), EmailSendError> {
        self.inner
            .send_claim_confirmation(to_email, confirm_token)
            .await
    }

    pub async fn send_email_change_confirmation(
        &self,
        to_new_email: &str,
        confirm_token: &str,
    ) -> Result<(), EmailSendError> {
        self.inner
            .send_email_change_confirmation(to_new_email, confirm_token)
            .await
    }

    pub async fn send_email_change_notification(
        &self,
        to_old_email: &str,
        new_email: &str,
        confirm_token: &str,
        cancel_token: &str,
    ) -> Result<(), EmailSendError> {
        self.inner
            .send_email_change_notification(to_old_email, new_email, confirm_token, cancel_token)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn verification_links_use_the_public_app_link_path() {
        assert_eq!(
            build_verification_url("https://login.divine.video", "abc"),
            "https://login.divine.video/verify-email?token=abc"
        );
    }

    #[test]
    fn verification_email_bodies_include_pin_when_present() {
        let url = "https://login.example/verify-email?token=abc";
        let html = verification_email_html(url, Some("482913"));
        let text = verification_email_text(url, Some("482913"));
        assert!(html.contains("482913"), "HTML body must show the PIN");
        assert!(text.contains("482913"), "text body must show the PIN");
        // Link is still present alongside the PIN (two transports for the same proof).
        assert!(html.contains(url));
        assert!(text.contains(url));
    }

    #[test]
    fn verification_email_bodies_omit_pin_when_absent() {
        let url = "https://login.example/verify-email?token=abc";
        let html = verification_email_html(url, None);
        let text = verification_email_text(url, None);
        // No 6-digit code block when no PIN was issued (browser/OAuth flows).
        assert!(!html.to_lowercase().contains("verification code"));
        assert!(!text.to_lowercase().contains("verification code"));
        assert!(html.contains(url));
    }

    #[test]
    fn social_mailbox_code_email_leads_with_the_code_and_the_brand() {
        let subject = social_mailbox_code_subject("482913");
        let html = social_mailbox_code_html("482913");
        let text = social_mailbox_code_text("482913");
        assert!(subject.starts_with("482913 "), "{subject}");
        assert!(subject.contains(BRAND_NAME));
        assert!(html.contains(">482913<"), "the code stands on its own");
        assert!(text.contains("482913"));
        for body in [&subject, &html, &text] {
            assert!(!body.contains("Keycast"), "{body}");
            assert!(body.contains(BRAND_NAME));
        }
        assert!(html.contains("5 minutes") && text.contains("5 minutes"));
    }

    #[tokio::test]
    async fn dev_sender_captures_the_social_mailbox_code() {
        let sender = DevEmailSender::new();
        sender
            .send_social_mailbox_code("user@example.com", "482913")
            .await
            .unwrap();
        let captured = sender.get_captured_emails();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].pin.as_deref(), Some("482913"));
        assert_eq!(captured[0].subject, social_mailbox_code_subject("482913"));
    }

    #[test]
    fn action_email_html_has_shell_button_and_fallback_link() {
        let url = "https://login.example/api/claim/confirm?token=abc";
        let html = action_email_html(
            "Confirm your email",
            "Click to finish.",
            "Confirm",
            url,
            "Expires in 24 hours.",
        );
        assert!(html.contains("Confirm your email")); // title
        assert!(html.contains(">Confirm<")); // button label
        assert!(html.contains(url)); // button href + fallback link
        assert!(html.contains("Expires in 24 hours.")); // footer
    }

    #[tokio::test]
    async fn dev_sender_captures_claim_confirmation() {
        let sender = DevEmailSender::new();
        sender
            .send_claim_confirmation("user@example.com", "conf-tok")
            .await
            .unwrap();
        let captured = sender.get_captured_emails();
        assert_eq!(captured.len(), 1);
        assert!(captured[0]
            .verification_url
            .as_deref()
            .is_some_and(|u| u.ends_with("/api/claim/confirm?token=conf-tok")));
    }

    #[tokio::test]
    async fn dev_sender_captures_pin() {
        let sender = DevEmailSender::new();
        sender
            .send_verification_email("user@example.com", "tok123", Some("482913"))
            .await
            .unwrap();
        let captured = sender.get_captured_emails();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].pin.as_deref(), Some("482913"));
        assert!(
            captured[0]
                .verification_url
                .as_deref()
                .is_some_and(|url| url.ends_with("/verify-email?token=tok123")),
            "verification emails must use the public app-link path"
        );
    }

    // Serial test lock to prevent env var races between tests
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Helper to run a closure with specific env vars set, restoring originals afterward
    fn with_env_vars<F, R>(vars: &[(&str, Option<&str>)], f: F) -> R
    where
        F: FnOnce() -> R,
    {
        let _guard = ENV_LOCK.lock().unwrap();
        let mut originals = Vec::new();
        for (key, val) in vars {
            originals.push((*key, env::var(key).ok()));
            match val {
                Some(v) => env::set_var(key, v),
                None => env::remove_var(key),
            }
        }
        let result = f();
        for (key, original) in originals {
            match original {
                Some(v) => env::set_var(key, v),
                None => env::remove_var(key),
            }
        }
        result
    }

    #[test]
    fn test_production_without_sendgrid_key_fails() {
        let result = with_env_vars(
            &[
                ("SENDGRID_API_KEY", None),
                ("RUST_ENV", Some("production")),
                ("NODE_ENV", None),
                ("DISABLE_EMAILS", None),
            ],
            create_email_sender,
        );
        let err = result.err().expect("expected an error");
        assert!(
            err.contains("SENDGRID_API_KEY required in production"),
            "unexpected error message: {}",
            err
        );
    }

    #[test]
    fn test_production_with_disable_emails_ok() {
        let result = with_env_vars(
            &[
                ("SENDGRID_API_KEY", None),
                ("RUST_ENV", Some("production")),
                ("NODE_ENV", None),
                ("DISABLE_EMAILS", Some("true")),
            ],
            create_email_sender,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_production_with_sendgrid_key_ok() {
        let result = with_env_vars(
            &[
                ("SENDGRID_API_KEY", Some("SG.test-key-value")),
                ("RUST_ENV", Some("production")),
                ("NODE_ENV", None),
                ("DISABLE_EMAILS", None),
            ],
            create_email_sender,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_development_without_sendgrid_key_ok() {
        let result = with_env_vars(
            &[
                ("SENDGRID_API_KEY", None),
                ("RUST_ENV", None),
                ("NODE_ENV", None),
                ("DISABLE_EMAILS", None),
            ],
            create_email_sender,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_production_via_node_env_without_sendgrid_key_fails() {
        let result = with_env_vars(
            &[
                ("SENDGRID_API_KEY", None),
                ("RUST_ENV", None),
                ("NODE_ENV", Some("production")),
                ("DISABLE_EMAILS", None),
            ],
            create_email_sender,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_sendgrid_key_treated_as_unset() {
        let result = with_env_vars(
            &[
                ("SENDGRID_API_KEY", Some("")),
                ("RUST_ENV", Some("production")),
                ("NODE_ENV", None),
                ("DISABLE_EMAILS", None),
            ],
            create_email_sender,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_disable_emails_still_requires_sendgrid_in_production() {
        let result = with_env_vars(
            &[
                ("SENDGRID_API_KEY", None),
                ("RUST_ENV", Some("production")),
                ("NODE_ENV", None),
                ("DISABLE_EMAILS", Some("")),
            ],
            create_email_sender,
        );
        assert!(
            result.is_err(),
            "Empty DISABLE_EMAILS should not bypass production check"
        );
    }
}
