//! The page frame shared by every "allow this?" screen the login service serves itself.

use axum::{
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
};

use super::html_safety::escape_html;

/// Render `content`, which must already be escaped.
///
/// Set `form_leaves` when answering sends the person on to an app. Browsers apply
/// `form-action` to every redirect after a form is sent, and an app may redirect
/// again to a place we cannot know, so such a page goes without that limit.
pub fn approval_page(
    status: StatusCode,
    title: &str,
    form_leaves: bool,
    content: &str,
) -> Response {
    let policy = if form_leaves {
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
    } else {
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    };
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            // Form POSTs need a same-origin Origin header. Limit the Referer to its origin.
            (header::REFERRER_POLICY, "strict-origin"),
            (header::CONTENT_SECURITY_POLICY, policy),
        ],
        Html(
            include_str!("approval_page.html")
                .replace("<!-- title -->", &escape_html(title))
                .replace("<!-- content -->", content),
        ),
    )
        .into_response()
}

/// Where a redirect address goes, to show a person: its origin, or its scheme for
/// an app link.
pub fn destination(url: &reqwest::Url) -> String {
    match url.scheme() {
        "http" | "https" => url.origin().ascii_serialization(),
        scheme => format!("{scheme}:"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destination_is_an_origin_or_a_scheme() {
        for (url, shown) in [
            ("https://app.example/callback?x=1", "https://app.example"),
            ("http://127.0.0.1:8080/callback", "http://127.0.0.1:8080"),
            ("com.example.app:/callback", "com.example.app:"),
            (
                "https://divine.video@app.example/callback",
                "https://app.example",
            ),
        ] {
            assert_eq!(destination(&reqwest::Url::parse(url).unwrap()), shown);
        }
    }

    #[test]
    fn page_cannot_be_framed_or_stored() {
        for form_leaves in [false, true] {
            let page = approval_page(StatusCode::OK, "A <b>", form_leaves, "");
            let policy = page.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap();
            assert!(policy.contains("default-src 'none'"));
            assert!(policy.contains("frame-ancestors 'none'"));
            assert_eq!(policy.contains("form-action 'self'"), !form_leaves);
            assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
        }
    }
}
