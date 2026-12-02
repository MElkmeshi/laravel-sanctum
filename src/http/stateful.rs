//! `EnsureFrontendRequestsAreStateful`: cookie and session authentication for first-party SPAs.

use std::sync::Arc;

use laravel::config::Config;
use laravel::cookie::{EncryptCookies, SameSite};
use laravel::http::middleware::PreventRequestForgery;
use laravel::http::{IntoMiddleware, Middleware, MiddlewareGroup, Next, Request, Response};
use laravel::session::StartSession;

use crate::config::SanctumConfig;
use crate::sanctum::Sanctum;

/// Gives requests from the [stateful domains](SanctumConfig::stateful) of your first-party SPA
/// the `web` group's cookie encryption, session, and CSRF protection, so the `sanctum` guard can
/// authenticate them by the session cookie: `EnsureFrontendRequestsAreStateful`.
///
/// Add it to the start of the `api` group in `src/app.rs`, as `$middleware->statefulApi()` does
/// (or call [`SanctumServiceProvider::stateful_api`](crate::SanctumServiceProvider::stateful_api)):
///
/// ```ignore
/// use laravel_sanctum::EnsureFrontendRequestsAreStateful;
///
/// Application::configure()
///     .with_middleware(|middleware, _| {
///         middleware.api(|api| {
///             api.prepend(EnsureFrontendRequestsAreStateful::new());
///         });
///     })
/// ```
///
/// For a request from a stateful domain it runs, in order, [`EncryptCookies`], [`StartSession`],
/// and [`PreventRequestForgery`]. Other requests pass through untouched, except that every
/// request's session cookie is made `HttpOnly` with `SameSite=Lax`, as Sanctum configures it.
/// Change the middleware Sanctum runs, as the `sanctum.middleware` option does, with
/// [`encrypt_cookies`](Self::encrypt_cookies) and
/// [`validate_csrf_token`](Self::validate_csrf_token).
#[derive(Debug, Clone)]
pub struct EnsureFrontendRequestsAreStateful {
    encrypt_cookies: MiddlewareGroup,
    validate_csrf_token: MiddlewareGroup,
}

impl Default for EnsureFrontendRequestsAreStateful {
    fn default() -> Self {
        Self::new()
    }
}

impl EnsureFrontendRequestsAreStateful {
    /// The middleware, with Laravel's default `EncryptCookies` and `PreventRequestForgery`.
    pub fn new() -> Self {
        Self {
            encrypt_cookies: MiddlewareGroup::new().with(FromFrontend(EncryptCookies::default())),
            validate_csrf_token: MiddlewareGroup::new().with(FromFrontend(PreventRequestForgery::new())),
        }
    }

    /// Encrypts cookies with `encrypt_cookies`, such as one with exceptions:
    /// `sanctum.middleware.encrypt_cookies`.
    #[must_use]
    pub fn encrypt_cookies(mut self, encrypt_cookies: EncryptCookies) -> Self {
        self.encrypt_cookies = MiddlewareGroup::new().with(FromFrontend(encrypt_cookies));
        self
    }

    /// Protects against request forgery with `validate_csrf_token`, such as one that excludes
    /// some URIs: `sanctum.middleware.validate_csrf_token`.
    #[must_use]
    pub fn validate_csrf_token(mut self, validate_csrf_token: PreventRequestForgery) -> Self {
        self.validate_csrf_token = MiddlewareGroup::new().with(FromFrontend(validate_csrf_token));
        self
    }

    /// Whether the request comes from one of the stateful domains, by its `Referer` header, or
    /// else its `Origin` header.
    pub fn from_frontend(request: &Request) -> bool {
        let config = laravel::config();
        let stateful = &config.section::<SanctumConfig>().stateful;

        let referer = request.header("referer").filter(|referer| !referer.is_empty());
        let Some(domain) = referer.or_else(|| request.header("origin")) else {
            return false;
        };

        let host = request.origin();
        let host = host.split_once("://").map_or(host.as_str(), |(_, host)| host);

        is_stateful(domain, stateful, host)
    }
}

impl IntoMiddleware for EnsureFrontendRequestsAreStateful {
    fn into_group(self) -> MiddlewareGroup {
        MiddlewareGroup::new()
            .with(MarkFrontendRequests)
            .with(self.encrypt_cookies)
            .with(FromFrontend(StartSession))
            .with(self.validate_csrf_token)
    }
}

/// Whether `domain`, the `Referer` or `Origin` of a request to `host`, matches one of the
/// `stateful` domains.
pub(crate) fn is_stateful(domain: &str, stateful: &[String], host: &str) -> bool {
    let domain = domain.replacen("https://", "", 1);
    let mut domain = domain.replacen("http://", "", 1);
    if !domain.ends_with('/') {
        domain.push('/');
    }

    stateful.iter().filter(|uri| !uri.is_empty()).any(|uri| {
        let uri = if uri == Sanctum::CURRENT_REQUEST_HOST {
            host
        } else {
            uri.as_str()
        };

        matches_pattern(&format!("{}/*", uri.trim()), &domain)
    })
}

/// Whether `value` matches `pattern`, in which `*` matches any text: `Str::is`.
fn matches_pattern(pattern: &str, value: &str) -> bool {
    if pattern == value {
        return true;
    }

    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = value.strip_prefix(first) else {
        return false;
    };

    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        // No `*`, and the pattern isn't the value...
        return false;
    };

    for part in middle {
        match rest.find(part) {
            Some(index) => rest = &rest[index + part.len()..],
            None => return false,
        }
    }

    rest.ends_with(last)
}

/// Marks requests from the stateful domains, as the `sanctum` request attribute does, and makes
/// the session cookie `HttpOnly` with `SameSite=Lax`.
#[derive(Debug, Clone, Copy)]
struct MarkFrontendRequests;

/// The extension that marks a request from one of the stateful domains: the `sanctum` request
/// attribute.
#[derive(Debug, Clone, Copy)]
pub struct FrontendRequest;

impl Middleware for MarkFrontendRequests {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        configure_secure_cookie_sessions(&mut request);

        if EnsureFrontendRequestsAreStateful::from_frontend(&request) {
            request.extensions_mut().insert(FrontendRequest);
        }

        Ok(next.run(request).await)
    }
}

/// Makes the request's session cookie `HttpOnly` with `SameSite=Lax`.
fn configure_secure_cookie_sessions(request: &mut Request) {
    let config = request
        .extension::<Arc<Config>>()
        .cloned()
        .unwrap_or_else(laravel::config);

    if config.session.http_only && config.session.same_site == SameSite::Lax {
        return;
    }

    let mut config = Config::clone(&config);
    config.session.http_only = true;
    config.session.same_site = SameSite::Lax;

    request.extensions_mut().insert(Arc::new(config));
}

/// Runs a middleware only for requests from the stateful domains.
#[derive(Debug, Clone)]
struct FromFrontend<M>(M);

impl<M: Middleware> Middleware for FromFrontend<M> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if request.extension::<FrontendRequest>().is_some() {
            return self.0.handle(request, next).await;
        }

        Ok(next.run(request).await)
    }
}

/// Whether the request comes from one of the stateful domains, as
/// [`EnsureFrontendRequestsAreStateful`] marked it: `$request->attributes->get('sanctum')`.
pub fn is_frontend_request(request: &Request) -> bool {
    request.extension::<FrontendRequest>().is_some()
}

#[cfg(test)]
mod tests {
    use super::{is_stateful, matches_pattern};

    fn stateful(domains: &[&str]) -> Vec<String> {
        domains.iter().map(|domain| (*domain).to_owned()).collect()
    }

    #[test]
    fn patterns_match_as_str_is_does() {
        assert!(matches_pattern("test.com/*", "test.com/"));
        assert!(matches_pattern("*.test.com/*", "foo.test.com/"));
        assert!(!matches_pattern("test.com/*", "test.com.x/"));
        assert!(!matches_pattern("test.com/*", "wrong.com/"));
    }

    #[test]
    fn the_referer_is_parsed_against_the_configuration() {
        let domains = stateful(&["test.com", "*.test.com"]);

        assert!(is_stateful("https://test.com", &domains, "localhost"));
        assert!(!is_stateful("https://wrong.com", &domains, "localhost"));
        assert!(!is_stateful("https://test.com.x", &domains, "localhost"));
        assert!(is_stateful("https://foobar.test.com/", &domains, "localhost"));
        assert!(is_stateful("test.com", &domains, "localhost"));
        assert!(is_stateful("https://foo.test.com", &domains, "localhost"));
    }

    #[test]
    fn the_current_request_host_placeholder_matches_the_host() {
        assert!(!is_stateful("app-domain.com", &[], "app-domain.com"));
        assert!(is_stateful(
            "app-domain.com",
            &stateful(&["__SANCTUM_CURRENT_REQUEST_HOST__"]),
            "app-domain.com"
        ));
    }

    #[test]
    fn empty_domains_never_match() {
        assert!(!is_stateful("https://test.com", &stateful(&[""]), "localhost"));
    }
}
