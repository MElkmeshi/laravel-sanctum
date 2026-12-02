//! Sanctum's configuration section: `config/sanctum.php`.

use laravel::config::{Env, Section};

/// The default stateful domains, before the application URL's host is added.
const DEFAULT_STATEFUL: &str = "localhost,localhost:3000,127.0.0.1,127.0.0.1:8000,::1";

/// Sanctum's settings, read from the environment like `config/sanctum.php`.
///
/// Every field may be changed in your application's `with_config` callback, as you would edit
/// the published `config/sanctum.php`:
///
/// ```ignore
/// use laravel_sanctum::SanctumConfig;
///
/// Application::configure()
///     .with_config(|config, _| {
///         config.section_mut::<SanctumConfig>().expiration = Some(525_600);
///     })
/// ```
#[derive(Debug, Clone, Section)]
pub struct SanctumConfig {
    /// Requests from these domains / hosts receive stateful API authentication cookies. Typically
    /// these are your local and production domains which access your API via a frontend SPA.
    ///
    /// Read from the comma-separated `SANCTUM_STATEFUL_DOMAINS`. Without it, the list is
    /// `localhost,localhost:3000,127.0.0.1,127.0.0.1:8000,::1` followed by the host (and port) of
    /// `APP_URL`, as `Sanctum::currentApplicationUrlWithPort()` adds it in Sanctum. An entry equal
    /// to [`Sanctum::CURRENT_REQUEST_HOST`](crate::Sanctum::CURRENT_REQUEST_HOST) matches the
    /// host of the current request.
    #[env(with = stateful_from_env)]
    pub stateful: Vec<String>,

    /// The authentication guards that Sanctum checks before it looks for a bearer token. If one
    /// of them has a logged-in user, Sanctum authenticates the request as that user.
    ///
    /// Laravel Rust has a single session guard, which these settings call `web`, so the only
    /// names this list accepts are `web`; an empty list makes Sanctum use bearer tokens only.
    #[section(default = vec!["web".to_owned()])]
    pub guard: Vec<String>,

    /// The number of minutes until an issued token is considered expired. This overrides any
    /// value set in the token's `expires_at` column, but first-party sessions are not affected.
    /// `None` (or `0`) means tokens don't expire by age.
    pub expiration: Option<u64>,

    /// The prefix of new tokens, which lets secret scanners such as GitHub's recognize Sanctum
    /// tokens committed to repositories.
    #[env("SANCTUM_TOKEN_PREFIX", default = "")]
    pub token_prefix: String,

    /// Whether Sanctum registers the `GET /sanctum/csrf-cookie` route. The `sanctum.routes`
    /// option, which Sanctum reads although its config file doesn't list it.
    #[section(default = true)]
    pub routes: bool,

    /// The URI prefix of Sanctum's routes. The `sanctum.prefix` option, which Sanctum reads
    /// although its config file doesn't list it.
    #[section(default = "sanctum")]
    pub prefix: String,

    /// Whether the guard updates a token's `last_used_at` column each time the token
    /// authenticates a request. The `sanctum.last_used_at` option, which Sanctum reads although
    /// its config file doesn't list it.
    #[section(default = true)]
    pub last_used_at: bool,
}

/// `SANCTUM_STATEFUL_DOMAINS`, or else Sanctum's default list with the host of `APP_URL`.
fn stateful_from_env(env: &Env) -> Option<Vec<String>> {
    let domains = env.get::<String>("SANCTUM_STATEFUL_DOMAINS").unwrap_or_else(|| {
        let app_url = env.get::<String>("APP_URL").map_or_else(
            || "http://localhost".to_owned(),
            |url| url.trim_end_matches('/').to_owned(),
        );

        format!("{DEFAULT_STATEFUL}{}", application_url_with_port(&app_url))
    });

    Some(domains.split(',').map(str::to_owned).collect())
}

/// `,` followed by the host and explicit port of `url`, or an empty string for an empty URL:
/// `Sanctum::currentApplicationUrlWithPort()`.
pub(crate) fn application_url_with_port(url: &str) -> String {
    if url.is_empty() {
        return String::new();
    }

    let (host, port) = host_and_port(url);
    match port {
        Some(port) => format!(",{host}:{port}"),
        None => format!(",{host}"),
    }
}

/// The host and the explicit port of `url`, as PHP's `parse_url` returns them.
fn host_and_port(url: &str) -> (&str, Option<&str>) {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);

    if authority.starts_with('[') {
        // An IPv6 address keeps its brackets, as `parse_url` keeps them...
        return match authority.find(']') {
            Some(end) => {
                let port = authority[end + 1..].strip_prefix(':').filter(|port| !port.is_empty());
                (&authority[..=end], port)
            }
            None => (authority, None),
        };
    }

    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) => (host, Some(port)),
        Some((host, _)) => (host, None),
        None => (authority, None),
    }
}

/// Returns the Sanctum section of the application handling the current request, job, or command.
pub(crate) fn current() -> SanctumConfig {
    laravel::config().section::<SanctumConfig>().clone()
}

#[cfg(test)]
mod tests {
    use super::application_url_with_port;

    #[test]
    fn the_application_url_adds_its_host_and_explicit_port() {
        assert_eq!(application_url_with_port("http://localhost"), ",localhost");
        assert_eq!(
            application_url_with_port("https://app.test:8443/path"),
            ",app.test:8443"
        );
        assert_eq!(application_url_with_port("http://[::1]:8000"), ",[::1]:8000");
        assert_eq!(application_url_with_port(""), "");
    }
}
