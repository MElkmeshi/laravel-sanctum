//! `CsrfCookieController`.

use laravel::http::StatusCode;

/// `GET /sanctum/csrf-cookie`: an empty `204` response, for JSON requests and others alike. The
/// route is in the `web` group, so the response carries the `XSRF-TOKEN` cookie that an SPA
/// sends back in its `X-XSRF-TOKEN` header. Link to it with `route!(laravel_sanctum::csrf_cookie)`,
/// Sanctum's `sanctum.csrf-cookie` route.
pub async fn csrf_cookie() -> StatusCode {
    StatusCode::NO_CONTENT
}
