//! The events Sanctum dispatches.

use laravel::event::Event;

use crate::personal_access_token::PersonalAccessToken;

/// A personal access token authenticated a request.
#[derive(Debug, Clone, Event)]
pub struct TokenAuthenticated {
    /// The token that authenticated the request.
    pub token: PersonalAccessToken,
}
