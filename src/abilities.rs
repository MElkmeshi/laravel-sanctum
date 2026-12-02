//! Tokens and their abilities: the `HasAbilities` contract, `TransientToken`, and the
//! `AccessToken` a request was authenticated with.

use serde::{Serialize, Serializer};

use crate::personal_access_token::PersonalAccessToken;

/// Something that has abilities, such as a token: the `HasAbilities` contract of Sanctum.
pub trait HasAbilities {
    /// Whether it has the given ability.
    fn can(&self, ability: &str) -> bool;

    /// Whether it is missing the given ability.
    fn cant(&self, ability: &str) -> bool {
        !self.can(ability)
    }
}

/// The token of a user whom a first-party session authenticated rather than an API token. It
/// has every ability, so `token_can` passes for SPA requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransientToken;

/// Serializes as an empty object, as `json_encode` does a `TransientToken`.
impl Serialize for TransientToken {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer
            .serialize_map(Some(0))
            .and_then(serde::ser::SerializeMap::end)
    }
}

impl HasAbilities for TransientToken {
    fn can(&self, _ability: &str) -> bool {
        true
    }

    fn cant(&self, _ability: &str) -> bool {
        false
    }
}

/// The token a request was authenticated with, which
/// [`current_access_token`](crate::HasApiTokens::current_access_token) returns: a
/// [`PersonalAccessToken`] for a bearer token, or a [`TransientToken`] for a session.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum AccessToken {
    /// A personal access token from the `personal_access_tokens` table.
    Personal(Box<PersonalAccessToken>),
    /// The token of a user that a first-party session authenticated.
    Transient(TransientToken),
}

impl AccessToken {
    /// The personal access token, unless the session authenticated the request.
    pub fn personal(&self) -> Option<&PersonalAccessToken> {
        match self {
            Self::Personal(token) => Some(token),
            Self::Transient(_) => None,
        }
    }

    /// The personal access token, unless the session authenticated the request.
    pub fn into_personal(self) -> Option<PersonalAccessToken> {
        match self {
            Self::Personal(token) => Some(*token),
            Self::Transient(_) => None,
        }
    }

    /// Whether the session authenticated the request.
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Transient(_))
    }

    /// Deletes the personal access token, as `$request->user()->currentAccessToken()->delete()`
    /// does, such as to log out an API client. A transient token has no row, so this does
    /// nothing for one and returns `false`.
    ///
    /// # Errors
    ///
    /// Fails when the database query fails.
    pub async fn delete(self) -> laravel::Result<bool> {
        match self {
            Self::Personal(token) => {
                token.delete().await?;
                Ok(true)
            }
            Self::Transient(_) => Ok(false),
        }
    }
}

impl HasAbilities for AccessToken {
    fn can(&self, ability: &str) -> bool {
        match self {
            Self::Personal(token) => token.can(ability),
            Self::Transient(token) => token.can(ability),
        }
    }
}

impl From<PersonalAccessToken> for AccessToken {
    fn from(token: PersonalAccessToken) -> Self {
        Self::Personal(Box::new(token))
    }
}

impl From<TransientToken> for AccessToken {
    fn from(token: TransientToken) -> Self {
        Self::Transient(token)
    }
}
