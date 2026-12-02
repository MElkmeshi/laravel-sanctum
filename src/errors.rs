//! Sanctum's errors.

use laravel::errors::Status;

/// The current access token is missing an ability a route requires: `MissingAbilityException`,
/// which renders as a `403` like Laravel's `AuthorizationException`.
#[derive(Debug, Clone, thiserror::Error, Status)]
#[error("Invalid ability provided.")]
#[status(403)]
pub struct MissingAbility {
    abilities: Vec<String>,
}

impl MissingAbility {
    /// The error for the given abilities.
    pub fn new<I, S>(abilities: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            abilities: abilities.into_iter().map(Into::into).collect(),
        }
    }

    /// The abilities that were checked.
    pub fn abilities(&self) -> &[String] {
        &self.abilities
    }
}

/// The current access token is missing a scope a route requires: `MissingScopeException`, from
/// the deprecated scope middleware.
#[derive(Debug, Clone, thiserror::Error, Status)]
#[error("Invalid scope(s) provided.")]
#[status(403)]
pub struct MissingScope {
    scopes: Vec<String>,
}

impl MissingScope {
    /// The error for the given scopes.
    pub fn new<I, S>(scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            scopes: scopes.into_iter().map(Into::into).collect(),
        }
    }

    /// The scopes that were checked.
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }
}

/// A user without an access token where a route needs one. A guest gets Laravel's own
/// unauthenticated error, as `Authenticate` gives one.
#[derive(Debug, Clone, Copy, thiserror::Error, Status)]
#[error("Unauthenticated.")]
#[status(401)]
pub struct Unauthenticated;
