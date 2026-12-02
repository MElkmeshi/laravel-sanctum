//! The `sanctum:prune-expired` command.

use laravel::console::{Console, command};
use laravel::time::{Dates, ToSpan};

use crate::config;
use crate::personal_access_token::PersonalAccessToken;

/// Prune tokens expired for more than specified number of hours
#[command("sanctum:prune-expired")]
pub async fn prune_expired(
    /// The number of hours to retain expired Sanctum tokens
    #[arg(long, default_value_t = 24)]
    hours: i64,
    console: &mut Console,
) -> laravel::Result<()> {
    let now = laravel::now().timestamp();

    console
        .spin("Pruning tokens with expired expires_at timestamps", async || {
            PersonalAccessToken::query()
                .filter(PersonalAccessToken::expires_at.lt(now.minus(hours.hours())))
                .delete()
                .await
        })
        .await?;

    if let Some(expiration) = config::current().expiration.filter(|minutes| *minutes > 0) {
        let minutes = i64::try_from(expiration)
            .unwrap_or(i64::MAX)
            .saturating_add(hours.saturating_mul(60));

        console
            .spin(
                "Pruning tokens with expired expiration value based on configuration file",
                async || {
                    PersonalAccessToken::query()
                        .filter(PersonalAccessToken::created_at.lt(now.minus(minutes.minutes())))
                        .delete()
                        .await
                },
            )
            .await?;
    } else {
        console.warn("Expiration value not specified in configuration file.");
    }

    console.info(format!(
        "Tokens expired for more than [{hours} hours] pruned successfully."
    ));

    Ok(())
}

/// Sanctum's migration, by file name.
pub const MIGRATIONS: &[(&str, &str)] = &[(
    "2019_12_14_000001_create_personal_access_tokens_table.rs",
    include_str!("../database/migrations/2019_12_14_000001_create_personal_access_tokens_table.rs"),
)];

/// Copy Sanctum's migration into the application, so you can customize it:
/// `vendor:publish --tag=sanctum-migrations`.
#[command("sanctum:publish")]
pub async fn publish(
    /// Copy the migrations, into `database/migrations` (the only files Sanctum publishes).
    #[arg(long)]
    migrations: bool,
    /// Overwrite files that already exist.
    #[arg(long)]
    force: bool,
    console: &mut Console,
) -> laravel::Result<()> {
    let _ = migrations;
    let directory = laravel::config().app.base_path.join("database/migrations");

    for (name, contents) in MIGRATIONS {
        let path = directory.join(name);

        if path.exists() && !force {
            console.warn(format!(
                "{} already exists; pass --force to overwrite it.",
                path.display()
            ));
            continue;
        }

        std::fs::create_dir_all(&directory)?;
        std::fs::write(&path, contents)?;
        console.success(format!("Copied {}", path.display()));
    }

    console.info(
        "Register your copy instead of Sanctum's: `SanctumServiceProvider::new().ignore_migrations()`, and touch \
         `build.rs` or rebuild so `migrations!` sees the new file.",
    );

    Ok(())
}
