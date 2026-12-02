mod common;

use common::{create_user, token_for};
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel::time::{Dates, ToSpan};
use laravel_sanctum::{PersonalAccessToken, SanctumConfig};

async fn names() -> laravel::Result<Vec<String>> {
    Ok(PersonalAccessToken::query()
        .get()
        .await?
        .into_iter()
        .map(|token| token.name)
        .collect())
}

async fn token(user: &common::User, name: &str) -> laravel::Result<PersonalAccessToken> {
    let mut token = token_for(user, name).await?;
    update!(token { name: name }).await?;
    Ok(token)
}

#[laravel::test]
async fn can_delete_expired_tokens_with_integer_expiration() -> laravel::Result<()> {
    let app = common::configure()
        .with_config(|config, _| config.section_mut::<SanctumConfig>().expiration = Some(60))
        .create();

    app.scope(async || {
        let user = create_user("taylor@laravel.com").await?;
        let now = laravel::now().timestamp();

        for (name, minutes) in [("Test_1", 181), ("Test_2", 179), ("Test_3", 121)] {
            let mut token = token(&user, name).await?;
            update!(token {
                created_at: Some(now.minus(minutes.minutes()))
            })
            .await?;
        }

        app.command("sanctum:prune-expired --hours=2")
            .await
            .assert_successful()
            .assert_error_output_contains("Tokens expired for more than [2 hours] pruned successfully.");

        assert_eq!(names().await?, ["Test_2", "Test_3"]);

        Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn cant_delete_expired_tokens_with_null_expiration(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let mut token = token(&user, "Test").await?;
    update!(token {
        created_at: Some(laravel::now().timestamp().minus(70.minutes()))
    })
    .await?;

    app.command("sanctum:prune-expired --hours=2")
        .await
        .assert_successful()
        .assert_error_output_contains("Expiration value not specified in configuration file.");

    assert_eq!(names().await?, ["Test"]);

    Ok(())
}

#[laravel::test]
async fn can_delete_expired_tokens_with_expires_at_expiration() -> laravel::Result<()> {
    let app = common::configure()
        .with_config(|config, _| config.section_mut::<SanctumConfig>().expiration = Some(60))
        .create();

    app.scope(async || {
        let user = create_user("taylor@laravel.com").await?;
        let now = laravel::now().timestamp();

        let mut token_1 = token(&user, "Test_1").await?;
        update!(token_1 {
            expires_at: Some(now.minus(121.minutes()))
        })
        .await?;
        let mut token_2 = token(&user, "Test_2").await?;
        update!(token_2 {
            expires_at: Some(now.minus(119.minutes()))
        })
        .await?;
        token(&user, "Test_3").await?;

        app.command("sanctum:prune-expired --hours=2")
            .await
            .assert_successful()
            .assert_error_output_contains("Tokens expired for more than [2 hours] pruned successfully.");

        assert_eq!(names().await?, ["Test_2", "Test_3"]);

        Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn hours_default_to_24(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let now = laravel::now().timestamp();

    let mut old = token(&user, "Old").await?;
    update!(old {
        expires_at: Some(now.minus(25.hours()))
    })
    .await?;
    let mut recent = token(&user, "Recent").await?;
    update!(recent {
        expires_at: Some(now.minus(23.hours()))
    })
    .await?;

    app.command("sanctum:prune-expired")
        .await
        .assert_successful()
        .assert_error_output_contains("Tokens expired for more than [24 hours] pruned successfully.");

    assert_eq!(names().await?, ["Recent"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_migration_can_be_published(app: Application) -> laravel::Result<()> {
    let base = laravel::config().app.base_path.clone();
    let path = base.join("database/migrations/2019_12_14_000001_create_personal_access_tokens_table.rs");

    // The crate's own migration is already there, so it isn't overwritten without --force...
    app.command("sanctum:publish --migrations")
        .await
        .assert_successful()
        .assert_error_output_contains("already exists");

    assert!(std::fs::read_to_string(path)?.contains("personal_access_tokens"));

    Ok(())
}
