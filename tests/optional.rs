mod common;

use common::{create_token, create_user};
use laravel::event;
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel::time::{Dates, ToSpan};
use laravel_sanctum::events::TokenAuthenticated;
use laravel_sanctum::{HasApiTokens, SanctumConfig};

#[laravel::test(app = common::create)]
async fn guests_reach_routes_without_the_guard_middleware(app: Application) -> laravel::Result<()> {
    app.get("/api/optional")
        .await
        .assert_ok()
        .assert_json_path("email", serde_json::Value::Null);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_valid_token_identifies_the_user_on_routes_without_the_guard_middleware(
    app: Application,
) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = create_token(&user).await?;
    let events = event::fake().only::<TokenAuthenticated>();

    app.get("/api/optional")
        .header("Authorization", "Bearer test")
        .await
        .assert_ok()
        .assert_json_path("email", &user.email);

    events.assert_dispatched_where::<TokenAuthenticated>(|event| event.token.id == token.id);
    assert!(token.fresh().await?.unwrap().last_used_at.is_some());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_user_has_the_token_that_identified_them(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let token = user.create_token("Test").abilities(["foo"]).await?;

    app.get("/api/optional")
        .token(&token.plain_text_token)
        .await
        .assert_ok()
        .assert_json_path("email", &user.email)
        .assert_json_path("can_foo", true)
        .assert_json_path("can_bar", false);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn invalid_tokens_are_guests_on_routes_without_the_guard_middleware(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    create_token(&user).await?;
    let events = event::fake().only::<TokenAuthenticated>();

    for invalid in ["Bearer wrong", "Bearer 1|wrong", "Bearer 1ABC|test", "Bearer"] {
        app.get("/api/optional")
            .header("Authorization", invalid)
            .await
            .assert_ok()
            .assert_json_path("email", serde_json::Value::Null);
    }

    events.assert_not_dispatched::<TokenAuthenticated>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn tokens_past_expires_at_are_guests_on_routes_without_the_guard_middleware(
    app: Application,
) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let mut token = create_token(&user).await?;
    update!(token {
        expires_at: Some(laravel::now().timestamp().minus(60.minutes()))
    })
    .await?;

    app.get("/api/optional")
        .header("Authorization", "Bearer test")
        .await
        .assert_ok()
        .assert_json_path("email", serde_json::Value::Null);

    assert!(token.fresh().await?.unwrap().last_used_at.is_none());

    Ok(())
}

#[laravel::test]
async fn tokens_past_the_configured_expiration_are_guests_on_routes_without_the_guard_middleware() -> laravel::Result<()>
{
    let app = common::configure()
        .with_config(|config, _| config.section_mut::<SanctumConfig>().expiration = Some(1))
        .create();

    app.scope(async || {
        let user = create_user("taylor@laravel.com").await?;
        let mut token = create_token(&user).await?;
        update!(token {
            created_at: Some(laravel::now().timestamp().minus(60.minutes()))
        })
        .await?;

        app.get("/api/optional")
            .header("Authorization", "Bearer test")
            .await
            .assert_ok()
            .assert_json_path("email", serde_json::Value::Null);

        Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn the_session_identifies_spa_requests_on_routes_without_the_guard_middleware(
    app: Application,
) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;
    let login = app.post("/web/login").await;
    login.assert_ok();

    app.get("/api/optional")
        .header("origin", "http://localhost")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_json_path("email", &user.email);

    Ok(())
}
