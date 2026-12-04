/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use axum::http::StatusCode;
use axum_test::TestServer;
use gradient_entity::ids::SessionId;
use gradient_fixtures::mock::mock_db;
use gradient_test_support::state::TestState;
use gradient_test_support::web::{make_test_server, make_token};
use sea_orm::DbErr;
use sea_orm::{ActiveModelTrait, IntoActiveModel, Set};
use serde_json::Value;
use uuid::Uuid;

#[tokio::test]
async fn team_tokens_keep_their_namespace_scope_and_live_authority() {
    use gradient_entity::{api, team, team_user, user};
    use gradient_fixtures::{database::TestDatabase, rows};
    use gradient_types::permissions::Permission;
    use gradient_types::{ApiId, TeamId, TeamRole};
    use gradient_web::authorization::hash_api_key;

    let database = TestDatabase::create().await;
    let db = database.connection();
    let owner = user::Model {
        superuser: true,
        ..rows::user()
    }
    .into_active_model()
    .insert(&db)
    .await
    .expect("owner is inserted");
    let own_team = rows::team()
        .into_active_model()
        .insert(&db)
        .await
        .expect("team is inserted");
    let other_team = team::Model {
        id: TeamId::now_v7(),
        name: "other".into(),
        ..rows::team()
    }
    .into_active_model()
    .insert(&db)
    .await
    .expect("other team is inserted");
    let membership = rows::team_member(TeamRole::Admin)
        .into_active_model()
        .insert(&db)
        .await
        .expect("membership is inserted");
    let key = api::Model {
        id: ApiId::now_v7(),
        owned_by: owner.id,
        name: "autoscaler".into(),
        key: gradient_db::api_keys::team_key_verifier(&hash_api_key("team-secret")),
        team: Some(own_team.id),
        permission: Permission::ViewProject.bit() | Permission::ManageWorkers.bit(),
        created_at: gradient_types::now(),
        last_used_at: gradient_types::now(),
        ..Default::default()
    }
    .into_active_model()
    .insert(&db)
    .await
    .expect("team key is inserted");
    api::Model {
        id: ApiId::now_v7(),
        owned_by: owner.id,
        name: "legacy".into(),
        key: hash_api_key("TEAMlegacy"),
        permission: Permission::ViewProject.bit(),
        ..Default::default()
    }
    .into_active_model()
    .insert(&db)
    .await
    .expect("ordinary key is inserted");
    let server = TestState::new()
        .web_db(db.clone())
        .worker_db(db.clone())
        .cache_db(db.clone())
        .server();
    for (token, path, status) in [
        ("GTEAMteam-secret", "/api/v1/teams/platform", StatusCode::OK),
        (
            "GRADteam-secret",
            "/api/v1/teams/platform",
            StatusCode::UNAUTHORIZED,
        ),
        (
            "GTEAMTEAMlegacy",
            "/api/v1/teams/platform",
            StatusCode::UNAUTHORIZED,
        ),
        ("GRADTEAMlegacy", "/api/v1/user", StatusCode::OK),
        (
            "GTEAMteam-secret",
            "/api/v1/teams/other",
            StatusCode::NOT_FOUND,
        ),
        (
            "GTEAMteam-secret",
            "/api/v1/teams/platform/workers/demand",
            StatusCode::OK,
        ),
    ] {
        server
            .get(path)
            .add_header("authorization", format!("Bearer {token}"))
            .await
            .assert_status(status);
    }
    for path in [
        "/api/v1/teams",
        "/api/v1/teams/platform/members",
        "/api/v1/projects",
        "/api/v1/user",
        "/api/v1/metrics/catalog",
        "/api/v1/admin/workers",
    ] {
        server
            .get(path)
            .add_header("authorization", "Bearer GTEAMteam-secret")
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }
    server
        .delete("/api/v1/teams/platform")
        .add_header("authorization", "Bearer GTEAMteam-secret")
        .await
        .assert_status(StatusCode::FORBIDDEN);
    assert!(database.find::<team::Entity>(own_team.id).await.is_some());
    assert!(database.find::<team::Entity>(other_team.id).await.is_some());

    let registered = server
        .post("/api/v1/teams/platform/workers")
        .add_header("authorization", "Bearer GTEAMteam-secret")
        .json(&serde_json::json!({"display_name": "Builder"}))
        .await;
    registered.assert_status_ok();
    let registered: Value = registered.json();
    let worker_id = registered["message"]["id"]
        .as_str()
        .expect("worker ID is returned");
    let path = format!("/api/v1/teams/platform/workers/{worker_id}");
    server
        .patch(&path)
        .add_header("authorization", "Bearer GTEAMteam-secret")
        .json(&serde_json::json!({"display_name": "Updated", "active": false}))
        .await
        .assert_status_ok();
    let workers = database
        .rows::<gradient_entity::team_worker::Entity>()
        .await;
    assert_eq!(workers.len(), 1);
    assert_eq!(workers[0].display_name, "Updated");
    assert!(!workers[0].active);
    server
        .delete(&path)
        .add_header("authorization", "Bearer GTEAMteam-secret")
        .await
        .assert_status_ok();
    assert!(
        database
            .rows::<gradient_entity::team_worker::Entity>()
            .await
            .is_empty()
    );

    let mut active_key = database
        .find::<api::Entity>(key.id)
        .await
        .expect("team key exists")
        .into_active_model();
    active_key.permission = Set(Permission::ViewProject.bit());
    active_key
        .update(&db)
        .await
        .expect("permissions are updated");
    server
        .get("/api/v1/teams/platform/workers")
        .add_header("authorization", "Bearer GTEAMteam-secret")
        .await
        .assert_status(StatusCode::FORBIDDEN);
    let mut active_key = database
        .find::<api::Entity>(key.id)
        .await
        .expect("team key exists")
        .into_active_model();
    active_key.permission = Set(key.permission);
    active_key.allowed_ips = Set(Some(vec!["203.0.113.0/24".into()]));
    active_key
        .update(&db)
        .await
        .expect("source IP restriction is set");
    server
        .get("/api/v1/teams/platform")
        .add_header("authorization", "Bearer GTEAMteam-secret")
        .await
        .assert_status(StatusCode::FORBIDDEN);
    let mut active_key = database
        .find::<api::Entity>(key.id)
        .await
        .expect("team key exists")
        .into_active_model();
    active_key.allowed_ips = Set(None);
    active_key
        .update(&db)
        .await
        .expect("source IP restriction is cleared");

    let mut member = membership.into_active_model();
    member.role = Set(TeamRole::Member);
    let member = member.update(&db).await.expect("member is demoted");
    server
        .get("/api/v1/teams/platform")
        .add_header("authorization", "Bearer GTEAMteam-secret")
        .await
        .assert_status(StatusCode::OK);
    server
        .get("/api/v1/teams/platform/workers/demand")
        .add_header("authorization", "Bearer GTEAMteam-secret")
        .await
        .assert_status(StatusCode::FORBIDDEN);
    member
        .into_active_model()
        .delete(&db)
        .await
        .expect("membership is removed");
    assert!(database.rows::<team_user::Entity>().await.is_empty());
    server
        .get("/api/v1/teams/platform")
        .add_header("authorization", "Bearer GTEAMteam-secret")
        .await
        .assert_status(StatusCode::NOT_FOUND);
    let mut active_key = database
        .find::<api::Entity>(key.id)
        .await
        .expect("team key exists")
        .into_active_model();
    active_key.expires_at = Set(Some(gradient_types::now() - chrono::Duration::seconds(1)));
    active_key.update(&db).await.expect("key is expired");
    server
        .get("/api/v1/teams/platform")
        .add_header("authorization", "Bearer GTEAMteam-secret")
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    let mut active_key = database
        .find::<api::Entity>(key.id)
        .await
        .expect("team key exists")
        .into_active_model();
    active_key.expires_at = Set(None);
    active_key.revoked_at = Set(Some(gradient_types::now()));
    active_key.update(&db).await.expect("key is revoked");
    server
        .get("/api/v1/teams/platform")
        .add_header("authorization", "Bearer GTEAMteam-secret")
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    drop(server);
    database.finish().await;
}

/// `load_secret` is calling `process::exit(1)` on a missing file. The JWT secret must exist on
/// disk, or the test process would die before any assertion.
fn server() -> TestServer {
    let jwt_path = std::env::temp_dir().join(format!("gradient-test-jwt-{}", Uuid::now_v7()));
    std::fs::write(&jwt_path, "test-jwt-secret").expect("write jwt secret file");

    TestState::new()
        .cli(|cli| cli.secrets.jwt_file = jwt_path.to_string_lossy().into_owned())
        .server()
}

fn assert_envelope(body: &Value, expected_message: &str) {
    assert_eq!(body["error"], Value::Bool(true), "error flag must be true");
    assert_eq!(
        body["message"],
        Value::String(expected_message.to_string()),
        "message must match"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_auth_header_returns_403_envelope() {
    let s = server();
    let res = s.get("/api/v1/user/search").await;
    res.assert_status_forbidden();
    assert_envelope(&res.json::<Value>(), "Authorization header not found");
}

#[tokio::test(flavor = "multi_thread")]
async fn get_project_teams_without_credentials_returns_403_envelope() {
    let res = server().get("/api/v1/projects/test-project/teams").await;
    res.assert_status_forbidden();
    assert_envelope(&res.json::<Value>(), "Authorization header not found");
}

#[tokio::test(flavor = "multi_thread")]
async fn get_user_without_credentials_returns_200_envelope() {
    let res = server().get("/api/v1/user").await;
    res.assert_status_ok();
    assert_eq!(
        res.json::<Value>(),
        serde_json::json!({ "error": false, "message": null })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_bearer_returns_403_envelope() {
    let s = server();
    let res = s
        .get("/api/v1/user/search")
        .add_header("authorization", "NotBearer xyz")
        .await;
    res.assert_status_forbidden();
    assert_envelope(&res.json::<Value>(), "Invalid Authorization header");
}

#[tokio::test(flavor = "multi_thread")]
async fn undecodable_token_returns_401_envelope() {
    let s = server();
    let res = s
        .get("/api/v1/user")
        .add_header("authorization", "Bearer not-a-real-jwt")
        .await;
    res.assert_status_unauthorized();
    assert_envelope(
        &res.json::<Value>(),
        "Your session has ended or the API key is no longer valid. Sign in again.",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_jwt_token_cookie_on_optional_auth_route_returns_401_and_clears_cookie() {
    let s = server();
    let res = s
        .get("/api/v1/projects/x")
        .add_header("cookie", "jwt_token=not-a-real-jwt")
        .await;
    res.assert_status_unauthorized();
    let set_cookie = res.header("set-cookie");
    let set_cookie = set_cookie.to_str().expect("ascii set-cookie");
    assert!(set_cookie.starts_with("jwt_token=;"), "{set_cookie}");
    assert!(set_cookie.contains("Max-Age=0"), "{set_cookie}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_session_lookup_answers_500_and_keeps_the_session_cookie() {
    for url in ["/api/v1/projects/x", "/api/v1/user/search"] {
        let db = mock_db()
            .append_query_errors([DbErr::Custom("pool timed out".into())])
            .into_connection();
        let cookie = format!("jwt_token={}", make_token(SessionId::now_v7()));

        let res = make_test_server(db)
            .get(url)
            .add_header("cookie", cookie)
            .await;

        assert_eq!(
            res.status_code(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "{url}"
        );
        assert!(res.maybe_header("set-cookie").is_none(), "{url}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_bearer_token_on_optionally_authenticated_route_returns_401_without_set_cookie() {
    let s = server();
    let res = s
        .get("/api/v1/projects/x")
        .add_header("authorization", "Bearer not-a-real-jwt")
        .await;
    res.assert_status_unauthorized();
    assert!(res.maybe_header("set-cookie").is_none());
}
