/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#![expect(
    clippy::unwrap_used,
    reason = "test scaffolding: a fixture helper that cannot build its value should fail the test loudly"
)]

use gradient_entity::team_user::TeamRole;
use gradient_entity::webhook::WebhookScope;
use gradient_entity::{api, ids::*, role, webhook, webhook_delivery};
use gradient_fixtures::database::TestDatabase;
use gradient_fixtures::ids::{project_id, team_id, user_id};
use gradient_fixtures::mock::{all_statements, mock_db};
use gradient_fixtures::rows::{project, project_member, team, team_member, user};
use gradient_fixtures::test_date;
use gradient_test_support::state::TestState;
use gradient_test_support::web::{bearer, make_test_server};
use gradient_test_support::web::{signed_in, with_auth};
use gradient_types::SessionId;
use gradient_types::permissions::Permission;
use gradient_web::authorization::hash_api_key;
use sea_orm::{ActiveModelTrait, IntoActiveModel, MockDatabase, Set};
use serde_json::{Value, json};
use uuid::Uuid;

const PROJECT_URL: &str = "/api/v1/projects/test-project/webhooks";
const TEAM_URL: &str = "/api/v1/teams/platform/webhooks";

fn webhook_id() -> WebhookId {
    WebhookId::new(Uuid::from_u128(0xb1))
}

fn webhook_row() -> webhook::Model {
    webhook::Model {
        id: webhook_id(),
        scope: WebhookScope::Project,
        project: Some(project_id()),
        cache: None,
        team: None,
        name: "ci".into(),
        url: "https://example.com/hook".into(),
        secret: "ENCRYPTED".into(),
        events: json!(["build.*"]),
        active: true,
        created_by: user_id(),
        created_at: test_date(),
        updated_at: test_date(),
        last_fired_at: None,
    }
}

fn team_webhook_row() -> webhook::Model {
    webhook::Model {
        scope: WebhookScope::Team,
        project: None,
        team: Some(team_id()),
        events: json!(["worker.demand"]),
        ..webhook_row()
    }
}

fn as_team(session_id: SessionId, role: TeamRole) -> MockDatabase {
    with_auth(mock_db(), session_id)
        .append_query_results([vec![team()]])
        .append_query_results([vec![team_member(role)]])
}

fn role_row(id: RoleId, permission: i64) -> role::Model {
    role::Model {
        id,
        name: "r".into(),
        permission,
        ..Default::default()
    }
}

fn as_project_admin(session_id: SessionId) -> MockDatabase {
    let admin = gradient_types::consts::BASE_ROLE_ADMIN_ID;
    with_auth(mock_db(), session_id)
        .append_query_results([vec![project()]])
        .append_query_results([vec![project_member(admin)]])
        .append_query_results([vec![role_row(
            admin,
            gradient_types::permissions::admin_mask(),
        )]])
}

fn temp_crypt_secret_file() -> String {
    let path = std::env::temp_dir().join(format!("gradient-test-crypt-{}", Uuid::now_v7()));
    std::fs::write(&path, "this-is-a-32-byte-crypt-key!!!!").unwrap();
    path.to_string_lossy().into_owned()
}

#[tokio::test]
async fn create_returns_the_secret_once() {
    let session_id = SessionId::now_v7();
    let db = as_project_admin(session_id)
        .append_query_results([Vec::<webhook::Model>::new()])
        .append_query_results([vec![webhook_row()]]);
    let server = TestState::new()
        .web_db(db.into_connection())
        .cli(|cli| cli.secrets.crypt_file = temp_crypt_secret_file())
        .server();

    let res = server
        .post(PROJECT_URL)
        .add_header("authorization", bearer(session_id))
        .json(&json!({ "name": "ci", "url": "https://example.com/hook", "events": ["build.*"] }))
        .await;

    res.assert_status_ok();
    let body: Value = res.json();
    assert!(
        body["message"]["secret"]
            .as_str()
            .unwrap()
            .starts_with("whs_")
    );
    assert!(body["message"]["webhook"].get("secret").is_none());
    assert_eq!(body["message"]["webhook"]["scope"], "project");
}

#[tokio::test]
async fn read_webhook_never_returns_the_secret() {
    let session_id = SessionId::now_v7();
    let db = as_project_admin(session_id)
        .append_query_results([vec![webhook_row()]])
        .append_query_results([Vec::<webhook_delivery::Model>::new()]);
    let server = make_test_server(db.into_connection());

    let res = server
        .get(&format!("{PROJECT_URL}/{}", webhook_id()))
        .add_header("authorization", bearer(session_id))
        .await;

    res.assert_status_ok();
    let body: Value = res.json();
    assert_eq!(body["message"]["name"], "ci");
    assert!(body["message"].get("secret").is_none());
}

#[tokio::test]
async fn create_rejects_a_private_url() {
    let session_id = SessionId::now_v7();
    let server = make_test_server(as_project_admin(session_id).into_connection());

    let res = server
        .post(PROJECT_URL)
        .add_header("authorization", bearer(session_id))
        .json(&json!({ "name": "ci", "url": "http://10.0.0.5/hook", "events": [] }))
        .await;

    res.assert_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn create_rejects_an_unbounded_event_pattern() {
    let session_id = SessionId::now_v7();
    let server = make_test_server(as_project_admin(session_id).into_connection());

    let res = server
        .post(PROJECT_URL)
        .add_header("authorization", bearer(session_id))
        .json(&json!({ "name": "ci", "url": "https://example.com/hook", "events": ["a**b"] }))
        .await;

    res.assert_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_view_role_cannot_manage_webhooks() {
    let (db, auth) = signed_in();
    let view = gradient_types::consts::BASE_ROLE_VIEW_ID;
    let db = db
        .append_query_results([vec![project()]])
        .append_query_results([vec![project_member(view)]])
        .append_query_results([vec![role_row(
            view,
            gradient_types::permissions::view_mask(),
        )]]);
    let server = make_test_server(db.into_connection());

    let res = server
        .get(PROJECT_URL)
        .add_header("authorization", auth)
        .await;

    res.assert_status(axum::http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn instance_webhooks_require_a_superuser() {
    let session_id = SessionId::now_v7();
    let server = make_test_server(with_auth(mock_db(), session_id).into_connection());

    let res = server
        .get("/api/v1/admin/webhooks")
        .add_header("authorization", bearer(session_id))
        .await;

    res.assert_status(axum::http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn team_admin_creates_webhook_and_gets_secret_once() {
    let session_id = SessionId::now_v7();
    let db = as_team(session_id, TeamRole::Admin)
        .append_query_results([Vec::<webhook::Model>::new()])
        .append_query_results([vec![team_webhook_row()]]);
    let server = TestState::new()
        .web_db(db.into_connection())
        .cli(|cli| cli.secrets.crypt_file = temp_crypt_secret_file())
        .server();

    let res = server
        .post(TEAM_URL)
        .add_header("authorization", bearer(session_id))
        .json(&json!({ "name": "ci", "url": "https://example.com/hook", "events": ["worker.demand"] }))
        .await;

    res.assert_status_ok();
    let body: Value = res.json();
    assert!(
        body["message"]["secret"]
            .as_str()
            .unwrap()
            .starts_with("whs_")
    );
    assert_eq!(body["message"]["webhook"]["scope"], "team");
}

#[tokio::test]
async fn team_member_cannot_create_webhook() {
    let session_id = SessionId::now_v7();
    let server = make_test_server(as_team(session_id, TeamRole::Member).into_connection());

    let res = server
        .post(TEAM_URL)
        .add_header("authorization", bearer(session_id))
        .json(&json!({ "name": "ci", "url": "https://example.com/hook", "events": [] }))
        .await;

    res.assert_status(axum::http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn team_webhook_list_hides_other_team() {
    let session_id = SessionId::now_v7();
    let db = as_team(session_id, TeamRole::Admin)
        .append_query_results([vec![team_webhook_row()]])
        .append_query_results([Vec::<webhook_delivery::Model>::new()])
        .into_connection();
    let server = make_test_server(db.clone());

    let res = server
        .get(TEAM_URL)
        .add_header("authorization", bearer(session_id))
        .await;

    res.assert_status_ok();
    drop(server);
    let list = all_statements(db.into_transaction_log())
        .into_iter()
        .find(|s| s.sql.contains("FROM \"webhook\""))
        .unwrap();
    assert!(format!("{:?}", list.values).contains(&team_id().to_string()));
}

#[tokio::test]
async fn team_key_webhooks_require_their_own_permission_pin_and_live_admin_role() {
    let database = TestDatabase::create().await;
    let db = database.connection();
    let owner = gradient_entity::user::Model {
        superuser: true,
        ..user()
    }
    .into_active_model()
    .insert(&db)
    .await
    .unwrap();
    let own_team = team().into_active_model().insert(&db).await.unwrap();
    gradient_entity::team::Model {
        id: TeamId::now_v7(),
        name: "other".into(),
        ..team()
    }
    .into_active_model()
    .insert(&db)
    .await
    .unwrap();
    let member = team_member(TeamRole::Admin)
        .into_active_model()
        .insert(&db)
        .await
        .unwrap();
    let key = api::Model {
        id: ApiId::now_v7(),
        owned_by: owner.id,
        name: "webhooks".into(),
        key: gradient_db::api_keys::team_key_verifier(&hash_api_key("webhook-key")),
        team: Some(own_team.id),
        permission: Permission::ViewProject.bit() | Permission::ManageWebhooks.bit(),
        created_at: gradient_types::now(),
        last_used_at: gradient_types::now(),
        ..Default::default()
    }
    .into_active_model()
    .insert(&db)
    .await
    .unwrap();
    let crypt_file = temp_crypt_secret_file();
    let server = TestState::new()
        .web_db(db.clone())
        .cli(|cli| cli.secrets.crypt_file = crypt_file.clone())
        .server();
    let auth = "Bearer GTEAMwebhook-key";
    let body =
        json!({ "name": "ci", "url": "https://example.com/hook", "events": ["worker.demand"] });
    let response = server
        .post(TEAM_URL)
        .add_header("authorization", auth)
        .json(&body)
        .await;
    response.assert_status_ok();
    let secret = response.json::<Value>()["message"]["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(secret.starts_with("whs_"));
    let hooks = database.rows::<webhook::Entity>().await;
    assert_eq!(hooks.len(), 1);
    let original = &hooks[0];
    assert_eq!(original.scope, WebhookScope::Team);
    assert_eq!(original.team, Some(own_team.id));
    assert_eq!(original.created_by, owner.id);
    assert_ne!(original.secret, secret);
    server
        .get(TEAM_URL)
        .add_header("authorization", auth)
        .await
        .assert_status_ok();
    server
        .get("/api/v1/teams/platform/workers")
        .add_header("authorization", auth)
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);

    let response = server
        .post(&format!("{TEAM_URL}/{}/rotate-secret", original.id))
        .add_header("authorization", auth)
        .await;
    response.assert_status_ok();
    assert_ne!(response.json::<Value>()["message"]["secret"], secret);
    let rotated = database.find::<webhook::Entity>(original.id).await.unwrap();
    assert_ne!(rotated.secret, original.secret);
    assert_eq!(
        (rotated.team, rotated.project, rotated.cache, rotated.scope),
        (
            original.team,
            original.project,
            original.cache,
            original.scope
        )
    );
    server
        .patch(&format!("{TEAM_URL}/{}", original.id))
        .add_header("authorization", auth)
        .json(&json!({
            "name": "renamed", "url": "https://example.com/next",
            "events": ["worker.demand"], "active": false
        }))
        .await
        .assert_status_ok();
    let updated = database.find::<webhook::Entity>(original.id).await.unwrap();
    assert_eq!(updated.name, "renamed");
    assert_eq!(updated.url, "https://example.com/next");
    assert_eq!(updated.events, json!(["worker.demand"]));
    assert!(!updated.active);
    assert_eq!(updated.secret, rotated.secret);
    assert_eq!(
        (
            updated.team,
            updated.project,
            updated.cache,
            updated.scope,
            updated.created_by
        ),
        (
            rotated.team,
            rotated.project,
            rotated.cache,
            rotated.scope,
            rotated.created_by
        )
    );

    let mut active = key.clone().into_active_model();
    active.permission = Set(Permission::ViewProject.bit() | Permission::ManageWorkers.bit());
    active.update(&db).await.unwrap();
    server
        .post(TEAM_URL)
        .add_header("authorization", auth)
        .json(&body)
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);
    let mut active = key.into_active_model();
    active.permission = Set(Permission::ViewProject.bit() | Permission::ManageWebhooks.bit());
    active.update(&db).await.unwrap();
    server
        .post("/api/v1/teams/other/webhooks")
        .add_header("authorization", auth)
        .json(&body)
        .await
        .assert_status(axum::http::StatusCode::NOT_FOUND);
    let mut active = member.into_active_model();
    active.role = Set(TeamRole::Member);
    let member = active.update(&db).await.unwrap();
    server
        .post(TEAM_URL)
        .add_header("authorization", auth)
        .json(&body)
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);
    member.into_active_model().delete(&db).await.unwrap();
    server
        .post(TEAM_URL)
        .add_header("authorization", auth)
        .json(&body)
        .await
        .assert_status(axum::http::StatusCode::NOT_FOUND);
    assert_eq!(
        database.rows::<webhook::Entity>().await,
        std::slice::from_ref(&updated)
    );
    team_member(TeamRole::Admin)
        .into_active_model()
        .insert(&db)
        .await
        .unwrap();
    server
        .delete(&format!("{TEAM_URL}/{}", original.id))
        .add_header("authorization", auth)
        .await
        .assert_status_ok();
    assert!(database.rows::<webhook::Entity>().await.is_empty());
    drop(server);
    std::fs::remove_file(crypt_file).unwrap();
    database.finish().await;
}

#[tokio::test]
async fn team_key_webhook_writes_roll_back_when_expiry_passes_during_unique_name_wait() {
    use sea_orm::TransactionTrait;
    use std::future::IntoFuture;
    use std::time::Duration;

    let database = TestDatabase::create().await;
    let db = database.connection();
    gradient_db::rows::insert::<gradient_entity::user::Entity, _>(&db, user())
        .await
        .unwrap();
    let other_user = gradient_db::rows::insert::<gradient_entity::user::Entity, _>(
        &db,
        gradient_entity::user::Model {
            id: UserId::now_v7(),
            username: "other-admin".into(),
            email: "other-admin@example.com".into(),
            ..user()
        },
    )
    .await
    .unwrap();
    gradient_db::rows::insert::<gradient_entity::team::Entity, _>(&db, team())
        .await
        .unwrap();
    gradient_db::rows::insert::<gradient_entity::team_user::Entity, _>(
        &db,
        team_member(TeamRole::Admin),
    )
    .await
    .unwrap();
    gradient_db::rows::insert::<gradient_entity::team_user::Entity, _>(
        &db,
        gradient_entity::team_user::Model {
            id: TeamUserId::now_v7(),
            user: other_user.id,
            ..team_member(TeamRole::Admin)
        },
    )
    .await
    .unwrap();
    let key = gradient_db::rows::insert::<api::Entity, _>(
        &db,
        api::Model {
            id: ApiId::now_v7(),
            owned_by: user_id(),
            name: "webhooks".into(),
            key: gradient_db::api_keys::team_key_verifier(&hash_api_key("webhook-key")),
            team: Some(team_id()),
            permission: Permission::ViewProject.bit() | Permission::ManageWebhooks.bit(),
            created_at: gradient_types::now(),
            last_used_at: gradient_types::now(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let crypt_file = temp_crypt_secret_file();
    let server = TestState::new()
        .web_db(db.clone())
        .cli(|cli| cli.secrets.crypt_file = crypt_file.clone())
        .server();

    for mutation in ["create", "update"] {
        let original = if mutation == "update" {
            Some(
                gradient_db::rows::insert::<webhook::Entity, _>(&db, team_webhook_row())
                    .await
                    .unwrap(),
            )
        } else {
            None
        };
        let blocker = db.begin().await.unwrap();
        gradient_db::rows::insert::<webhook::Entity, _>(
            &blocker,
            webhook::Model {
                id: WebhookId::now_v7(),
                name: "contended".into(),
                created_by: other_user.id,
                ..team_webhook_row()
            },
        )
        .await
        .unwrap();
        let statement = if mutation == "create" {
            "INSERT INTO"
        } else {
            "UPDATE"
        };
        let waiting = format!(
            "SELECT query FROM pg_stat_activity WHERE datname = '{}' \
             AND wait_event_type = 'Lock' AND wait_event = 'transactionid' \
             AND query LIKE '{statement} \"webhook\"%'",
            database.name()
        );
        let mut expiring = key.clone().into_active_model();
        expiring.expires_at = Set(Some(gradient_types::now() + chrono::Duration::seconds(3)));
        let expiring = expiring.update(&db).await.unwrap();
        let request = if let Some(row) = &original {
            server.patch(&format!("{TEAM_URL}/{}", row.id))
        } else {
            server.post(TEAM_URL)
        }
        .add_header("authorization", "Bearer GTEAMwebhook-key")
        .json(&json!({
            "name": "contended", "url": "https://example.com/next",
            "events": ["worker.demand"]
        }));
        let mut request = Box::pin(request.into_future());
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                tokio::select! {
                    biased;
                    response = &mut request => {
                        panic!("{mutation} finished before its unique-name wait: {response:?}");
                    }
                    rows = database.texts(&waiting) => {
                        if !rows.is_empty() {
                            break;
                        }
                    }
                }
            }
        })
        .await
        .expect("webhook write must reach the unique-name transactionid wait");
        assert!(
            expiring.is_usable_at(gradient_types::now()),
            "{mutation}: key must still be valid after reaching the DML wait"
        );
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(!expiring.is_usable_at(gradient_types::now()));
        blocker.rollback().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), request)
            .await
            .expect("webhook write finishes after the conflict releases")
            .assert_status(axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(
            database.rows::<webhook::Entity>().await,
            original.into_iter().collect::<Vec<_>>(),
            "{mutation}: the expired write must roll back the whole row"
        );
    }
    drop(server);
    std::fs::remove_file(crypt_file).unwrap();
    database.finish().await;
}

fn as_team_key(db: MockDatabase, key: &api::Model) -> MockDatabase {
    db.append_query_results([vec![key.clone()]])
        .append_query_results([vec![key.clone()]])
        .append_query_results([vec![user()]])
        .append_query_results([vec![team()]])
        .append_query_results([vec![team_member(TeamRole::Admin)]])
}

#[tokio::test]
async fn team_key_mutations_recheck_original_credential_and_fresh_authority_before_writing() {
    for invalidation in [
        "revoked",
        "rotated",
        "pin",
        "permission",
        "ip",
        "member",
        "removed",
        "target",
    ] {
        for mutation in ["create", "rotate", "update", "delete"] {
            if invalidation == "target" && mutation == "create" {
                continue;
            }
            let key = api::Model {
                id: ApiId::now_v7(),
                owned_by: user_id(),
                name: "webhooks".into(),
                key: gradient_db::api_keys::team_key_verifier(&hash_api_key("webhook-key")),
                team: Some(team_id()),
                permission: Permission::ViewProject.bit() | Permission::ManageWebhooks.bit(),
                created_at: gradient_types::now(),
                last_used_at: gradient_types::now(),
                ..Default::default()
            };
            let mut current = key.clone();
            match invalidation {
                "revoked" => current.revoked_at = Some(gradient_types::now()),
                "rotated" => {
                    current.key =
                        gradient_db::api_keys::team_key_verifier(&hash_api_key("replacement-key"))
                }
                "permission" => current.permission = Permission::ManageWorkers.bit(),
                "ip" => current.allowed_ips = Some(vec!["203.0.113.0/24".into()]),
                _ => {}
            }
            let db = as_team_key(mock_db(), &key);
            let db = if mutation == "create" {
                db.append_query_results([Vec::<webhook::Model>::new()])
            } else {
                db
            };
            let db = db
                .append_query_results([vec![user()]])
                .append_query_results([vec![team()]])
                .append_query_results([if invalidation == "pin" {
                    // The changed team no longer matches the captured fact's query.
                    Vec::<api::Model>::new()
                } else {
                    vec![current.clone()]
                }]);
            let db = if matches!(invalidation, "revoked" | "rotated" | "pin") {
                db
            } else {
                let db = db.append_query_results([vec![current]]);
                match invalidation {
                    "member" => db.append_query_results([vec![team_member(TeamRole::Member)]]),
                    "removed" => {
                        db.append_query_results([Vec::<gradient_entity::team_user::Model>::new()])
                    }
                    "target" => db
                        .append_query_results([vec![team_member(TeamRole::Admin)]])
                        .append_query_results([Vec::<webhook::Model>::new()]),
                    _ => db,
                }
            };
            let conn = db.into_connection();
            let crypt_file = temp_crypt_secret_file();
            let server = TestState::new()
                .web_db(conn.clone())
                .cli(|cli| cli.secrets.crypt_file = crypt_file.clone())
                .server();
            let path = match mutation {
                "create" => TEAM_URL.into(),
                "rotate" => format!("{TEAM_URL}/{}/rotate-secret", webhook_id()),
                _ => format!("{TEAM_URL}/{}", webhook_id()),
            };
            let request = match mutation {
                "update" => server.patch(&path),
                "delete" => server.delete(&path),
                _ => server.post(&path),
            }
            .add_header("authorization", "Bearer GTEAMwebhook-key");
            let response = if matches!(mutation, "create" | "update") {
                request.json(&json!({ "name": "ci", "url": "https://example.com/hook", "events": ["worker.demand"] })).await
            } else {
                request.await
            };
            response.assert_status(if matches!(invalidation, "revoked" | "rotated" | "pin") {
                axum::http::StatusCode::UNAUTHORIZED
            } else if invalidation == "target" {
                axum::http::StatusCode::NOT_FOUND
            } else {
                axum::http::StatusCode::FORBIDDEN
            });
            drop(server);
            let statements = all_statements(conn.into_transaction_log());
            let team_lock = statements
                .iter()
                .position(|statement| {
                    statement.sql.contains("FROM \"team\"")
                        && statement.sql.contains("FOR KEY SHARE")
                })
                .expect("parent team lock is reached");
            let key_lock = statements
                .iter()
                .position(|statement| {
                    statement.sql.contains("FROM \"api\"") && statement.sql.contains("FOR UPDATE")
                })
                .expect("credential lock is reached");
            assert!(
                team_lock < key_lock,
                "{invalidation}, {mutation}: lock the parent before its key"
            );
            assert!(format!("{:?}", statements[key_lock].values).contains(&team_id().to_string()));
            let target_lock = statements.iter().position(|statement| {
                statement.sql.contains("FROM \"webhook\"") && statement.sql.contains("FOR UPDATE")
            });
            if invalidation == "target" {
                let membership_lock = statements
                    .iter()
                    .position(|statement| {
                        statement.sql.contains("FROM \"team_user\"")
                            && statement.sql.contains("FOR SHARE")
                    })
                    .expect("membership is locked before checking target existence");
                let target_lock = target_lock.expect("owner-scoped target lock is reached");
                assert!(key_lock < membership_lock && membership_lock < target_lock);
                assert!(
                    format!("{:?}", statements[target_lock].values)
                        .contains(&team_id().to_string())
                );
            } else {
                assert!(
                    target_lock.is_none(),
                    "{invalidation}, {mutation}: authority is refused before target lookup"
                );
                if mutation != "create" {
                    assert!(
                        statements
                            .iter()
                            .all(|statement| !statement.sql.contains("FROM \"webhook\"")),
                        "{invalidation}, {mutation}: no preliminary target existence lookup"
                    );
                }
            }
            assert!(
                statements.iter().all(|statement| !statement
                    .sql
                    .starts_with("INSERT INTO \"webhook\"")
                    && !statement.sql.starts_with("UPDATE \"webhook\"")
                    && !statement.sql.starts_with("DELETE FROM \"webhook\"")),
                "{invalidation}, {mutation}: refused credential write"
            );
            std::fs::remove_file(crypt_file).unwrap();
        }
    }
}
