/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use axum::http::StatusCode;
use gradient_entity::ids::*;
use gradient_entity::team_user::TeamRole;
use gradient_entity::{project_user, team, team_project, team_worker};
use gradient_fixtures::ids::{project_id, team_id, user_id};
use gradient_fixtures::mock::exec_ok;
use gradient_fixtures::rows::{admin_role, project, team, team_member};
use gradient_fixtures::test_date;
use gradient_test_support::web::{make_test_server, signed_in};
use serde_json::{Value, json};

fn worker_id() -> &'static str {
    "7e000000-0000-0000-0000-0000000000f1"
}

fn team_worker_row() -> team_worker::Model {
    team_worker::Model {
        id: TeamWorkerId::now_v7(),
        team: team_id(),
        worker_id: worker_id().into(),
        token_hash: "hash".into(),
        display_name: "Builder".into(),
        active: true,
        enable_network: true,
        enable_secrets: true,
        enable_exec: true,
        enable_eval: true,
        enable_build: true,
        created_at: test_date(),
        ..Default::default()
    }
}

#[tokio::test]
async fn an_admin_of_a_state_managed_team_registers_a_worker_and_sees_its_token_once() {
    let (db, auth) = signed_in();
    let managed_team = team::Model {
        managed: true,
        ..team()
    };
    let db = db
        .append_query_results([vec![managed_team]])
        .append_query_results([vec![team_member(TeamRole::Admin)]])
        .append_query_results([vec![team_worker_row()]])
        .append_query_results([Vec::<team_project::Model>::new()])
        .append_exec_results([exec_ok()]);
    let server = make_test_server(db.into_connection());

    let res = server
        .post("/api/v1/teams/platform/workers")
        .add_header("authorization", auth)
        .json(&json!({ "worker_id": worker_id(), "display_name": "Builder" }))
        .await;

    res.assert_status_ok();
    let body: Value = res.json();
    assert_eq!(body["message"]["token"].as_str().map(str::len), Some(64));
}

#[tokio::test]
async fn a_project_cannot_change_a_team_worker() {
    let (db, auth) = signed_in();
    let db = db
        .append_query_results([vec![project()]])
        .append_query_results([vec![project_user::Model {
            id: ProjectUserId::now_v7(),
            project: project_id(),
            user: user_id(),
            role: gradient_types::consts::BASE_ROLE_ADMIN_ID,
        }]])
        .append_query_results([vec![admin_role()]])
        .append_query_results([vec![team_worker_row()]]);
    let server = make_test_server(db.into_connection());

    let res = server
        .patch(&format!(
            "/api/v1/projects/test-project/workers/{}",
            worker_id()
        ))
        .add_header("authorization", auth)
        .json(&json!({ "active": false }))
        .await;

    res.assert_status(StatusCode::CONFLICT);
}

async fn receipt_server() -> (
    gradient_fixtures::database::TestDatabase,
    axum_test::TestServer,
    gradient_entity::api::Model,
    String,
) {
    use gradient_entity::{api, team_user, user};
    use gradient_fixtures::{database::TestDatabase, rows};
    use gradient_types::permissions::Permission;

    let database = TestDatabase::create().await;
    let db = database.connection();
    gradient_db::rows::insert::<user::Entity, _>(&db, rows::user())
        .await
        .expect("receipt owner is inserted");
    gradient_db::rows::insert::<team::Entity, _>(
        &db,
        team::Model {
            managed: true,
            ..team()
        },
    )
    .await
    .expect("managed team is inserted");
    gradient_db::rows::insert::<team_user::Entity, _>(&db, team_member(TeamRole::Admin))
        .await
        .expect("Admin membership is inserted");
    let key = gradient_db::rows::insert::<api::Entity, _>(
        &db,
        api::Model {
            id: ApiId::now_v7(),
            owned_by: user_id(),
            name: "controller".into(),
            team: Some(team_id()),
            key: gradient_db::api_keys::team_key_verifier(
                &gradient_web::authorization::hash_api_key("receipt-key"),
            ),
            permission: Permission::ManageWorkers.bit(),
            last_used_at: gradient_types::now(),
            created_at: gradient_types::now(),
            ..Default::default()
        },
    )
    .await
    .expect("team controller key is inserted");
    let server = gradient_test_support::state::TestState::new()
        .web_db(db.clone())
        .worker_db(db)
        .server();
    let scope = server
        .get("/api/v1/teams/platform/workers/registrations/scope")
        .add_header("authorization", "Bearer GTEAMreceipt-key")
        .await;
    scope.assert_status_ok();
    assert_eq!(
        scope.json::<Value>()["message"],
        json!({
            "team_id": team_id().to_string(), "api_key_id": key.id.to_string(), "user_id": user_id().to_string(),
        })
    );
    (database, server, key, "Bearer GTEAMreceipt-key".into())
}

fn receipt_url(request: uuid::Uuid, key: &gradient_entity::api::Model) -> String {
    format!(
        "/api/v1/teams/platform/workers/registrations/{request}?team_id={}&api_key_id={}&user_id={}",
        key.team.expect("receipt controller key is team-pinned"),
        key.id,
        key.owned_by
    )
}

#[tokio::test]
async fn receipted_registration_preserves_native_flags_and_never_replays_or_resurrects_a_token() {
    use gradient_entity::team_worker_registration_receipt;
    let (database, server, key, auth) = receipt_server().await;
    let request = uuid::Uuid::now_v7();
    let url = receipt_url(request, &key);
    let body = json!({ "display_name": "  Builder  ", "enable_network": false, "enable_exec": true, "enable_build": false });
    let created = server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await;
    created.assert_status_ok();
    let created: Value = created.json();
    assert_eq!(created["message"]["state"], "created");
    let registration = &created["message"]["registration"];
    let worker_id = registration["id"].as_str().unwrap();
    let token = registration["token"].as_str().unwrap();
    assert_ne!(worker_id, request.to_string());
    assert_eq!(token.len(), 64);
    assert_eq!(registration["name"], "Builder");
    assert_eq!(registration["peer_id"], team_id().to_string());
    let workers = database.rows::<team_worker::Entity>().await;
    assert_eq!(workers.len(), 1);
    let worker = &workers[0];
    assert_eq!(worker.worker_id, worker_id);
    assert_eq!(
        (
            worker.enable_network,
            worker.enable_secrets,
            worker.enable_exec,
            worker.enable_eval,
            worker.enable_build
        ),
        (false, true, true, true, false)
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "The integration test checks the returned token against the stored verifier; production hashing stays in the password module."
    )]
    let verifies = password_auth::verify_password(token, &worker.token_hash);
    assert!(verifies.is_ok());
    assert!(worker.token_encrypted.is_none());
    let receipt = &created["message"]["receipt"];
    assert_eq!(receipt["request_id"], request.to_string());
    assert_eq!(receipt["worker_id"], worker_id);
    assert_eq!(receipt["peer_id"], team_id().to_string());
    assert_eq!(receipt["registration_status"], "current");

    let canonical = json!({ "display_name": "Builder", "enable_network": false, "enable_secrets": true, "enable_exec": true, "enable_eval": true, "enable_build": false });
    let repeated = server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&canonical)
        .await;
    repeated.assert_status_ok();
    assert_eq!(
        repeated.json::<Value>()["message"],
        json!({ "state": "existing", "receipt": receipt })
    );
    let read = server
        .get(&url)
        .add_header("authorization", auth.clone())
        .await;
    read.assert_status_ok();
    assert_eq!(&read.json::<Value>()["message"], receipt);
    for (field, value) in [
        ("display_name", json!("Different")),
        ("url", json!("wss://example.com/proto")),
        ("enable_network", json!(true)),
        ("enable_secrets", json!(false)),
        ("enable_exec", json!(false)),
        ("enable_eval", json!(false)),
        ("enable_build", json!(true)),
    ] {
        let mut changed = canonical.clone();
        changed[field] = value;
        server
            .put(&url)
            .add_header("authorization", auth.clone())
            .json(&changed)
            .await
            .assert_status(StatusCode::CONFLICT);
    }
    assert_eq!(database.rows::<team_worker::Entity>().await, workers);
    assert_eq!(
        database
            .rows::<team_worker_registration_receipt::Entity>()
            .await
            .len(),
        1
    );
    let unrelated = gradient_db::rows::insert::<team_worker::Entity, _>(
        &database.connection(),
        team_worker_row(),
    )
    .await
    .unwrap();
    let mut tombstones = database
        .rows::<team_worker_registration_receipt::Entity>()
        .await;
    tombstones[0].worker = None;
    let mut deleted_receipt = receipt.clone();
    deleted_receipt["registration_status"] = json!("deleted");
    for _ in 0..2 {
        let deleted = server
            .delete(&url)
            .add_header("authorization", auth.clone())
            .await;
        deleted.assert_status_ok();
        assert_eq!(deleted.json::<Value>()["message"], deleted_receipt);
    }
    let read = server
        .get(&url)
        .add_header("authorization", auth.clone())
        .await;
    read.assert_status_ok();
    assert_eq!(read.json::<Value>()["message"], deleted_receipt);
    let repeated = server
        .put(&url)
        .add_header("authorization", auth)
        .json(&canonical)
        .await;
    repeated.assert_status_ok();
    assert_eq!(
        repeated.json::<Value>()["message"],
        json!({ "state": "existing", "receipt": deleted_receipt })
    );
    assert_eq!(
        database.rows::<team_worker::Entity>().await,
        vec![unrelated]
    );
    assert_eq!(
        database
            .rows::<team_worker_registration_receipt::Entity>()
            .await,
        tombstones
    );
    drop(server);
    database.finish().await;
}

#[tokio::test]
async fn legacy_worker_deletion_keeps_receipt_tombstone_after_wire_id_reuse() {
    use gradient_entity::team_worker_registration_receipt;
    let (database, server, key, auth) = receipt_server().await;
    let url = receipt_url(uuid::Uuid::now_v7(), &key);
    let body = json!({ "display_name": "Builder" });
    let created = server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await;
    created.assert_status_ok();
    let created: Value = created.json();
    let original = database.rows::<team_worker::Entity>().await.remove(0);
    let mut tombstone = database
        .rows::<team_worker_registration_receipt::Entity>()
        .await
        .remove(0);
    tombstone.worker = None;
    server
        .delete(&format!(
            "/api/v1/teams/platform/workers/{}",
            original.worker_id
        ))
        .add_header("authorization", auth.clone())
        .await
        .assert_status_ok();
    assert!(database.rows::<team_worker::Entity>().await.is_empty());
    assert_eq!(
        database
            .rows::<team_worker_registration_receipt::Entity>()
            .await,
        vec![tombstone.clone()]
    );
    let replacement = gradient_db::rows::insert::<team_worker::Entity, _>(
        &database.connection(),
        team_worker::Model {
            worker_id: original.worker_id,
            ..team_worker_row()
        },
    )
    .await
    .unwrap();
    assert_ne!(replacement.id, original.id);
    let mut expected = created["message"]["receipt"].clone();
    expected["registration_status"] = json!("deleted");
    for method in ["delete", "get"] {
        let request = match method {
            "delete" => server.delete(&url),
            "get" => server.get(&url),
            _ => unreachable!(),
        };
        let response = request.add_header("authorization", auth.clone()).await;
        response.assert_status_ok();
        assert_eq!(response.json::<Value>()["message"], expected, "{method}");
    }
    let repeated = server
        .put(&url)
        .add_header("authorization", auth)
        .json(&body)
        .await;
    repeated.assert_status_ok();
    assert_eq!(
        repeated.json::<Value>()["message"],
        json!({ "state": "existing", "receipt": expected })
    );
    assert_eq!(
        database.rows::<team_worker::Entity>().await,
        vec![replacement]
    );
    assert_eq!(
        database
            .rows::<team_worker_registration_receipt::Entity>()
            .await,
        vec![tombstone]
    );
    drop(server);
    database.finish().await;
}

#[tokio::test]
async fn concurrent_receipted_registrations_create_exactly_one_worker_and_one_token_response() {
    use gradient_entity::team_worker_registration_receipt;
    use std::future::IntoFuture;
    let (database, server, key, auth) = receipt_server().await;
    let url = receipt_url(uuid::Uuid::now_v7(), &key);
    let body = json!({ "display_name": "Builder" });
    let first = server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&body);
    let second = server
        .put(&url)
        .add_header("authorization", auth)
        .json(&body);
    let (first, second) = tokio::join!(first.into_future(), second.into_future());
    first.assert_status_ok();
    second.assert_status_ok();
    let first: Value = first.json();
    let second: Value = second.json();
    let mut states = [
        first["message"]["state"].as_str().unwrap(),
        second["message"]["state"].as_str().unwrap(),
    ];
    states.sort();
    assert_eq!(states, ["created", "existing"]);
    assert_eq!(first["message"]["receipt"], second["message"]["receipt"]);
    assert_eq!(database.rows::<team_worker::Entity>().await.len(), 1);
    assert_eq!(
        database
            .rows::<team_worker_registration_receipt::Entity>()
            .await
            .len(),
        1
    );
    drop(server);
    database.finish().await;
}

#[tokio::test]
async fn receipt_and_worker_are_atomic_and_post_commit_failures_remain_recoverable() {
    use gradient_entity::team_worker_registration_receipt;
    let (database, server, key, auth) = receipt_server().await;
    let request = uuid::Uuid::now_v7();
    let url = receipt_url(request, &key);
    let body = json!({ "display_name": "Builder" });
    database.execute(&format!("ALTER TABLE team_worker_registration_receipt ADD CONSTRAINT refuse_receipt CHECK (request_id <> '{request}')")).await;
    server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await
        .assert_status(StatusCode::INTERNAL_SERVER_ERROR);
    assert!(database.rows::<team_worker::Entity>().await.is_empty());
    assert!(
        database
            .rows::<team_worker_registration_receipt::Entity>()
            .await
            .is_empty()
    );
    server
        .get(&url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::NOT_FOUND);
    database
        .execute("ALTER TABLE team_worker_registration_receipt DROP CONSTRAINT refuse_receipt")
        .await;
    database
        .execute("ALTER TABLE team_project RENAME TO temporarily_unavailable_team_project")
        .await;
    server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await
        .assert_status(StatusCode::INTERNAL_SERVER_ERROR);
    database
        .execute("ALTER TABLE temporarily_unavailable_team_project RENAME TO team_project")
        .await;
    let workers = database.rows::<team_worker::Entity>().await;
    assert_eq!(workers.len(), 1);
    assert_eq!(
        database
            .rows::<team_worker_registration_receipt::Entity>()
            .await
            .len(),
        1
    );
    let recovered = server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await;
    recovered.assert_status_ok();
    let recovered: Value = recovered.json();
    assert_eq!(recovered["message"]["state"], "existing");
    assert!(recovered["message"].get("registration").is_none());
    assert_eq!(
        recovered["message"]["receipt"]["worker_id"],
        workers[0].worker_id
    );
    assert_eq!(database.rows::<team_worker::Entity>().await, workers);
    let mut receipts = database
        .rows::<team_worker_registration_receipt::Entity>()
        .await;
    database
        .execute("ALTER TABLE team_worker_registration_receipt ADD CONSTRAINT refuse_retirement CHECK (worker IS NOT NULL)")
        .await;
    server
        .delete(&url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(database.rows::<team_worker::Entity>().await, workers);
    assert_eq!(
        database
            .rows::<team_worker_registration_receipt::Entity>()
            .await,
        receipts
    );
    database
        .execute("ALTER TABLE team_worker_registration_receipt DROP CONSTRAINT refuse_retirement")
        .await;
    let deleted = server.delete(&url).add_header("authorization", auth).await;
    deleted.assert_status_ok();
    let mut expected = recovered["message"]["receipt"].clone();
    expected["registration_status"] = json!("deleted");
    assert_eq!(deleted.json::<Value>()["message"], expected);
    assert!(database.rows::<team_worker::Entity>().await.is_empty());
    receipts[0].worker = None;
    assert_eq!(
        database
            .rows::<team_worker_registration_receipt::Entity>()
            .await,
        receipts
    );
    drop(server);
    database.finish().await;
}

#[tokio::test]
async fn receipts_are_bound_to_the_original_key_owner_and_live_team_authority() {
    use gradient_entity::{api, team_user, user};
    use gradient_types::permissions::Permission;
    use sea_orm::{ActiveModelTrait, IntoActiveModel, Set};
    let (database, server, key, auth) = receipt_server().await;
    let db = database.connection();
    let request_id = uuid::Uuid::nil();
    let url = receipt_url(request_id, &key);
    let body = json!({ "display_name": "Builder" });
    let session_id = SessionId::now_v7();
    gradient_db::rows::insert::<gradient_entity::session::Entity, _>(
        &db,
        gradient_fixtures::rows::live_session(session_id),
    )
    .await
    .unwrap();
    for method in ["get", "put", "delete"] {
        let request = match method {
            "get" => server.get(&url),
            "put" => server.put(&url).json(&body),
            "delete" => server.delete(&url),
            _ => unreachable!(),
        };
        request
            .add_header(
                "authorization",
                gradient_test_support::web::bearer(session_id),
            )
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }
    server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await
        .assert_status_ok();
    let foreign = gradient_db::rows::insert::<team::Entity, _>(
        &db,
        team::Model {
            id: TeamId::now_v7(),
            name: "foreign".into(),
            ..team()
        },
    )
    .await
    .unwrap();
    gradient_db::rows::insert::<team_user::Entity, _>(
        &db,
        team_user::Model {
            team: foreign.id,
            ..team_member(TeamRole::Admin)
        },
    )
    .await
    .unwrap();
    let foreign_url = format!(
        "/api/v1/teams/foreign/workers/registrations/{}",
        uuid::Uuid::now_v7()
    );
    server
        .get(&foreign_url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::NOT_FOUND);
    server
        .put(&foreign_url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await
        .assert_status(StatusCode::NOT_FOUND);
    server
        .delete(&foreign_url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::NOT_FOUND);
    let other_key = gradient_db::rows::insert::<api::Entity, _>(
        &db,
        api::Model {
            id: ApiId::now_v7(),
            name: "other".into(),
            key: gradient_db::api_keys::team_key_verifier(
                &gradient_web::authorization::hash_api_key("other-key"),
            ),
            ..key.clone()
        },
    )
    .await
    .unwrap();
    server
        .get(&url)
        .add_header("authorization", "Bearer GTEAMother-key")
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .put(&url)
        .add_header("authorization", "Bearer GTEAMother-key")
        .json(&body)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .delete(&url)
        .add_header("authorization", "Bearer GTEAMother-key")
        .await
        .assert_status(StatusCode::FORBIDDEN);
    let other_url = receipt_url(request_id, &other_key);
    server
        .get(&other_url)
        .add_header("authorization", "Bearer GTEAMother-key")
        .await
        .assert_status(StatusCode::NOT_FOUND);
    server
        .delete(&other_url)
        .add_header("authorization", "Bearer GTEAMother-key")
        .await
        .assert_status(StatusCode::NOT_FOUND);
    server
        .put(&other_url)
        .add_header("authorization", "Bearer GTEAMother-key")
        .json(&body)
        .await
        .assert_status_ok();
    assert_eq!(database.rows::<team_worker::Entity>().await.len(), 2);
    let other = gradient_db::rows::insert::<user::Entity, _>(
        &db,
        user::Model {
            id: UserId::now_v7(),
            username: "other".into(),
            email: "other@example.com".into(),
            ..gradient_fixtures::rows::user()
        },
    )
    .await
    .unwrap();
    gradient_db::rows::insert::<team_user::Entity, _>(
        &db,
        team_user::Model {
            user: other.id,
            ..team_member(TeamRole::Admin)
        },
    )
    .await
    .unwrap();
    let mut changed = key.clone().into_active_model();
    changed.owned_by = Set(other.id);
    changed.update(&db).await.unwrap();
    let scope = server
        .get("/api/v1/teams/platform/workers/registrations/scope")
        .add_header("authorization", auth.clone())
        .await;
    scope.assert_status_ok();
    assert_eq!(
        scope.json::<Value>()["message"]["user_id"],
        other.id.to_string()
    );
    server
        .get(&url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .delete(&url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::FORBIDDEN);
    let reassigned = gradient_entity::api::Model {
        owned_by: other.id,
        ..key.clone()
    };
    let reassigned_url = receipt_url(request_id, &reassigned);
    server
        .get(&reassigned_url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::NOT_FOUND);
    server
        .put(&reassigned_url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await
        .assert_status(StatusCode::NOT_FOUND);
    server
        .delete(&reassigned_url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::NOT_FOUND);
    let mut changed = key.clone().into_active_model();
    changed.owned_by = Set(key.owned_by);
    changed.permission = Set(Permission::ViewProject.bit());
    changed.update(&db).await.unwrap();
    server
        .get(&url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .delete(&url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::FORBIDDEN);
    let mut changed = key.clone().into_active_model();
    changed.permission = Set(key.permission);
    changed.revoked_at = Set(Some(gradient_types::now()));
    changed.update(&db).await.unwrap();
    server
        .get(&url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    server
        .delete(&url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    let mut changed = key.into_active_model();
    changed.revoked_at = Set(None);
    changed.update(&db).await.unwrap();
    let member = database
        .rows::<team_user::Entity>()
        .await
        .into_iter()
        .find(|row| row.user == user_id())
        .unwrap();
    let mut member = member.into_active_model();
    member.role = Set(TeamRole::Member);
    member.update(&db).await.unwrap();
    server
        .get(&url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .delete(&url)
        .add_header("authorization", auth)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    assert_eq!(database.rows::<team_worker::Entity>().await.len(), 2);
    drop(server);
    database.finish().await;
}

#[tokio::test]
async fn receipt_requests_recheck_the_presented_key_after_waiting_for_its_row() {
    use gradient_entity::{api, team_user, team_worker_registration_receipt};
    use gradient_types::permissions::Permission;
    use sea_orm::{
        ActiveModelTrait, EntityTrait, IntoActiveModel, QuerySelect, Set, TransactionTrait,
    };
    use std::future::IntoFuture;
    use std::time::Duration;
    for method in ["get", "put", "delete"] {
        for change in ["rotated", "expired", "permission", "role"] {
            let (database, server, key, auth) = receipt_server().await;
            let db = database.connection();
            let url = receipt_url(uuid::Uuid::now_v7(), &key);
            let body = json!({ "display_name": "Builder" });
            if method != "put" {
                server
                    .put(&url)
                    .add_header("authorization", auth.clone())
                    .json(&body)
                    .await
                    .assert_status_ok();
            }
            let workers = database.rows::<team_worker::Entity>().await;
            let receipts = database
                .rows::<team_worker_registration_receipt::Entity>()
                .await;
            let blocker = db.begin().await.unwrap();
            api::Entity::find_by_id(key.id)
                .lock_exclusive()
                .one(&blocker)
                .await
                .unwrap()
                .unwrap();
            let request = match method {
                "get" => server.get(&url),
                "put" => server.put(&url).json(&body),
                "delete" => server.delete(&url),
                _ => unreachable!(),
            };
            let mut request = Box::pin(request.add_header("authorization", auth).into_future());
            let waiting = format!(
                "SELECT query FROM pg_stat_activity WHERE datname = '{}' \
                 AND wait_event_type = 'Lock' AND query LIKE '%FROM \"api\"%' \
                 AND query LIKE '%FOR UPDATE%'",
                database.name(),
            );
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    tokio::select! {
                        biased;
                        response = &mut request => panic!("{method}, {change}: request finished before the key wait: {response:?}"),
                        rows = database.texts(&waiting) => if !rows.is_empty() { break; },
                    }
                }
            }).await.expect("request waits on its key after authentication");
            if change == "role" {
                let member = database.rows::<team_user::Entity>().await.remove(0);
                let mut member = member.into_active_model();
                member.role = Set(TeamRole::Member);
                member.update(&db).await.unwrap();
            } else {
                let mut current = key.into_active_model();
                match change {
                    "rotated" => {
                        current.key = Set(gradient_db::api_keys::team_key_verifier(
                            &gradient_web::authorization::hash_api_key("new-key"),
                        ))
                    }
                    "expired" => {
                        current.expires_at =
                            Set(Some(gradient_types::now() - chrono::Duration::seconds(1)))
                    }
                    "permission" => current.permission = Set(Permission::ViewProject.bit()),
                    _ => unreachable!(),
                }
                current.update(&blocker).await.unwrap();
            }
            blocker.commit().await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), request)
                .await
                .unwrap()
                .assert_status(if matches!(change, "rotated" | "expired") {
                    StatusCode::UNAUTHORIZED
                } else {
                    StatusCode::FORBIDDEN
                });
            assert_eq!(
                database.rows::<team_worker::Entity>().await,
                workers,
                "{method}, {change}"
            );
            assert_eq!(
                database
                    .rows::<team_worker_registration_receipt::Entity>()
                    .await,
                receipts,
                "{method}, {change}"
            );
            drop(server);
            database.finish().await;
        }
    }
}

#[tokio::test]
async fn receipt_deletion_retries_a_busy_worker_then_rechecks_generation() {
    use gradient_entity::team_worker_registration_receipt;
    use sea_orm::{
        ActiveModelTrait, EntityTrait, IntoActiveModel, QuerySelect, Set, TransactionTrait,
    };
    use std::future::IntoFuture;
    use std::time::Duration;

    #[expect(
        clippy::disallowed_methods,
        reason = "Test setup needs a replacement verifier; the password module's bounded helper is crate-private."
    )]
    let replacement_verifier = password_auth::generate_hash("replacement-token");
    for change in ["token", "managed", "deleted"] {
        let (database, server, key, auth) = receipt_server().await;
        let db = database.connection();
        let url = receipt_url(uuid::Uuid::now_v7(), &key);
        let created = server
            .put(&url)
            .add_header("authorization", auth.clone())
            .json(&json!({ "display_name": "Builder" }))
            .await;
        created.assert_status_ok();
        let created: Value = created.json();
        let original = database.rows::<team_worker::Entity>().await.remove(0);
        let mut receipt = database
            .rows::<team_worker_registration_receipt::Entity>()
            .await
            .remove(0);
        let blocker = db.begin().await.unwrap();
        team_worker::Entity::find_by_id(original.id)
            .lock_exclusive()
            .one(&blocker)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            server
                .delete(&url)
                .add_header("authorization", auth.clone())
                .into_future(),
        )
        .await
        .expect("DELETE must refuse the busy worker without waiting")
        .assert_status(StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            database.rows::<team_worker::Entity>().await,
            vec![original.clone()]
        );
        assert_eq!(
            database
                .rows::<team_worker_registration_receipt::Entity>()
                .await,
            vec![receipt.clone()]
        );
        let expected_workers = if change == "deleted" {
            gradient_db::teams::workers::unregister(&blocker, original)
                .await
                .unwrap();
            receipt.worker = None;
            Vec::new()
        } else {
            let mut worker = original.into_active_model();
            if change == "token" {
                worker.token_hash = Set(replacement_verifier.clone());
            } else {
                worker.managed = Set(true);
            }
            vec![worker.update(&blocker).await.unwrap()]
        };
        blocker.commit().await.unwrap();
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            server
                .delete(&url)
                .add_header("authorization", auth.clone())
                .into_future(),
        )
        .await
        .expect("DELETE retry completes after the worker lock is released");
        if change == "deleted" {
            response.assert_status_ok();
            let mut expected = created["message"]["receipt"].clone();
            expected["registration_status"] = json!("deleted");
            assert_eq!(response.json::<Value>()["message"], expected);
            let repeated = server.delete(&url).add_header("authorization", auth).await;
            repeated.assert_status_ok();
            assert_eq!(repeated.json::<Value>()["message"], expected);
        } else {
            response.assert_status(StatusCode::CONFLICT);
        }
        assert_eq!(
            database.rows::<team_worker::Entity>().await,
            expected_workers,
            "{change}"
        );
        assert_eq!(
            database
                .rows::<team_worker_registration_receipt::Entity>()
                .await,
            vec![receipt],
            "{change}"
        );
        drop(server);
        database.finish().await;
    }
}

#[tokio::test]
async fn receipt_deletion_releases_old_team_lock_for_native_state_move_and_deletion() {
    use gradient_entity::{api, team_user, team_worker_registration_receipt, user};
    use sea_orm::{ConnectionTrait, TransactionTrait};
    use std::future::IntoFuture;
    use std::time::Duration;

    const STATE_MOVE_LOCK: i64 = 7_012_231;
    let (database, server, key, auth) = receipt_server().await;
    let db = database.connection();
    assert!(!key.managed);
    assert!(
        !database
            .find::<user::Entity>(user_id())
            .await
            .unwrap()
            .managed
    );
    assert!(
        database
            .find::<team::Entity>(team_id())
            .await
            .unwrap()
            .managed
    );
    assert_eq!(
        database.rows::<team_user::Entity>().await[0].source,
        gradient_entity::team_user::TeamMemberSource::Api
    );
    let url = receipt_url(uuid::Uuid::now_v7(), &key);
    server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&json!({ "display_name": "Builder" }))
        .await
        .assert_status_ok();
    let original = database.rows::<team_worker::Entity>().await.remove(0);
    let receipts = database
        .rows::<team_worker_registration_receipt::Entity>()
        .await;
    let credentials = tempfile::TempDir::new().unwrap();
    let state_file = credentials.path().join("state.json");
    let crypt_secret = credentials.path().join("crypt_secret");
    std::fs::write(&crypt_secret, "0123456789abcdef0123456789abcdef").unwrap();
    std::fs::write(
        credentials
            .path()
            .join(format!("gradient_worker_{}_token", original.worker_id)),
        "state-replacement-token",
    )
    .unwrap();
    std::fs::write(
        &state_file,
        json!({
            "teams": { "replacement": { "name": "replacement", "display_name": "Replacement" } },
            "workers": { "builder": {
                "worker_id": original.worker_id, "team": "replacement",
                "display_name": "Adopted builder", "token_file": "k"
            } }
        })
        .to_string(),
    )
    .unwrap();
    database
        .execute(&format!(
            "CREATE FUNCTION pause_state_worker_move() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN \
           IF NEW.id = '{}' AND NEW.team <> OLD.team THEN \
             PERFORM pg_advisory_xact_lock({STATE_MOVE_LOCK}); \
           END IF; \
           RETURN NEW; \
         END; $$; \
         CREATE TRIGGER pause_state_worker_move AFTER UPDATE ON team_worker \
         FOR EACH ROW EXECUTE FUNCTION pause_state_worker_move();",
            original.id,
        ))
        .await;
    let blocker = db.begin().await.unwrap();
    blocker
        .execute_unprepared(&format!("SELECT pg_advisory_xact_lock({STATE_MOVE_LOCK})"))
        .await
        .unwrap();
    let allowlist = gradient_util::http_validation::UserUrlDestinationAllowlist::default();
    let mut applying = Box::pin(gradient_state::load_and_apply_state(
        &db,
        Some(state_file.to_str().unwrap()),
        crypt_secret.to_str().unwrap(),
        credentials.path(),
        true,
        false,
        &allowlist,
    ));
    let waiting = format!(
        "SELECT query FROM pg_stat_activity WHERE datname = '{}' \
         AND wait_event_type = 'Lock' AND wait_event = 'advisory' \
         AND query LIKE 'UPDATE \"team_worker\"%'",
        database.name(),
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                biased;
                result = &mut applying => panic!("State finished before its worker-update pause: {result:?}"),
                rows = database.texts(&waiting) => if !rows.is_empty() { break; },
            }
        }
    }).await.expect("native State pauses after updating the worker row");
    tokio::time::timeout(
        Duration::from_secs(5),
        server
            .delete(&url)
            .add_header("authorization", auth)
            .into_future(),
    )
    .await
    .expect("retirement must not wait for the State-held worker")
    .assert_status(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        database.rows::<team_worker::Entity>().await,
        vec![original.clone()]
    );
    assert_eq!(
        database
            .rows::<team_worker_registration_receipt::Entity>()
            .await,
        receipts
    );
    blocker.commit().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), &mut applying)
        .await
        .expect("State must finish deleting the old team after retirement releases its lock")
        .unwrap();
    assert!(database.find::<team::Entity>(team_id()).await.is_none());
    assert!(database.find::<api::Entity>(key.id).await.is_none());
    assert!(
        database
            .rows::<team_worker_registration_receipt::Entity>()
            .await
            .is_empty()
    );
    assert!(database.find::<user::Entity>(user_id()).await.is_some());
    let replacement_team = gradient_db::teams::by_name(&db, "replacement")
        .await
        .unwrap()
        .unwrap();
    let moved = database
        .find::<team_worker::Entity>(original.id)
        .await
        .unwrap();
    assert_eq!(moved.team, replacement_team.id);
    assert_eq!(moved.worker_id, original.worker_id);
    assert!(moved.managed);
    assert_ne!(moved.token_hash, original.token_hash);
    assert_eq!(database.rows::<team_worker::Entity>().await, vec![moved]);
    drop(server);
    database.finish().await;
}

#[tokio::test]
async fn receipt_deletion_rolls_back_when_key_expires_during_fk_nullification() {
    use gradient_entity::{api, team_worker_registration_receipt};
    use sea_orm::{
        ActiveModelTrait, EntityTrait, IntoActiveModel, QuerySelect, Set, TransactionTrait,
    };
    use std::future::IntoFuture;
    use std::time::Duration;

    let (database, server, key, auth) = receipt_server().await;
    let db = database.connection();
    let request_id = uuid::Uuid::now_v7();
    let url = receipt_url(request_id, &key);
    server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&json!({ "display_name": "Builder" }))
        .await
        .assert_status_ok();
    let workers = database.rows::<team_worker::Entity>().await;
    let receipts = database
        .rows::<team_worker_registration_receipt::Entity>()
        .await;
    let key_blocker = db.begin().await.unwrap();
    api::Entity::find_by_id(key.id)
        .lock_exclusive()
        .one(&key_blocker)
        .await
        .unwrap()
        .unwrap();
    let receipt_blocker = db.begin().await.unwrap();
    team_worker_registration_receipt::Entity::find_by_id((team_id(), key.id, request_id))
        .lock_exclusive()
        .one(&receipt_blocker)
        .await
        .unwrap()
        .unwrap();
    let mut request = Box::pin(
        server
            .delete(&url)
            .add_header("authorization", auth)
            .into_future(),
    );
    let waiting = format!(
        "SELECT query FROM pg_stat_activity WHERE datname = '{}' \
         AND wait_event_type = 'Lock' AND query LIKE '%FROM \"api\"%' \
         AND query LIKE '%FOR UPDATE%'",
        database.name(),
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                biased;
                response = &mut request => panic!("DELETE finished before its key wait: {response:?}"),
                rows = database.texts(&waiting) => if !rows.is_empty() { break; },
            }
        }
    }).await.expect("DELETE waits for its key after authentication");
    let mut expiring = key.into_active_model();
    expiring.expires_at = Set(Some(gradient_types::now() + chrono::Duration::seconds(3)));
    let expiring = expiring.update(&key_blocker).await.unwrap();
    let expires_at = expiring.expires_at.unwrap();
    key_blocker.commit().await.unwrap();
    let waiting = format!(
        "SELECT query FROM pg_stat_activity WHERE datname = '{}' \
         AND wait_event_type = 'Lock' AND wait_event = 'transactionid' \
         AND query LIKE 'DELETE FROM \"team_worker\"%'",
        database.name(),
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                biased;
                response = &mut request => panic!("DELETE finished before FK nullification blocked: {response:?}"),
                rows = database.texts(&waiting) => if !rows.is_empty() { break; },
            }
        }
    }).await.expect("worker DELETE blocks on the receipt's ON DELETE SET NULL update");
    assert!(
        expiring.is_usable_at(gradient_types::now()),
        "key must still be usable at the DML wait"
    );
    tokio::time::sleep(
        (expires_at - gradient_types::now())
            .to_std()
            .unwrap_or_default()
            + Duration::from_millis(1),
    )
    .await;
    assert!(!expiring.is_usable_at(gradient_types::now()));
    receipt_blocker.commit().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), request)
        .await
        .expect("DELETE finishes after the receipt lock is released")
        .assert_status(StatusCode::UNAUTHORIZED);
    assert_eq!(database.rows::<team_worker::Entity>().await, workers);
    assert_eq!(
        database
            .rows::<team_worker_registration_receipt::Entity>()
            .await,
        receipts
    );
    drop(server);
    database.finish().await;
}

#[tokio::test]
async fn receipts_distinguish_registration_replacement_from_deletion() {
    use sea_orm::{ActiveModelTrait, IntoActiveModel, Set};
    let (database, server, key, auth) = receipt_server().await;
    let db = database.connection();
    let url = receipt_url(uuid::Uuid::now_v7(), &key);
    let body = json!({ "display_name": "Builder" });
    let created = server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await;
    created.assert_status_ok();
    let created: Value = created.json();
    let original = database.rows::<team_worker::Entity>().await.remove(0);
    let foreign = gradient_db::rows::insert::<team::Entity, _>(
        &db,
        team::Model {
            id: TeamId::now_v7(),
            name: "foreign".into(),
            ..team()
        },
    )
    .await
    .unwrap();
    #[expect(
        clippy::disallowed_methods,
        reason = "Test setup needs a replacement verifier; the password module's bounded helper is crate-private."
    )]
    let replacement_verifier = password_auth::generate_hash("replacement-token");
    for change in ["wire", "team", "token", "managed", "ci"] {
        let mut worker = original.clone().into_active_model();
        worker.worker_id = Set(if change == "wire" {
            "replacement-worker-id".into()
        } else {
            original.worker_id.clone()
        });
        worker.team = Set(if change == "team" {
            foreign.id
        } else {
            original.team
        });
        worker.token_hash = Set(if change == "token" {
            replacement_verifier.clone()
        } else {
            original.token_hash.clone()
        });
        worker.managed = Set(change == "managed");
        worker.gradient_ci = Set(change == "ci");
        let replacement = worker.update(&db).await.unwrap();
        let read = server
            .get(&url)
            .add_header("authorization", auth.clone())
            .await;
        read.assert_status_ok();
        let mut expected = created["message"]["receipt"].clone();
        expected["registration_status"] = json!("replaced");
        assert_eq!(read.json::<Value>()["message"], expected, "{change}");
        let repeated = server
            .put(&url)
            .add_header("authorization", auth.clone())
            .json(&body)
            .await;
        repeated.assert_status_ok();
        assert_eq!(
            repeated.json::<Value>()["message"],
            json!({ "state": "existing", "receipt": expected }),
            "{change}"
        );
        server
            .delete(&url)
            .add_header("authorization", auth.clone())
            .await
            .assert_status(StatusCode::CONFLICT);
        assert_eq!(
            database.rows::<team_worker::Entity>().await,
            vec![replacement],
            "{change}"
        );
    }
    drop(server);
    database.finish().await;
}

#[tokio::test]
async fn existing_receipt_replay_does_not_revalidate_creation_url_policy() {
    use std::io::Write;
    let (database, original_server, key, auth) = receipt_server().await;
    drop(original_server);
    let db = database.connection();
    let mut crypt_file = tempfile::NamedTempFile::new().unwrap();
    crypt_file
        .write_all(b"this-is-a-32-byte-crypt-key!!!!")
        .unwrap();
    let crypt_path = crypt_file.path().to_str().unwrap().to_owned();
    let permitted = gradient_test_support::state::TestState::new()
        .web_db(db.clone())
        .worker_db(db.clone())
        .cli(|cli| {
            cli.secrets.crypt_file = crypt_path.clone();
            cli.proto.allow_worker_urls_on_private_networks = true;
        })
        .server();
    let url = receipt_url(uuid::Uuid::now_v7(), &key);
    let body = json!({ "display_name": "Builder", "url": "ws://127.0.0.1:1/proto" });
    let created = permitted
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await;
    created.assert_status_ok();
    let created: Value = created.json();
    let restricted = gradient_test_support::state::TestState::new()
        .web_db(db.clone())
        .worker_db(db)
        .cli(|cli| {
            cli.secrets.crypt_file = crypt_path;
            cli.proto.allow_worker_urls_on_private_networks = false;
        })
        .server();
    let repeated = restricted
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await;
    repeated.assert_status_ok();
    assert_eq!(
        repeated.json::<Value>()["message"],
        json!({ "state": "existing", "receipt": created["message"]["receipt"] })
    );
    restricted
        .put(&receipt_url(uuid::Uuid::now_v7(), &key))
        .add_header("authorization", auth)
        .json(&body)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    assert_eq!(database.rows::<team_worker::Entity>().await.len(), 1);
    drop(permitted);
    drop(restricted);
    database.finish().await;
}

#[tokio::test]
async fn saved_scope_is_required_but_survives_secret_regeneration_of_the_same_key() {
    use gradient_entity::api;
    use sea_orm::{ActiveModelTrait, IntoActiveModel, Set};
    let (database, server, key, auth) = receipt_server().await;
    let request = uuid::Uuid::now_v7();
    let url = receipt_url(request, &key);
    let body = json!({ "display_name": "Builder" });
    let missing_scope = format!("/api/v1/teams/platform/workers/registrations/{request}");
    server
        .get(&missing_scope)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    server
        .put(&missing_scope)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    server
        .delete(&missing_scope)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    for (field, value) in [
        ("team_id", team_id().to_string()),
        ("api_key_id", key.id.to_string()),
        ("user_id", user_id().to_string()),
    ] {
        let changed = url.replace(
            &format!("{field}={value}"),
            &format!("{field}={}", uuid::Uuid::now_v7()),
        );
        server
            .get(&changed)
            .add_header("authorization", auth.clone())
            .await
            .assert_status(StatusCode::FORBIDDEN);
        server
            .put(&changed)
            .add_header("authorization", auth.clone())
            .json(&body)
            .await
            .assert_status(StatusCode::FORBIDDEN);
        server
            .delete(&changed)
            .add_header("authorization", auth.clone())
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }
    assert!(database.rows::<team_worker::Entity>().await.is_empty());
    server
        .delete(&url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::NOT_FOUND);
    let created = server
        .put(&url)
        .add_header("authorization", auth.clone())
        .json(&body)
        .await;
    created.assert_status_ok();
    let created: Value = created.json();
    let key_id = key.id;
    let mut rotated = key.into_active_model();
    rotated.key = Set(gradient_db::api_keys::team_key_verifier(
        &gradient_web::authorization::hash_api_key("rotated-key"),
    ));
    let rotated = rotated.update(&database.connection()).await.unwrap();
    assert_eq!(rotated.id, key_id);
    server
        .get(&url)
        .add_header("authorization", auth.clone())
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    server
        .delete(&url)
        .add_header("authorization", auth)
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    let recovered = server
        .put(&url)
        .add_header("authorization", "Bearer GTEAMrotated-key")
        .json(&body)
        .await;
    recovered.assert_status_ok();
    assert_eq!(
        recovered.json::<Value>()["message"],
        json!({ "state": "existing", "receipt": created["message"]["receipt"] })
    );
    assert_eq!(database.rows::<api::Entity>().await.len(), 1);
    assert_eq!(database.rows::<team_worker::Entity>().await.len(), 1);
    let deleted = server
        .delete(&url)
        .add_header("authorization", "Bearer GTEAMrotated-key")
        .await;
    deleted.assert_status_ok();
    let mut expected = created["message"]["receipt"].clone();
    expected["registration_status"] = json!("deleted");
    assert_eq!(deleted.json::<Value>()["message"], expected);
    assert!(database.rows::<team_worker::Entity>().await.is_empty());
    drop(server);
    database.finish().await;
}
