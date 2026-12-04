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
    server
        .delete(&format!("/api/v1/teams/platform/workers/{worker_id}"))
        .add_header("authorization", auth.clone())
        .await
        .assert_status_ok();
    let mut deleted_receipt = receipt.clone();
    deleted_receipt["registration_status"] = json!("deleted");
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
    assert!(database.rows::<team_worker::Entity>().await.is_empty());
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
    for method in ["get", "put"] {
        let request = if method == "get" {
            server.get(&url)
        } else {
            server.put(&url).json(&body)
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
    let other_url = receipt_url(request_id, &other_key);
    server
        .get(&other_url)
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
    let mut changed = key.clone().into_active_model();
    changed.owned_by = Set(key.owned_by);
    changed.permission = Set(Permission::ViewProject.bit());
    changed.update(&db).await.unwrap();
    server
        .get(&url)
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
        .add_header("authorization", auth)
        .json(&body)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    assert_eq!(database.rows::<team_worker::Entity>().await.len(), 2);
    drop(server);
    database.finish().await;
}

#[tokio::test]
async fn receipt_requests_recheck_the_presented_key_after_waiting_for_its_row() {
    use gradient_entity::{api, team_user};
    use gradient_types::permissions::Permission;
    use sea_orm::{
        ActiveModelTrait, EntityTrait, IntoActiveModel, QuerySelect, Set, TransactionTrait,
    };
    use std::future::IntoFuture;
    use std::time::Duration;
    for method in ["get", "put"] {
        for change in ["rotated", "expired", "permission", "role"] {
            let (database, server, key, auth) = receipt_server().await;
            let db = database.connection();
            let url = receipt_url(uuid::Uuid::now_v7(), &key);
            let body = json!({ "display_name": "Builder" });
            if method == "get" {
                server
                    .put(&url)
                    .add_header("authorization", auth.clone())
                    .json(&body)
                    .await
                    .assert_status_ok();
            }
            let workers = database.rows::<team_worker::Entity>().await;
            let blocker = db.begin().await.unwrap();
            api::Entity::find_by_id(key.id)
                .lock_exclusive()
                .one(&blocker)
                .await
                .unwrap()
                .unwrap();
            let request = if method == "get" {
                server.get(&url)
            } else {
                server.put(&url).json(&body)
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
            drop(server);
            database.finish().await;
        }
    }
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
    for change in ["team", "token", "managed", "ci"] {
        let mut worker = original.clone().into_active_model();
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
        worker.update(&db).await.unwrap();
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
        assert_eq!(database.rows::<team_worker::Entity>().await.len(), 1);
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
    }
    assert!(database.rows::<team_worker::Entity>().await.is_empty());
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
    drop(server);
    database.finish().await;
}
