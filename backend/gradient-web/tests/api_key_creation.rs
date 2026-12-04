/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use axum::http::StatusCode;
use gradient_entity::{api, audit_log, ids::*, session};
use gradient_fixtures::mock::{all_statements, exec_ok, mock_db};
use gradient_fixtures::rows::{
    cache, cache_member, cache_view_role, live_session, project, project_member, superuser, team,
    team_member, user, view_role,
};
use gradient_test_support::web::{bearer, make_test_server, with_auth, with_auth_as};
use gradient_types::TeamRole;
use gradient_types::consts::{BASE_CACHE_ROLE_VIEW_ID, BASE_ROLE_VIEW_ID};
use gradient_types::permissions::{
    CachePermission, Permission, cache_mask_from, cache_write_mask, mask_from,
};
use sea_orm::{MockDatabase, Value as SqlValue};
use serde_json::{Value, json};

fn view_member_of_test_project(db: MockDatabase) -> MockDatabase {
    db.append_query_results([vec![project_member(BASE_ROLE_VIEW_ID)]])
        .append_query_results([vec![view_role()]])
}

fn signed_in_owner_without_key_named_like_request() -> (MockDatabase, SessionId) {
    let session_id = SessionId::now_v7();
    let db = with_auth(mock_db(), session_id).append_query_results([Vec::<api::Model>::new()]);
    (db, session_id)
}

#[tokio::test]
async fn unsupported_key_scope_fields_are_rejected_before_credential_writes() {
    for field in ["scope", "team_id"] {
        for method in ["POST", "PATCH"] {
            let session_id = SessionId::now_v7();
            let conn = with_auth(mock_db(), session_id).into_connection();
            let server = make_test_server(conn.clone());
            let mut body = json!({ "name": "autoscaler", "permissions": ["manageWorkers"] });
            body[field] = json!("workers");
            let path = format!("/api/v1/user/keys/{}", ApiId::now_v7());
            let request = if method == "POST" {
                server.post("/api/v1/user/keys")
            } else {
                server.patch(&path)
            };
            let res = request
                .add_header("authorization", bearer(session_id))
                .json(&body)
                .await;
            res.assert_status(StatusCode::BAD_REQUEST);
            assert!(
                all_statements(conn.into_transaction_log())
                    .iter()
                    .all(
                        |statement| !statement.sql.starts_with("INSERT INTO \"api\"")
                            && !statement.sql.starts_with("UPDATE \"api\"")
                    ),
                "{method} with {field}"
            );
        }
    }
}

#[tokio::test]
async fn project_pinned_key_cannot_grant_a_permission_the_owner_lacks() {
    let (db, session_id) = signed_in_owner_without_key_named_like_request();
    let db = db.append_query_results([vec![project()]]);
    let db = view_member_of_test_project(view_member_of_test_project(db));

    let res = make_test_server(db.into_connection())
        .post("/api/v1/user/keys")
        .add_header("authorization", bearer(session_id))
        .json(&json!({
            "name": "deploy",
            "permissions": ["viewProject", "deleteProject"],
            "project": "test-project",
        }))
        .await;

    res.assert_status(StatusCode::FORBIDDEN);
    assert_eq!(
        res.json::<Value>()["missing_permissions"],
        json!(["deleteProject"])
    );
}

#[tokio::test]
async fn project_pinned_key_cannot_hold_create_project() {
    let (db, session_id) = signed_in_owner_without_key_named_like_request();
    let db = view_member_of_test_project(db.append_query_results([vec![project()]]));

    let res = make_test_server(db.into_connection())
        .post("/api/v1/user/keys")
        .add_header("authorization", bearer(session_id))
        .json(&json!({
            "name": "deploy",
            "permissions": ["viewProject", "createProject"],
            "project": "test-project",
        }))
        .await;

    res.assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn unpinned_key_always_gets_view_project() {
    let (db, session_id) = signed_in_owner_without_key_named_like_request();
    let expected = mask_from(&[Permission::ViewProject, Permission::TriggerEvaluation]);
    let conn = db
        .append_query_results([vec![user()]])
        .append_query_results([vec![live_session(session_id)]])
        .append_query_results([vec![api::Model {
            permission: expected,
            ..Default::default()
        }]])
        .append_exec_results([exec_ok()])
        .into_connection();

    let res = make_test_server(conn.clone())
        .post("/api/v1/user/keys")
        .add_header("authorization", bearer(session_id))
        .json(&json!({ "name": "deploy", "permissions": ["triggerEvaluation"] }))
        .await;

    res.assert_status_ok();
    let insert = all_statements(conn.into_transaction_log())
        .into_iter()
        .find(|statement| statement.sql.starts_with("INSERT INTO \"api\""))
        .expect("the key row is inserted");
    let stored = insert.values.expect("insert has values").0;
    assert!(
        stored.contains(&SqlValue::BigInt(Some(expected))),
        "{stored:?}"
    );
}

#[tokio::test]
async fn post_user_keys_returns_401_and_inserts_no_api_key_row_when_session_deleted_after_authentication()
 {
    let (db, session_id) = signed_in_owner_without_key_named_like_request();
    let conn = db
        .append_query_results([vec![user()]])
        .append_query_results([Vec::<session::Model>::new()])
        .into_connection();

    let res = make_test_server(conn.clone())
        .post("/api/v1/user/keys")
        .add_header("authorization", bearer(session_id))
        .json(&json!({ "name": "deploy", "permissions": ["triggerEvaluation"] }))
        .await;

    res.assert_status(StatusCode::UNAUTHORIZED);
    assert!(
        all_statements(conn.into_transaction_log())
            .iter()
            .all(|statement| !statement.sql.starts_with("INSERT INTO \"api\""))
    );
}

#[tokio::test]
async fn create_unpinned_api_key_with_project_and_cache_permissions_stores_both_and_shows_both_in_list()
 {
    let (db, session_id) = signed_in_owner_without_key_named_like_request();
    let project_mask = mask_from(&[Permission::ViewProject, Permission::TriggerEvaluation]);
    let cache_mask = cache_mask_from(&[CachePermission::ViewCache, CachePermission::ReadStore]);
    let row = api::Model {
        id: ApiId::now_v7(),
        owned_by: gradient_fixtures::ids::user_id(),
        name: "deploy".into(),
        permission: project_mask,
        cache_permission: cache_mask,
        ..Default::default()
    };
    let conn = db
        .append_query_results([vec![user()]])
        .append_query_results([vec![live_session(session_id)]])
        .append_query_results([vec![row.clone()]])
        .append_exec_results([exec_ok()])
        .into_connection();

    let res = make_test_server(conn.clone())
        .post("/api/v1/user/keys")
        .add_header("authorization", bearer(session_id))
        .json(&json!({
            "name": "deploy",
            "permissions": ["triggerEvaluation"],
            "cache_permissions": ["viewCache", "readStore"],
        }))
        .await;

    res.assert_status_ok();
    let insert = all_statements(conn.into_transaction_log())
        .into_iter()
        .find(|statement| statement.sql.starts_with("INSERT INTO \"api\""))
        .expect("the key row is inserted");
    let stored = insert.values.expect("insert has values").0;
    assert!(
        stored.contains(&SqlValue::BigInt(Some(project_mask))),
        "{stored:?}"
    );
    assert!(
        stored.contains(&SqlValue::BigInt(Some(cache_mask))),
        "{stored:?}"
    );

    let list_session = SessionId::now_v7();
    let db = with_auth(mock_db(), list_session).append_query_results([vec![row]]);
    let res = make_test_server(db.into_connection())
        .get("/api/v1/user/keys")
        .add_header("authorization", bearer(list_session))
        .await;

    res.assert_status_ok();
    let listed = &res.json::<Value>()["message"][0];
    assert!(!listed.as_object().unwrap().contains_key("team"));
    assert_eq!(
        listed["permissions"],
        json!(["viewProject", "triggerEvaluation"])
    );
    assert_eq!(
        listed["cache_permissions"],
        json!(["viewCache", "readStore"])
    );
}

#[tokio::test]
async fn api_key_pinned_to_project_with_cache_permissions_returns_400() {
    let (db, session_id) = signed_in_owner_without_key_named_like_request();
    let db = view_member_of_test_project(db.append_query_results([vec![project()]]));

    let res = make_test_server(db.into_connection())
        .post("/api/v1/user/keys")
        .add_header("authorization", bearer(session_id))
        .json(&json!({
            "name": "deploy",
            "permissions": ["viewProject"],
            "cache_permissions": ["readStore"],
            "project": "test-project",
        }))
        .await;

    res.assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn unpinned_key_reach_lists_caches_with_owner_role_permissions_capped_by_key() {
    let session_id = SessionId::now_v7();
    let key = api::Model {
        id: ApiId::now_v7(),
        owned_by: gradient_fixtures::ids::user_id(),
        permission: mask_from(&[Permission::ViewProject]),
        cache_permission: cache_write_mask(),
        ..Default::default()
    };
    let db = with_auth(mock_db(), session_id)
        .append_query_results([vec![key.clone()]])
        .append_query_results([vec![project()]]);
    let db = view_member_of_test_project(db)
        .append_query_results([vec![cache_member(BASE_CACHE_ROLE_VIEW_ID)]])
        .append_query_results([vec![cache_view_role()]])
        .append_query_results([vec![cache()]]);

    let res = make_test_server(db.into_connection())
        .get(&format!("/api/v1/user/keys/{}/reach", key.id))
        .add_header("authorization", bearer(session_id))
        .await;

    res.assert_status_ok();
    assert_eq!(
        res.json::<Value>()["message"],
        json!({
            "projects": [{
                "name": "test-project",
                "display_name": "Test Project",
                "permissions": ["viewProject"],
            }],
            "caches": [{
                "name": "test-cache",
                "display_name": "Test Cache",
                "permissions": ["viewCache", "readStore"],
            }],
            "create_project": false,
        })
    );
}

#[tokio::test]
async fn key_reach_lists_projects_with_permissions_shared_by_key_and_owner() {
    let session_id = SessionId::now_v7();
    let key = api::Model {
        id: ApiId::now_v7(),
        owned_by: gradient_fixtures::ids::user_id(),
        permission: mask_from(&[
            Permission::ViewProject,
            Permission::TriggerEvaluation,
            Permission::CreateProject,
        ]),
        ..Default::default()
    };
    let db = with_auth(mock_db(), session_id)
        .append_query_results([vec![key.clone()]])
        .append_query_results([vec![project()]]);
    let db = view_member_of_test_project(db);

    let res = make_test_server(db.into_connection())
        .get(&format!("/api/v1/user/keys/{}/reach", key.id))
        .add_header("authorization", bearer(session_id))
        .await;

    res.assert_status_ok();
    let body: Value = res.json();
    assert_eq!(
        body["message"],
        json!({
            "projects": [{
                "name": "test-project",
                "display_name": "Test Project",
                "permissions": ["viewProject"],
            }],
            "caches": [],
            "create_project": true,
        })
    );
}

#[tokio::test]
async fn key_reach_of_another_users_key_is_not_found() {
    let session_id = SessionId::now_v7();
    let key = api::Model {
        id: ApiId::now_v7(),
        owned_by: UserId::now_v7(),
        ..Default::default()
    };
    let db = with_auth(mock_db(), session_id).append_query_results([vec![key.clone()]]);

    let res = make_test_server(db.into_connection())
        .get(&format!("/api/v1/user/keys/{}/reach", key.id))
        .add_header("authorization", bearer(session_id))
        .await;

    res.assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn non_superuser_create_api_key_with_superuser_rights_returns_403_and_lists_missing_superuser_rights()
 {
    let (db, session_id) = signed_in_owner_without_key_named_like_request();

    let res = make_test_server(db.into_connection())
        .post("/api/v1/user/keys")
        .add_header("authorization", bearer(session_id))
        .json(&json!({ "name": "admin", "permissions": ["readSuperuser"] }))
        .await;

    res.assert_status(StatusCode::FORBIDDEN);
    assert_eq!(
        res.json::<Value>()["missing_permissions"],
        json!(["readSuperuser"])
    );
}

#[tokio::test]
async fn superuser_creates_unpinned_api_key_with_use_superuser_rights_and_view_project() {
    let session_id = SessionId::now_v7();
    let expected = mask_from(&[Permission::ViewProject, Permission::ReadSuperuser]);
    let conn = with_auth_as(mock_db(), session_id, superuser())
        .append_query_results([Vec::<api::Model>::new()])
        .append_query_results([vec![superuser()]])
        .append_query_results([vec![live_session(session_id)]])
        .append_query_results([vec![api::Model {
            permission: expected,
            ..Default::default()
        }]])
        .append_exec_results([exec_ok()])
        .into_connection();

    let res = make_test_server(conn.clone())
        .post("/api/v1/user/keys")
        .add_header("authorization", bearer(session_id))
        .json(&json!({ "name": "admin", "permissions": ["readSuperuser"] }))
        .await;

    res.assert_status_ok();
    let insert = all_statements(conn.into_transaction_log())
        .into_iter()
        .find(|statement| statement.sql.starts_with("INSERT INTO \"api\""))
        .expect("the key row is inserted");
    let stored = insert.values.expect("insert has values").0;
    assert!(
        stored.contains(&SqlValue::BigInt(Some(expected))),
        "{stored:?}"
    );
}

#[tokio::test]
async fn api_key_pinned_to_project_cannot_have_superuser_rights() {
    let (db, session_id) = signed_in_owner_without_key_named_like_request();
    let db = view_member_of_test_project(db.append_query_results([vec![project()]]));

    let res = make_test_server(db.into_connection())
        .post("/api/v1/user/keys")
        .add_header("authorization", bearer(session_id))
        .json(&json!({
            "name": "deploy",
            "permissions": ["viewProject", "writeSuperuser"],
            "project": "test-project",
        }))
        .await;

    res.assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn key_permission_catalogue_hides_use_superuser_rights_from_non_superuser_and_shows_it_for_superuser()
 {
    let server_wide_permission_ids = |db: MockDatabase, session_id: SessionId| async move {
        let res = make_test_server(db.into_connection())
            .get("/api/v1/user/keys/permissions")
            .add_header("authorization", bearer(session_id))
            .await;
        res.assert_status_ok();
        res.json::<Value>()["message"]["server_wide_permissions"]
            .as_array()
            .expect("server_wide_permissions")
            .iter()
            .map(|entry| entry["id"].as_str().unwrap_or_default().to_owned())
            .collect::<Vec<_>>()
    };
    let regular_session = SessionId::now_v7();
    let superuser_session = SessionId::now_v7();

    let regular =
        server_wide_permission_ids(with_auth(mock_db(), regular_session), regular_session).await;
    let admin = server_wide_permission_ids(
        with_auth_as(mock_db(), superuser_session, superuser()),
        superuser_session,
    )
    .await;

    assert_eq!(regular, vec!["createProject"]);
    assert_eq!(
        admin,
        vec!["createProject", "readSuperuser", "writeSuperuser"]
    );
}

fn api_key_of_test_user(id: ApiId) -> api::Model {
    api::Model {
        id,
        owned_by: gradient_fixtures::ids::user_id(),
        name: "deploy".into(),
        key: "old-hash".into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn regenerating_api_key_updates_same_row_without_insert_and_returns_grad_prefixed_key_once() {
    let session_id = SessionId::now_v7();
    let api_id = ApiId::now_v7();
    let conn = with_auth(mock_db(), session_id)
        .append_query_results([vec![api_key_of_test_user(api_id)]])
        .append_query_results([vec![user()]])
        .append_query_results([vec![live_session(session_id)]])
        .append_query_results([vec![api_key_of_test_user(api_id)]])
        .append_query_results([vec![api_key_of_test_user(api_id)]])
        .append_exec_results([exec_ok()])
        .into_connection();

    let res = make_test_server(conn.clone())
        .post(&format!("/api/v1/user/keys/{api_id}/regenerate"))
        .add_header("authorization", bearer(session_id))
        .await;

    res.assert_status_ok();
    let key = res.json::<Value>()["message"]
        .as_str()
        .expect("the new key is returned")
        .to_owned();
    assert!(key.starts_with("GRAD"), "{key}");
    let statements = all_statements(conn.into_transaction_log());
    let update = statements
        .iter()
        .find(|statement| statement.sql.starts_with("UPDATE \"api\""))
        .expect("the key row is updated");
    let stored = update.values.clone().expect("update has values").0;
    assert!(
        !stored.contains(&SqlValue::String(Some("old-hash".into()))),
        "{stored:?}"
    );
    assert!(
        statements
            .iter()
            .all(|statement| !statement.sql.starts_with("INSERT INTO \"api\""))
    );
}

#[tokio::test]
async fn regenerating_revoked_api_key_is_refused_with_400_and_does_not_write_to_api_table() {
    let session_id = SessionId::now_v7();
    let api_id = ApiId::now_v7();
    let revoked = api::Model {
        revoked_at: Some(gradient_fixtures::test_date()),
        ..api_key_of_test_user(api_id)
    };
    let conn = with_auth(mock_db(), session_id)
        .append_query_results([vec![revoked]])
        .into_connection();

    let res = make_test_server(conn.clone())
        .post(&format!("/api/v1/user/keys/{api_id}/regenerate"))
        .add_header("authorization", bearer(session_id))
        .await;

    res.assert_status(StatusCode::BAD_REQUEST);
    assert!(
        all_statements(conn.into_transaction_log())
            .iter()
            .all(|statement| !statement.sql.starts_with("UPDATE \"api\""))
    );
}

fn team_api_key_of_test_user(id: ApiId) -> api::Model {
    api::Model {
        team: Some(gradient_fixtures::ids::team_id()),
        key: gradient_db::api_keys::team_key_verifier(&"c".repeat(64)),
        permission: mask_from(&[Permission::ViewProject, Permission::ManageWorkers]),
        ..api_key_of_test_user(id)
    }
}

#[tokio::test]
async fn team_key_issuance_stores_tag_and_pin_for_team_admin_or_native_superuser() {
    for owner in [user(), superuser()] {
        let session_id = SessionId::now_v7();
        let row = team_api_key_of_test_user(ApiId::now_v7());
        let mut db = with_auth_as(mock_db(), session_id, owner.clone())
            .append_query_results([Vec::<api::Model>::new()])
            .append_query_results([vec![team()]]);
        if !owner.superuser {
            db = db.append_query_results([vec![team_member(TeamRole::Admin)]]);
        }
        db = db
            .append_query_results([vec![owner.clone()]])
            .append_query_results([vec![live_session(session_id)]])
            .append_query_results([vec![team()]])
            .append_query_results([vec![owner.clone()]]);
        if !owner.superuser {
            db = db.append_query_results([vec![team_member(TeamRole::Admin)]]);
        }
        let conn = db
            .append_query_results([vec![row]])
            .append_exec_results([exec_ok()])
            .into_connection();
        let res = make_test_server(conn.clone())
            .post("/api/v1/user/keys")
            .add_header("authorization", bearer(session_id))
            .json(&json!({
                "name": "deploy", "team": "platform", "permissions": ["manageWorkers"],
                "expires_in_days": 7, "allowed_ips": ["192.0.2.0/24"]
            }))
            .await;
        res.assert_status_ok();
        let body: Value = res.json();
        let raw = body["message"]
            .as_str()
            .unwrap()
            .strip_prefix("GTEAM")
            .unwrap();
        assert_eq!(raw.len(), 64);
        let statements = all_statements(conn.into_transaction_log());
        let parent_lock = statements
            .iter()
            .position(|s| s.sql.contains("FROM \"team\"") && s.sql.contains("FOR KEY SHARE"))
            .unwrap();
        let user_lock = statements
            .iter()
            .position(|s| s.sql.contains("FROM \"user\"") && s.sql.contains("FOR UPDATE"))
            .unwrap();
        let insert_position = statements
            .iter()
            .position(|s| s.sql.starts_with("INSERT INTO \"api\""))
            .unwrap();
        assert!(user_lock < parent_lock && parent_lock < insert_position);
        if !owner.superuser {
            let membership_lock = statements
                .iter()
                .rposition(|s| s.sql.contains("FROM \"team_user\"") && s.sql.contains("FOR SHARE"))
                .unwrap();
            assert!(parent_lock < membership_lock && membership_lock < insert_position);
        }
        let insert = statements
            .iter()
            .find(|s| s.sql.starts_with("INSERT INTO \"api\""))
            .unwrap();
        let stored = &insert.values.as_ref().unwrap().0;
        assert!(stored.contains(&SqlValue::String(Some(format!(
            "team:{}",
            gradient_web::authorization::hash_api_key(raw)
        )))));
        assert!(stored.contains(&SqlValue::Uuid(Some(
            gradient_fixtures::ids::team_id().into_inner()
        ))));
        assert!(stored.contains(&SqlValue::BigInt(Some(mask_from(&[
            Permission::ViewProject,
            Permission::ManageWorkers
        ])))));
        assert!(insert.sql.contains("\"allowed_ips\""));
        assert!(insert.sql.contains("\"expires_at\""));
    }
}

#[tokio::test]
async fn team_issuance_rejects_other_pins_cache_rights_and_server_wide_permissions() {
    for body in [
        json!({"name": "deploy", "team": "platform", "project": "test-project", "permissions": ["manageWorkers"]}),
        json!({"name": "deploy", "team": "platform", "cache": "test-cache", "permissions": ["manageWorkers"]}),
        json!({"name": "deploy", "team": "platform", "cache_permissions": ["readStore"], "permissions": ["manageWorkers"]}),
        json!({"name": "deploy", "team": "platform", "permissions": ["createProject"]}),
        json!({"name": "deploy", "team": "platform", "permissions": ["readSuperuser"]}),
        json!({"name": "deploy", "team": "platform", "permissions": ["writeSuperuser"]}),
        json!({"name": "deploy", "team": "platform", "permissions": []}),
        json!({"name": "deploy", "team": " ", "permissions": ["manageWorkers"]}),
    ] {
        let session_id = SessionId::now_v7();
        let conn = with_auth_as(mock_db(), session_id, superuser())
            .append_query_results([Vec::<api::Model>::new()])
            .append_query_results([vec![team()]])
            .into_connection();
        let res = make_test_server(conn.clone())
            .post("/api/v1/user/keys")
            .add_header("authorization", bearer(session_id))
            .json(&body)
            .await;
        res.assert_status(StatusCode::BAD_REQUEST);
        assert!(
            all_statements(conn.into_transaction_log())
                .iter()
                .all(|s| !s.sql.starts_with("INSERT INTO \"api\"")
                    && !s.sql.starts_with("UPDATE \"api\"")),
            "{body}"
        );
    }
}

#[tokio::test]
async fn a_team_member_or_nonmember_cannot_issue_a_team_key() {
    for role in [Some(TeamRole::Member), None] {
        let (db, session_id) = signed_in_owner_without_key_named_like_request();
        let conn = db
            .append_query_results([vec![team()]])
            .append_query_results([role.map(team_member).into_iter().collect::<Vec<_>>()])
            .into_connection();
        let res = make_test_server(conn.clone())
            .post("/api/v1/user/keys")
            .add_header("authorization", bearer(session_id))
            .json(&json!({"name": "deploy", "team": "platform", "permissions": ["manageWorkers"]}))
            .await;
        res.assert_status(StatusCode::FORBIDDEN);
        assert!(
            all_statements(conn.into_transaction_log())
                .iter()
                .all(|s| !s.sql.starts_with("INSERT INTO \"api\""))
        );
    }
}

#[tokio::test]
async fn team_issuance_and_regeneration_recheck_live_authority_under_the_user_row_lock() {
    for operation in ["create", "regenerate"] {
        for change in ["demoted", "removed", "superuser-removed", "session-removed"] {
            let session_id = SessionId::now_v7();
            let key = team_api_key_of_test_user(ApiId::now_v7());
            let owner = if change == "superuser-removed" {
                superuser()
            } else {
                user()
            };
            let mut db = with_auth_as(mock_db(), session_id, owner.clone());
            db = if operation == "create" {
                db.append_query_results([Vec::<api::Model>::new()])
                    .append_query_results([vec![team()]])
            } else {
                db.append_query_results([vec![key.clone()]])
            };
            if !owner.superuser {
                db = db.append_query_results([vec![team_member(TeamRole::Admin)]]);
            }
            db = db.append_query_results([vec![user()]]);
            db = if change == "session-removed" {
                db.append_query_results([Vec::<session::Model>::new()])
            } else {
                db = db
                    .append_query_results([vec![live_session(session_id)]])
                    .append_query_results([vec![team()]]);
                if operation == "regenerate" {
                    db = db.append_query_results([vec![key.clone()]]);
                }
                db.append_query_results([vec![user()]])
                    .append_query_results([if change == "demoted" {
                        vec![team_member(TeamRole::Member)]
                    } else {
                        Vec::new()
                    }])
            };
            let conn = db.into_connection();
            let server = make_test_server(conn.clone());
            let res = if operation == "create" {
                server.post("/api/v1/user/keys")
                    .add_header("authorization", bearer(session_id))
                    .json(&json!({"name": "deploy", "team": "platform", "permissions": ["manageWorkers"]}))
                    .await
            } else {
                server
                    .post(&format!("/api/v1/user/keys/{}/regenerate", key.id))
                    .add_header("authorization", bearer(session_id))
                    .await
            };
            res.assert_status(if change == "session-removed" {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::FORBIDDEN
            });
            drop(server);
            let statements = all_statements(conn.into_transaction_log());
            assert!(statements.iter().any(|s| s.sql.contains("FOR UPDATE")));
            if change != "session-removed" {
                let user_lock = statements
                    .iter()
                    .position(|s| s.sql.contains("FROM \"user\"") && s.sql.contains("FOR UPDATE"))
                    .unwrap();
                let team_lock = statements
                    .iter()
                    .position(|s| {
                        s.sql.contains("FROM \"team\"") && s.sql.contains("FOR KEY SHARE")
                    })
                    .unwrap();
                let member_lock = statements
                    .iter()
                    .rposition(|s| {
                        s.sql.contains("FROM \"team_user\"") && s.sql.contains("FOR SHARE")
                    })
                    .unwrap();
                assert!(user_lock < team_lock && team_lock < member_lock);
                if operation == "regenerate" {
                    let key_lock = statements
                        .iter()
                        .position(|s| {
                            s.sql.contains("FROM \"api\"") && s.sql.contains("FOR UPDATE")
                        })
                        .unwrap();
                    assert!(team_lock < key_lock && key_lock < member_lock);
                }
            }
            assert!(
                statements
                    .iter()
                    .all(|s| !s.sql.starts_with("INSERT INTO \"api\"")
                        && !s.sql.starts_with("UPDATE \"api\"")),
                "{operation}: {change}"
            );
        }
    }
}

#[tokio::test]
async fn every_supplied_team_patch_and_every_pin_patch_on_a_team_key_is_refused_without_writes() {
    for pinned in [false, true] {
        for body in [
            json!({"team": null}),
            json!({"team": "platform"}),
            json!({"team": "other"}),
        ]
        .into_iter()
        .chain(if pinned {
            vec![
                json!({"project": null}),
                json!({"cache": null}),
                json!({"project": "test-project"}),
                json!({"cache": "test-cache"}),
            ]
        } else {
            Vec::new()
        }) {
            let session_id = SessionId::now_v7();
            let id = ApiId::now_v7();
            let key = if pinned {
                team_api_key_of_test_user(id)
            } else {
                api_key_of_test_user(id)
            };
            let conn = with_auth(mock_db(), session_id)
                .append_query_results([vec![key]])
                .into_connection();
            let res = make_test_server(conn.clone())
                .patch(&format!("/api/v1/user/keys/{id}"))
                .add_header("authorization", bearer(session_id))
                .json(&body)
                .await;
            res.assert_status(StatusCode::BAD_REQUEST);
            assert!(
                all_statements(conn.into_transaction_log())
                    .iter()
                    .all(|s| !s.sql.starts_with("UPDATE \"api\"")),
                "{pinned}: {body}"
            );
        }
    }
}

#[tokio::test]
async fn a_team_admin_edits_name_permissions_and_ips_without_changing_the_pin() {
    let session_id = SessionId::now_v7();
    let id = ApiId::now_v7();
    let updated = api::Model {
        name: "renamed".into(),
        permission: mask_from(&[Permission::ViewProject, Permission::ManageWebhooks]),
        allowed_ips: Some(vec!["192.0.2.0/24".into()]),
        ..team_api_key_of_test_user(id)
    };
    let conn = with_auth(mock_db(), session_id)
        .append_query_results([vec![team_api_key_of_test_user(id)]])
        .append_query_results([vec![user()]])
        .append_query_results([vec![live_session(session_id)]])
        .append_query_results([vec![team()]])
        .append_query_results([vec![team_api_key_of_test_user(id)]])
        .append_query_results([vec![user()]])
        .append_query_results([Vec::<api::Model>::new()])
        .append_query_results([vec![team_member(TeamRole::Admin)]])
        .append_query_results([vec![updated.clone()]])
        .append_query_results([vec![audit_log::Model {
            id: AuditLogId::now_v7(),
            ..Default::default()
        }]])
        .append_query_results([vec![team()]])
        .append_exec_results([exec_ok()])
        .into_connection();
    let res = make_test_server(conn.clone())
        .patch(&format!("/api/v1/user/keys/{id}"))
        .add_header("authorization", bearer(session_id))
        .json(
            &json!({"name": "renamed", "permissions": ["manageWebhooks"],
                     "cache_permissions": [], "allowed_ips": ["192.0.2.0/24"]}),
        )
        .await;
    res.assert_status_ok();
    let body: Value = res.json();
    assert_eq!(body["message"]["team"], "platform");
    assert_eq!(body["message"]["name"], "renamed");
    assert_eq!(body["message"]["allowed_ips"], json!(["192.0.2.0/24"]));
    assert_eq!(
        body["message"]["permissions"],
        json!(["viewProject", "manageWebhooks"])
    );
    assert_eq!(body["message"]["cache_permissions"], json!([]));
    let statements = all_statements(conn.into_transaction_log());
    let user_lock = statements
        .iter()
        .position(|s| s.sql.contains("FROM \"user\"") && s.sql.contains("FOR UPDATE"))
        .unwrap();
    let team_lock = statements
        .iter()
        .position(|s| s.sql.contains("FROM \"team\"") && s.sql.contains("FOR KEY SHARE"))
        .unwrap();
    let key_lock = statements
        .iter()
        .position(|s| s.sql.contains("FROM \"api\"") && s.sql.contains("FOR UPDATE"))
        .unwrap();
    let member_lock = statements
        .iter()
        .rposition(|s| s.sql.contains("FROM \"team_user\"") && s.sql.contains("FOR SHARE"))
        .unwrap();
    let update_position = statements
        .iter()
        .position(|s| s.sql.starts_with("UPDATE \"api\""))
        .unwrap();
    let audit_position = statements
        .iter()
        .position(|s| s.sql.starts_with("INSERT INTO \"audit_log\""))
        .unwrap();
    let pin_names_position = statements
        .iter()
        .rposition(|s| s.sql.contains("FROM \"team\""))
        .unwrap();
    assert!(update_position < audit_position && audit_position < pin_names_position);
    assert!(
        user_lock < team_lock
            && team_lock < key_lock
            && key_lock < member_lock
            && member_lock < update_position
    );
    let update = statements
        .iter()
        .find(|s| s.sql.starts_with("UPDATE \"api\""))
        .unwrap();
    assert!(!update.sql.contains("\"team\" ="));
    assert!(
        update
            .values
            .as_ref()
            .unwrap()
            .0
            .contains(&SqlValue::BigInt(Some(updated.permission)))
    );
}

#[tokio::test]
async fn team_key_edits_still_require_authority_and_cannot_grant_server_or_cache_rights() {
    for (body, role, status) in [
        (
            json!({"name": "deploy"}),
            Some(TeamRole::Member),
            StatusCode::FORBIDDEN,
        ),
        (json!({"name": "deploy"}), None, StatusCode::FORBIDDEN),
        (
            json!({"permissions": ["readSuperuser"]}),
            Some(TeamRole::Admin),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"cache_permissions": ["readStore"]}),
            Some(TeamRole::Admin),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let session_id = SessionId::now_v7();
        let id = ApiId::now_v7();
        let conn = with_auth(mock_db(), session_id)
            .append_query_results([vec![team_api_key_of_test_user(id)]])
            .append_query_results([vec![user()]])
            .append_query_results([vec![live_session(session_id)]])
            .append_query_results([vec![team()]])
            .append_query_results([vec![team_api_key_of_test_user(id)]])
            .append_query_results([vec![user()]])
            .append_query_results([role.map(team_member).into_iter().collect::<Vec<_>>()])
            .into_connection();
        let res = make_test_server(conn.clone())
            .patch(&format!("/api/v1/user/keys/{id}"))
            .add_header("authorization", bearer(session_id))
            .json(&body)
            .await;
        res.assert_status(status);
        assert!(
            all_statements(conn.into_transaction_log())
                .iter()
                .all(|s| !s.sql.starts_with("UPDATE \"api\""))
        );
    }
}

#[tokio::test]
async fn team_metadata_resolves_the_pin_and_never_silently_reports_missing_team_as_unpinned() {
    for exists in [true, false] {
        let session_id = SessionId::now_v7();
        let db = with_auth(mock_db(), session_id)
            .append_query_results([vec![team_api_key_of_test_user(ApiId::now_v7())]])
            .append_query_results([if exists { vec![team()] } else { Vec::new() }]);
        let res = make_test_server(db.into_connection())
            .get("/api/v1/user/keys")
            .add_header("authorization", bearer(session_id))
            .await;
        if exists {
            res.assert_status_ok();
            assert_eq!(res.json::<Value>()["message"][0]["team"], "platform");
        } else {
            res.assert_status(StatusCode::NOT_FOUND);
        }
    }
}

#[tokio::test]
async fn team_key_reach_contains_only_the_pinned_team_and_current_authority() {
    for (owner, role, permissions) in [
        (
            user(),
            Some(TeamRole::Admin),
            json!(["manageWorkers", "manageWebhooks"]),
        ),
        (user(), Some(TeamRole::Member), json!(["manageWorkers"])),
        (user(), None, json!([])),
        (
            superuser(),
            Some(TeamRole::Member),
            json!(["manageWorkers"]),
        ),
        (superuser(), None, json!([])),
    ] {
        let session_id = SessionId::now_v7();
        let key = api::Model {
            permission: mask_from(&[
                Permission::ViewProject,
                Permission::ManageWorkers,
                Permission::ManageWebhooks,
                Permission::ManageMembers,
                Permission::CreateProject,
            ]),
            ..team_api_key_of_test_user(ApiId::now_v7())
        };
        let conn = with_auth_as(mock_db(), session_id, owner)
            .append_query_results([vec![key.clone()]])
            .append_query_results([vec![team()]])
            .append_query_results([role.map(team_member).into_iter().collect::<Vec<_>>()])
            .into_connection();
        let res = make_test_server(conn.clone())
            .get(&format!("/api/v1/user/keys/{}/reach", key.id))
            .add_header("authorization", bearer(session_id))
            .await;
        res.assert_status_ok();
        assert_eq!(
            res.json::<Value>()["message"],
            json!({
                "projects": [], "caches": [], "create_project": false,
                "team": {"name": "platform", "display_name": "Platform", "permissions": permissions}
            })
        );
        assert!(
            all_statements(conn.into_transaction_log())
                .iter()
                .all(|s| !s.sql.contains("FROM \"project\"") && !s.sql.contains("FROM \"cache\""))
        );
    }
}

#[tokio::test]
async fn regenerating_a_team_key_preserves_tag_pin_permissions_expiry_and_ips() {
    let session_id = SessionId::now_v7();
    let key = api::Model {
        expires_at: Some(gradient_types::now() + chrono::Duration::days(7)),
        allowed_ips: Some(vec!["192.0.2.0/24".into()]),
        ..team_api_key_of_test_user(ApiId::now_v7())
    };
    let current = api::Model {
        name: "changed-before-lock".into(),
        permission: mask_from(&[Permission::ViewProject, Permission::ManageWebhooks]),
        expires_at: Some(gradient_types::now() + chrono::Duration::days(14)),
        allowed_ips: Some(vec!["198.51.100.0/24".into()]),
        ..key.clone()
    };
    let conn = with_auth(mock_db(), session_id)
        .append_query_results([vec![key.clone()]])
        .append_query_results([vec![team_member(TeamRole::Admin)]])
        .append_query_results([vec![user()]])
        .append_query_results([vec![live_session(session_id)]])
        .append_query_results([vec![team()]])
        .append_query_results([vec![current.clone()]])
        .append_query_results([vec![user()]])
        .append_query_results([vec![team_member(TeamRole::Admin)]])
        .append_query_results([vec![current]])
        .append_exec_results([exec_ok()])
        .into_connection();
    let res = make_test_server(conn.clone())
        .post(&format!("/api/v1/user/keys/{}/regenerate", key.id))
        .add_header("authorization", bearer(session_id))
        .await;
    res.assert_status_ok();
    let body: Value = res.json();
    let raw = body["message"]
        .as_str()
        .unwrap()
        .strip_prefix("GTEAM")
        .unwrap();
    let statements = all_statements(conn.into_transaction_log());
    assert!(
        statements
            .iter()
            .all(|s| !s.sql.starts_with("INSERT INTO \"api\""))
    );
    let team_lock = statements
        .iter()
        .position(|s| s.sql.contains("FROM \"team\"") && s.sql.contains("FOR KEY SHARE"))
        .unwrap();
    let key_lock = statements
        .iter()
        .position(|s| s.sql.contains("FROM \"api\"") && s.sql.contains("FOR UPDATE"))
        .unwrap();
    let member_lock = statements
        .iter()
        .rposition(|s| s.sql.contains("FROM \"team_user\"") && s.sql.contains("FOR SHARE"))
        .unwrap();
    let update_position = statements
        .iter()
        .position(|s| s.sql.starts_with("UPDATE \"api\""))
        .unwrap();
    assert!(team_lock < key_lock && key_lock < member_lock && member_lock < update_position);
    let update = statements
        .iter()
        .find(|s| s.sql.starts_with("UPDATE \"api\""))
        .unwrap();
    assert!(
        update
            .values
            .as_ref()
            .unwrap()
            .0
            .contains(&SqlValue::String(Some(format!(
                "team:{}",
                gradient_web::authorization::hash_api_key(raw)
            ))))
    );
    for field in [
        "name",
        "team",
        "permission",
        "cache_permission",
        "expires_at",
        "allowed_ips",
    ] {
        assert!(
            !update.sql.contains(&format!("\"{field}\" =")),
            "{field}: {}",
            update.sql
        );
    }
}

#[tokio::test]
async fn team_regeneration_refuses_a_key_that_expires_while_waiting_for_membership() {
    use gradient_entity::{team, team_user, user};
    use gradient_fixtures::database::TestDatabase;
    use sea_orm::{
        ActiveModelTrait, EntityTrait, IntoActiveModel, QuerySelect, Set, TransactionTrait,
    };
    use std::future::IntoFuture;
    use std::time::Duration;

    let database = TestDatabase::create().await;
    let db = database.connection();
    gradient_db::rows::insert::<user::Entity, _>(&db, user())
        .await
        .expect("owner is inserted");
    gradient_db::rows::insert::<team::Entity, _>(&db, team())
        .await
        .expect("team is inserted");
    let membership =
        gradient_db::rows::insert::<team_user::Entity, _>(&db, team_member(TeamRole::Admin))
            .await
            .expect("Admin membership is inserted");
    let session_id = SessionId::now_v7();
    gradient_db::rows::insert::<session::Entity, _>(&db, live_session(session_id))
        .await
        .expect("session is inserted");
    let key = gradient_db::rows::insert::<api::Entity, _>(
        &db,
        team_api_key_of_test_user(ApiId::now_v7()),
    )
    .await
    .expect("team key is inserted");
    let key_blocker = db.begin().await.expect("key blocker starts");
    api::Entity::find_by_id(key.id)
        .lock_exclusive()
        .one(&key_blocker)
        .await
        .expect("key is locked")
        .expect("key exists");
    let server = make_test_server(db.clone());
    let mut request = Box::pin(
        server
            .post(&format!("/api/v1/user/keys/{}/regenerate", key.id))
            .add_header("authorization", bearer(session_id))
            .into_future(),
    );
    let waiting = format!(
        "SELECT query FROM pg_stat_activity WHERE datname = '{}' \
         AND wait_event_type = 'Lock' AND query LIKE '%FROM \"api\"%' \
         AND query LIKE '%FOR UPDATE%'",
        database.name()
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                biased;
                response = &mut request => panic!("regeneration finished before key wait: {response:?}"),
                rows = database.texts(&waiting) => if !rows.is_empty() { break; },
            }
        }
    })
    .await
    .expect("regeneration waits for its key after preflight");
    let member_blocker = db.begin().await.expect("membership blocker starts");
    team_user::Entity::find_by_id(membership.id)
        .lock_exclusive()
        .one(&member_blocker)
        .await
        .expect("membership is locked")
        .expect("membership exists");
    let expires_at = gradient_types::now() + chrono::Duration::seconds(3);
    let mut expiring = key.clone().into_active_model();
    expiring.expires_at = Set(Some(expires_at));
    let expiring = expiring.update(&key_blocker).await.expect("expiry is set");
    let expires_at = expiring.expires_at.expect("key has an expiry");
    key_blocker.commit().await.expect("key blocker releases");
    let waiting = format!(
        "SELECT query FROM pg_stat_activity WHERE datname = '{}' \
         AND wait_event_type = 'Lock' AND query LIKE '%FROM \"team_user\"%' \
         AND query LIKE '%FOR SHARE%'",
        database.name()
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                biased;
                response = &mut request => panic!("regeneration finished before membership wait: {response:?}"),
                rows = database.texts(&waiting) => if !rows.is_empty() { break; },
            }
        }
    })
    .await
    .expect("regeneration waits for membership");
    assert!(
        gradient_types::now() < expires_at,
        "key is still usable at the membership wait"
    );
    tokio::time::sleep(
        (expires_at - gradient_types::now())
            .to_std()
            .unwrap_or_default()
            + Duration::from_millis(1),
    )
    .await;
    assert!(gradient_types::now() >= expires_at);
    member_blocker
        .commit()
        .await
        .expect("membership blocker releases");
    tokio::time::timeout(Duration::from_secs(5), request)
        .await
        .expect("regeneration finishes after membership releases")
        .assert_status(StatusCode::BAD_REQUEST);
    let unchanged = database
        .find::<api::Entity>(key.id)
        .await
        .expect("key remains");
    assert_eq!(unchanged.key, key.key);
    assert_eq!(unchanged.expires_at, Some(expires_at));
    drop(server);
    database.finish().await;
}

#[tokio::test]
async fn team_regeneration_preserves_native_managed_revoked_and_expired_guards() {
    for (change, status) in [
        ("managed", StatusCode::FORBIDDEN),
        ("revoked", StatusCode::BAD_REQUEST),
        ("expired", StatusCode::BAD_REQUEST),
    ] {
        let session_id = SessionId::now_v7();
        let mut key = team_api_key_of_test_user(ApiId::now_v7());
        match change {
            "managed" => key.managed = true,
            "revoked" => key.revoked_at = Some(gradient_fixtures::test_date()),
            "expired" => key.expires_at = Some(gradient_fixtures::test_date()),
            _ => unreachable!(),
        }
        let conn = with_auth(mock_db(), session_id)
            .append_query_results([vec![key.clone()]])
            .into_connection();
        let res = make_test_server(conn.clone())
            .post(&format!("/api/v1/user/keys/{}/regenerate", key.id))
            .add_header("authorization", bearer(session_id))
            .await;
        res.assert_status(status);
        assert!(
            all_statements(conn.into_transaction_log())
                .iter()
                .all(|s| !s.sql.starts_with("UPDATE \"api\""))
        );
    }
}

#[tokio::test]
async fn team_patch_and_regeneration_lock_the_current_key_and_refuse_state_or_scope_changes() {
    for operation in ["patch", "regenerate"] {
        for change in [
            "managed",
            "other-team",
            "unpin",
            "other-owner",
            "missing",
            "revoked",
            "expired",
            "ordinary-adopted",
        ] {
            if operation == "patch" && matches!(change, "revoked" | "expired" | "ordinary-adopted")
            {
                continue;
            }
            let session_id = SessionId::now_v7();
            let key = if change == "ordinary-adopted" {
                api_key_of_test_user(ApiId::now_v7())
            } else {
                team_api_key_of_test_user(ApiId::now_v7())
            };
            let mut current = key.clone();
            let status = match change {
                "managed" | "ordinary-adopted" => {
                    if change == "ordinary-adopted" {
                        current = team_api_key_of_test_user(key.id);
                    }
                    current.managed = true;
                    StatusCode::FORBIDDEN
                }
                "other-team" => {
                    current.team = Some(TeamId::now_v7());
                    StatusCode::BAD_REQUEST
                }
                "unpin" => {
                    current.team = None;
                    StatusCode::BAD_REQUEST
                }
                "other-owner" => {
                    current.owned_by = UserId::now_v7();
                    StatusCode::NOT_FOUND
                }
                "missing" => StatusCode::NOT_FOUND,
                "revoked" => {
                    current.revoked_at = Some(gradient_fixtures::test_date());
                    StatusCode::BAD_REQUEST
                }
                "expired" => {
                    current.expires_at = Some(gradient_fixtures::test_date());
                    StatusCode::BAD_REQUEST
                }
                _ => unreachable!(),
            };
            let mut db = with_auth(mock_db(), session_id).append_query_results([vec![key.clone()]]);
            if operation == "regenerate" && key.team.is_some() {
                db = db.append_query_results([vec![team_member(TeamRole::Admin)]]);
            }
            db = db
                .append_query_results([vec![user()]])
                .append_query_results([vec![live_session(session_id)]]);
            if key.team.is_some() {
                db = db.append_query_results([vec![team()]]);
            }
            let conn = db
                .append_query_results([if change == "missing" {
                    Vec::new()
                } else {
                    vec![current]
                }])
                .into_connection();
            let server = make_test_server(conn.clone());
            let res = if operation == "patch" {
                server
                    .patch(&format!("/api/v1/user/keys/{}", key.id))
                    .add_header("authorization", bearer(session_id))
                    .json(&json!({"name": "deploy"}))
                    .await
            } else {
                server
                    .post(&format!("/api/v1/user/keys/{}/regenerate", key.id))
                    .add_header("authorization", bearer(session_id))
                    .await
            };
            res.assert_status(status);
            drop(server);
            let statements = all_statements(conn.into_transaction_log());
            let user_lock = statements
                .iter()
                .position(|s| s.sql.contains("FROM \"user\"") && s.sql.contains("FOR UPDATE"))
                .unwrap();
            let key_lock = statements
                .iter()
                .position(|s| s.sql.contains("FROM \"api\"") && s.sql.contains("FOR UPDATE"))
                .unwrap();
            assert!(user_lock < key_lock);
            if key.team.is_some() {
                let team_lock = statements
                    .iter()
                    .position(|s| {
                        s.sql.contains("FROM \"team\"") && s.sql.contains("FOR KEY SHARE")
                    })
                    .unwrap();
                assert!(user_lock < team_lock && team_lock < key_lock);
            }
            assert!(
                statements
                    .iter()
                    .all(|s| !s.sql.starts_with("UPDATE \"api\"")),
                "{operation}: {change}"
            );
        }
    }
}

#[tokio::test]
async fn a_team_key_ip_only_patch_preserves_concurrently_changed_name_and_permissions() {
    let session_id = SessionId::now_v7();
    let initial = team_api_key_of_test_user(ApiId::now_v7());
    let current = api::Model {
        name: "changed-before-lock".into(),
        permission: mask_from(&[Permission::ViewProject, Permission::ManageWebhooks]),
        ..initial.clone()
    };
    let updated = api::Model {
        allowed_ips: Some(vec!["192.0.2.0/24".into()]),
        ..current.clone()
    };
    let conn = with_auth(mock_db(), session_id)
        .append_query_results([vec![initial.clone()]])
        .append_query_results([vec![user()]])
        .append_query_results([vec![live_session(session_id)]])
        .append_query_results([vec![team()]])
        .append_query_results([vec![current.clone()]])
        .append_query_results([vec![user()]])
        .append_query_results([vec![team_member(TeamRole::Admin)]])
        .append_query_results([vec![updated]])
        .append_query_results([vec![audit_log::Model {
            id: AuditLogId::now_v7(),
            ..Default::default()
        }]])
        .append_query_results([vec![team()]])
        .append_exec_results([exec_ok()])
        .into_connection();
    let res = make_test_server(conn.clone())
        .patch(&format!("/api/v1/user/keys/{}", initial.id))
        .add_header("authorization", bearer(session_id))
        .json(&json!({"allowed_ips": ["192.0.2.0/24"]}))
        .await;
    res.assert_status_ok();
    let body: Value = res.json();
    assert_eq!(body["message"]["name"], "changed-before-lock");
    assert_eq!(body["message"]["allowed_ips"], json!(["192.0.2.0/24"]));
    assert_eq!(
        body["message"]["permissions"],
        json!(["viewProject", "manageWebhooks"])
    );
    let statements = all_statements(conn.into_transaction_log());
    let update_position = statements
        .iter()
        .position(|s| s.sql.starts_with("UPDATE \"api\""))
        .unwrap();
    let audit_position = statements
        .iter()
        .position(|s| s.sql.starts_with("INSERT INTO \"audit_log\""))
        .unwrap();
    let pin_names_position = statements
        .iter()
        .rposition(|s| s.sql.contains("FROM \"team\""))
        .unwrap();
    assert!(update_position < audit_position && audit_position < pin_names_position);
    let update = statements
        .iter()
        .find(|s| s.sql.starts_with("UPDATE \"api\""))
        .unwrap();
    assert!(update.sql.contains("\"allowed_ips\" ="));
    for field in ["name", "permission", "cache_permission", "managed", "team"] {
        assert!(
            !update.sql.contains(&format!("\"{field}\" =")),
            "{field}: {}",
            update.sql
        );
    }
}

#[tokio::test]
async fn revoked_and_expired_team_keys_have_no_usable_reach_permissions() {
    let initial = team_api_key_of_test_user(ApiId::now_v7());
    for key in [
        api::Model {
            revoked_at: Some(gradient_fixtures::test_date()),
            ..initial.clone()
        },
        api::Model {
            expires_at: Some(gradient_fixtures::test_date()),
            ..initial
        },
    ] {
        let session_id = SessionId::now_v7();
        let res = make_test_server(
            with_auth(mock_db(), session_id)
                .append_query_results([vec![key.clone()]])
                .append_query_results([vec![team()]])
                .append_query_results([vec![team_member(TeamRole::Admin)]])
                .into_connection(),
        )
        .get(&format!("/api/v1/user/keys/{}/reach", key.id))
        .add_header("authorization", bearer(session_id))
        .await;
        res.assert_status_ok();
        assert_eq!(
            res.json::<Value>()["message"]["team"]["permissions"],
            json!([])
        );
    }
}

#[tokio::test]
async fn ordinary_patch_checks_managed_scope_and_owner_in_the_update_without_an_extra_read() {
    for matched in [false, true] {
        let session_id = SessionId::now_v7();
        let initial = api_key_of_test_user(ApiId::now_v7());
        let updated = api::Model {
            allowed_ips: Some(vec!["192.0.2.0/24".into()]),
            ..initial.clone()
        };
        let conn = with_auth(mock_db(), session_id)
            .append_query_results([vec![initial.clone()]])
            .append_query_results([if matched { vec![updated] } else { Vec::new() }])
            .append_exec_results([exec_ok()])
            .into_connection();
        let res = make_test_server(conn.clone())
            .patch(&format!("/api/v1/user/keys/{}", initial.id))
            .add_header("authorization", bearer(session_id))
            .json(&json!({"allowed_ips": ["192.0.2.0/24"]}))
            .await;
        res.assert_status(if matched {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        });
        if matched {
            let body = res.json::<Value>();
            assert!(!body["message"].as_object().unwrap().contains_key("team"));
            assert_eq!(body["message"]["allowed_ips"], json!(["192.0.2.0/24"]));
        }
        let statements = all_statements(conn.into_transaction_log());
        let update = statements
            .iter()
            .find(|s| s.sql.starts_with("UPDATE \"api\""))
            .unwrap();
        let (set_clause, guard) = update.sql.split_once(" WHERE ").unwrap();
        assert!(guard.contains("\"managed\" ="), "{}", update.sql);
        assert!(guard.contains("\"team\" IS NULL"), "{}", update.sql);
        assert!(guard.contains("\"owned_by\" ="), "{}", update.sql);
        for field in ["managed", "team", "owned_by"] {
            assert!(
                !set_clause.contains(&format!("\"{field}\" =")),
                "{}",
                update.sql
            );
        }
        let values = &update.values.as_ref().unwrap().0;
        assert!(values.contains(&SqlValue::Bool(Some(false))));
        assert!(values.contains(&SqlValue::Uuid(Some(
            gradient_fixtures::ids::user_id().into_inner()
        ))));
        assert_eq!(
            statements
                .iter()
                .filter(|s| s.sql.contains("FROM \"api\""))
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn a_missing_parent_team_prevents_key_child_locks_and_writes_even_for_superusers() {
    for operation in ["create", "patch", "regenerate"] {
        let session_id = SessionId::now_v7();
        let key = team_api_key_of_test_user(ApiId::now_v7());
        let mut db = with_auth_as(mock_db(), session_id, superuser());
        db = if operation == "create" {
            db.append_query_results([Vec::<api::Model>::new()])
                .append_query_results([vec![team()]])
        } else {
            db.append_query_results([vec![key.clone()]])
        };
        let conn = db
            .append_query_results([vec![superuser()]])
            .append_query_results([vec![live_session(session_id)]])
            .append_query_results([Vec::<gradient_types::MTeam>::new()])
            .into_connection();
        let server = make_test_server(conn.clone());
        let res = match operation {
            "create" => server.post("/api/v1/user/keys")
                .add_header("authorization", bearer(session_id))
                .json(&json!({"name": "deploy", "team": "platform", "permissions": ["manageWorkers"]})).await,
            "patch" => server.patch(&format!("/api/v1/user/keys/{}", key.id))
                .add_header("authorization", bearer(session_id)).json(&json!({"name": "deploy"})).await,
            "regenerate" => server.post(&format!("/api/v1/user/keys/{}/regenerate", key.id))
                .add_header("authorization", bearer(session_id)).await,
            _ => unreachable!(),
        };
        res.assert_status(StatusCode::NOT_FOUND);
        drop(server);
        let statements = all_statements(conn.into_transaction_log());
        assert!(
            statements
                .iter()
                .any(|s| s.sql.contains("FROM \"team\"") && s.sql.contains("FOR KEY SHARE"))
        );
        assert!(
            statements
                .iter()
                .all(|s| !s.sql.starts_with("UPDATE \"api\"")
                    && !s.sql.starts_with("INSERT INTO \"api\"")
                    && !(s.sql.contains("FROM \"api\"") && s.sql.contains("FOR UPDATE")))
        );
    }
}
