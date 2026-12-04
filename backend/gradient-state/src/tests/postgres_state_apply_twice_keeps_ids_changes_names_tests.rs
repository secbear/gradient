/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::postgres_state_apply_account_identity_tests::TemporaryCredentialsDirectoryAndCryptSecretWithStateApply;
use base64::{Engine, engine::general_purpose};
use gradient_fixtures::database::TestDatabase;
use gradient_fixtures::rows;
use gradient_types::*;
use sea_orm::{ActiveModelTrait, DatabaseConnection, IntoActiveModel, Set, TransactionTrait};
use serde_json::{Value, json};

struct StateFileDeclaredProjectTaskCacheUuids {
    project: ProjectId,
    task: TaskId,
    cache: CacheId,
}

impl StateFileDeclaredProjectTaskCacheUuids {
    fn new() -> Self {
        Self {
            project: ProjectId::now_v7(),
            task: TaskId::now_v7(),
            cache: CacheId::now_v7(),
        }
    }
}

fn build_state_file_json_with_one_admin_user_one_project_one_task_and_one_cache(
    project: &str,
    task: &str,
    cache: &str,
    ids: &StateFileDeclaredProjectTaskCacheUuids,
) -> Value {
    json!({
        "users": {
            "admin": { "username": "admin", "name": "Admin", "email": "admin@x.io" }
        },
        "projects": {
            project: {
                "name": project, "display_name": "ACME", "id": ids.project.to_string(),
                "private_key_file": "k", "public": false, "created_by": "admin"
            }
        },
        "tasks": {
            task: {
                "name": task, "project": project, "display_name": "Web",
                "id": ids.task.to_string(),
                "repository": "https://example.com/acme/web.git", "created_by": "admin"
            }
        },
        "caches": {
            cache: {
                "name": cache, "display_name": "Main", "id": ids.cache.to_string(),
                "signing_key_file": "k", "public": false, "created_by": "admin"
            }
        }
    })
}

async fn create_empty_test_postgres_database_with_built_in_admin_role_row() -> TestDatabase {
    let test_db = TestDatabase::create().await;
    rows::admin_role()
        .into_active_model()
        .insert(&test_db.connection())
        .await
        .unwrap();
    test_db
}

fn create_temp_credentials_dir_with_project_ssh_keys_and_cache_signing_keys(
    projects: &[&str],
    caches: &[&str],
) -> TemporaryCredentialsDirectoryAndCryptSecretWithStateApply {
    let state = TemporaryCredentialsDirectoryAndCryptSecretWithStateApply::new();
    for project in projects {
        state.write_project_private_key(project);
    }
    for cache in caches {
        state.write(
            "cache",
            cache,
            "signing_key",
            &general_purpose::STANDARD.encode([9u8; 64]),
        );
    }
    state
}

async fn apply(
    state: &TemporaryCredentialsDirectoryAndCryptSecretWithStateApply,
    db: &DatabaseConnection,
    config: &Value,
) -> Result<(), String> {
    state
        .apply(db, &config.to_string(), true)
        .await
        .map_err(|e| e.to_string())
}

#[tokio::test]
async fn state_adopts_worker_row_without_rebinding_the_original_registration_receipt() {
    use gradient_db::teams::{worker_registration_receipts, workers};

    const ORIGINAL_VERIFIER: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$dGVzdA";
    // SHA-256 of ORIGINAL_VERIFIER, not of the worker token.
    const ORIGINAL_CREDENTIAL_FINGERPRINT: &str =
        "e2b0689d0ab57d5c48df7d90fa2828cada203c66d950344ffc7bfa26b0def034";

    let test_db = create_empty_test_postgres_database_with_built_in_admin_role_row().await;
    let db = test_db.connection();
    let state = TemporaryCredentialsDirectoryAndCryptSecretWithStateApply::new();
    let mut config = json!({
        "users": { "owner": { "username": "admin", "name": "Admin", "email": "admin@x.io" } },
        "teams": {
            "a": { "name": "team-a", "display_name": "Team A" },
            "b": { "name": "team-b", "display_name": "Team B" }
        }
    });
    state
        .apply_validated(&db, &config.to_string(), true)
        .await
        .unwrap();
    let owner = test_db.rows::<EUser>().await.pop().unwrap();
    let team_a = gradient_db::teams::by_name(&db, "team-a")
        .await
        .unwrap()
        .unwrap();
    let team_b = gradient_db::teams::by_name(&db, "team-b")
        .await
        .unwrap()
        .unwrap();
    let tx = db.begin().await.unwrap();
    let original = workers::register(
        &tx,
        MTeamWorker {
            id: TeamWorkerId::now_v7(),
            team: team_a.id,
            worker_id: "retained-builder".into(),
            token_hash: ORIGINAL_VERIFIER.into(),
            display_name: "Original builder".into(),
            managed: false,
            active: true,
            created_by: Some(owner.id),
            created_at: now(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let receipt = worker_registration_receipts::record(
        &tx,
        ApiId::now_v7(),
        owner.id,
        uuid::Uuid::now_v7(),
        "a".repeat(64),
        ORIGINAL_CREDENTIAL_FINGERPRINT.into(),
        &original,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        worker_registration_receipts::with_worker_by_request(
            &db,
            team_a.id,
            receipt.api_key,
            receipt.request_id,
        )
        .await
        .unwrap(),
        Some((receipt.clone(), Some(original.clone())))
    );

    state.write(
        "worker",
        "retained-builder",
        "token",
        "replacement-worker-token",
    );
    config["workers"] = json!({
        "builder": {
            "worker_id": "retained-builder", "display_name": "Adopted builder",
            "token_file": "k", "team": "team-b"
        }
    });
    state
        .apply_validated(&db, &config.to_string(), true)
        .await
        .unwrap();
    let (frozen, adopted) = worker_registration_receipts::with_worker_by_request(
        &db,
        team_a.id,
        receipt.api_key,
        receipt.request_id,
    )
    .await
    .unwrap()
    .unwrap();
    let adopted = adopted.unwrap();
    assert_eq!(frozen, receipt);
    assert_eq!(frozen.team, team_a.id);
    assert_eq!(frozen.worker, Some(original.id));
    assert_eq!(frozen.worker_id, "retained-builder");
    assert_eq!(
        frozen.credential_fingerprint,
        ORIGINAL_CREDENTIAL_FINGERPRINT
    );
    assert_eq!(adopted.id, original.id);
    assert_eq!(adopted.team, team_b.id);
    assert_eq!(adopted.worker_id, original.worker_id);
    assert!(adopted.managed);
    assert_ne!(adopted.token_hash, original.token_hash);
    #[expect(
        clippy::disallowed_methods,
        reason = "The state test cannot depend on gradient-web, which depends on gradient-state."
    )]
    let verifies = password_auth::verify_password("replacement-worker-token", &adopted.token_hash);
    assert!(verifies.is_ok());
    assert!(test_db.find::<ETeam>(team_a.id).await.is_some());
    assert!(test_db.find::<ETeam>(team_b.id).await.is_some());
    test_db.finish().await;
}

#[tokio::test]
async fn team_api_key_state_apply_and_export_preserve_scope_identity_and_restrictions() {
    let test_db = create_empty_test_postgres_database_with_built_in_admin_role_row().await;
    let db = test_db.connection();
    let state = TemporaryCredentialsDirectoryAndCryptSecretWithStateApply::new();
    let hash = "a".repeat(64);
    state.write("api", "autoscaler", "key", &hash);
    state.write_project_private_key("acme");
    let mut config = json!({
        "users": { "owner-slot": { "username": "admin", "name": "Admin", "email": "admin@x.io" } },
        "teams": { "platform": { "name": "workers", "display_name": "Workers", "members": [{ "user": "ADMIN", "role": "Admin" }] } },
        "api_keys": { "autoscaler": { "name": "autoscaler", "key_file": "k", "owned_by": "ADMIN", "permissions": ["manageWorkers"], "team": "workers" } }
    });
    state
        .apply_validated(&db, &config.to_string(), true)
        .await
        .unwrap();
    let key = test_db.rows::<EApi>().await.pop().unwrap();
    let team = test_db.rows::<ETeam>().await.pop().unwrap();
    assert_eq!(key.team, Some(team.id));
    assert_eq!(key.key, format!("team:{hash}"));
    assert!(key.managed);
    assert_eq!(
        key.permission,
        gradient_types::permissions::Permission::ManageWorkers.bit()
            | gradient_types::permissions::Permission::ViewProject.bit()
    );
    assert!(
        gradient_db::api_keys::by_key_hash(&db, &hash)
            .await
            .unwrap()
            .is_none()
    );
    let exported = crate::export_state(&db).await.unwrap();
    assert_eq!(
        exported.api_keys["autoscaler"].team.as_deref(),
        Some("workers")
    );
    assert!(exported.api_keys["autoscaler"].cache_permissions.is_empty());

    let mut restricted = key.into_active_model();
    restricted.expires_at = Set(Some(now() + chrono::Duration::days(1)));
    restricted.last_used_at = Set(now() - chrono::Duration::minutes(5));
    restricted.allowed_ips = Set(Some(vec!["192.0.2.0/24".into()]));
    let original = restricted.update(&db).await.unwrap();
    let mut reassigned = config.clone();
    reassigned["users"]["bob"] = json!({ "username": "bob", "name": "Bob", "email": "bob@x.io" });
    reassigned["api_keys"]["autoscaler"]["owned_by"] = json!("bob");
    state.write("api", "autoscaler", "key", &"b".repeat(64));
    let error = state
        .apply_validated(&db, &reassigned.to_string(), true)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("another owner"), "{error}");
    assert_eq!(
        test_db.rows::<EApi>().await,
        std::slice::from_ref(&original)
    );
    state.write("api", "autoscaler", "key", &hash);
    let cache = rows::cache_with_id(CacheId::now_v7(), "cache", original.owned_by)
        .into_active_model()
        .insert(&db)
        .await
        .unwrap();
    test_db
        .execute(&format!(
            "CREATE FUNCTION fail_worker_after_key_update() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN \
           IF EXISTS (SELECT 1 FROM api WHERE name = 'autoscaler' AND team IS NULL \
                      AND permission = 0 AND cache_permission = {} AND key = '{hash}') THEN \
             RAISE EXCEPTION 'observed key update before worker failure'; \
           END IF; \
           RAISE EXCEPTION 'key update was not observed'; \
         END; $$; \
         CREATE TRIGGER fail_worker_insert BEFORE INSERT ON team_worker \
         FOR EACH ROW EXECUTE FUNCTION fail_worker_after_key_update();",
            gradient_types::permissions::CachePermission::ReadStore.bit(),
        ))
        .await;
    state.write("worker", "rollback", "token", "worker-token");
    let mut failing = config.clone();
    failing["api_keys"]["autoscaler"]["team"] = Value::Null;
    failing["api_keys"]["autoscaler"]["permissions"] = json!([]);
    failing["api_keys"]["autoscaler"]["cache_permissions"] = json!(["readStore"]);
    failing["workers"] = json!({ "rollback": { "worker_id": "rollback", "display_name": "Rollback", "token_file": "k", "team": "workers" } });
    let error = state
        .apply_validated(&db, &failing.to_string(), true)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("observed key update before worker failure"),
        "{error}"
    );
    assert_eq!(test_db.find::<EApi>(original.id).await.unwrap(), original);
    for (team_pin, project_pin, cache_permissions, permissions, expected_mask) in [
        (None, None, vec!["readStore"], vec![], 0),
        (
            Some("workers"),
            None,
            vec![],
            vec!["manageWorkers"],
            original.permission,
        ),
        (
            None,
            Some("acme"),
            vec![],
            vec!["viewProject"],
            gradient_types::permissions::Permission::ViewProject.bit(),
        ),
    ] {
        if project_pin.is_some() {
            config["projects"] = json!({ "acme": { "name": "acme", "display_name": "ACME", "private_key_file": "k", "public": false, "created_by": "admin" } });
        }
        config["api_keys"]["autoscaler"]["team"] = json!(team_pin);
        config["api_keys"]["autoscaler"]["project"] = json!(project_pin);
        config["api_keys"]["autoscaler"]["cache_permissions"] = json!(cache_permissions);
        config["api_keys"]["autoscaler"]["permissions"] = json!(permissions);
        state
            .apply_validated(&db, &config.to_string(), true)
            .await
            .unwrap();
        let current = test_db.find::<EApi>(original.id).await.unwrap();
        assert_eq!(current.team, team_pin.map(|_| team.id));
        assert_eq!(
            current.key,
            if team_pin.is_some() {
                format!("team:{hash}")
            } else {
                hash.clone()
            }
        );
        assert_eq!(current.project.is_some(), project_pin.is_some());
        assert!(current.cache.is_none());
        assert_eq!(current.permission, expected_mask);
        assert_eq!(
            (
                current.owned_by,
                current.created_at,
                current.last_used_at,
                current.expires_at,
                current.revoked_at,
                &current.allowed_ips,
            ),
            (
                original.owned_by,
                original.created_at,
                original.last_used_at,
                original.expires_at,
                original.revoked_at,
                &original.allowed_ips,
            )
        );
        let exported = crate::export_state(&db).await.unwrap();
        assert_eq!(exported.api_keys["autoscaler"].team.as_deref(), team_pin);
        assert_eq!(
            exported.api_keys["autoscaler"].project.as_deref(),
            project_pin
        );
        assert_eq!(
            exported.api_keys["autoscaler"].cache_permissions,
            cache_permissions
        );
        if !cache_permissions.is_empty() {
            let mut cached = current.into_active_model();
            cached.cache = Set(Some(cache.id));
            cached.update(&db).await.unwrap();
        }
    }
    let mut revoked = test_db
        .find::<EApi>(original.id)
        .await
        .unwrap()
        .into_active_model();
    revoked.revoked_at = Set(Some(now()));
    let revoked_at = revoked.update(&db).await.unwrap().revoked_at;
    state
        .apply_validated(&db, &config.to_string(), true)
        .await
        .unwrap();
    assert_eq!(
        test_db.find::<EApi>(original.id).await.unwrap().revoked_at,
        revoked_at
    );
    assert!(
        !crate::export_state(&db)
            .await
            .unwrap()
            .api_keys
            .contains_key("autoscaler")
    );
    config["api_keys"] = json!({});
    state
        .apply_validated(&db, &config.to_string(), false)
        .await
        .unwrap();
    assert!(test_db.find::<EApi>(original.id).await.is_none());
    test_db.finish().await;
}

#[tokio::test]
async fn state_export_refuses_api_keys_whose_names_collide_across_owners() {
    let test_db = create_empty_test_postgres_database_with_built_in_admin_role_row().await;
    let db = test_db.connection();
    let state = TemporaryCredentialsDirectoryAndCryptSecretWithStateApply::new();
    apply(
        &state,
        &db,
        &json!({
            "users": {
                "alice": { "username": "alice", "name": "Alice", "email": "alice@x.io" },
                "bob": { "username": "bob", "name": "Bob", "email": "bob@x.io" }
            }
        }),
    )
    .await
    .unwrap();
    for (index, owner) in test_db.rows::<EUser>().await.iter().enumerate() {
        MApi {
            id: ApiId::now_v7(),
            owned_by: owner.id,
            name: "automation".into(),
            key: format!("{index:064x}"),
            ..Default::default()
        }
        .into_active_model()
        .insert(&db)
        .await
        .unwrap();
    }
    let error = crate::export_state(&db).await.unwrap_err();
    assert!(error.to_string().contains("automation"), "{error}");
    assert!(error.to_string().contains("multiple owners"), "{error}");
    test_db.finish().await;
}

#[tokio::test]
async fn renaming_project_cache_and_task_with_declared_id_keeps_their_rows_and_ids_when_delete_state_is_enabled()
 {
    let test_db = create_empty_test_postgres_database_with_built_in_admin_role_row().await;
    let db = test_db.connection();
    let ids = StateFileDeclaredProjectTaskCacheUuids::new();
    let state = create_temp_credentials_dir_with_project_ssh_keys_and_cache_signing_keys(
        &["acme", "acme-corp"],
        &["somecache", "some-cache"],
    );

    let before = build_state_file_json_with_one_admin_user_one_project_one_task_and_one_cache(
        "acme",
        "web",
        "somecache",
        &ids,
    );
    apply(&state, &db, &before).await.unwrap();
    let after = build_state_file_json_with_one_admin_user_one_project_one_task_and_one_cache(
        "acme-corp",
        "website",
        "some-cache",
        &ids,
    );
    apply(&state, &db, &after).await.unwrap();

    let projects = test_db.rows::<EProject>().await;
    assert_eq!(projects.len(), 1, "{projects:?}");
    assert_eq!(
        (projects[0].id, projects[0].name.as_str()),
        (ids.project, "acme-corp")
    );
    let tasks = test_db.rows::<ETask>().await;
    assert_eq!(tasks.len(), 1, "{tasks:?}");
    assert_eq!((tasks[0].id, tasks[0].name.as_str()), (ids.task, "website"));
    let caches = test_db.rows::<ECache>().await;
    assert_eq!(caches.len(), 1, "{caches:?}");
    assert_eq!(
        (caches[0].id, caches[0].name.as_str(), caches[0].managed),
        (ids.cache, "some-cache", true)
    );
    test_db.finish().await;
}

#[tokio::test]
async fn cache_rename_with_declared_id_frees_old_name_and_new_entry_gets_new_row() {
    let test_db = create_empty_test_postgres_database_with_built_in_admin_role_row().await;
    let db = test_db.connection();
    let ids = StateFileDeclaredProjectTaskCacheUuids::new();
    let state = create_temp_credentials_dir_with_project_ssh_keys_and_cache_signing_keys(
        &["acme"],
        &["somecache", "some-cache"],
    );

    let before = build_state_file_json_with_one_admin_user_one_project_one_task_and_one_cache(
        "acme",
        "web",
        "somecache",
        &ids,
    );
    apply(&state, &db, &before).await.unwrap();
    let mut after = build_state_file_json_with_one_admin_user_one_project_one_task_and_one_cache(
        "acme",
        "web",
        "some-cache",
        &ids,
    );
    after["caches"]["somecache"] = json!({
        "name": "somecache", "display_name": "Fresh",
        "signing_key_file": "k", "public": false, "created_by": "admin"
    });
    apply(&state, &db, &after).await.unwrap();

    let caches = test_db.rows::<ECache>().await;
    assert_eq!(caches.len(), 2, "{caches:?}");
    let renamed = caches.iter().find(|cache| cache.id == ids.cache).unwrap();
    assert_eq!(renamed.name, "some-cache");
    let fresh = caches.iter().find(|cache| cache.id != ids.cache).unwrap();
    assert_eq!(
        (fresh.name.as_str(), fresh.display_name.as_str()),
        ("somecache", "Fresh")
    );
    test_db.finish().await;
}

#[tokio::test]
async fn apply_fails_for_task_declaring_id_of_task_in_another_project() {
    let test_db = create_empty_test_postgres_database_with_built_in_admin_role_row().await;
    let db = test_db.connection();
    let ids = StateFileDeclaredProjectTaskCacheUuids::new();
    let state = create_temp_credentials_dir_with_project_ssh_keys_and_cache_signing_keys(
        &["acme", "other"],
        &["main"],
    );

    let mut config = build_state_file_json_with_one_admin_user_one_project_one_task_and_one_cache(
        "acme", "web", "main", &ids,
    );
    apply(&state, &db, &config).await.unwrap();
    config["projects"]["other"] = json!({
        "name": "other", "display_name": "Other",
        "private_key_file": "k", "public": false, "created_by": "admin"
    });
    config["tasks"]["web"]["project"] = json!("other");

    let err = apply(&state, &db, &config).await.unwrap_err();

    assert!(err.contains(&ids.task.to_string()), "{err}");
    let tasks = test_db.rows::<ETask>().await;
    assert_eq!(tasks.len(), 1, "{tasks:?}");
    assert_eq!(tasks[0].project, ids.project);
    test_db.finish().await;
}

#[tokio::test]
async fn apply_points_internal_upstream_cache_to_cache_renamed_in_same_apply() {
    let test_db = create_empty_test_postgres_database_with_built_in_admin_role_row().await;
    let db = test_db.connection();
    let ids = StateFileDeclaredProjectTaskCacheUuids::new();
    let renamed_id = CacheId::now_v7();
    let state = create_temp_credentials_dir_with_project_ssh_keys_and_cache_signing_keys(
        &["acme"],
        &["a", "b", "b2"],
    );
    let cache_b = |name: &str| {
        json!({
            "name": name, "display_name": "B", "id": renamed_id.to_string(),
            "signing_key_file": "k", "public": false, "created_by": "admin"
        })
    };

    let mut before = build_state_file_json_with_one_admin_user_one_project_one_task_and_one_cache(
        "acme", "web", "a", &ids,
    );
    before["caches"]["b"] = cache_b("b");
    apply(&state, &db, &before).await.unwrap();
    let mut after = build_state_file_json_with_one_admin_user_one_project_one_task_and_one_cache(
        "acme", "web", "a", &ids,
    );
    after["caches"]["b2"] = cache_b("b2");
    after["caches"]["a"]["upstream_caches"] = json!([{ "type": "internal", "cache_name": "b2" }]);
    apply(&state, &db, &after).await.unwrap();

    let upstreams_of_a: Vec<_> = test_db
        .rows::<ECacheUpstream>()
        .await
        .into_iter()
        .filter(|upstream| upstream.cache == ids.cache)
        .map(|upstream| upstream.upstream_cache)
        .collect();
    assert_eq!(upstreams_of_a, vec![Some(renamed_id)]);
    test_db.finish().await;
}
