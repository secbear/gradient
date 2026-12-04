/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use chrono::NaiveDateTime;
use gradient_types::*;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::{Expr, Query};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DbErr, EntityTrait, ExprTrait,
    IntoActiveModel, QueryFilter, QueryOrder,
};

pub async fn of_user<C: ConnectionTrait>(db: &C, user: UserId) -> Result<Vec<MApi>, DbErr> {
    EApi::find()
        .filter(CApi::OwnedBy.eq(user))
        .order_by_desc(CApi::CreatedAt)
        .all(db)
        .await
}

pub async fn by_owner_and_name<C: ConnectionTrait>(
    db: &C,
    owner: UserId,
    name: &str,
) -> Result<Option<MApi>, DbErr> {
    EApi::find()
        .filter(
            Condition::all()
                .add(CApi::OwnedBy.eq(owner))
                .add(CApi::Name.eq(name)),
        )
        .one(db)
        .await
}

pub async fn other_with_name<C: ConnectionTrait>(
    db: &C,
    owner: UserId,
    name: &str,
    api_key: ApiId,
) -> Result<Option<MApi>, DbErr> {
    EApi::find()
        .filter(
            Condition::all()
                .add(CApi::OwnedBy.eq(owner))
                .add(CApi::Name.eq(name))
                .add(CApi::Id.ne(api_key)),
        )
        .one(db)
        .await
}

pub async fn by_key_hash<C: ConnectionTrait>(
    db: &C,
    key_hash: &str,
) -> Result<Option<MApi>, DbErr> {
    let scoped_alias = Query::select()
        .expr(Expr::val(1))
        .from(gradient_entity::api::Entity)
        .and_where(CApi::Key.eq(team_key_verifier(key_hash)))
        .and_where(CApi::Team.is_not_null())
        .to_owned();
    EApi::find()
        .filter(CApi::Key.eq(key_hash))
        .filter(Expr::exists(scoped_alias).not())
        .one(db)
        .await
}

pub fn team_key_verifier(key_hash: &str) -> String {
    format!("team:{key_hash}")
}

pub async fn by_team_key_hash<C: ConnectionTrait>(
    db: &C,
    key_hash: &str,
) -> Result<Option<MApi>, DbErr> {
    EApi::find()
        .filter(CApi::Key.eq(team_key_verifier(key_hash)))
        .filter(CApi::Team.is_not_null())
        .one(db)
        .await
}

pub async fn stamp_last_used<C: ConnectionTrait>(
    db: &C,
    api_key: MApi,
    at: NaiveDateTime,
) -> Result<(), DbErr> {
    let mut active = api_key.into_active_model();
    active.last_used_at = Set(at);
    active.save(db).await?;
    Ok(())
}

pub async fn set_api_key_secret_hash_and_clear_last_used_at<C: ConnectionTrait>(
    db: &C,
    api_key: MApi,
    key_hash: String,
) -> Result<MApi, DbErr> {
    let mut active = api_key.into_active_model();
    active.key = Set(key_hash);
    active.last_used_at = Set(*consts::NULL_TIME);
    active.update(db).await
}

pub async fn revoke<C: ConnectionTrait>(
    db: &C,
    api_key: MApi,
    at: NaiveDateTime,
) -> Result<MApi, DbErr> {
    let mut active = api_key.into_active_model();
    active.revoked_at = Set(Some(at));
    active.update(db).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use gradient_fixtures::database::TestDatabase;
    use gradient_fixtures::rows;
    use gradient_migration::{Migrator, MigratorTrait, SchemaManager};

    #[tokio::test]
    async fn team_key_schema_enforces_scope_verifier_uniqueness_and_retirement() {
        let database = TestDatabase::create().await;
        let db = database.connection();
        let owner = MUser {
            superuser: true,
            ..rows::user()
        }
        .into_active_model()
        .insert(&db)
        .await
        .unwrap();
        let team = rows::team().into_active_model().insert(&db).await.unwrap();
        let project = rows::project()
            .into_active_model()
            .insert(&db)
            .await
            .unwrap();
        let cache = rows::cache().into_active_model().insert(&db).await.unwrap();
        let hash = "a".repeat(64);
        let key = MApi {
            id: ApiId::now_v7(),
            owned_by: owner.id,
            name: "autoscaler".into(),
            key: team_key_verifier(&hash),
            team: Some(team.id),
            created_at: now(),
            last_used_at: now(),
            ..Default::default()
        };
        let migrations = Migrator::migrations();
        let migration = migrations
            .iter()
            .find(|migration| migration.name().ends_with("_team_api_keys"))
            .unwrap();
        let unrelated_hash = "b".repeat(64);
        let unrelated = MApi {
            id: ApiId::now_v7(),
            name: "unrelated".into(),
            key: unrelated_hash.clone(),
            team: None,
            expires_at: Some(now() + chrono::Duration::days(1)),
            allowed_ips: Some(vec!["192.0.2.0/24".into()]),
            ..key.clone()
        }
        .into_active_model()
        .insert(&db)
        .await
        .unwrap();
        database
            .execute(&format!(
                "ALTER TABLE public.api DROP COLUMN team CASCADE; \
                 DELETE FROM seaql_migrations WHERE version = '{}'",
                migration.name()
            ))
            .await;
        Migrator::up(&db, None).await.unwrap();
        assert_eq!(
            database.find::<EApi>(unrelated.id).await.unwrap(),
            unrelated
        );
        let manager = SchemaManager::new(&db);
        let error = migration.down(&manager).await.unwrap_err();
        assert!(error.to_string().contains("irreversible"), "{error}");

        for (project_pin, cache_pin, cache_permission, team_pin, verifier, constraint) in [
            (
                Some(project.id),
                None,
                0,
                Some(team.id),
                team_key_verifier(&hash),
                "api_team_scope_exclusive",
            ),
            (
                None,
                Some(cache.id),
                0,
                Some(team.id),
                team_key_verifier(&hash),
                "api_team_scope_exclusive",
            ),
            (
                None,
                None,
                1,
                Some(team.id),
                team_key_verifier(&hash),
                "api_team_scope_exclusive",
            ),
            (
                None,
                None,
                0,
                Some(team.id),
                hash.clone(),
                "api_team_verifier_scope",
            ),
            (
                None,
                None,
                0,
                Some(team.id),
                "team:invalid".into(),
                "api_team_verifier_scope",
            ),
            (
                None,
                None,
                0,
                None,
                team_key_verifier(&hash),
                "api_team_verifier_scope",
            ),
        ] {
            let invalid = MApi {
                id: ApiId::now_v7(),
                project: project_pin,
                cache: cache_pin,
                cache_permission,
                team: team_pin,
                key: verifier,
                ..key.clone()
            };
            let error = invalid.into_active_model().insert(&db).await.unwrap_err();
            assert!(error.to_string().contains(constraint), "{error}");
        }

        let inserted = key.into_active_model().insert(&db).await.unwrap();
        assert!(by_key_hash(&db, &hash).await.unwrap().is_none());
        assert_eq!(
            by_team_key_hash(&db, &hash).await.unwrap().unwrap().id,
            inserted.id
        );
        assert!(
            by_team_key_hash(&db, &unrelated_hash)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            by_key_hash(&db, &unrelated_hash).await.unwrap().unwrap().id,
            unrelated.id
        );
        let alias = MApi {
            id: ApiId::now_v7(),
            name: "ordinary".into(),
            key: hash.clone(),
            team: None,
            permission: gradient_types::permissions::mask_from(
                gradient_types::permissions::Permission::ALL,
            ),
            ..inserted.clone()
        }
        .into_active_model()
        .insert(&db)
        .await
        .unwrap();
        assert!(by_key_hash(&db, &hash).await.unwrap().is_none());
        let duplicate = MApi {
            id: ApiId::now_v7(),
            name: "another".into(),
            ..inserted.clone()
        };
        let error = duplicate.into_active_model().insert(&db).await.unwrap_err();
        assert!(
            error.to_string().contains("api_team_verifier_unique"),
            "{error}"
        );
        let mut stripped = inserted.clone().into_active_model();
        stripped.key = Set(hash.clone());
        let error = stripped.update(&db).await.unwrap_err();
        assert!(
            error.to_string().contains("api_team_verifier_scope"),
            "{error}"
        );
        let error = migration.down(&manager).await.unwrap_err();
        assert!(error.to_string().contains("irreversible"), "{error}");
        assert_eq!(
            database.find::<EApi>(inserted.id).await.unwrap().team,
            Some(team.id)
        );

        team.into_active_model().delete(&db).await.unwrap();
        assert!(database.find::<EApi>(inserted.id).await.is_none());
        assert_eq!(by_key_hash(&db, &hash).await.unwrap().unwrap().id, alias.id);
        database.finish().await;
    }
}
