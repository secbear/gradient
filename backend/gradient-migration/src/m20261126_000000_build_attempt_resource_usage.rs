/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::ConnectionTrait;

const UP: &str = "ALTER TABLE public.build_attempt ADD COLUMN resource_usage jsonb;";
const DOWN: &str = "ALTER TABLE public.build_attempt DROP COLUMN resource_usage;";

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(UP).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(DOWN).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use sea_orm_migration::sea_orm::{
        Database, DatabaseBackend, Statement, TransactionTrait, prelude::Json,
    };

    use super::*;

    #[tokio::test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the migration test selects its disposable database from the environment"
    )]
    async fn existing_attempts_stay_unmeasured_through_migration_up_and_down() {
        let Ok(url) = std::env::var("GRADIENT_MIGRATION_TEST_DB") else {
            eprintln!("skipped: set GRADIENT_MIGRATION_TEST_DB to a migrated database");
            return;
        };
        let db = Database::connect(url).await.expect("connect");
        let transaction = db.begin().await.expect("test transaction");
        let manager = SchemaManager::new(&transaction);
        Migration
            .down(&manager)
            .await
            .expect("remove resource usage");
        let id = uuid::Uuid::now_v7();
        transaction
            .execute_unprepared(&format!(
                r#"
                INSERT INTO derivation (id, hash, name, created_at)
                VALUES ('{id}', '{hash}', 'resource-migration', now());
                INSERT INTO derivation_build (id, derivation, created_at, updated_at)
                VALUES ('{id}', '{id}', now(), now());
                INSERT INTO build_attempt (id, derivation_build, outcome, created_at)
                VALUES ('{id}', '{id}', 3, now());
                "#,
                hash = id.simple(),
            ))
            .await
            .expect("seed an existing failed attempt");
        Migration.up(&manager).await.expect("add resource usage");
        let read_usage = || {
            Statement::from_sql_and_values(
                DatabaseBackend::Postgres,
                "SELECT resource_usage FROM build_attempt WHERE id = $1",
                [id.into()],
            )
        };
        let row = transaction
            .query_one_raw(read_usage())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get_by_index::<Option<Json>>(0).unwrap(), None);
        transaction
            .execute_unprepared(&format!(
                "UPDATE build_attempt SET resource_usage = '{{\"cpu_time_ms\":0,\"disk_write_bytes\":null}}'::jsonb WHERE id = '{id}'"
            ))
            .await
            .expect("write an observation");
        Migration
            .down(&manager)
            .await
            .expect("roll back resource usage");
        assert!(
            !manager
                .has_column("build_attempt", "resource_usage")
                .await
                .unwrap()
        );
        Migration
            .up(&manager)
            .await
            .expect("reapply resource usage");
        let row = transaction
            .query_one_raw(read_usage())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.try_get_by_index::<Option<Json>>(0).unwrap(), None);
        transaction.rollback().await.expect("rollback test changes");
    }
}
