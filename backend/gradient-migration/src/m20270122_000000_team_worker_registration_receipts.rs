/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use sea_orm_migration::prelude::*;

// api_key and created_by are immutable historical IDs, not live foreign keys.
const UP: &str = "CREATE TABLE public.team_worker_registration_receipt (\
    team uuid NOT NULL REFERENCES public.team(id) ON UPDATE CASCADE ON DELETE CASCADE, \
    api_key uuid NOT NULL, \
    request_id uuid NOT NULL, \
    created_by uuid NOT NULL, \
    worker uuid REFERENCES public.team_worker(id) ON UPDATE CASCADE ON DELETE SET NULL, \
    worker_id character varying NOT NULL, \
    request_fingerprint character varying NOT NULL, \
    credential_fingerprint character varying NOT NULL, \
    created_at timestamp without time zone NOT NULL, \
    PRIMARY KEY (team, api_key, request_id), \
    CONSTRAINT team_worker_registration_receipt_fingerprint_shape \
        CHECK (request_fingerprint ~ '^[0-9a-f]{64}$'), \
    CONSTRAINT team_worker_registration_receipt_credential_fingerprint_shape \
        CHECK (credential_fingerprint ~ '^[0-9a-f]{64}$')\
    ); \
    CREATE INDEX team_worker_registration_receipt_worker_idx \
        ON public.team_worker_registration_receipt (worker) WHERE worker IS NOT NULL;";

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(UP).await?;
        Ok(())
    }

    async fn down(&self, _: &SchemaManager) -> Result<(), DbErr> {
        Err(DbErr::Migration(
            "team worker registration receipts are irreversible: dropping tombstones allows replayed requests to recreate deleted workers"
                .into(),
        ))
    }
}
