/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use gradient_types::*;
use sea_orm::sea_query::{LockBehavior, LockType};
use sea_orm::{ConnectionTrait, DatabaseTransaction, DbErr, EntityTrait, QuerySelect};
use uuid::Uuid;

pub async fn by_request<C: ConnectionTrait>(
    db: &C,
    team: TeamId,
    api_key: ApiId,
    request_id: Uuid,
) -> Result<Option<MTeamWorkerRegistrationReceipt>, DbErr> {
    ETeamWorkerRegistrationReceipt::find_by_id((team, api_key, request_id))
        .one(db)
        .await
}

/// Load the receipt and its live worker from one SQL snapshot.
pub async fn with_worker_by_request<C: ConnectionTrait>(
    db: &C,
    team: TeamId,
    api_key: ApiId,
    request_id: Uuid,
) -> Result<Option<(MTeamWorkerRegistrationReceipt, Option<MTeamWorker>)>, DbErr> {
    ETeamWorkerRegistrationReceipt::find_by_id((team, api_key, request_id))
        .find_also_related(gradient_entity::team_worker::Entity)
        .one(db)
        .await
}

/// Lock the original worker without waiting before assessing a registration for removal.
pub async fn with_locked_worker_by_request(
    tx: &DatabaseTransaction,
    team: TeamId,
    api_key: ApiId,
    request_id: Uuid,
) -> Result<Option<(MTeamWorkerRegistrationReceipt, Option<MTeamWorker>)>, DbErr> {
    let Some(receipt) = by_request(tx, team, api_key, request_id).await? else {
        return Ok(None);
    };
    let worker = match receipt.worker {
        Some(worker) => {
            // State can hold this worker while deleting the team locked by the caller.
            ETeamWorker::find_by_id(worker)
                .lock_with_behavior(LockType::Update, LockBehavior::Nowait)
                .one(tx)
                .await?
        }
        None => None,
    };
    // Concurrent deletion or an ID change can update the receipt's foreign key.
    // Do not lock the receipt first: worker deletion needs it for ON DELETE SET NULL.
    Ok(by_request(tx, team, api_key, request_id)
        .await?
        .map(|receipt| (receipt, worker)))
}

/// Insert the receipt in the same transaction as the worker registration.
pub async fn record(
    tx: &DatabaseTransaction,
    api_key: ApiId,
    created_by: UserId,
    request_id: Uuid,
    request_fingerprint: String,
    credential_fingerprint: String,
    worker: &MTeamWorker,
) -> Result<MTeamWorkerRegistrationReceipt, DbErr> {
    crate::rows::insert::<ETeamWorkerRegistrationReceipt, _>(
        tx,
        MTeamWorkerRegistrationReceipt {
            team: worker.team,
            api_key,
            request_id,
            created_by,
            worker: Some(worker.id),
            worker_id: worker.worker_id.clone(),
            request_fingerprint,
            credential_fingerprint,
            created_at: worker.created_at,
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use gradient_fixtures::database::TestDatabase;
    use gradient_fixtures::rows;
    use gradient_migration::{Migrator, MigratorTrait, SchemaManager};
    use sea_orm::TransactionTrait;

    #[tokio::test]
    async fn request_scope_and_worker_deletion_keep_historical_tombstones() {
        let database = TestDatabase::create().await;
        let db = database.connection();
        let owner = crate::rows::insert::<EUser, _>(&db, rows::user())
            .await
            .unwrap();
        let team = crate::rows::insert::<ETeam, _>(&db, rows::team())
            .await
            .unwrap();
        let other_team = crate::rows::insert::<ETeam, _>(
            &db,
            MTeam {
                id: TeamId::now_v7(),
                name: "other".into(),
                ..rows::team()
            },
        )
        .await
        .unwrap();
        let api_key = crate::rows::insert::<EApi, _>(
            &db,
            MApi {
                id: ApiId::now_v7(),
                owned_by: owner.id,
                name: "autoscaler".into(),
                key: crate::api_keys::team_key_verifier(&"a".repeat(64)),
                team: Some(team.id),
                created_at: team.created_at,
                last_used_at: team.created_at,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let other_key = ApiId::now_v7();
        let request_id = Uuid::now_v7();
        let tx = db.begin().await.unwrap();
        let mut receipts = Vec::new();
        for (receipt_team, key, request, worker_id, fingerprint) in [
            (team.id, api_key.id, request_id, "builder", "a".repeat(64)),
            (
                team.id,
                other_key,
                request_id,
                "other-key-builder",
                "b".repeat(64),
            ),
            (
                other_team.id,
                api_key.id,
                request_id,
                "other-team-builder",
                "c".repeat(64),
            ),
            (
                team.id,
                api_key.id,
                Uuid::now_v7(),
                "other-request-builder",
                "d".repeat(64),
            ),
        ] {
            let worker = super::super::workers::register(
                &tx,
                MTeamWorker {
                    id: TeamWorkerId::now_v7(),
                    team: receipt_team,
                    worker_id: worker_id.into(),
                    token_hash: "worker-token-hash".into(),
                    token_encrypted: Some("encrypted-worker-token".into()),
                    created_by: Some(owner.id),
                    created_at: team.created_at,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
            let expected = MTeamWorkerRegistrationReceipt {
                team: receipt_team,
                api_key: key,
                request_id: request,
                created_by: owner.id,
                worker: Some(worker.id),
                worker_id: worker_id.into(),
                request_fingerprint: fingerprint.clone(),
                credential_fingerprint: "e".repeat(64),
                created_at: team.created_at,
            };
            assert_eq!(
                record(
                    &tx,
                    key,
                    owner.id,
                    request,
                    fingerprint,
                    "e".repeat(64),
                    &worker
                )
                .await
                .unwrap(),
                expected
            );
            receipts.push(expected);
        }
        tx.commit().await.unwrap();
        for receipt in &receipts {
            assert_eq!(
                by_request(&db, receipt.team, receipt.api_key, receipt.request_id)
                    .await
                    .unwrap(),
                Some(receipt.clone())
            );
        }
        for (team_id, key_id, request) in [
            (other_team.id, other_key, request_id),
            (team.id, api_key.id, Uuid::now_v7()),
        ] {
            assert!(
                by_request(&db, team_id, key_id, request)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                with_worker_by_request(&db, team_id, key_id, request)
                    .await
                    .unwrap()
                    .is_none()
            );
        }

        let mut tombstone = receipts[0].clone();
        let worker_id = TeamWorkerId::now_v7();
        database
            .execute(&format!(
                "UPDATE public.team_worker SET id = '{worker_id}' WHERE id = '{}'",
                tombstone.worker.unwrap()
            ))
            .await;
        tombstone.worker = Some(worker_id);
        assert_eq!(
            by_request(&db, team.id, api_key.id, request_id)
                .await
                .unwrap(),
            Some(tombstone.clone())
        );
        let worker = ETeamWorker::find_by_id(worker_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        super::super::workers::unregister(&db, worker.clone())
            .await
            .unwrap();
        tombstone.worker = None;
        let revoked = crate::api_keys::revoke(&db, api_key.clone(), now())
            .await
            .unwrap();
        assert_eq!(
            with_worker_by_request(&db, team.id, api_key.id, request_id)
                .await
                .unwrap(),
            Some((tombstone.clone(), None))
        );
        crate::rows::delete::<EApi, _>(&db, revoked).await.unwrap();
        crate::rows::delete::<EUser, _>(&db, owner.clone())
            .await
            .unwrap();
        assert_eq!(
            by_request(&db, team.id, api_key.id, request_id)
                .await
                .unwrap(),
            Some(tombstone.clone())
        );

        let replacement = MTeamWorker {
            id: TeamWorkerId::now_v7(),
            created_by: None,
            ..worker
        };
        let tx = db.begin().await.unwrap();
        let registered = super::super::workers::register(&tx, replacement.clone())
            .await
            .unwrap();
        let error = record(
            &tx,
            api_key.id,
            owner.id,
            request_id,
            tombstone.request_fingerprint.clone(),
            tombstone.credential_fingerprint.clone(),
            &registered,
        )
        .await
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("team_worker_registration_receipt_pkey"),
            "{error}"
        );
        tx.rollback().await.unwrap();
        assert!(database.find::<ETeamWorker>(replacement.id).await.is_none());
        super::super::workers::register(&db, replacement.clone())
            .await
            .unwrap();
        assert_eq!(
            with_worker_by_request(&db, team.id, api_key.id, request_id)
                .await
                .unwrap(),
            Some((tombstone, None))
        );
        crate::rows::delete::<ETeam, _>(&db, team).await.unwrap();
        assert!(
            by_request(&db, receipts[0].team, api_key.id, request_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(database.find::<ETeamWorker>(replacement.id).await.is_none());
        assert_eq!(
            database.rows::<ETeamWorkerRegistrationReceipt>().await,
            vec![receipts[2].clone()]
        );
        database.finish().await;
    }

    #[tokio::test]
    async fn fingerprint_schema_rejects_invalid_values_without_losing_receipt_fields() {
        let database = TestDatabase::create().await;
        let db = database.connection();
        let team = crate::rows::insert::<ETeam, _>(
            &db,
            MTeam {
                created_by: None,
                ..rows::team()
            },
        )
        .await
        .unwrap();
        let tx = db.begin().await.unwrap();
        let worker = super::super::workers::register(
            &tx,
            MTeamWorker {
                id: TeamWorkerId::now_v7(),
                team: team.id,
                worker_id: "builder".into(),
                created_at: team.created_at,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let receipt = MTeamWorkerRegistrationReceipt {
            team: team.id,
            api_key: ApiId::now_v7(),
            request_id: Uuid::now_v7(),
            created_by: UserId::now_v7(),
            worker: Some(worker.id),
            worker_id: "builder".into(),
            request_fingerprint: "0123456789abcdef".repeat(4),
            credential_fingerprint: "fedcba9876543210".repeat(4),
            created_at: team.created_at,
        };
        assert_eq!(
            record(
                &tx,
                receipt.api_key,
                receipt.created_by,
                receipt.request_id,
                receipt.request_fingerprint.clone(),
                receipt.credential_fingerprint.clone(),
                &worker,
            )
            .await
            .unwrap(),
            receipt
        );
        tx.commit().await.unwrap();
        assert_eq!(
            by_request(&db, team.id, receipt.api_key, receipt.request_id)
                .await
                .unwrap(),
            Some(receipt.clone())
        );
        let invalid_fingerprints = [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
            format!("{}\n", "a".repeat(64)),
        ];
        for (is_credential, constraint) in [
            (false, "team_worker_registration_receipt_fingerprint_shape"),
            (
                true,
                "team_worker_registration_receipt_credential_fingerprint_shape",
            ),
        ] {
            for fingerprint in &invalid_fingerprints {
                let mut invalid = MTeamWorkerRegistrationReceipt {
                    request_id: Uuid::now_v7(),
                    ..receipt.clone()
                };
                if is_credential {
                    invalid.credential_fingerprint = fingerprint.clone();
                } else {
                    invalid.request_fingerprint = fingerprint.clone();
                }
                let error = crate::rows::insert::<ETeamWorkerRegistrationReceipt, _>(&db, invalid)
                    .await
                    .unwrap_err();
                assert!(error.to_string().contains(constraint), "{error}");
            }
        }
        assert_eq!(
            database.rows::<ETeamWorkerRegistrationReceipt>().await,
            vec![receipt]
        );
        assert_eq!(
            database
                .texts(
                    "SELECT column_name FROM information_schema.columns \
                     WHERE table_schema = 'public' AND table_name = 'team_worker_registration_receipt' \
                     ORDER BY ordinal_position",
                )
                .await,
            [
                "team", "api_key", "request_id", "created_by", "worker", "worker_id",
                "request_fingerprint", "credential_fingerprint", "created_at",
            ]
        );
        let migrations = Migrator::migrations();
        let migration = migrations
            .iter()
            .find(|migration| {
                migration
                    .name()
                    .ends_with("_team_worker_registration_receipts")
            })
            .unwrap();
        let error = migration.down(&SchemaManager::new(&db)).await.unwrap_err();
        assert!(error.to_string().contains("irreversible"), "{error}");
        database.finish().await;
    }
}
