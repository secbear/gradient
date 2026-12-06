/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::workers::notify_registered_team_worker;
use crate::access::recheck_team_api_key_admin_authority;
use crate::api_spec::TeamPath;
use crate::audit::Audit;
use crate::authorization::{TeamApiKeyAuthorisation, credential_insert_error_to_http_error};
use crate::endpoints::projects::workers::{RegisterWorkerRequest, encrypt_for_dialing};
use crate::endpoints::worker_setup::make_new_worker_registration_response_with_nixos_config;
use crate::error::{WebError, WebResult};
use crate::extractors::{JsonBody, Query};
use crate::helpers::ok_json;
use crate::password_hashing_and_wrong_sign_in_attempts::compute_argon2_hash_for_new_password_on_blocking_pool_with_limited_semaphore_permit;
use crate::permissions::Permission;
use crate::refusal::{Refusal, RefusalStatus};
use crate::scope::{AdminWithApiKey, TeamScope, can::ManageWorkers};
use axum::{Extension, Json};
use gradient_api_types::{
    TeamWorkerRegistrationReceipt, TeamWorkerRegistrationResult, TeamWorkerRegistrationScope,
    TeamWorkerRegistrationStatus,
};
use gradient_db::teams::worker_registration_receipts;
use gradient_entity::team_worker_registration_receipt::Model as RegistrationReceipt;
use gradient_scheduler::Scheduler;
use gradient_types::events::EventOwner;
use gradient_types::events::audit::Action;
use gradient_types::*;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
enum RegistrationRefusal {
    #[error("Registration receipts require a team-pinned API key.")]
    TeamKeyRequired,
    #[error("The registration scope no longer matches the team, API key or owner.")]
    ScopeChanged,
    #[error("Worker registration request not found.")]
    RequestNotFound,
    #[error("This registration request already has different worker settings.")]
    RequestChanged,
    #[error("The original worker registration has been replaced.")]
    RegistrationReplaced,
    #[error("The worker registration is busy. Retry with the same request ID and saved scope.")]
    RegistrationBusy,
    #[error("{0}")]
    InvalidWorkerUrl(String),
}

impl Refusal for RegistrationRefusal {
    fn status(&self) -> RefusalStatus {
        match self {
            Self::TeamKeyRequired | Self::ScopeChanged => RefusalStatus::Forbidden,
            Self::RequestNotFound => RefusalStatus::NotFound,
            Self::RequestChanged | Self::RegistrationReplaced => RefusalStatus::Conflict,
            Self::RegistrationBusy => RefusalStatus::ServiceUnavailable,
            Self::InvalidWorkerUrl(_) => RefusalStatus::BadRequest,
        }
    }
}

struct RegistrationSnapshot {
    receipt: RegistrationReceipt,
    worker: Option<MTeamWorker>,
}

fn credential_fingerprint(verifier: &str) -> String {
    hex::encode(Sha256::digest(verifier.as_bytes()))
}

fn registration_status(snapshot: &RegistrationSnapshot) -> TeamWorkerRegistrationStatus {
    let RegistrationSnapshot { receipt, worker } = snapshot;
    if receipt.worker.is_none() {
        TeamWorkerRegistrationStatus::Deleted
    } else if worker.as_ref().is_some_and(|worker| {
        Some(worker.id) == receipt.worker
            && worker.team == receipt.team
            && worker.worker_id == receipt.worker_id
            && !worker.managed
            && !worker.gradient_ci
            && credential_fingerprint(&worker.token_hash) == receipt.credential_fingerprint
    }) {
        TeamWorkerRegistrationStatus::Current
    } else {
        TeamWorkerRegistrationStatus::Replaced
    }
}

fn public_receipt(snapshot: RegistrationSnapshot) -> TeamWorkerRegistrationReceipt {
    let registration_status = registration_status(&snapshot);
    let receipt = snapshot.receipt;
    TeamWorkerRegistrationReceipt {
        request_id: receipt.request_id,
        worker_id: receipt.worker_id,
        peer_id: receipt.team.to_string(),
        registered_at: receipt.created_at,
        registration_status,
    }
}

fn request_fingerprint(body: &RegisterWorkerRequest) -> anyhow::Result<String> {
    let mut value = serde_json::to_value(body)?;
    value.sort_all_objects();
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&value)?)))
}

fn current_scope(user: UserId, team: TeamId, key: ApiId) -> TeamWorkerRegistrationScope {
    TeamWorkerRegistrationScope {
        team_id: team,
        api_key_id: key,
        user_id: user,
    }
}

fn require_scope(
    expected: TeamWorkerRegistrationScope,
    user: UserId,
    team: TeamId,
    key: ApiId,
) -> WebResult<()> {
    if expected != current_scope(user, team, key) {
        return Err(RegistrationRefusal::ScopeChanged.into());
    }
    Ok(())
}

fn check_receipt(
    receipt: &RegistrationReceipt,
    user: UserId,
    fingerprint: Option<&str>,
) -> WebResult<()> {
    if receipt.created_by != user {
        return Err(RegistrationRefusal::RequestNotFound.into());
    }
    if fingerprint.is_some_and(|fingerprint| receipt.request_fingerprint != fingerprint) {
        return Err(RegistrationRefusal::RequestChanged.into());
    }
    Ok(())
}

async fn authorised_receipt_lookup(
    db: &gradient_db::WebDb,
    user: UserId,
    team: TeamId,
    authorisation: TeamApiKeyAuthorisation,
    request: Option<Uuid>,
) -> WebResult<Option<RegistrationSnapshot>> {
    let TeamApiKeyAuthorisation {
        key,
        fact,
        client_ip,
    } = authorisation;
    gradient_db::users::insert_credential_after_locking_user_row_and_rechecking_authorisation(
        db.inner(),
        user,
        fact,
        |tx| {
            Box::pin(async move {
                let credential = recheck_team_api_key_admin_authority(
                    tx,
                    user,
                    key,
                    team,
                    Permission::ManageWorkers,
                    client_ip,
                )
                .await?;
                let receipt = match request {
                    Some(request) => {
                        worker_registration_receipts::with_worker_by_request(tx, team, key, request)
                            .await?
                            .map(|(receipt, worker)| RegistrationSnapshot { receipt, worker })
                    }
                    None => None,
                };
                if let Some(receipt) = &receipt {
                    check_receipt(&receipt.receipt, user, None)?;
                }
                if !credential.is_usable_at(gradient_types::now()) {
                    return Err(WebError::invalid_credentials());
                }
                Ok(receipt)
            })
        },
    )
    .await
    .map_err(|error| credential_insert_error_to_http_error(error, |error| error))
}

#[utoipa::path(
    get,
    path = "/teams/{team}/workers/registrations/scope",
    operation_id = "getTeamWorkerRegistrationScope",
    tag = "teams",
    summary = "Read the caller's worker registration scope",
    description = "Requires a team API key and current team Admin authority. Save these IDs before starting a registration and present them on receipt GET and PUT requests. This prevents credential replacement or team reassignment from changing a persisted request's namespace.",
    params(TeamPath),
    responses((status = OK, description = "Registration scope", body = TeamWorkerRegistrationScope), WebError)
)]
pub async fn get_team_worker_registration_scope(
    TeamScope {
        team,
        user,
        db,
        team_key_authorisation,
        ..
    }: TeamScope<AdminWithApiKey<ManageWorkers>>,
) -> WebResult<Json<BaseResponse<TeamWorkerRegistrationScope>>> {
    let authorisation = team_key_authorisation.ok_or(RegistrationRefusal::TeamKeyRequired)?;
    let scope = current_scope(user.id, team.id, authorisation.key);
    authorised_receipt_lookup(&db.web_db, user.id, team.id, authorisation, None).await?;
    Ok(ok_json(scope))
}

#[utoipa::path(
    get,
    path = "/teams/{team}/workers/registrations/{request_id}",
    operation_id = "getTeamWorkerRegistrationReceipt",
    tag = "teams",
    summary = "Read a worker registration receipt",
    description = "Requires the originating team API key, saved registration scope and current team Admin authority. Returns identity only, never a token. A receipt survives worker deletion. Status distinguishes the original registration from deletion or replacement, not connection health. A missing receipt does not rule out an in-flight registration: retry PUT with the same request ID and saved scope.",
    params(TeamPath, ("request_id" = Uuid, Path), TeamWorkerRegistrationScope),
    responses((status = OK, description = "Registration receipt", body = TeamWorkerRegistrationReceipt), WebError)
)]
pub async fn get_team_worker_registration_receipt(
    TeamScope {
        team,
        user,
        db,
        params,
        team_key_authorisation,
        ..
    }: TeamScope<AdminWithApiKey<ManageWorkers>>,
    Query(scope): Query<TeamWorkerRegistrationScope>,
) -> WebResult<Json<BaseResponse<TeamWorkerRegistrationReceipt>>> {
    let authorisation = team_key_authorisation.ok_or(RegistrationRefusal::TeamKeyRequired)?;
    require_scope(scope, user.id, team.id, authorisation.key)?;
    let receipt = authorised_receipt_lookup(
        &db.web_db,
        user.id,
        team.id,
        authorisation,
        Some(params.param("request_id")?),
    )
    .await?
    .ok_or(RegistrationRefusal::RequestNotFound)?;
    Ok(ok_json(public_receipt(receipt)))
}

#[utoipa::path(
    delete,
    path = "/teams/{team}/workers/registrations/{request_id}",
    operation_id = "deleteTeamWorkerRegistration",
    tag = "teams",
    summary = "Remove the original worker registration",
    description = "Requires the originating team API key, saved registration scope and current team Admin authority. Removes only the original unmanaged, non-CI worker with its original credential; replacement returns 409 and a busy worker returns retryable 503. Returns the retained deleted receipt, including on repeat deletion, never a token. This unregisters the worker without draining builds or deleting external infrastructure; success does not acknowledge disconnection or job completion. A missing receipt does not rule out an in-flight registration.",
    params(TeamPath, ("request_id" = Uuid, Path), TeamWorkerRegistrationScope),
    responses((status = OK, description = "Deleted registration receipt", body = TeamWorkerRegistrationReceipt), WebError)
)]
pub async fn delete_team_worker_registration(
    TeamScope {
        team,
        user,
        db,
        params,
        team_key_authorisation,
        ..
    }: TeamScope<AdminWithApiKey<ManageWorkers>>,
    Query(scope): Query<TeamWorkerRegistrationScope>,
    audit: Audit,
    Extension(scheduler): Extension<Arc<Scheduler>>,
) -> WebResult<Json<BaseResponse<TeamWorkerRegistrationReceipt>>> {
    let authorisation = team_key_authorisation.ok_or(RegistrationRefusal::TeamKeyRequired)?;
    require_scope(scope, user.id, team.id, authorisation.key)?;
    let request = params.param("request_id")?;
    let TeamApiKeyAuthorisation {
        key,
        fact,
        client_ip,
    } = authorisation;
    let (user, team) = (user.id, team.id);
    let (snapshot, removed) =
        gradient_db::users::insert_credential_after_locking_user_row_and_rechecking_authorisation(
            db.web_db.inner(),
            user,
            fact,
            |tx| {
                Box::pin(async move {
                    let credential = recheck_team_api_key_admin_authority(
                        tx,
                        user,
                        key,
                        team,
                        Permission::ManageWorkers,
                        client_ip,
                    )
                    .await?;
                    let snapshot = worker_registration_receipts::with_locked_worker_by_request(
                        tx, team, key, request,
                    )
                    .await;
                    if !credential.is_usable_at(gradient_types::now()) {
                        return Err(WebError::invalid_credentials());
                    }
                    let (receipt, worker) = snapshot
                        .map_err(|error| {
                            if gradient_db::lock_unavailable(&error) {
                                WebError::from(RegistrationRefusal::RegistrationBusy)
                            } else {
                                WebError::from(error)
                            }
                        })?
                        .ok_or(RegistrationRefusal::RequestNotFound)?;
                    check_receipt(&receipt, user, None)?;
                    let mut snapshot = RegistrationSnapshot { receipt, worker };
                    let removed = match registration_status(&snapshot) {
                        TeamWorkerRegistrationStatus::Current => {
                            let worker = snapshot.worker.take().ok_or_else(|| {
                                anyhow::anyhow!("current registration has no locked worker")
                            })?;
                            gradient_db::teams::workers::unregister(tx, worker).await?;
                            snapshot.receipt.worker = None;
                            true
                        }
                        TeamWorkerRegistrationStatus::Deleted => false,
                        TeamWorkerRegistrationStatus::Replaced => {
                            return Err(RegistrationRefusal::RegistrationReplaced.into());
                        }
                    };
                    if !credential.is_usable_at(gradient_types::now()) {
                        return Err(WebError::invalid_credentials());
                    }
                    Ok((snapshot, removed))
                })
            },
        )
        .await
        .map_err(|error| credential_insert_error_to_http_error(error, |error| error))?;
    // Repeats also repair a commit that completed before the notification was sent.
    scheduler.request_reauth(&snapshot.receipt.worker_id).await;
    if removed {
        audit.write(
            Action::TeamWorkerDelete, EventOwner::team(team),
            serde_json::json!({ "team_id": team.to_string(), "worker_id": snapshot.receipt.worker_id, "request_id": request.to_string() }),
        ).await;
    }
    Ok(ok_json(public_receipt(snapshot)))
}

enum RegistrationOutcome {
    Created(RegistrationSnapshot),
    Existing(RegistrationSnapshot),
}

#[utoipa::path(
    put,
    path = "/teams/{team}/workers/registrations/{request_id}",
    operation_id = "registerTeamWorkerWithReceipt",
    tag = "teams",
    summary = "Register a worker once per request ID",
    description = "Requires a team API key, saved registration scope and current team Admin authority. Scope is the team, originating key and request ID. The first successful creation returns the native registration and one-time token. Repeats return identity-only receipts; changed settings return 409. Deleting the worker does not permit recreation under this request ID. To replace a registration whose token was lost, remove the known registration and use a new request ID.",
    params(TeamPath, ("request_id" = Uuid, Path), TeamWorkerRegistrationScope),
    request_body = RegisterWorkerRequest,
    responses((status = OK, description = "Created registration or existing receipt", body = TeamWorkerRegistrationResult), WebError)
)]
pub async fn put_team_worker_registration(
    TeamScope {
        team,
        user,
        db,
        params,
        team_key_authorisation,
        ..
    }: TeamScope<AdminWithApiKey<ManageWorkers>>,
    Query(scope): Query<TeamWorkerRegistrationScope>,
    audit: Audit,
    Extension(scheduler): Extension<Arc<Scheduler>>,
    JsonBody(mut body): JsonBody<RegisterWorkerRequest>,
) -> WebResult<Json<BaseResponse<TeamWorkerRegistrationResult>>> {
    let authorisation = team_key_authorisation.ok_or(RegistrationRefusal::TeamKeyRequired)?;
    require_scope(scope, user.id, team.id, authorisation.key)?;
    let request = params.param("request_id")?;
    body.display_name = body.display_name.trim().to_owned();
    let fingerprint = request_fingerprint(&body)?;
    if let Some(receipt) = authorised_receipt_lookup(
        &db.web_db,
        user.id,
        team.id,
        authorisation.clone(),
        Some(request),
    )
    .await?
    {
        check_receipt(&receipt.receipt, user.id, Some(&fingerprint))?;
        return Ok(ok_json(TeamWorkerRegistrationResult::Existing {
            receipt: public_receipt(receipt),
        }));
    }

    if let Some(url) = body.url.as_deref().filter(|url| !url.trim().is_empty()) {
        gradient_util::http_validation::validate_worker_websocket_url(
            url,
            db.config.proto.allow_worker_urls_on_private_networks,
        )
        .map_err(|error| RegistrationRefusal::InvalidWorkerUrl(error.to_string()))?;
    }

    let token = crate::endpoints::worker_tokens::issue();
    let registration = make_new_worker_registration_response_with_nixos_config(
        &db.config.server.serve_url,
        &body,
        frontend_page_urls::team(&db.config.server.frontend_url, &team.name),
        team.id,
        token.clone(),
    );
    let token_hash =
        compute_argon2_hash_for_new_password_on_blocking_pool_with_limited_semaphore_permit(
            token.clone(),
        )
        .await?;
    let worker = MTeamWorker {
        id: TeamWorkerId::now_v7(),
        team: team.id,
        worker_id: registration.id.clone(),
        token_encrypted: encrypt_for_dialing(
            &db.config.secrets.crypt_file,
            body.url.as_deref(),
            &token,
        )?,
        token_hash,
        url: body.url,
        display_name: body.display_name,
        gradient_ci: false,
        enable_network: body.enable_network,
        enable_secrets: body.enable_secrets,
        enable_exec: body.enable_exec,
        enable_eval: body.enable_eval,
        enable_build: body.enable_build,
        active: true,
        managed: false,
        created_by: Some(user.id),
        created_at: gradient_types::now(),
    };
    let TeamApiKeyAuthorisation {
        key,
        fact,
        client_ip,
    } = authorisation;
    let (user, team) = (user.id, team.id);
    let outcome =
        gradient_db::users::insert_credential_after_locking_user_row_and_rechecking_authorisation(
            db.web_db.inner(),
            user,
            fact,
            |tx| {
                Box::pin(async move {
                    let credential = recheck_team_api_key_admin_authority(
                        tx,
                        user,
                        key,
                        team,
                        Permission::ManageWorkers,
                        client_ip,
                    )
                    .await?;
                    let outcome = if let Some(receipt) =
                        worker_registration_receipts::with_worker_by_request(tx, team, key, request)
                            .await?
                    {
                        let (receipt, worker) = receipt;
                        check_receipt(&receipt, user, Some(&fingerprint))?;
                        RegistrationOutcome::Existing(RegistrationSnapshot { receipt, worker })
                    } else {
                        let worker = gradient_db::teams::workers::register(tx, worker).await?;
                        let receipt = worker_registration_receipts::record(
                            tx,
                            key,
                            user,
                            request,
                            fingerprint,
                            credential_fingerprint(&worker.token_hash),
                            &worker,
                        )
                        .await?;
                        RegistrationOutcome::Created(RegistrationSnapshot {
                            receipt,
                            worker: Some(worker),
                        })
                    };
                    if !credential.is_usable_at(gradient_types::now()) {
                        return Err(WebError::invalid_credentials());
                    }
                    Ok(outcome)
                })
            },
        )
        .await
        .map_err(|error| credential_insert_error_to_http_error(error, |error| error))?;
    match outcome {
        RegistrationOutcome::Existing(receipt) => {
            Ok(ok_json(TeamWorkerRegistrationResult::Existing {
                receipt: public_receipt(receipt),
            }))
        }
        RegistrationOutcome::Created(receipt) => {
            notify_registered_team_worker(&db.web_db, &scheduler, team, &receipt.receipt.worker_id)
                .await?;
            audit.write(
                Action::TeamWorkerCreate, EventOwner::team(team),
                serde_json::json!({ "team_id": team.to_string(), "worker_id": receipt.receipt.worker_id, "request_id": request.to_string() }),
            ).await;
            Ok(ok_json(TeamWorkerRegistrationResult::Created {
                receipt: public_receipt(receipt),
                registration,
            }))
        }
    }
}
