/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::certificates::{CertificateAuthorities, CertificateIdentity};
use crate::gateway_user::parse_login;
use crate::session::{Session, SshHandles};
use crate::store::SshBackend;
use gradient_db::lookup::by_id;
use gradient_types::permissions::{
    PermissionMask, api_key_without_cache_pin_can_read_project_caches,
};
use gradient_types::*;
use russh::keys::{HashAlg, PublicKey};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, IntoActiveModel, QueryFilter, Set};
use ssh_key::Certificate;
use std::sync::Arc;

#[derive(Clone)]
pub(crate) enum Credential {
    RegisteredKey(String),
    Certificate(Arc<CertificateCredential>),
}

pub(crate) struct CertificateCredential {
    pub certificate: Certificate,
    pub identity: CertificateIdentity,
}

pub(crate) async fn authorize_certificate(
    handles: &SshHandles,
    login: &str,
    certificate: &Certificate,
) -> Result<(Arc<Session>, Credential), Rejected> {
    let login = parse_login(login).map_err(|_| Rejected)?;
    if login.target.is_some() {
        return Err(Rejected);
    }
    let result = async {
        let identity = certificate_identity(handles, certificate).await?;
        let Some(access) =
            find_certificate_project_access(handles, &login.project, &identity).await?
        else {
            return Ok(None);
        };
        let session = Session::open(
            handles.clone(),
            access.user,
            access.project,
            access.permissions,
            access.caches,
            true,
        )
        .await?;
        let credential = Credential::Certificate(Arc::new(CertificateCredential {
            certificate: certificate.clone(),
            identity,
        }));
        Ok::<_, anyhow::Error>(Some((Arc::new(session), credential)))
    }
    .await;
    match result {
        Ok(Some(login)) => Ok(login),
        Ok(None) => Err(Rejected),
        Err(error) => {
            tracing::warn!(%error, "SSH certificate login refused");
            Err(Rejected)
        }
    }
}

async fn certificate_identity(
    handles: &SshHandles,
    certificate: &Certificate,
) -> anyhow::Result<CertificateIdentity> {
    let path = handles
        .db
        .config
        .ssh
        .certificate_authorities_file
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("SSH certificate authentication is disabled"))?;
    CertificateAuthorities::load(path)
        .await?
        .identify(certificate)
}

async fn find_certificate_project_access(
    handles: &SshHandles,
    project_name: &str,
    identity: &CertificateIdentity,
) -> anyhow::Result<Option<UserProjectAccess>> {
    let Some(user) = by_id::<EUser, _>(&handles.db.web_db, identity.user_id).await? else {
        return Ok(None);
    };
    user_project_access(handles, user, project_name).await
}

pub(crate) async fn check_session_access(
    session: &Session,
    credential: &Credential,
) -> anyhow::Result<bool> {
    match credential {
        Credential::RegisteredKey(fingerprint) => {
            check_session_access_still_matches_login(session, fingerprint).await
        }
        Credential::Certificate(login) => {
            if certificate_identity(&session.handles, &login.certificate).await? != login.identity {
                return Ok(false);
            }
            let access = find_certificate_project_access(
                &session.handles,
                &session.project.name,
                &login.identity,
            )
            .await?;
            Ok(access.is_some_and(|access| {
                session.matches_user_project_permissions_and_readable_cache_ids_if_not_closed(
                    access.user.id,
                    access.project.id,
                    access.permissions,
                    &access.caches,
                )
            }))
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown key or project")]
pub struct Rejected;

pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

pub async fn authorize(
    handles: &SshHandles,
    login: &str,
    fingerprint: &str,
) -> Result<Arc<Session>, Rejected> {
    let login = parse_login(login).map_err(|_| Rejected)?;
    match load_session(handles, &login.project, fingerprint).await {
        Ok(Some(session)) => Ok(Arc::new(session.with_gateway_target(login.target))),
        Ok(None) => Err(Rejected),
        Err(error) => {
            tracing::warn!(%error, "ssh login lookup failed");
            Err(Rejected)
        }
    }
}

struct SshKeyProjectLoginRecord {
    key: MUserSshKey,
    access: UserProjectAccess,
}

struct UserProjectAccess {
    user: MUser,
    project: MProject,
    permissions: PermissionMask,
    caches: Vec<CacheId>,
}

async fn load_session(
    handles: &SshHandles,
    project_name: &str,
    fingerprint: &str,
) -> anyhow::Result<Option<Session>> {
    let Some(login) =
        find_user_project_permission_mask_and_caches_by_ssh_key_fingerprint_and_project(
            handles,
            project_name,
            fingerprint,
        )
        .await?
    else {
        return Ok(None);
    };
    let mut used = login.key.into_active_model();
    used.last_used_at = Set(Some(now()));
    used.update(&handles.db.web_db).await?;

    Ok(Some(
        Session::open(
            handles.clone(),
            login.access.user,
            login.access.project,
            login.access.permissions,
            login.access.caches,
            true,
        )
        .await?,
    ))
}

pub async fn check_session_access_still_matches_login(
    session: &Session,
    fingerprint: &str,
) -> anyhow::Result<bool> {
    let login = find_user_project_permission_mask_and_caches_by_ssh_key_fingerprint_and_project(
        &session.handles,
        &session.project.name,
        fingerprint,
    )
    .await?;
    Ok(login.is_some_and(|login| {
        session.matches_user_project_permissions_and_readable_cache_ids_if_not_closed(
            login.access.user.id,
            login.access.project.id,
            login.access.permissions,
            &login.access.caches,
        )
    }))
}

async fn find_user_project_permission_mask_and_caches_by_ssh_key_fingerprint_and_project(
    handles: &SshHandles,
    project_name: &str,
    fingerprint: &str,
) -> anyhow::Result<Option<SshKeyProjectLoginRecord>> {
    let Some(key) = EUserSshKey::find()
        .filter(CUserSshKey::Fingerprint.eq(fingerprint))
        .one(&handles.db.web_db)
        .await?
    else {
        return Ok(None);
    };

    let Some(user) = by_id::<EUser, _>(&handles.db.web_db, key.user).await? else {
        return Ok(None);
    };
    let Some(access) = user_project_access(handles, user, project_name).await? else {
        return Ok(None);
    };
    Ok(Some(SshKeyProjectLoginRecord { key, access }))
}

async fn user_project_access(
    handles: &SshHandles,
    user: MUser,
    project_name: &str,
) -> anyhow::Result<Option<UserProjectAccess>> {
    if !user.active {
        return Ok(None);
    }

    let Some(project) =
        gradient_db::lookup::get_project_by_name(&handles.db, user.id, project_name.to_string())
            .await?
    else {
        return Ok(None);
    };

    let Some(permissions) =
        gradient_db::access::project_permission_mask(&handles.db.web_db, project.id, user.id)
            .await?
    else {
        return Ok(None);
    };

    let caches =
        gradient_db::cache_paths::project_read_caches(&handles.db.web_db, project.id).await?;
    Ok(Some(UserProjectAccess {
        user,
        project,
        permissions,
        caches,
    }))
}

/// Reject job tokens for evaluations without project credentials first. Every session opened here can use those credentials.
pub async fn open_project_store_backend_for_api_key(
    handles: SshHandles,
    user: UserId,
    project: ProjectId,
    key_mask: PermissionMask,
    cache_pin: Option<CacheId>,
) -> anyhow::Result<Option<Arc<SshBackend>>> {
    let Some(access) =
        load_project_store_backend_record_for_api_key(&handles, user, project, key_mask, cache_pin)
            .await?
    else {
        return Ok(None);
    };
    let session = Session::open(
        handles,
        access.user,
        access.project,
        access.permissions,
        access.caches,
        true,
    )
    .await?;
    Ok(Some(Arc::new(SshBackend::new(Arc::new(session)))))
}

pub async fn check_session_access_still_matches_api_key(
    backend: &SshBackend,
    key_mask: PermissionMask,
    cache_pin: Option<CacheId>,
) -> anyhow::Result<bool> {
    let session = backend.session();
    let access = load_project_store_backend_record_for_api_key(
        &session.handles,
        session.user.id,
        session.project.id,
        key_mask,
        cache_pin,
    )
    .await?;
    Ok(access.is_some_and(|access| {
        session.matches_user_project_permissions_and_readable_cache_ids_if_not_closed(
            access.user.id,
            access.project.id,
            access.permissions,
            &access.caches,
        )
    }))
}

struct ApiKeyUserProjectAccessRecord {
    user: MUser,
    project: MProject,
    permissions: PermissionMask,
    caches: Vec<CacheId>,
}

async fn load_project_store_backend_record_for_api_key(
    handles: &SshHandles,
    user: UserId,
    project: ProjectId,
    key_mask: PermissionMask,
    cache_pin: Option<CacheId>,
) -> anyhow::Result<Option<ApiKeyUserProjectAccessRecord>> {
    let Some(user) = by_id::<EUser, _>(&handles.db.web_db, user)
        .await?
        .filter(|u| u.active)
    else {
        return Ok(None);
    };

    let Some(project) = by_id::<EProject, _>(&handles.db.web_db, project).await? else {
        return Ok(None);
    };

    let Some(permissions) =
        gradient_db::access::project_permission_mask(&handles.db.web_db, project.id, user.id)
            .await?
    else {
        return Ok(None);
    };
    let permissions = permissions & key_mask;
    if !api_key_without_cache_pin_can_read_project_caches(permissions, cache_pin) {
        return Ok(None);
    }

    let caches =
        gradient_db::cache_paths::project_read_caches(&handles.db.web_db, project.id).await?;
    Ok(Some(ApiKeyUserProjectAccessRecord {
        user,
        project,
        permissions,
        caches,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gradient_fixtures::mock::{mock_db, raw_statements};
    use gradient_test_support::state::TestState;
    use sea_orm::Value;
    use std::collections::BTreeMap;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHfwJ61+Nu5yJhfB3PfAyywWMtpJcwybHAVPzGWnPQ6v test";

    fn issued_certificate_policy() -> (tempfile::NamedTempFile, Certificate) {
        use ssh_key::{
            Algorithm, PrivateKey,
            certificate::{Builder, CertType},
        };
        let mut rng = rand::rng();
        let issuer = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let leaf = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut builder = Builder::new_with_random_nonce(
            &mut rng,
            leaf.public_key().key_data().clone(),
            now - 60,
            now + 300,
        )
        .unwrap();
        builder.cert_type(CertType::User).unwrap();
        builder.valid_principal("builder").unwrap();
        let certificate = builder.sign(&issuer).unwrap();
        let file = tempfile::NamedTempFile::new().unwrap();
        let policy = format!(
            r#"{{"authorities":[{{"public_key":{key},"bindings":[{{"principals":["builder"],"user_id":{user}}}]}}]}}"#,
            key = serde_json::to_string(&issuer.public_key().to_openssh().unwrap()).unwrap(),
            user = serde_json::to_string(&gradient_fixtures::ids::user_id()).unwrap(),
        );
        std::fs::write(file.path(), policy).unwrap();
        (file, certificate)
    }

    #[tokio::test]
    async fn certificate_login_is_disabled_by_default() {
        let (_policy, certificate) = issued_certificate_policy();
        let state = TestState::new().build();
        let handles = SshHandles::for_tests(&state);
        assert!(
            authorize_certificate(&handles, "project", &certificate)
                .await
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn certificate_expiry_wait_is_bounded_without_expiring_registered_keys() {
        let (policy, certificate) = issued_certificate_policy();
        let identity = CertificateAuthorities::load(policy.path().to_str().unwrap())
            .await
            .unwrap()
            .identify(&certificate)
            .unwrap();
        let credential = Credential::Certificate(Arc::new(CertificateCredential {
            certificate,
            identity,
        }));
        let expiry = crate::server::wait_for_credential_expiry(&credential);
        tokio::pin!(expiry);
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(290), &mut expiry)
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(11), &mut expiry)
                .await
                .is_ok()
        );
        let key = Credential::RegisteredKey("SHA256:fixture".into());
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                crate::server::wait_for_credential_expiry(&key)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn a_trusted_certificate_cannot_open_a_project_without_a_grant() {
        let (policy, certificate) = issued_certificate_policy();
        let path = policy.path().to_str().unwrap().to_owned();
        let user = MUser {
            username: "Build-Account".into(),
            ..gradient_fixtures::rows::user()
        };
        let db = mock_db()
            .append_query_results([vec![user]])
            .append_query_results([Vec::<MProject>::new()])
            .into_connection();
        let state = TestState::new()
            .web_db(db.clone())
            .config(move |cfg| cfg.ssh.certificate_authorities_file = Some(path))
            .build();
        assert!(
            authorize_certificate(&SshHandles::for_tests(&state), "private", &certificate)
                .await
                .is_err()
        );
        let log = raw_statements(db.into_transaction_log());
        let lookup = &log[0];
        assert!(
            lookup.sql.contains("WHERE \"user\".\"id\" = $1"),
            "{lookup:?}"
        );
        assert_eq!(
            lookup.values.as_ref().unwrap().0[0],
            Value::from(gradient_fixtures::ids::user_id().into_inner())
        );
        assert!(log[1].sql.contains("\"project_access\".\"user\" = $1"));
    }

    #[tokio::test]
    async fn certificate_login_preserves_project_permissions_and_policy_revocation_closes_its_session()
     {
        use gradient_types::permissions::{Permission, mask_from};
        let (policy, certificate) = issued_certificate_policy();
        let path = policy.path().to_str().unwrap().to_owned();
        let user = MUser {
            username: "Build-Account".into(),
            ..gradient_fixtures::rows::user()
        };
        let project = gradient_fixtures::rows::project();
        let role = MRole {
            id: RoleId::now_v7(),
            permission: mask_from(&[Permission::ViewProject, Permission::TriggerEvaluation]),
            ..Default::default()
        };
        let access = MProjectAccess {
            project: project.id,
            user: user.id,
            role: role.id,
            ..Default::default()
        };
        let mut db = mock_db();
        for _ in 0..4 {
            db = db
                .append_query_results([vec![user.clone()]])
                .append_query_results([vec![project.clone()]])
                .append_query_results([vec![access.clone()]])
                .append_query_results([vec![role.clone()]])
                .append_query_results([Vec::<BTreeMap<String, Value>>::new()]);
        }
        let db = db
            .append_query_results([vec![MUser {
                active: false,
                ..user.clone()
            }]])
            .into_connection();
        let state = TestState::new()
            .web_db(db)
            .config(move |cfg| cfg.ssh.certificate_authorities_file = Some(path))
            .build();
        assert!(
            authorize_certificate(
                &SshHandles::for_tests(&state),
                &format!("{}/task", project.name),
                &certificate
            )
            .await
            .is_err()
        );
        let (session, credential) =
            authorize_certificate(&SshHandles::for_tests(&state), &project.name, &certificate)
                .await
                .unwrap();
        assert_eq!(session.user.id, user.id);
        assert_eq!(session.user.username, "Build-Account");
        assert_eq!(session.project.id, project.id);
        assert!(session.may(Permission::TriggerEvaluation));
        assert!(!session.may(Permission::ManageMembers));
        assert!(!session.may(Permission::OpenJobTerminal));
        assert!(session.target.is_none());
        assert!(!session.closed.is_cancelled());
        assert!(check_session_access(&session, &credential).await.unwrap());
        let policy_contents = std::fs::read_to_string(policy.path()).unwrap();
        std::fs::write(policy.path(), r#"{"authorities":[]}"#).unwrap();
        assert!(check_session_access(&session, &credential).await.is_err());
        assert!(
            !crate::server::recheck_session_access_and_cancel_on_change_or_error(
                &session,
                &credential
            )
            .await
        );
        assert!(session.closed.is_cancelled());
        assert!(!session.may(Permission::TriggerEvaluation));
        std::fs::write(policy.path(), policy_contents).unwrap();
        let (session, credential) =
            authorize_certificate(&SshHandles::for_tests(&state), &project.name, &certificate)
                .await
                .unwrap();
        assert!(check_session_access(&session, &credential).await.unwrap());
        assert!(!check_session_access(&session, &credential).await.unwrap());
    }

    #[test]
    fn fingerprints_match_the_web_format() {
        let key = PublicKey::from_openssh(KEY).expect("key");
        assert_eq!(
            fingerprint(&key),
            "SHA256:oriknbp5Jg0jqvSVYJ2XG6wWsyBelapZTV+AMQTOowo"
        );
    }

    #[tokio::test]
    async fn registered_key_login_preserves_gateway_grants_caches_and_usage_tracking() {
        use crate::gateway_user::GatewayTarget;
        use gradient_types::permissions::{Permission, mask_from};
        let user = gradient_fixtures::rows::user();
        let project = gradient_fixtures::rows::project();
        let key = MUserSshKey {
            user: user.id,
            ..Default::default()
        };
        let role = MRole {
            id: RoleId::now_v7(),
            permission: mask_from(&[Permission::ViewProject, Permission::TriggerEvaluation]),
            ..Default::default()
        };
        let access = MProjectAccess {
            project: project.id,
            user: user.id,
            role: role.id,
            ..Default::default()
        };
        let cache = CacheId::now_v7();
        let mut db = mock_db();
        for index in 0..2 {
            db = db
                .append_query_results([vec![key.clone()]])
                .append_query_results([vec![user.clone()]])
                .append_query_results([vec![project.clone()]])
                .append_query_results([vec![access.clone()]])
                .append_query_results([vec![role.clone()]])
                .append_query_results([vec![BTreeMap::from([(
                    "cache".to_owned(),
                    Value::from(cache.into_inner()),
                )])]]);
            if index == 0 {
                db = db.append_query_results([vec![key.clone()]]);
            }
        }
        let db = db.into_connection();
        let (policy, _) = issued_certificate_policy();
        std::fs::write(policy.path(), r#"{"authorities":[]}"#).unwrap();
        let path = policy.path().to_str().unwrap().to_owned();
        let state = TestState::new()
            .web_db(db.clone())
            .config(move |cfg| cfg.ssh.certificate_authorities_file = Some(path))
            .build();
        let session = authorize(
            &SshHandles::for_tests(&state),
            &format!("{}/task", project.name),
            "SHA256:known",
        )
        .await
        .unwrap();
        assert_eq!(session.user.id, user.id);
        assert_eq!(session.project.id, project.id);
        assert_eq!(session.permissions, role.permission);
        assert_eq!(
            session.readable_cache_ids_or_closed_error().unwrap(),
            &[cache]
        );
        assert!(matches!(&session.target, Some(GatewayTarget::Task(name)) if name == "task"));
        assert!(
            check_session_access(&session, &Credential::RegisteredKey("SHA256:known".into()))
                .await
                .unwrap()
        );
        let log = raw_statements(db.into_transaction_log());
        let update = log
            .iter()
            .find(|statement| statement.sql.starts_with("UPDATE \"user_ssh_key\""))
            .unwrap();
        assert!(update.sql.contains("\"last_used_at\" = $1"));
        assert!(matches!(
            update.values.as_ref().unwrap().0[0],
            Value::ChronoDateTime(Some(_))
        ));
        assert!(session.may(Permission::TriggerEvaluation));
        session.closed.cancel();
        assert!(!session.may(Permission::TriggerEvaluation));
    }

    #[tokio::test]
    async fn an_unknown_key_is_rejected() {
        let db = mock_db()
            .append_query_results([Vec::<MUserSshKey>::new()])
            .into_connection();
        let state = TestState::new().web_db(db).build();

        let rejected = authorize(&SshHandles::for_tests(&state), "project", "SHA256:unknown").await;
        assert!(rejected.is_err());
    }

    #[tokio::test]
    async fn a_project_the_user_is_not_in_is_rejected_like_an_unknown_key() {
        let user = gradient_fixtures::rows::user();
        let key = MUserSshKey {
            user: user.id,
            ..Default::default()
        };
        let db = mock_db()
            .append_query_results([vec![key]])
            .append_query_results([vec![user]])
            .append_query_results([Vec::<MProject>::new()])
            .into_connection();
        let state = TestState::new().web_db(db).build();

        let rejected = authorize(
            &SshHandles::for_tests(&state),
            "someone-elses",
            "SHA256:known",
        )
        .await;
        assert_eq!(
            rejected.err().map(|r| r.to_string()),
            Some(Rejected.to_string())
        );
    }

    #[tokio::test]
    async fn open_session_loses_access_when_user_is_deactivated() {
        let user = gradient_fixtures::rows::user();
        let key = MUserSshKey {
            user: user.id,
            ..Default::default()
        };
        let deactivated = MUser {
            active: false,
            ..user.clone()
        };
        let db = mock_db()
            .append_query_results([vec![key]])
            .append_query_results([vec![deactivated]])
            .into_connection();
        let state = TestState::new().web_db(db).build();
        let session = Session::open(
            SshHandles::for_tests(&state),
            user,
            gradient_fixtures::rows::project(),
            0,
            Vec::new(),
            true,
        )
        .await
        .unwrap();

        let still = check_session_access_still_matches_login(&session, "SHA256:known")
            .await
            .unwrap();

        assert!(!still);
    }

    #[tokio::test]
    async fn api_key_store_access_check_returns_false_after_cache_removed_from_readable_caches() {
        let user = gradient_fixtures::rows::user();
        let project = gradient_fixtures::rows::project();
        let role = MRole {
            id: RoleId::now_v7(),
            permission: i64::MAX,
            ..Default::default()
        };
        let access = MProjectAccess {
            project: project.id,
            user: user.id,
            role: role.id,
            ..Default::default()
        };
        let cache = CacheId::now_v7();
        let readable_caches = |caches: &[CacheId]| -> Vec<BTreeMap<String, Value>> {
            caches
                .iter()
                .map(|cache| {
                    BTreeMap::from([("cache".to_owned(), Value::from(cache.into_inner()))])
                })
                .collect()
        };
        let mut db = mock_db();
        for caches in [&[cache][..], &[cache], &[]] {
            db = db
                .append_query_results([vec![user.clone()]])
                .append_query_results([vec![project.clone()]])
                .append_query_results([vec![access.clone()]])
                .append_query_results([vec![role.clone()]])
                .append_query_results([readable_caches(caches)]);
        }
        let state = TestState::new().web_db(db.into_connection()).build();
        let backend = open_project_store_backend_for_api_key(
            SshHandles::for_tests(&state),
            user.id,
            project.id,
            PermissionMask::MAX,
            None,
        )
        .await
        .unwrap()
        .expect("store backend opens");

        assert!(
            check_session_access_still_matches_api_key(&backend, PermissionMask::MAX, None)
                .await
                .unwrap()
        );
        assert!(
            !check_session_access_still_matches_api_key(&backend, PermissionMask::MAX, None)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn open_project_store_for_api_key_returns_no_store_without_project_view_permission() {
        use gradient_types::permissions::{Permission, mask_from};
        let user = gradient_fixtures::rows::user();
        let project = gradient_fixtures::rows::project();
        let role = MRole {
            id: RoleId::now_v7(),
            permission: i64::MAX,
            ..Default::default()
        };
        let access = MProjectAccess {
            project: project.id,
            user: user.id,
            role: role.id,
            ..Default::default()
        };
        let cache = CacheId::now_v7();
        for (key_mask, cache_pin) in [
            (mask_from(&[Permission::TriggerEvaluation]), None),
            (0, None),
            (PermissionMask::MAX, Some(cache)),
        ] {
            let db = mock_db()
                .append_query_results([vec![user.clone()]])
                .append_query_results([vec![project.clone()]])
                .append_query_results([vec![access.clone()]])
                .append_query_results([vec![role.clone()]])
                .append_query_results([vec![BTreeMap::from([(
                    "cache".to_owned(),
                    Value::from(cache.into_inner()),
                )])]])
                .into_connection();
            let state = TestState::new().web_db(db).build();

            let backend = open_project_store_backend_for_api_key(
                SshHandles::for_tests(&state),
                user.id,
                project.id,
                key_mask,
                cache_pin,
            )
            .await
            .unwrap();

            assert!(backend.is_none(), "{key_mask:#x} {cache_pin:?}");
        }
    }

    #[tokio::test]
    async fn a_deactivated_user_is_rejected() {
        let user = MUser {
            active: false,
            ..gradient_fixtures::rows::user()
        };
        let key = MUserSshKey {
            user: user.id,
            ..Default::default()
        };
        let db = mock_db()
            .append_query_results([vec![key]])
            .append_query_results([vec![user]])
            .into_connection();
        let state = TestState::new().web_db(db.clone()).build();

        assert!(
            authorize(&SshHandles::for_tests(&state), "project", "SHA256:known")
                .await
                .is_err()
        );
        let log = format!("{:?}", db.into_transaction_log());
        assert!(!log.contains("project_user"), "{log}");
    }
}
