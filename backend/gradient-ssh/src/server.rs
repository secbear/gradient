/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::auth::{
    Credential, authorize, authorize_certificate, check_session_access, fingerprint,
};
use crate::gateway::{TerminalSize, run_forward, run_shell};
use crate::gateway_user::{GatewayTarget, gateway_shell_kind};
use crate::roots::Roots;
use crate::session::{Session, SshHandles};
use gradient_types::events::access_recheck::wait_until_access_check_fails;
use gradient_util::shutdown::CancellationToken;
use gradient_util::sync::Mutex;
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::server::{
    Auth, ChannelOpenHandle, Msg, PublicKeyOffer, Session as SshSession, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, ChannelOpenFailure, MethodKind, MethodSet, Pty};
use ssh_key::Certificate;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

pub fn config(host_key: PrivateKey, certificate_authentication: bool) -> russh::server::Config {
    let mut preferred = gradient_util::ssh::ALGORITHMS;
    if certificate_authentication {
        // Russh also uses host-key preferences to advertise user signature algorithms.
        preferred.key.to_mut().extend([
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
        ]);
    }
    russh::server::Config {
        methods: MethodSet::from(&[MethodKind::PublicKey][..]),
        keys: vec![host_key],
        auth_rejection_time: Duration::from_secs(1),
        auth_rejection_time_initial: Some(Duration::ZERO),
        inactivity_timeout: Some(Duration::from_secs(3600)),
        preferred,
        ..Default::default()
    }
}

pub struct SshServer {
    handles: SshHandles,
    roots: Arc<Roots>,
}

impl SshServer {
    pub fn new(handles: SshHandles, roots: Arc<Roots>) -> Self {
        Self { handles, roots }
    }
}

impl russh::server::Server for SshServer {
    type Handler = Connection;

    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Connection {
        Connection {
            handles: self.handles.clone(),
            roots: self.roots.clone(),
            session: None,
            credential: None,
            closed: self.handles.db.shutdown.child_token(),
            channels: Arc::new(Default::default()),
            sizes: HashMap::new(),
        }
    }
}

pub struct Connection {
    handles: SshHandles,
    roots: Arc<Roots>,
    session: Option<Arc<Session>>,
    credential: Option<Credential>,
    closed: CancellationToken,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    sizes: HashMap<ChannelId, watch::Sender<(u16, u16)>>,
}

fn terminal_size(cols: u32, rows: u32) -> (u16, u16) {
    let clamp = |value: u32| u16::try_from(value).unwrap_or(u16::MAX);
    (clamp(cols), clamp(rows))
}

impl Connection {
    pub(crate) fn closed(&self) -> CancellationToken {
        self.closed.clone()
    }

    pub(crate) fn pending_channels(&self) -> Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>> {
        Arc::clone(&self.channels)
    }

    fn spawn_channel_work(
        &self,
        closed: CancellationToken,
        work: impl Future<Output = ()> + Send + 'static,
    ) {
        let connection_closed = self.closed.clone();
        self.handles.db.shutdown.spawn(async move {
            tokio::select! {
                biased;
                () = connection_closed.cancelled() => {},
                () = closed.cancelled() => {},
                () = work => {},
            }
        });
    }

    fn gateway_target(&self) -> Option<(Arc<Session>, GatewayTarget)> {
        let session = self.session.clone()?;
        if session.closed.is_cancelled() {
            return None;
        }
        let target = session.target.clone()?;
        Some((session, target))
    }

    fn start_gateway_shell(
        &mut self,
        id: ChannelId,
        command: Option<&[u8]>,
        session: &mut SshSession,
    ) -> Result<(), russh::Error> {
        let Some((user_session, target)) = self.gateway_target() else {
            return session.channel_failure(id);
        };
        let channel = self.channels.lock().remove(&id);
        let Some(channel) = channel else {
            return session.channel_failure(id);
        };
        session.channel_success(id)?;
        let sizes: Option<TerminalSize> = self.sizes.get(&id).map(watch::Sender::subscribe);
        match gateway_shell_kind(command, sizes.is_some()) {
            Ok(kind) => {
                self.spawn_channel_work(
                    user_session.closed.clone(),
                    run_shell(channel, user_session, target, kind, sizes),
                );
            }
            Err(message) => {
                self.handles.db.shutdown.spawn(crate::exec::refuse(
                    session.handle(),
                    id,
                    message.to_owned(),
                ));
            }
        }
        Ok(())
    }
}

async fn recheck_connection_access_and_disconnect_if_changed(
    session: Arc<Session>,
    credential: Credential,
    connection_closed: CancellationToken,
) {
    let access_lost = wait_until_access_check_fails(
        session.handles.db.events.subscribe(),
        Some(session.user.id),
        || {
            let session = Arc::clone(&session);
            let credential = credential.clone();
            async move {
                recheck_session_access_and_cancel_on_change_or_error(&session, &credential).await
            }
        },
    );
    tokio::select! {
        () = session.closed.cancelled() => {},
        () = access_lost => {}
        () = wait_for_credential_expiry(&credential) => {}
    }
    session.closed.cancel();
    connection_closed.cancel();
}

pub(crate) async fn wait_for_credential_expiry(credential: &Credential) {
    if let Credential::Certificate(login) = credential
        && let Some(expiry) = login.certificate.valid_before_time()
    {
        tokio::time::sleep(
            expiry
                .duration_since(std::time::SystemTime::now())
                .unwrap_or_default(),
        )
        .await;
        return;
    }
    std::future::pending::<()>().await;
}

pub(crate) async fn recheck_session_access_and_cancel_on_change_or_error(
    session: &Session,
    credential: &Credential,
) -> bool {
    match check_session_access(session, credential).await {
        Ok(true) => return true,
        Ok(false) => {}
        Err(error) => {
            tracing::warn!(
                %error,
                "Access recheck of the SSH session failed. Closing the connection."
            );
        }
    }
    session.closed.cancel();
    false
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.closed.cancel();
        if let Some(session) = &self.session {
            session.closed.cancel();
        }
    }
}

impl russh::server::Handler for Connection {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        // Check the request's signature algorithm, not the RSA key's hashless encoding.
        if *offer.algorithm == (Algorithm::Rsa { hash: None }) {
            return Ok(Auth::reject());
        }
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let fingerprint = fingerprint(key.public_key);
        let authorized = tokio::select! {
            biased;
            () = self.closed.cancelled() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "SSH connection closed",
                ).into());
            }
            authorized = authorize(&self.handles, user, &fingerprint) => authorized,
        };
        match authorized {
            Ok(session) => {
                self.session = Some(session);
                self.credential = Some(Credential::RegisteredKey(fingerprint));
                Ok(Auth::Accept)
            }
            Err(_) => Ok(Auth::reject()),
        }
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &Certificate,
    ) -> Result<Auth, Self::Error> {
        let authorized = tokio::select! {
            biased;
            () = self.closed.cancelled() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "SSH connection closed",
                ).into());
            }
            authorized = authorize_certificate(&self.handles, user, certificate) => authorized,
        };
        match authorized {
            Ok((session, credential)) => {
                if let Credential::Certificate(login) = &credential {
                    let identity = &login.identity;
                    tracing::info!(authority = %identity.authority, key = %identity.key,
                        certificate_id = %certificate.key_id(), serial = certificate.serial(),
                        principal = %identity.principal, user_id = %identity.user_id,
                        username = %session.user.username,
                        project = %session.project.name, "SSH certificate authenticated");
                }
                self.session = Some(session);
                self.credential = Some(credential);
                Ok(Auth::Accept)
            }
            Err(_) => Ok(Auth::reject()),
        }
    }

    async fn auth_succeeded(&mut self, _session: &mut SshSession) -> Result<(), Self::Error> {
        if let (Some(user_session), Some(credential)) =
            (self.session.clone(), self.credential.clone())
        {
            self.handles
                .db
                .shutdown
                .spawn(recheck_connection_access_and_disconnect_if_changed(
                    user_session,
                    credential,
                    self.closed.clone(),
                ));
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        if self
            .session
            .as_ref()
            .is_none_or(|session| session.closed.is_cancelled())
        {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let inserted = {
            let mut channels = self.channels.lock();
            if self.closed.is_cancelled() {
                false
            } else {
                channels.insert(channel.id(), channel);
                true
            }
        };
        if inserted {
            reply.accept().await;
        } else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        if self.gateway_target().is_some() {
            return self.start_gateway_shell(id, Some(data), session);
        }
        let channel = self.channels.lock().remove(&id);
        let (Some(channel), Some(user_session)) = (channel, self.session.clone()) else {
            return session.channel_failure(id);
        };
        if user_session.closed.is_cancelled() {
            return session.channel_failure(id);
        }

        session.channel_success(id)?;
        let handle = session.handle();
        let line = String::from_utf8_lossy(data).into_owned();
        let roots = self.roots.clone();
        match crate::commands::parse(&line) {
            Ok(command) => {
                self.spawn_channel_work(
                    user_session.closed.clone(),
                    crate::exec::run(command, channel, handle, user_session, roots),
                );
            }
            Err(error) => {
                self.handles
                    .db
                    .shutdown
                    .spawn(crate::exec::refuse(handle, id, error.to_string()));
            }
        }

        Ok(())
    }

    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        self.start_gateway_shell(id, None, session)
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        _term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        if self.gateway_target().is_none() {
            return Ok(());
        }
        let (sizes, _) = watch::channel(terminal_size(col_width, row_height));
        self.sizes.insert(id, sizes);
        session.channel_success(id)
    }

    async fn window_change_request(
        &mut self,
        id: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        if let Some(sizes) = self.sizes.get(&id) {
            sizes.send_replace(terminal_size(col_width, row_height));
        }
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        let port = u16::try_from(port_to_connect).ok();
        match (self.gateway_target(), port) {
            (Some((user_session, target)), Some(port)) => {
                self.spawn_channel_work(
                    user_session.closed.clone(),
                    run_forward(channel, reply, user_session, target, port),
                );
            }
            _ => {
                reply
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await
            }
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        id: ChannelId,
        _session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        self.channels.lock().remove(&id);
        self.sizes.remove(&id);
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        _name: &str,
        session: &mut SshSession,
    ) -> Result<(), Self::Error> {
        session.channel_failure(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gradient_fixtures::mock::mock_db;
    use gradient_test_support::state::TestState;
    use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
    use russh::server::{Handler as _, Server as _};
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn active_channel_work_releases_its_resources_on_either_cancellation_signal() {
        for close_connection in [false, true] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let state = TestState::new().build();
                let mut server = SshServer::new(
                    SshHandles::for_tests(&state),
                    Arc::new(Roots::new(crate::ROOTS_TTL)),
                );
                let connection = server.new_client(None);
                let session_closed = state.shutdown.child_token();
                let released = CancellationToken::new();
                let resource = released.clone().drop_guard();
                let (started, active) = tokio::sync::oneshot::channel();
                connection.spawn_channel_work(session_closed.clone(), async move {
                    let _resource = resource;
                    started.send(()).unwrap();
                    std::future::pending::<()>().await;
                });
                active.await.unwrap();
                if close_connection {
                    connection.closed.cancel();
                    assert!(!session_closed.is_cancelled());
                } else {
                    session_closed.cancel();
                    assert!(!connection.closed.is_cancelled());
                }
                released.cancelled().await;
                assert!(
                    state
                        .shutdown
                        .cancel_and_drain(Duration::from_secs(2))
                        .await
                );
            })
            .await
            .expect("active channel work retained resources after cancellation");
        }
    }

    struct TestClient;

    impl russh::client::Handler for TestClient {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    // Russh constructs the non-exhaustive callback types from actual authentication requests.
    struct RecordingConnection {
        connection: Connection,
        callbacks: mpsc::UnboundedSender<(&'static str, Algorithm, bool)>,
    }

    impl russh::server::Handler for RecordingConnection {
        type Error = russh::Error;

        async fn auth_publickey_offered(
            &mut self,
            user: &str,
            offer: PublicKeyOffer<'_>,
        ) -> Result<Auth, Self::Error> {
            let auth = self.connection.auth_publickey_offered(user, offer).await?;
            assert!(self.connection.session.is_none());
            assert!(self.connection.credential.is_none());
            self.callbacks
                .send(("offered", offer.algorithm.clone(), auth == Auth::Accept))
                .unwrap();
            Ok(auth)
        }

        async fn auth_publickey(
            &mut self,
            user: &str,
            key: VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            let auth = self.connection.auth_publickey(user, key).await?;
            assert!(self.connection.session.is_none());
            assert!(self.connection.credential.is_none());
            self.callbacks
                .send(("verified", key.algorithm.clone(), auth == Auth::Accept))
                .unwrap();
            Ok(auth)
        }
    }

    async fn assert_raw_key_policy(
        server: &mut SshServer,
        config: Arc<russh::server::Config>,
        key: PrivateKeyWithHashAlg,
        accepts_offer: bool,
    ) {
        let algorithm = key.algorithm();
        tokio::time::timeout(Duration::from_secs(5), async {
            let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
            let (callbacks, mut received) = mpsc::unbounded_channel();
            let handler = RecordingConnection {
                connection: server.new_client(None),
                callbacks,
            };
            let (client, running) = tokio::join!(
                russh::client::connect_stream(
                    Arc::new(russh::client::Config::default()),
                    client_stream,
                    TestClient,
                ),
                russh::server::run_stream(config, server_stream, handler),
            );
            let mut client = client.unwrap();
            let running = running.unwrap();

            // No registered key exists: accepting the signature algorithm is not authorization.
            assert!(
                !client
                    .authenticate_publickey("project", key)
                    .await
                    .unwrap()
                    .success()
            );
            assert_eq!(
                received.try_recv().unwrap(),
                ("offered", algorithm.clone(), accepts_offer),
            );
            if accepts_offer {
                assert_eq!(
                    received.try_recv().unwrap(),
                    ("verified", algorithm.clone(), false),
                );
            }
            assert!(received.try_recv().is_err());
            client
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await
                .unwrap();
            running.await.unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("authentication timed out for {algorithm}"));
    }

    #[tokio::test]
    async fn raw_rsa_sha1_is_rejected_while_sha2_signatures_reach_authorization() {
        let rsa = Arc::new(PrivateKey::from(
            ssh_key::private::RsaKeypair::random(&mut rand::rng(), 2048).unwrap(),
        ));
        for certificate_authentication in [false, true] {
            let state = TestState::new().build();
            let mut server = SshServer::new(
                SshHandles::for_tests(&state),
                Arc::new(Roots::new(crate::ROOTS_TTL)),
            );
            let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
            let mut config = config(host_key, certificate_authentication);
            config.auth_rejection_time = Duration::ZERO;
            let config = Arc::new(config);
            for hash in [None, Some(HashAlg::Sha256), Some(HashAlg::Sha512)] {
                assert_raw_key_policy(
                    &mut server,
                    Arc::clone(&config),
                    PrivateKeyWithHashAlg::new(Arc::clone(&rsa), hash),
                    hash.is_some(),
                )
                .await;
            }
        }
    }

    #[tokio::test]
    async fn ed25519_and_ecdsa_still_require_registered_key_authorization() {
        let db = mock_db()
            .append_query_results(
                gradient_util::ssh::ALGORITHMS
                    .key
                    .iter()
                    .map(|_| Vec::<gradient_types::MUserSshKey>::new()),
            )
            .into_connection();
        let state = TestState::new().web_db(db).build();
        let mut server = SshServer::new(
            SshHandles::for_tests(&state),
            Arc::new(Roots::new(crate::ROOTS_TTL)),
        );
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let mut config = config(host_key, false);
        config.auth_rejection_time = Duration::ZERO;
        let config = Arc::new(config);
        for algorithm in gradient_util::ssh::ALGORITHMS.key.iter() {
            let key = Arc::new(PrivateKey::random(&mut rand::rng(), algorithm.clone()).unwrap());
            assert_raw_key_policy(
                &mut server,
                Arc::clone(&config),
                PrivateKeyWithHashAlg::new(key, None),
                true,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn cancelled_certificate_authorization_returns_interrupted_without_authenticating() {
        let mut rng = rand::rng();
        let issuer = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let leaf = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
            &mut rng,
            leaf.public_key().key_data().clone(),
            0,
            u64::MAX,
        )
        .unwrap();
        builder.valid_principal("builder").unwrap();
        let certificate = builder.sign(&issuer).unwrap();
        let state = TestState::new().build();
        let mut server = SshServer::new(
            SshHandles::for_tests(&state),
            Arc::new(Roots::new(crate::ROOTS_TTL)),
        );
        let mut connection = server.new_client(None);
        connection.closed.cancel();
        let error = connection
            .auth_openssh_certificate("project", &certificate)
            .await
            .unwrap_err();
        assert!(
            matches!(error, russh::Error::IO(error) if error.kind() == std::io::ErrorKind::Interrupted)
        );
        assert!(connection.session.is_none());
        assert!(connection.credential.is_none());
    }
}
