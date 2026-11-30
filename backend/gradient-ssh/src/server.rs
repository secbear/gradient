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
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session as SshSession, VerifiedPublicKey};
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
            channels: HashMap::new(),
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
    channels: HashMap<ChannelId, Channel<Msg>>,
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
        let Some(channel) = self.channels.remove(&id) else {
            return session.channel_failure(id);
        };
        session.channel_success(id)?;
        let sizes: Option<TerminalSize> = self.sizes.get(&id).map(watch::Sender::subscribe);
        match gateway_shell_kind(command, sizes.is_some()) {
            Ok(kind) => {
                self.handles.db.shutdown.spawn(run_shell(
                    channel,
                    user_session,
                    target,
                    kind,
                    sizes,
                ));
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

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let fingerprint = fingerprint(key.public_key);
        match authorize(&self.handles, user, &fingerprint).await {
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
        match authorize_certificate(&self.handles, user, certificate).await {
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
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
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
        let (Some(channel), Some(user_session)) = (self.channels.remove(&id), self.session.clone())
        else {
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
                self.handles.db.shutdown.spawn(async move {
                    tokio::select! {
                        biased;
                        () = user_session.closed.cancelled() => {},
                        () = crate::exec::run(command, channel, handle, Arc::clone(&user_session), roots) => {},
                    }
                });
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
                self.handles.db.shutdown.spawn(run_forward(
                    channel,
                    reply,
                    user_session,
                    target,
                    port,
                ));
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
        self.channels.remove(&id);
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
