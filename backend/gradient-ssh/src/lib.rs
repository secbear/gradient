/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

mod auth;
mod basic_derivation;
mod build_log;
mod build_request;
mod build_wait;
mod certificates;
mod commands;
mod daemon_build;
mod exec;
mod gateway;
mod gateway_user;
mod host_key;
mod ingest;
mod listener;
mod nar;
mod read_log;
mod roots;
mod server;
mod session;
mod store;
mod store_paths;

use gradient_core::ServerState;
use gradient_scheduler::Scheduler;
use russh::server::Server as _;
use session::SshHandles;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::Ready;
use tokio::io::unix::AsyncFd;
use tokio::net::{TcpListener, TcpStream};

const ROOTS_TTL: Duration = Duration::from_secs(3600);

pub async fn start(state: Arc<ServerState>, scheduler: Arc<Scheduler>) -> std::io::Result<()> {
    let ssh = &state.config.ssh;
    if let Some(path) = &ssh.certificate_authorities_file {
        certificates::CertificateAuthorities::load(path)
            .await
            .map_err(std::io::Error::other)?;
    }
    let key =
        host_key::load_or_generate(ssh.host_key_file.as_deref(), &state.config.server.base_dir)
            .await
            .map_err(std::io::Error::other)?;
    let config = Arc::new(server::config(
        key,
        ssh.certificate_authorities_file.is_some(),
    ));
    let roots = Arc::new(roots::Roots::new(ROOTS_TTL));
    let handles = SshHandles::from_state(&state, scheduler);
    for host in &ssh.listen_addresses {
        let listener = listener::bind(host, ssh.port).await?;
        tracing::info!(%host, port = ssh.port, "ssh server listening");
        accept_on(&handles, listener, config.clone(), roots.clone());
    }

    Ok(())
}

fn accept_on(
    handles: &SshHandles,
    listener: TcpListener,
    config: Arc<russh::server::Config>,
    roots: Arc<roots::Roots>,
) {
    let mut server = server::SshServer::new(handles.clone(), roots);
    let token = handles.db.shutdown.token();
    let shutdown = handles.db.shutdown.clone();
    handles.db.shutdown.spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = token.cancelled() => break,
                accepted = listener.accept() => accepted,
            };
            let (socket, peer) = match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::error!(%error, "ssh listener failed");
                    break;
                }
            };
            let handler = server.new_client(Some(peer));
            let config = Arc::clone(&config);
            shutdown.spawn(async move {
                if let Err(error) = run_connection(config, socket, handler).await {
                    tracing::debug!(%error, %peer, "ssh connection closed");
                }
            });
        }
    });
}

async fn run_connection(
    config: Arc<russh::server::Config>,
    socket: TcpStream,
    mut handler: server::Connection,
) -> Result<(), russh::Error> {
    handler.set_pending_channel_timeout(config.inactivity_timeout);
    if config.nodelay {
        socket.set_nodelay(true)?;
    }
    let closed = handler.closed();
    let pending = handler.pending_channels();
    // Socket shutdown bypasses SSH channel backpressure when access is revoked.
    let disconnect = socket2::SockRef::from(&socket).try_clone()?;
    // SAFETY: Socket owns the cloned descriptor; it stays open and is never replaced
    // while registered. shutdown changes socket state without closing the descriptor.
    let disconnect = unsafe { AsyncFd::register(disconnect) }.map_err(std::io::Error::from)?;
    let mut running = tokio::select! {
        biased;
        () = closed.cancelled() => {
            pending.lock().clear();
            disconnect.get_ref().shutdown(std::net::Shutdown::Both)?;
            return Ok(());
        },
        result = wait_for_peer_disconnect(&disconnect) => {
            closed.cancel();
            pending.lock().clear();
            disconnect.get_ref().shutdown(std::net::Shutdown::Both)?;
            return result.map_err(Into::into);
        },
        result = russh::server::run_stream(config, socket, handler) => result?,
    };
    let peer_closed = tokio::select! {
        biased;
        () = closed.cancelled() => Ok(()),
        result = wait_for_peer_disconnect(&disconnect) => {
            closed.cancel();
            result
        },
        result = &mut running => return result,
    };
    // Dropping unread receivers unblocks russh's channel sends before we join it.
    pending.lock().clear();
    let disconnected = disconnect.get_ref().shutdown(std::net::Shutdown::Both);
    let _ = running.await;
    peer_closed?;
    disconnected?;
    Ok(())
}

async fn wait_for_peer_disconnect(socket: &AsyncFd<socket2::Socket>) -> std::io::Result<()> {
    loop {
        let mut readiness = socket.readable().await?;
        if readiness.ready().is_read_closed() || readiness.ready().is_error() {
            return Ok(());
        }
        // Only watch EOF; russh owns all reads, including buffered pre-exec stdin.
        readiness.clear_ready_matching(Ready::READABLE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gradient_test_support::state::TestState;
    use gradient_util::shutdown::CancellationToken;
    use russh::keys::{Algorithm, PrivateKey};
    use std::io::ErrorKind;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;

    const TEST_TIMEOUT: Duration = Duration::from_secs(2);

    struct KnownHost(russh::keys::PublicKey);

    impl russh::client::Handler for KnownHost {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(
                matches!(key, russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } if key == &self.0),
            )
        }
    }

    #[tokio::test]
    async fn pending_stdin_is_preserved_and_revocation_or_peer_disconnect_releases_receivers() {
        use gradient_fixtures::{mock::mock_db, rows};
        use gradient_types::events::audit::{Action, Audited};
        use gradient_types::{MProjectAccess, MRole};
        use ssh_key::certificate::Builder;

        for (starts_daemon, peer_leaves, read_pending, advance_setup_deadline) in [
            (false, false, false, false),
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, true),
            (true, false, false, true),
        ] {
            let limit = Duration::from_secs(if advance_setup_deadline { 40 } else { 5 });
            timeout(limit, async {
            let mut rng = rand::rng();
            let issuer = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
            let leaf = Arc::new(PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap());
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            let mut certificate = Builder::new_with_random_nonce(&mut rng, leaf.public_key().key_data().clone(), now - 60, now + 300).unwrap();
            certificate.valid_principal("builder").unwrap();
            let certificate = certificate.sign(&issuer).unwrap();
            let user = rows::user();
            let project = rows::project();
            let role = MRole { permission: i64::MAX, ..Default::default() };
            let access = MProjectAccess { project: project.id, user: user.id, role: role.id };
            let mut db = mock_db();
            for _ in 0..2 {
                db = db
                    .append_query_results([vec![user.clone()]])
                    .append_query_results([vec![project.clone()]])
                    .append_query_results([vec![access.clone()]])
                    .append_query_results([vec![role.clone()]])
                    .append_query_results([Vec::<std::collections::BTreeMap<String, sea_orm::Value>>::new()]);
            }
            let db = db.into_connection();
            let policy = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(policy.path(), format!(
                r#"{{"authorities":[{{"public_key":{key},"bindings":[{{"principals":["builder"],"user_id":{user}}}]}}]}}"#,
                key = serde_json::to_string(&issuer.public_key().to_openssh().unwrap()).unwrap(),
                user = serde_json::to_string(&user.id).unwrap(),
            )).unwrap();
            let path = policy.path().to_str().unwrap().to_owned();
            let state = TestState::new().web_db(db).config(move |cfg| cfg.ssh.certificate_authorities_file = Some(path)).build();
            let mut server = server::SshServer::new(SshHandles::for_tests(&state), Arc::new(roots::Roots::new(ROOTS_TTL)));
            let host_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
            let known_host = KnownHost(host_key.public_key().clone());
            let mut config = server::config(host_key, true);
            config.channel_buffer_size = 1;
            if advance_setup_deadline {
                config.inactivity_timeout = Some(Duration::from_secs(30));
            }
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let peer = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
            let peer_disconnect = socket2::SockRef::from(&peer).try_clone().unwrap();
            let (socket, address) = listener.accept().await.unwrap();
            let handler = server.new_client(Some(address));
            let pending = handler.pending_channels();
            let retired = Arc::downgrade(&pending);
            drop(pending);
            let closed = handler.closed();
            let running = state.shutdown.spawn(run_connection(Arc::new(config), socket, handler));
            let mut client = russh::client::connect_stream(Arc::new(russh::client::Config::default()), peer, known_host).await.unwrap();
            assert!(client.authenticate_openssh_cert(&project.name, leaf, certificate).await.unwrap().success());
            let mut channel = client.channel_open_session().await.unwrap();
            if starts_daemon {
                channel.exec(true, "nix-daemon --stdio").await.unwrap();
                assert!(matches!(channel.wait().await, Some(russh::ChannelMsg::Success)));
            } else {
                channel.data_bytes("first").await.unwrap();
                channel.data_bytes("second").await.unwrap();
                // The undrained first channel prevents the server from answering another request.
                assert!(timeout(Duration::from_millis(100), client.channel_open_session()).await.is_err());
                if read_pending {
                    let mut pending_channel = retired.upgrade().unwrap().lock().remove(&channel.id()).unwrap().into_channel();
                    for expected in ["first", "second"] {
                        let Some(russh::ChannelMsg::Data { data }) = pending_channel.wait().await else {
                            panic!("pending stdin was lost");
                        };
                        assert_eq!(&data[..], expected.as_bytes());
                    }
                }
            }
            assert!(!closed.is_cancelled());
            if advance_setup_deadline {
                // Keep virtual time under explicit control while real loopback I/O runs.
                let clock = tokio_util::task::AbortOnDropHandle::new(state.shutdown.spawn(async {
                    loop { tokio::task::yield_now().await; }
                }));
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(29)).await;
                assert!(!closed.is_cancelled());
                if starts_daemon {
                    // Reset transport inactivity without touching the channel setup timer.
                    client.send_ping().await.unwrap();
                }
                tokio::time::advance(Duration::from_secs(2)).await;
                if starts_daemon {
                    assert!(!closed.is_cancelled(), "setup deadline closed an active command");
                }
                tokio::time::resume();
                drop(clock);
                if !starts_daemon {
                    tokio::select! {
                        () = closed.cancelled() => {},
                        message = channel.wait() => assert!(matches!(message, Some(russh::ChannelMsg::Close) | None)),
                    }
                }
            }
            if peer_leaves {
                peer_disconnect.shutdown(std::net::Shutdown::Both).unwrap();
            } else if !closed.is_cancelled() {
                std::fs::write(policy.path(), r#"{"authorities":[]}"#).unwrap();
                state.events.publish(Audited { action: Action::ProjectUpdate, user: Some(user.id), owner: Default::default(), metadata: None });
            }
            closed.cancelled().await;
            running.await.expect("connection task panicked").unwrap();
            timeout(TEST_TIMEOUT, async {
                while retired.upgrade().is_some() { tokio::task::yield_now().await; }
            }).await.expect("SSH session retained its pending channel receivers after closure");
            let _ = client.await;
            assert!(state.shutdown.cancel_and_drain(TEST_TIMEOUT).await, "revoked session retained active channel work");
        }).await.unwrap_or_else(|error| panic!("SSH session did not terminate: daemon={starts_daemon}, peer_leaves={peer_leaves}, read_pending={read_pending}, setup_deadline={advance_setup_deadline}: {error}"));
        }
    }

    #[test]
    fn certificate_authentication_advertises_rsa_sha2_without_changing_default_algorithms() {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let default = server::config(key.clone(), false);
        assert_eq!(default.preferred.key, gradient_util::ssh::ALGORITHMS.key);
        let certificates = server::config(key, true);
        for hash in [russh::keys::HashAlg::Sha256, russh::keys::HashAlg::Sha512] {
            assert!(
                certificates
                    .preferred
                    .key
                    .contains(&Algorithm::Rsa { hash: Some(hash) })
            );
        }
        assert!(
            !certificates
                .preferred
                .key
                .contains(&Algorithm::Rsa { hash: None })
        );
    }

    fn test_server() -> (server::SshServer, Arc<russh::server::Config>) {
        let state = TestState::new().build();
        let server = server::SshServer::new(
            SshHandles::for_tests(&state),
            Arc::new(roots::Roots::new(ROOTS_TTL)),
        );
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        (server, Arc::new(server::config(key, false)))
    }

    async fn connect_without_client_identification(
        server: &mut server::SshServer,
        config: Arc<russh::server::Config>,
    ) -> (
        BufReader<TcpStream>,
        CancellationToken,
        JoinHandle<Result<(), russh::Error>>,
    ) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, address) = listener.accept().await.unwrap();
        let handler = server.new_client(Some(address));
        let closed = handler.closed();
        let running =
            gradient_util::shutdown::Shutdown::new().spawn(run_connection(config, socket, handler));
        let mut peer = BufReader::new(peer);
        let mut identification = String::new();
        peer.read_line(&mut identification).await.unwrap();
        assert!(identification.starts_with("SSH-2.0-"));
        assert!(!closed.is_cancelled());
        assert!(!running.is_finished());
        (peer, closed, running)
    }

    async fn stall_in_key_exchange(peer: &mut BufReader<TcpStream>) {
        peer.get_mut()
            .write_all(b"SSH-2.0-regression-test\r\n")
            .await
            .unwrap();
        // Key-exchange output proves russh's spawned session now owns the socket.
        peer.read_u8()
            .await
            .expect("server did not begin key exchange");
    }

    async fn expect_peer_closed(peer: &mut BufReader<TcpStream>) {
        match tokio::io::copy(peer, &mut tokio::io::sink()).await {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::ConnectionReset => {}
            Err(error) => panic!("unexpected peer read error: {error}"),
        }
    }

    #[tokio::test]
    async fn cancellation_closes_peers_stalled_before_and_during_key_exchange() {
        let (mut server, config) = test_server();
        for key_exchange in [false, true] {
            timeout(TEST_TIMEOUT, async {
                let (mut peer, closed, running) =
                    connect_without_client_identification(&mut server, Arc::clone(&config)).await;
                if key_exchange {
                    stall_in_key_exchange(&mut peer).await;
                }
                assert!(!closed.is_cancelled());
                assert!(!running.is_finished());

                closed.cancel();
                expect_peer_closed(&mut peer).await;
                running.await.expect("connection task panicked").unwrap();
            })
            .await
            .unwrap_or_else(|_| {
                panic!("stalled peer did not close promptly: key_exchange={key_exchange}")
            });
        }
    }

    #[tokio::test]
    async fn normal_peer_closure_does_not_cancel_an_unrelated_connection() {
        timeout(TEST_TIMEOUT, async {
            let (mut server, config) = test_server();
            let (first_peer, first_closed, first_running) =
                connect_without_client_identification(&mut server, Arc::clone(&config)).await;
            let (mut second_peer, second_closed, second_running) =
                connect_without_client_identification(&mut server, config).await;

            drop(first_peer);
            let _ = first_running.await.expect("first connection task panicked");
            assert!(first_closed.is_cancelled());
            assert!(!second_closed.is_cancelled());
            assert!(!second_running.is_finished());
            stall_in_key_exchange(&mut second_peer).await;
            assert!(!second_closed.is_cancelled());

            second_closed.cancel();
            expect_peer_closed(&mut second_peer).await;
            second_running
                .await
                .expect("second connection task panicked")
                .unwrap();
        })
        .await
        .expect("normal closure affected an unrelated connection or stalled cleanup");
    }
}
