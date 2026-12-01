/*
 * SPDX-FileCopyrightText: 2026 Wavelens GmbH <info@wavelens.io>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::audit::Action;
use super::{Event, EventRx};
use crate::ids::UserId;
use std::time::Duration;
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio::time::{Instant, interval_at};

const MAX_COALESCED_EVENTS: usize = 64;

const AUDIT_ACTIONS_ON_OWN_ACCOUNT_THAT_CHANGE_ACCESS: &[Action] = &[
    Action::Logout,
    Action::UserDelete,
    Action::ApiKeyUpdate,
    Action::ApiKeyRevoke,
    Action::ApiKeyDelete,
    Action::SshKeyDelete,
    Action::SessionRevoke,
];

const AUDIT_ACTIONS_THAT_CHANGE_SHARED_RESOURCE_ACCESS: &[Action] = &[
    Action::ProjectUpdate,
    Action::ProjectDelete,
    Action::ProjectMemberRemove,
    Action::ProjectMemberRoleChange,
    Action::ProjectRoleUpdate,
    Action::ProjectRoleDelete,
    Action::TaskDelete,
    Action::CacheUpdate,
    Action::CacheDelete,
    Action::CacheRoleUpdate,
    Action::CacheRoleDelete,
    Action::CacheMemberUpdate,
    Action::CacheMemberDelete,
    Action::CacheSubscriptionCancel,
    Action::TeamDelete,
    Action::TeamMemberRemove,
    Action::TeamMemberRoleChange,
    Action::TeamGrantUpdate,
    Action::TeamGrantRemove,
];

/// Recheck each minute and after audit events that can change the caller's access.
pub async fn wait_until_access_check_fails<AccessCheck>(
    mut audit_events: EventRx,
    caller: Option<UserId>,
    mut access_still_holds: impl FnMut() -> AccessCheck,
) where
    AccessCheck: Future<Output = bool>,
{
    let period = Duration::from_secs(60);
    let mut recheck = interval_at(Instant::now() + period, period);
    let mut audit_events_open = true;
    loop {
        let received = tokio::select! {
            _ = recheck.tick() => None,
            event = audit_events.recv(), if audit_events_open => Some(event),
        };
        match received {
            None | Some(Err(RecvError::Lagged(_))) => {}
            Some(Ok(envelope)) if audit_event_can_change_stream_access(&envelope.event, caller) => {
            }
            Some(Ok(_)) => continue,
            Some(Err(RecvError::Closed)) => {
                audit_events_open = false;
                continue;
            }
        }
        audit_events_open &= drain_pending_audit_events(&mut audit_events);
        if !access_still_holds().await {
            return;
        }
    }
}

fn audit_event_can_change_stream_access(event: &Event, caller: Option<UserId>) -> bool {
    let Event::Audit(audited) = event else {
        return false;
    };
    if AUDIT_ACTIONS_THAT_CHANGE_SHARED_RESOURCE_ACCESS.contains(&audited.action) {
        return true;
    }
    AUDIT_ACTIONS_ON_OWN_ACCOUNT_THAT_CHANGE_ACCESS.contains(&audited.action)
        && caller.is_some_and(|caller| audited.user.is_none_or(|account| account == caller))
}

fn drain_pending_audit_events(audit_events: &mut EventRx) -> bool {
    for _ in 0..MAX_COALESCED_EVENTS {
        match audit_events.try_recv() {
            Ok(_) | Err(TryRecvError::Lagged(_)) => {}
            Err(TryRecvError::Empty) => return true,
            Err(TryRecvError::Closed) => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::EventBus;
    use crate::events::audit::Audited;
    use tokio::time::timeout;

    fn api_key_revoked_by(user: UserId) -> Audited {
        Audited {
            action: Action::ApiKeyRevoke,
            user: Some(user),
            owner: Default::default(),
            metadata: None,
        }
    }

    #[tokio::test]
    async fn own_account_events_recheck_access_but_other_accounts_do_not() {
        let bus = EventBus::default();
        let caller = UserId::now_v7();
        let wait = wait_until_access_check_fails(bus.subscribe(), Some(caller), || async { false });
        tokio::pin!(wait);
        bus.publish(api_key_revoked_by(UserId::now_v7()));
        assert!(timeout(Duration::from_millis(50), &mut wait).await.is_err());
        bus.publish(api_key_revoked_by(caller));
        assert!(timeout(Duration::from_secs(5), &mut wait).await.is_ok());
    }

    #[tokio::test]
    async fn shared_access_events_recheck_callers_without_an_account() {
        let bus = EventBus::default();
        let wait = wait_until_access_check_fails(bus.subscribe(), None, || async { false });
        tokio::pin!(wait);
        bus.publish(api_key_revoked_by(UserId::now_v7()));
        assert!(timeout(Duration::from_millis(50), &mut wait).await.is_err());
        bus.publish(Audited {
            action: Action::ProjectUpdate,
            ..api_key_revoked_by(UserId::now_v7())
        });
        assert!(timeout(Duration::from_secs(5), &mut wait).await.is_ok());
    }

    #[tokio::test]
    async fn queued_events_cannot_delay_access_checks_until_the_bus_is_empty() {
        let bus = EventBus::default();
        let mut checks = 0;
        let wait = wait_until_access_check_fails(bus.subscribe(), None, || {
            checks += 1;
            std::future::ready(checks < 2)
        });
        for _ in 0..MAX_COALESCED_EVENTS * 3 {
            bus.publish(Audited {
                action: Action::ProjectUpdate,
                ..api_key_revoked_by(UserId::now_v7())
            });
        }
        assert!(timeout(Duration::from_secs(2), wait).await.is_ok());
        assert_eq!(checks, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn polling_still_checks_access_after_the_event_bus_closes() {
        let bus = EventBus::default();
        let wait = wait_until_access_check_fails(bus.subscribe(), None, || async { false });
        drop(bus);
        assert!(timeout(Duration::from_secs(61), wait).await.is_ok());
    }
}
