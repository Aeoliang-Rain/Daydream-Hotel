//! A slow attachment read or sync response must not hold a DB connection while
//! doing I/O. Policy and grant checks run inside the request transaction. Arm
//! this local cancellation signal before releasing their locks. At hand-off to
//! HTTP, discard any result invalidated in the meantime. Already delivered
//! data is outside this boundary. Fresh requests always run the normal checks.
use super::{Fault, Res, Uuid, Value};
use std::sync::LazyLock;
use tokio::sync::broadcast::{self, error::TryRecvError};

#[derive(Clone, Copy, Debug)]
struct Change {
    account: Option<Uuid>,
    dream: Option<Uuid>,
}

static CHANGES: LazyLock<broadcast::Sender<Change>> = LazyLock::new(|| broadcast::channel(256).0);

pub(super) struct Pending {
    account: Uuid,
    dream: Uuid,
    changes: broadcast::Receiver<Change>,
}

impl Pending {
    pub(super) fn new(account: Uuid, dream: Uuid) -> Self {
        Self {
            account,
            dream,
            changes: CHANGES.subscribe(),
        }
    }

    pub(super) fn deliver<T>(mut self, response: T) -> Res<T> {
        loop {
            match self.changes.try_recv() {
                Ok(change)
                    if change.account.is_some_and(|id| id != self.account)
                        || change.dream.is_some_and(|id| id != self.dream) => {}
                Err(TryRecvError::Empty) => return Ok(response),
                // If the bounded queue overflowed, require a fresh read.
                _ => return Err(Fault(403, "DENIED")),
            }
        }
    }
}

pub(super) fn cancel(account: Option<Uuid>, dream: Option<Uuid>) {
    let _ = CHANGES.send(Change { account, dream });
}

pub(super) fn committed(cmd: &str, data: &Value, uid: Uuid) {
    let dream = || data["dream"].as_str().and_then(|s| Uuid::parse_str(s).ok());
    match cmd {
        "revoke" | "legalWithdraw" | "endPrivacyRun" | "close" => cancel(Some(uid), dream()),
        "closeLoginChoice" | "endCloudLogin" | "forgetPrivacy" => cancel(Some(uid), None),
        "withdraw" | "restrictEdition" | "publish" | "fileDelete" => cancel(None, dream()),
        "privacyRead"
            if matches!(
                data["operation"]["command"].as_str(),
                Some("fileShare" | "fileDelete")
            ) =>
        {
            cancel(None, dream())
        }
        "setSdkPolicy" | "setMembership" | "setProtocol" | "restore" | "legalPublish"
        | "decideAccess" | "setRecordPolicy" | "setVaultPolicy" => cancel(None, None),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn slow_read_checks_scope_at_delivery_without_recalling_previous_bytes() {
        let user = Uuid::new_v4();
        let dream = Uuid::new_v4();
        let normal = Pending::new(user, dream).deliver(vec![1]).unwrap();
        let pending = Pending::new(user, dream);
        let other_user = Pending::new(Uuid::new_v4(), dream);
        let other_app = Pending::new(user, Uuid::new_v4());
        let (ready, released) = tokio::sync::oneshot::channel();
        let slow = tokio::spawn(async move { pending.deliver(released.await.unwrap()) });
        committed(
            "revoke",
            &serde_json::json!({"dream":dream, "cap":"read"}),
            user,
        );
        ready.send(vec![2]).unwrap();
        assert!(matches!(slow.await.unwrap(), Err(Fault(403, "DENIED"))));
        assert_eq!(normal, [1]);
        assert_eq!(other_user.deliver(3).unwrap(), 3);
        assert_eq!(other_app.deliver(4).unwrap(), 4);
        // A request authorized subsequently uses a fresh receiver.
        assert_eq!(Pending::new(user, dream).deliver(5).unwrap(), 5);
    }

    #[test]
    fn account_restriction_and_overflow_discard_unreleased_results() {
        let user = Uuid::new_v4();
        let dream = Uuid::new_v4();
        let pending = Pending::new(user, dream);
        cancel(Some(user), None);
        assert!(pending.deliver(()).is_err());
        let (tx, changes) = broadcast::channel(1);
        let pending = Pending {
            account: user,
            dream,
            changes,
        };
        for _ in 0..2 {
            tx.send(Change {
                account: Some(Uuid::new_v4()),
                dream: None,
            })
            .unwrap();
        }
        assert!(pending.deliver(()).is_err());
    }
}
