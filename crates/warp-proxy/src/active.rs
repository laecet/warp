//! Connections this proxy is carrying right now, so they can be ended
//! when the user is locked or an administrator kills the session.

use std::collections::HashMap;
use std::sync::Mutex;

use tokio::task::AbortHandle;
use warp_types::Session;

#[derive(Debug)]
pub struct Active {
    pub session: Session,
    abort: AbortHandle,
}

#[derive(Debug, Default)]
pub struct ActiveSessions {
    inner: Mutex<HashMap<String, Active>>,
}

impl ActiveSessions {
    pub fn insert(&self, session: Session, abort: AbortHandle) {
        self.inner.lock().expect("active lock").insert(session.metadata.name.clone(), Active { session, abort });
    }

    /// Forgets a session that ended on its own.
    pub fn remove(&self, id: &str) -> Option<Session> {
        self.inner.lock().expect("active lock").remove(id).map(|a| a.session)
    }

    /// Ends a session now.
    pub fn abort(&self, id: &str) -> Option<Session> {
        let active = self.inner.lock().expect("active lock").remove(id)?;
        active.abort.abort();
        Some(active.session)
    }

    pub fn snapshot(&self) -> Vec<Session> {
        self.inner.lock().expect("active lock").values().map(|a| a.session.clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("active lock").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
