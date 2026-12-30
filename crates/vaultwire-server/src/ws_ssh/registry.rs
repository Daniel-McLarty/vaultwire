// SPDX-License-Identifier: MPL-2.0

//! In-memory registry of active authenticated SSH-over-WebSocket sessions.
//!
//! Allows the server (and Admin WebUI) to immediately terminate live sessions
//! when a device key is revoked or a user is disabled.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::watch;
use vaultwire_core::models::{KeyId, UserId};

struct SessionEntry {
    user_id: UserId,
    key_id: KeyId,
    shutdown_tx: watch::Sender<bool>,
}

/// Thread-safe registry mapping active sessions to `(UserId, KeyId)`.
#[derive(Clone, Default)]
pub struct SessionRegistry {
    next_id: Arc<AtomicU64>,
    sessions: Arc<Mutex<HashMap<u64, SessionEntry>>>,
}

impl SessionRegistry {
    /// Creates an empty [`SessionRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an authenticated session for `(user_id, key_id)`.
    ///
    /// Returns `(session_id, shutdown_rx)`. When `disconnect_key` or `disconnect_user`
    /// is called, `shutdown_rx.changed()` resolves with `*shutdown_rx.borrow() == true`.
    pub fn register(&self, user_id: UserId, key_id: KeyId) -> (u64, watch::Receiver<bool>) {
        let session_id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        if let Ok(mut guard) = self.sessions.lock() {
            guard.insert(
                session_id,
                SessionEntry {
                    user_id,
                    key_id,
                    shutdown_tx,
                },
            );
        }

        (session_id, shutdown_rx)
    }

    /// Removes a session from the registry when it closes normally.
    pub fn unregister(&self, session_id: u64) {
        if let Ok(mut guard) = self.sessions.lock() {
            guard.remove(&session_id);
        }
    }

    /// Immediately signals all active sessions authenticated with `key_id` to disconnect.
    ///
    /// Returns the number of sessions disconnected.
    pub fn disconnect_key(&self, key_id: KeyId) -> usize {
        self.disconnect_matching(|entry| entry.key_id == key_id)
    }

    /// Immediately signals all active sessions belonging to `user_id` to disconnect.
    ///
    /// Returns the number of sessions disconnected.
    pub fn disconnect_user(&self, user_id: UserId) -> usize {
        self.disconnect_matching(|entry| entry.user_id == user_id)
    }

    /// Returns the number of currently registered active sessions.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.sessions.lock().map(|g| g.len()).unwrap_or(0)
    }

    fn disconnect_matching<F>(&self, predicate: F) -> usize
    where
        F: Fn(&SessionEntry) -> bool,
    {
        let Ok(mut guard) = self.sessions.lock() else {
            return 0;
        };

        let matching_ids: Vec<u64> = guard
            .iter()
            .filter_map(|(&id, entry)| predicate(entry).then_some(id))
            .collect();

        for id in &matching_ids {
            if let Some(entry) = guard.remove(id) {
                let _ = entry.shutdown_tx.send(true);
            }
        }
        matching_ids.len()
    }
}
