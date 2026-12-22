use std::sync::atomic::{AtomicBool, Ordering};

use crate::role::Role;

/// Connection-wide handshake facts shared by CRYPTO streams and path recovery.
/// Event mutators return true only for the first false-to-true transition.
/// A set fact records the event, independently of its lifecycle callback's completion.
#[derive(Debug)]
pub struct HandshakeFacts {
    role: Role,
    is_mp_handshaking: AtomicBool,
    path_selected: AtomicBool,
    has_received_initial: AtomicBool,
    can_send: AtomicBool,
    got_handshake_key: AtomicBool,
    has_sent_handshake: AtomicBool,
    has_received_handshake: AtomicBool,
    has_handshake_acked: AtomicBool,
    is_tls_finished: AtomicBool,
    is_handshake_done: AtomicBool,
}

impl HandshakeFacts {
    pub fn with_role(role: Role) -> Self {
        Self {
            role,
            is_mp_handshaking: AtomicBool::new(true),
            path_selected: AtomicBool::new(false),
            has_received_initial: AtomicBool::new(false),
            can_send: AtomicBool::new(role == Role::Client),
            got_handshake_key: AtomicBool::new(false),
            has_sent_handshake: AtomicBool::new(false),
            has_received_handshake: AtomicBool::new(false),
            has_handshake_acked: AtomicBool::new(false),
            is_tls_finished: AtomicBool::new(false),
            is_handshake_done: AtomicBool::new(false),
        }
    }

    pub fn is_mp_replaying(&self) -> bool {
        self.is_mp_handshaking.load(Ordering::Acquire)
    }

    /// Stop replaying unacknowledged CRYPTO across handshake paths.
    pub fn quit_mp_replaying(&self) {
        self.is_mp_handshaking.store(false, Ordering::Release);
    }

    /// Record selection once, without retaining the selected path's identity.
    pub fn on_path_selected(&self) -> bool {
        !self.path_selected.swap(true, Ordering::AcqRel)
    }

    pub fn has_selected_path(&self) -> bool {
        self.path_selected.load(Ordering::Acquire)
    }

    pub fn on_initial_received(&self) -> bool {
        !self.has_received_initial.swap(true, Ordering::AcqRel)
    }

    pub fn has_received_initial(&self) -> bool {
        self.has_received_initial.load(Ordering::Acquire)
    }

    /// Allow collection after the server's first Initial poll, before waking the senders.
    pub fn allow_send(&self) {
        self.can_send.store(true, Ordering::Release);
    }

    pub fn can_send(&self) -> bool {
        self.can_send.load(Ordering::Acquire)
    }

    pub fn install_handshake_key(&self) -> bool {
        !self.got_handshake_key.swap(true, Ordering::AcqRel)
    }

    pub fn on_handshake_sent(&self) -> bool {
        !self.has_sent_handshake.swap(true, Ordering::AcqRel)
    }

    pub fn on_handshake_received(&self) -> bool {
        !self.has_received_handshake.swap(true, Ordering::AcqRel)
    }

    pub fn on_handshake_acked(&self) -> bool {
        !self.has_handshake_acked.swap(true, Ordering::AcqRel)
    }

    pub fn on_tls_finished(&self) -> bool {
        !self.is_tls_finished.swap(true, Ordering::AcqRel)
    }

    pub fn on_handshake_done(&self) -> bool {
        !self.is_handshake_done.swap(true, Ordering::AcqRel)
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn has_handshake_key(&self) -> bool {
        self.got_handshake_key.load(Ordering::Acquire)
    }

    pub fn has_sent_handshake(&self) -> bool {
        self.has_sent_handshake.load(Ordering::Acquire)
    }

    pub fn has_received_handshake(&self) -> bool {
        self.has_received_handshake.load(Ordering::Acquire)
    }

    pub fn has_handshake_acked(&self) -> bool {
        self.has_handshake_acked.load(Ordering::Acquire)
    }

    pub fn is_initial_done(&self) -> bool {
        match self.role {
            Role::Client => self.has_sent_handshake(),
            Role::Server => self.has_received_handshake(),
        }
    }

    pub fn is_handshake_done(&self) -> bool {
        self.is_handshake_done.load(Ordering::Acquire)
    }
}
