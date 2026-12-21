use crate::PeerKey;
use std::collections::BTreeSet;

/// The default is an empty allowlist. Accepting any authenticated peer is explicit.
#[derive(Clone)]
pub enum Admission {
    /// Only the specified public node keys may register.
    Only(BTreeSet<PeerKey>),
    /// Permit all identities except those explicitly revoked. Not application authorization.
    Any,
}
impl Default for Admission {
    fn default() -> Self {
        Self::Only(BTreeSet::new())
    }
}

// Only the endpoint task mutates this policy. In allow-any mode, exceptions
// are explicit denials and must outlive the peer's tunnel and TCP sockets.
pub(crate) struct Policy {
    default_allow: bool,
    exceptions: BTreeSet<PeerKey>,
}
impl From<Admission> for Policy {
    fn from(initial: Admission) -> Self {
        match initial {
            Admission::Any => Self {
                default_allow: true,
                exceptions: BTreeSet::new(),
            },
            Admission::Only(exceptions) => Self {
                default_allow: false,
                exceptions,
            },
        }
    }
}
impl Policy {
    pub(crate) fn permits(&self, peer: PeerKey) -> bool {
        self.default_allow != self.exceptions.contains(&peer)
    }
    pub(crate) fn set(&mut self, peer: PeerKey, allow: bool) {
        if allow == self.default_allow {
            self.exceptions.remove(&peer);
        } else {
            self.exceptions.insert(peer);
        }
    }
}
