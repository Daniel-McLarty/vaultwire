// SPDX-License-Identifier: MPL-2.0

//! VFS access permission bitflags and combination helpers.

use bitflags::bitflags;
use serde::{Deserialize, Serialize};

bitflags! {
    /// Bitflags representing effective or granted access rights on a VFS node.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
    #[serde(transparent)]
    pub struct Permission: u32 {
        /// Permission to list folder contents or download file bytes.
        const READ = 0b0001;
        /// Permission to create, upload, rename, or move items.
        const WRITE = 0b0010;
        /// Permission to delete items.
        const DELETE = 0b0100;
        /// Permission to view and modify the access list for an item.
        const SHARE = 0b1000;
    }
}

impl Permission {
    /// Returns `true` if the `READ` permission bit is set.
    #[must_use]
    pub const fn can_read(self) -> bool {
        self.contains(Self::READ)
    }

    /// Returns `true` if the `WRITE` permission bit is set.
    #[must_use]
    pub const fn can_write(self) -> bool {
        self.contains(Self::WRITE)
    }

    /// Returns `true` if the `DELETE` permission bit is set.
    #[must_use]
    pub const fn can_delete(self) -> bool {
        self.contains(Self::DELETE)
    }

    /// Returns `true` if the `SHARE` permission bit is set.
    #[must_use]
    pub const fn can_share(self) -> bool {
        self.contains(Self::SHARE)
    }

    /// Returns the union of `self` and `other`.
    #[must_use]
    pub const fn merge(self, other: Self) -> Self {
        self.union(other)
    }

    /// Combines an iterator of permissions into their deterministic union.
    #[must_use]
    pub fn merge_all<I>(permissions: I) -> Self
    where
        I: IntoIterator<Item = Self>,
    {
        permissions
            .into_iter()
            .fold(Self::empty(), Self::merge)
    }

    /// Constructs a `Permission` from a persisted integer bitmask, ignoring unknown bits.
    #[must_use]
    pub const fn from_mask(mask: u32) -> Self {
        Self::from_bits_truncate(mask)
    }

    /// Returns the raw integer bitmask for persistence.
    #[must_use]
    pub const fn as_mask(self) -> u32 {
        self.bits()
    }
}

#[cfg(test)]
mod tests {
    use super::Permission;

    #[test]
    fn predicates_match_individual_flags() {
        assert!(Permission::READ.can_read());
        assert!(!Permission::READ.can_write());
        assert!(Permission::WRITE.can_write());
        assert!(Permission::DELETE.can_delete());
        assert!(Permission::SHARE.can_share());
        assert!(!Permission::empty().can_read());
    }

    #[test]
    fn union_and_merge_are_deterministic() {
        let a = Permission::READ.merge(Permission::WRITE);
        let b = Permission::WRITE.merge(Permission::READ);
        assert_eq!(a, b);
        assert!(a.can_read());
        assert!(a.can_write());
        assert!(!a.can_delete());
        assert!(!a.can_share());

        let combined = Permission::merge_all([
            Permission::READ,
            Permission::DELETE,
            Permission::SHARE,
            Permission::READ,
        ]);
        assert_eq!(
            combined,
            Permission::READ | Permission::DELETE | Permission::SHARE
        );
        assert_eq!(
            Permission::from_mask(combined.as_mask()),
            combined
        );
    }
}
