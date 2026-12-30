// SPDX-License-Identifier: MPL-2.0

//! Normalized virtual filesystem path validation.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// A validated, normalized virtual filesystem path (always Unix-style, starting with `/`).
///
/// Rejects path traversal (`..` and `.` segments), backslashes (`\`), null bytes (`\0`),
/// and any Unicode control characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct VirtualPath(String);

impl VirtualPath {
    /// Returns the root virtual path (`/`).
    #[must_use]
    pub fn root() -> Self {
        Self("/".to_owned())
    }

    /// Parses and normalizes a raw virtual path string.
    ///
    /// Leading and repeated slashes are collapsed, and trailing slashes (except root)
    /// are stripped. Returns `CoreError::InvalidVirtualPath` on traversal segments,
    /// backslashes, null bytes, or control characters.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        if raw.contains('\0') {
            return Err(CoreError::InvalidVirtualPath(
                "path must not contain null bytes".to_owned(),
            ));
        }
        if raw.contains('\\') {
            return Err(CoreError::InvalidVirtualPath(
                "path must not contain backslashes".to_owned(),
            ));
        }
        if raw.chars().any(char::is_control) {
            return Err(CoreError::InvalidVirtualPath(
                "path must not contain control characters".to_owned(),
            ));
        }

        let mut normalized = String::new();
        for segment in raw.split('/') {
            if segment.is_empty() {
                continue;
            }
            if segment == "." || segment == ".." {
                return Err(CoreError::InvalidVirtualPath(format!(
                    "path must not contain traversal segment '{segment}'"
                )));
            }
            normalized.push('/');
            normalized.push_str(segment);
        }

        if normalized.is_empty() {
            normalized.push('/');
        }

        Ok(Self(normalized))
    }

    /// Returns the normalized path as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if this path is the root (`/`).
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    /// Returns the final path segment, or `None` if this is the root path.
    #[must_use]
    pub fn file_name(&self) -> Option<&str> {
        if self.is_root() {
            None
        } else {
            self.0.rsplit('/').next()
        }
    }

    /// Returns the parent `VirtualPath`, or `None` if this is the root path.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        if self.is_root() {
            return None;
        }
        match self.0.rfind('/') {
            Some(0) | None => Some(Self::root()),
            Some(idx) => Some(Self(self.0[..idx].to_owned())),
        }
    }

    /// Appends a single child segment to this path after validation.
    pub fn join(&self, segment: &str) -> Result<Self, CoreError> {
        if segment.contains('/') {
            return Err(CoreError::InvalidVirtualPath(
                "joined segment must not contain '/'".to_owned(),
            ));
        }
        let combined = if self.is_root() {
            format!("/{segment}")
        } else {
            format!("{}/{segment}", self.0)
        };
        Self::parse(&combined)
    }
}

impl fmt::Display for VirtualPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for VirtualPath {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl AsRef<str> for VirtualPath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::VirtualPath;

    #[test]
    fn normalizes_valid_paths() {
        assert_eq!(VirtualPath::parse("").unwrap().as_str(), "/");
        assert_eq!(VirtualPath::parse("/").unwrap().as_str(), "/");
        assert_eq!(VirtualPath::parse("///").unwrap().as_str(), "/");
        assert_eq!(
            VirtualPath::parse("projects/2026//render.mov/").unwrap().as_str(),
            "/projects/2026/render.mov"
        );
        assert_eq!(
            VirtualPath::parse("/assets/logo.png").unwrap().file_name(),
            Some("logo.png")
        );
        assert_eq!(
            VirtualPath::parse("/assets/logo.png")
                .unwrap()
                .parent()
                .unwrap()
                .as_str(),
            "/assets"
        );
        assert!(VirtualPath::root().parent().is_none());
    }

    #[test]
    fn rejects_traversal_backslashes_null_and_control_chars() {
        for bad in [
            "..",
            "../",
            "../secret",
            "a/../b",
            "/a/b/..",
            ".",
            "./a",
            "a/./b",
            r"a\b",
            r"\root",
            "file\0name",
            "file\nname",
            "file\tname",
            "file\x1bname",
        ] {
            assert!(
                VirtualPath::parse(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn join_validates_single_segment() {
        let root = VirtualPath::root();
        let folder = root.join("textures").unwrap();
        assert_eq!(folder.as_str(), "/textures");
        assert!(folder.join("..").is_err());
        assert!(folder.join("a/b").is_err());
        assert!(folder.join(r"a\b").is_err());
    }
}
