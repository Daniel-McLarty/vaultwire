// SPDX-License-Identifier: MPL-2.0

//! Vaultwire server library: sharded UUID blob storage, SSH-over-WebSocket transport,
//! SFTP/control subsystems, and built-in Admin WebUI.

pub mod admin;
pub mod blobs;
pub mod control;
pub mod sftp;
pub mod ws_ssh;
