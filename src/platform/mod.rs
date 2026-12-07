// SPDX-License-Identifier: GPL-3.0-or-later

//! Operating-system specifics. All `unsafe` code outside third-party crates
//! lives in this module, in small documented blocks.

pub mod clock;
#[cfg(all(feature = "mount", not(target_os = "linux")))]
pub mod desktop;
pub mod fs;
#[cfg(feature = "mount")]
pub mod fuse3;
pub mod ipc;
pub mod lock;
pub mod memory;
#[cfg(all(feature = "mount", target_os = "macos"))]
pub mod mnttab;
#[cfg(feature = "mount")]
pub mod power;
pub mod term;
#[cfg(feature = "mount")]
pub mod usbdev;
