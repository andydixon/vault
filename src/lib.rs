// SPDX-License-Identifier: GPL-3.0-or-later

//! vault: a post-quantum encrypted file vault. The binary is a thin wrapper
//! around [`cli::main`]; the library exists so integration tests and
//! benchmarks can reach the same code.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod absorb;
pub mod activity;
pub mod agent;
pub mod backup;
pub mod cli;
pub mod crypto;
pub mod doctor;
pub mod error;
pub mod keyfile;
#[cfg(feature = "mount")]
pub mod mount;
pub mod net;
pub mod pipeline;
pub mod platform;
pub mod rng;
pub mod secret;
pub mod sentinel;
pub mod session;
pub mod store;
#[cfg(test)]
mod testutil;
pub mod util;
pub mod v3;
pub mod verify;
pub mod vfs;
