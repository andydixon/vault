// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault-lifeboat`: read-only recovery for VAULT 3 vaults, as its own
//! small program (the same code as `vault recover`).

fn main() {
    std::process::exit(vault::cli::lifeboat_main());
}
