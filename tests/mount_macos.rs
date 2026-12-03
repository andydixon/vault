// SPDX-License-Identifier: GPL-3.0-or-later

#![cfg(all(target_os = "macos", feature = "mount"))]

use std::path::PathBuf;
use std::process::{Command, Output};

struct Fixture {
    root: PathBuf,
    mount: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let suffix = vault::store::hex(&vault::rng::os().array::<8>());
        let root = PathBuf::from(format!("/private/tmp/vault-fuse-test-{suffix}"));
        let mount = root.join("mount");
        vault::platform::fs::create_private_dir(&root).unwrap();
        vault::platform::fs::create_private_dir(&mount).unwrap();
        Self { root, mount }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vault"))
            .args(args)
            .current_dir(&self.root)
            .env("XDG_RUNTIME_DIR", &self.root)
            .env("VAULT_DIR", self.root.join("store"))
            .env("VAULT_KEY", self.root.join("key"))
            .env("VAULT_PASSPHRASE", "fuse-t smoke test")
            .env("VAULT_DECOY_PASSPHRASE", "")
            .output()
            .unwrap()
    }

    fn success(&self, args: &[&str]) {
        let result = self.run(args);
        assert!(result.status.success(), "{args:?}: {}", String::from_utf8_lossy(&result.stderr));
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.run(&["unmount", "mount", "--emergency"]);
        // Remove the scratch files only once the actual mount directory is removable.
        if std::fs::remove_dir(&self.mount).is_ok() {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

#[test]
#[ignore = "requires FUSE-T and permission to mount macOS volumes"]
fn lock_detaches_and_allows_immediate_same_path_remount() {
    let fixture = Fixture::new();
    fixture.success(&["genkey"]);
    fixture.success(&["init", "--format", "3"]);
    fixture.success(&["mount", "mount", "--log=false"]);
    assert!(vault::mount::is_vault_mount(&fixture.mount));

    let file = fixture.mount.join("check.txt");
    std::fs::write(&file, b"persistent data").unwrap();
    {
        let _open = std::fs::File::open(&file).unwrap();
        let busy = fixture.run(&["unmount", "mount"]);
        assert!(!busy.status.success() && String::from_utf8_lossy(&busy.stderr).contains("files are open"));
        assert!(vault::mount::is_vault_mount(&fixture.mount));
    }

    fixture.success(&["unmount", "mount"]);
    assert!(!vault::mount::is_vault_mount(&fixture.mount));
    fixture.success(&["mount", "mount", "--log=false"]);
    assert!(vault::mount::is_vault_mount(&fixture.mount));
    assert_eq!(std::fs::read(file).unwrap(), b"persistent data");
    fixture.success(&["unmount", "mount"]);
    assert!(!vault::mount::is_vault_mount(&fixture.mount));
}
