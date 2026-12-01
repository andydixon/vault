// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::secret::SecretArray;
use crate::testutil::TempDir;
use crate::v3::vault::tests::ident;

fn dup(i: &Identity) -> Identity {
    Identity::from_seed(SecretArray::from_slice(i.seed()).unwrap())
}

fn pool() -> Arc<Pool> {
    Arc::new(Pool::new(2))
}

fn add(src: &Path, me: &Identity, name: &str, data: &[u8]) {
    let s = Store::open(src, dup(me), pool()).unwrap();
    let mut cat = s.catalogue().unwrap();
    let n = crate::store::VaultName::new(name).unwrap();
    s.add_reader(
        &mut cat,
        &mut &data[..],
        data.len() as u64,
        0o640,
        crate::util::Instant {
            secs: 1_700_000_000,
            nanos: 5,
        },
        &n,
    )
    .unwrap();
}

fn tree_hashes(p: &Path) -> Vec<(String, String)> {
    crate::backup::vault_files(p)
        .unwrap()
        .into_iter()
        .map(|r| (r.clone(), sha_file(&p.join(&r)).unwrap()))
        .collect()
}

#[test]
fn upgrade_copies_imports_verifies_and_keeps_the_source() {
    let d = TempDir::new("upgrade");
    let src = d.0.join("v2");
    Store::init(&src, 0, pool()).unwrap();
    let (me, decoy) = (ident(), ident());
    let big: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
    add(&src, &me, "docs/big.bin", &big);
    add(&src, &me, "a", b"file a");
    add(&src, &me, "a/b", b"under a");
    add(&src, &decoy, "decoy.txt", b"nothing to see");
    let before = tree_hashes(&src);

    let dest = d.0.join("v3");
    let survey = survey(&src, dup(&me), pool(), &dest).unwrap();
    assert_eq!((survey.own_files, survey.own_bytes), (3, 5_000_013));
    assert!(survey.files > 4);
    let vid = start(&src, &dest, &mut |_| {}).unwrap();
    assert!(check_legacy(&dest, Some(&src)).unwrap().is_empty());
    assert_eq!(tree_hashes(&dest.join("legacy")), before, "byte for byte");
    // Resuming the copy re-checks and changes nothing.
    assert_eq!(start(&src, &dest, &mut |_| {}).unwrap(), vid);

    let v = Vault::open(&dest, vid, &me, None).unwrap();
    let cancel = AtomicBool::new(false);
    let r = import(&v, &dest, dup(&me), pool(), &cancel, &mut |_| {}).unwrap();
    assert_eq!((r.files, r.remaining), (3, 0));
    assert!(importing(&v).is_ok_and(|b| !b));
    assert_eq!(activate(&v).unwrap_err().kind, Kind::Invalid, "verify first");
    let ver = verify(&v, &dest, dup(&me), pool()).unwrap();
    assert!(ver.mismatched.is_empty() && ver.missing.is_empty() && ver.checked == 3, "{ver:?}");
    activate(&v).unwrap();
    let ino = v.resolve("docs/big.bin").unwrap();
    assert_eq!(&v.read(ino, 0, 6_000_000).unwrap()[..], &big[..]);
    assert_eq!(v.stat(ino).unwrap().mode, 0o640);
    let st = state(&v).unwrap().unwrap();
    assert_eq!(st.renamed.len(), 1, "a and a/b cannot both be at their own paths: {:?}", st.renamed);
    assert_eq!(&v.read(v.resolve(&st.renamed[0].1).unwrap(), 0, 100).unwrap()[..], b"under a");

    // The decoy imports separately, later, and sees only its own.
    let dv = Vault::open(&dest, vid, &decoy, None).unwrap();
    assert!(dv.readdir(ROOT_INO).unwrap().is_empty());
    import(&dv, &dest, dup(&decoy), pool(), &cancel, &mut |_| {}).unwrap();
    assert_eq!(dv.readdir(ROOT_INO).unwrap().len(), 1);
    assert_eq!(cancel_import(&dv), 1);
    assert!(dv.readdir(ROOT_INO).unwrap().is_empty());

    // Source untouched; old executables' view of DEST is refused.
    assert_eq!(tree_hashes(&src), before);
    assert!(Store::open(&dest, dup(&me), pool()).is_err());

    // And back to VAULT 2.
    let back = d.0.join("back");
    let (files, _) = export_v2(&v, &back, dup(&me), pool(), 0, &mut |_| {}).unwrap();
    assert_eq!(files, 3);
    let s = Store::open(&back, dup(&me), pool()).unwrap();
    assert_eq!(s.catalogue().unwrap().len(), 3);
}

fn cancel_import(v: &Vault) -> u64 {
    super::cancel(v).unwrap()
}
