// SPDX-License-Identifier: GPL-3.0-or-later

//! Authenticated tethering with a FIDO2 security key (Linux, hidraw).
//!
//! Enrolment (`vault devices register NAME --fido`) asks the key for a new
//! non-resident credential (`authenticatorMakeCredential`, one touch) for
//! the relying party [`RP_ID`]. Only the credential ID (which the key needs
//! to find its private key) and the P-256 public key are kept, in the
//! device registry: neither is secret.
//!
//! A mount that requires the key proves possession by signature, not by
//! identifiers: at start one assertion with user presence (a touch), then
//! every `verify` interval a silent assertion (`up: false`) over a fresh
//! random challenge bound to this mount, verified against the enrolled
//! public key, with a response deadline. A missing key, a wrong or late
//! signature, or a signature counter that goes backwards revokes the
//! session. A key that refuses silent assertions (it insists on a touch for
//! every one) is refused for tethering rather than treated as continuously
//! present; register it for presence only instead.
//!
//! Not supported: keys with a PIN set that refuse `makeCredential` without
//! one (the error says so), resident credentials, attestation checking
//! (enrolment trusts the key in front of the user), macOS and Windows.

use crate::error::{Error, Result};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// The relying party every vault credential is made for.
pub const RP_ID: &str = "vault.tether";

/// An enrolled credential: what the key needs to find it, and its public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub id: Vec<u8>,
    /// SEC1 uncompressed P-256 point (`04 || x || y`).
    pub key: [u8; 65],
}

impl Credential {
    /// The registry form, `fido:<credential ID, base64url>:<key, hex>`.
    pub fn encode(&self) -> String {
        use base64::Engine;
        let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&self.id);
        let key: String = self.key.iter().map(|b| format!("{b:02x}")).collect();
        format!("fido:{id}:{key}")
    }

    pub fn decode(s: &str) -> Option<Credential> {
        use base64::Engine;
        let (id, key) = s.strip_prefix("fido:")?.split_once(':')?;
        let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(id).ok()?;
        if id.is_empty() || id.len() > 1024 || key.len() != 130 || !key.is_ascii() {
            return None;
        }
        let mut k = [0u8; 65];
        for (i, b) in k.iter_mut().enumerate() {
            *b = u8::from_str_radix(&key[2 * i..2 * i + 2], 16).ok()?;
        }
        (k[0] == 4).then_some(Credential { id, key: k })
    }
}

// ---- CBOR (the subset CTAP2 uses), bounded ---------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum Cbor {
    Uint(u64),
    /// -1 - n.
    Neg(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

impl Cbor {
    fn int(i: i64) -> Cbor {
        if i >= 0 { Cbor::Uint(i as u64) } else { Cbor::Neg((-1 - i) as u64) }
    }

    fn text(s: &str) -> Cbor {
        Cbor::Text(s.into())
    }

    /// The value under integer key `k` of a map.
    fn get(&self, k: i64) -> Option<&Cbor> {
        let Cbor::Map(m) = self else { return None };
        m.iter().find(|(key, _)| *key == Cbor::int(k)).map(|(_, v)| v)
    }

    fn bytes(&self) -> Option<&[u8]> {
        if let Cbor::Bytes(b) = self { Some(b) } else { None }
    }
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend([m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend(n.to_be_bytes());
        }
    }
}

/// Encodes `v`. Maps are written in the order given: callers list keys in
/// CTAP2's canonical order.
pub fn encode(v: &Cbor, out: &mut Vec<u8>) {
    match v {
        Cbor::Uint(n) => head(out, 0, *n),
        Cbor::Neg(n) => head(out, 1, *n),
        Cbor::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend(b);
        }
        Cbor::Text(t) => {
            head(out, 3, t.len() as u64);
            out.extend(t.as_bytes());
        }
        Cbor::Array(a) => {
            head(out, 4, a.len() as u64);
            a.iter().for_each(|x| encode(x, out));
        }
        Cbor::Map(m) => {
            head(out, 5, m.len() as u64);
            for (k, x) in m {
                encode(k, out);
                encode(x, out);
            }
        }
        Cbor::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        Cbor::Null => out.push(0xf6),
    }
}

const MAX_DEPTH: usize = 8;
const MAX_ITEMS: u64 = 256;

/// Decodes one item from the front of `b`, advancing `pos`; `None` for
/// anything malformed, indefinite-length, too deep or too long.
pub fn decode(b: &[u8], pos: &mut usize, depth: usize) -> Option<Cbor> {
    if depth > MAX_DEPTH {
        return None;
    }
    let first = *b.get(*pos)?;
    *pos += 1;
    let (major, info) = (first >> 5, first & 0x1f);
    let mut take = |n: usize| -> Option<&[u8]> {
        let s = b.get(*pos..pos.checked_add(n)?)?;
        *pos += n;
        Some(s)
    };
    let n = match info {
        0..=23 => info as u64,
        24 => take(1)?[0] as u64,
        25 => u16::from_be_bytes(take(2)?.try_into().ok()?) as u64,
        26 => u32::from_be_bytes(take(4)?.try_into().ok()?) as u64,
        27 => u64::from_be_bytes(take(8)?.try_into().ok()?),
        _ => return None,
    };
    Some(match major {
        0 => Cbor::Uint(n),
        1 => Cbor::Neg(n),
        2 => Cbor::Bytes(take(usize::try_from(n).ok()?)?.to_vec()),
        3 => Cbor::Text(String::from_utf8(take(usize::try_from(n).ok()?)?.to_vec()).ok()?),
        4 if n <= MAX_ITEMS => {
            let mut a = Vec::with_capacity(n as usize);
            for _ in 0..n {
                a.push(decode(b, pos, depth + 1)?);
            }
            Cbor::Array(a)
        }
        5 if n <= MAX_ITEMS => {
            let mut m = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let k = decode(b, pos, depth + 1)?;
                m.push((k, decode(b, pos, depth + 1)?));
            }
            Cbor::Map(m)
        }
        7 => match info {
            20 => Cbor::Bool(false),
            21 => Cbor::Bool(true),
            22 => Cbor::Null,
            _ => return None,
        },
        _ => return None,
    })
}

// ---- CTAPHID over hidraw ----------------------------------------------------

const PACKET: usize = 64;
const BROADCAST: [u8; 4] = [0xff; 4];
const CMD_INIT: u8 = 0x86;
const CMD_CBOR: u8 = 0x90;
const CMD_ERROR: u8 = 0xbf;
const CMD_KEEPALIVE: u8 = 0xbb;
const MAX_MESSAGE: usize = 7609;

/// CTAP2 status codes worth naming.
fn status_text(s: u8) -> String {
    match s {
        0x27 => "the key refused (operation denied)".into(),
        0x2b | 0x2c => "the key does not support silent checks (it needs a touch for each)".into(),
        0x2e => "the key does not hold the enrolled credential".into(),
        0x2f => "no touch before the deadline".into(),
        0x31 | 0x35 | 0x36 => "the key has a PIN set and needs it for this; keys with a PIN cannot be enrolled yet".into(),
        _ => format!("the key reported error 0x{s:02x}"),
    }
}

/// `/dev/hidrawN` nodes whose report descriptor uses the FIDO usage page.
pub fn devices() -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir("/sys/class/hidraw") else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| std::fs::read(e.path().join("device/report_descriptor")).is_ok_and(|d| d.windows(3).any(|w| w == [0x06, 0xd0, 0xf1])))
        .map(|e| PathBuf::from("/dev").join(e.file_name()))
        .collect();
    out.sort();
    out
}

pub struct Dev {
    f: std::fs::File,
    cid: [u8; 4],
}

impl Dev {
    pub fn open(path: &std::path::Path) -> Result<Dev> {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| Error::io("open", path, &e))?;
        let mut d = Dev { f, cid: BROADCAST };
        let nonce: [u8; 8] = crate::rng::os().array();
        d.send(CMD_INIT, &nonce)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let (cmd, data) = d.recv(deadline)?;
            if cmd == CMD_INIT && data.len() >= 12 && data[..8] == nonce {
                d.cid = data[8..12].try_into().expect("four bytes");
                return Ok(d);
            }
        }
    }

    fn send(&mut self, cmd: u8, data: &[u8]) -> Result<()> {
        if data.len() > MAX_MESSAGE {
            crate::bail!("security key message too long");
        }
        let io = |e: std::io::Error| Error::new(format!("security key: {e}"));
        // hidraw takes the report number first (0: the key has none).
        let mut pkt = [0u8; PACKET + 1];
        pkt[1..5].copy_from_slice(&self.cid);
        pkt[5] = cmd;
        pkt[6..8].copy_from_slice(&(data.len() as u16).to_be_bytes());
        let first = data.len().min(PACKET - 7);
        pkt[8..8 + first].copy_from_slice(&data[..first]);
        self.f.write_all(&pkt).map_err(io)?;
        for (seq, chunk) in data[first..].chunks(PACKET - 5).enumerate() {
            let mut pkt = [0u8; PACKET + 1];
            pkt[1..5].copy_from_slice(&self.cid);
            pkt[5] = seq as u8;
            pkt[6..6 + chunk.len()].copy_from_slice(chunk);
            self.f.write_all(&pkt).map_err(io)?;
        }
        Ok(())
    }

    fn packet(&mut self, deadline: Instant) -> Result<[u8; PACKET]> {
        use std::os::fd::AsFd;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                crate::bail!("the security key did not answer in time");
            }
            let ts = rustix::time::Timespec {
                tv_sec: left.as_secs() as _,
                tv_nsec: left.subsec_nanos() as _,
            };
            let fd = self.f.as_fd();
            let mut fds = [rustix::event::PollFd::new(&fd, rustix::event::PollFlags::IN)];
            match rustix::event::poll(&mut fds, Some(&ts)) {
                Ok(0) => continue,
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => crate::bail!("security key: {}", std::io::Error::from(e)),
            }
            let mut p = [0u8; PACKET];
            let n = self.f.read(&mut p).map_err(|e| Error::new(format!("security key: {e}")))?;
            if n < 7 {
                crate::bail!("security key: short packet");
            }
            if p[..4] == self.cid {
                return Ok(p);
            }
        }
    }

    /// The next whole message on our channel, skipping keep-alives.
    fn recv(&mut self, deadline: Instant) -> Result<(u8, Vec<u8>)> {
        loop {
            let p = self.packet(deadline)?;
            let cmd = p[4];
            if cmd & 0x80 == 0 {
                continue; // a stray continuation packet
            }
            let len = u16::from_be_bytes([p[5], p[6]]) as usize;
            if len > MAX_MESSAGE {
                crate::bail!("security key: message too long");
            }
            let mut data = p[7..7 + len.min(PACKET - 7)].to_vec();
            let mut seq = 0u8;
            while data.len() < len {
                let c = self.packet(deadline)?;
                if c[4] != seq {
                    crate::bail!("security key: packets out of order");
                }
                seq = seq.wrapping_add(1);
                let n = (len - data.len()).min(PACKET - 5);
                data.extend_from_slice(&c[5..5 + n]);
            }
            match cmd {
                CMD_KEEPALIVE => continue,
                CMD_ERROR => crate::bail!("security key: HID error {}", data.first().copied().unwrap_or(0)),
                _ => return Ok((cmd, data)),
            }
        }
    }

    /// One CTAP2 command: its status, and its decoded reply.
    fn ctap(&mut self, command: u8, params: &Cbor, deadline: Instant) -> std::result::Result<Cbor, Ctap> {
        let mut msg = vec![command];
        encode(params, &mut msg);
        self.send(CMD_CBOR, &msg).map_err(Ctap::Io)?;
        let (cmd, data) = self.recv(deadline).map_err(Ctap::Io)?;
        if cmd != CMD_CBOR || data.is_empty() {
            return Err(Ctap::Io(Error::new("security key: unexpected reply")));
        }
        if data[0] != 0 {
            return Err(Ctap::Status(data[0]));
        }
        let mut pos = 1;
        let v = decode(&data, &mut pos, 0).ok_or(Ctap::Io(Error::new("security key: malformed reply")))?;
        Ok(v)
    }
}

pub enum Ctap {
    Io(Error),
    Status(u8),
}

impl From<Ctap> for Error {
    fn from(c: Ctap) -> Error {
        match c {
            Ctap::Io(e) => e,
            Ctap::Status(s) => Error::new(status_text(s)),
        }
    }
}

fn rp_hash() -> [u8; 32] {
    Sha256::digest(RP_ID.as_bytes()).into()
}

/// Parses the attested credential in `authenticatorData` from enrolment.
pub fn parse_attested(auth: &[u8]) -> Option<Credential> {
    if auth.len() < 37 + 18 || auth[..32] != rp_hash() || auth[32] & 0x40 == 0 {
        return None;
    }
    let n = u16::from_be_bytes([auth[53], auth[54]]) as usize;
    let id = auth.get(55..55 + n)?.to_vec();
    let mut pos = 55 + n;
    let cose = decode(auth, &mut pos, 0)?;
    // kty EC2, alg ES256, crv P-256.
    if cose.get(1) != Some(&Cbor::Uint(2)) || cose.get(3) != Some(&Cbor::int(-7)) || cose.get(-1) != Some(&Cbor::Uint(1)) {
        return None;
    }
    let (x, y) = (cose.get(-2)?.bytes()?, cose.get(-3)?.bytes()?);
    if x.len() != 32 || y.len() != 32 || id.is_empty() {
        return None;
    }
    let mut key = [4u8; 65];
    key[1..33].copy_from_slice(x);
    key[33..].copy_from_slice(y);
    Some(Credential { id, key })
}

/// Makes a new credential on the single attached key (one touch).
pub fn enrol(touch: &dyn Fn()) -> Result<(Credential, String)> {
    let keys = devices();
    let path = match &keys[..] {
        [p] => p.clone(),
        [] => crate::bail!("no FIDO2 security key is attached (or it cannot be opened: check its permissions under /dev/hidraw*)"),
        _ => crate::bail!("several security keys are attached; leave only the one to register"),
    };
    let mut d = Dev::open(&path)?;
    let mut rng = crate::rng::os();
    let challenge: [u8; 32] = Sha256::digest(rng.array::<32>()).into();
    let user: [u8; 16] = rng.array();
    let params = Cbor::Map(vec![
        (Cbor::int(1), Cbor::Bytes(challenge.to_vec())),
        (
            Cbor::int(2),
            Cbor::Map(vec![
                (Cbor::text("id"), Cbor::text(RP_ID)),
                (Cbor::text("name"), Cbor::text("Vault")),
            ]),
        ),
        (
            Cbor::int(3),
            Cbor::Map(vec![
                (Cbor::text("id"), Cbor::Bytes(user.to_vec())),
                (Cbor::text("name"), Cbor::text("vault")),
                (Cbor::text("displayName"), Cbor::text("Vault")),
            ]),
        ),
        (
            Cbor::int(4),
            Cbor::Array(vec![Cbor::Map(vec![
                (Cbor::text("alg"), Cbor::int(-7)),
                (Cbor::text("type"), Cbor::text("public-key")),
            ])]),
        ),
        (Cbor::int(7), Cbor::Map(vec![(Cbor::text("rk"), Cbor::Bool(false))])),
    ]);
    touch();
    let r = d.ctap(0x01, &params, Instant::now() + Duration::from_secs(30))?;
    let auth = r.get(2).and_then(Cbor::bytes).ok_or("security key: no authenticator data")?;
    let cred = parse_attested(auth).ok_or("security key: the new credential is not a P-256 key for this relying party")?;
    let name = std::fs::read_to_string(
        PathBuf::from("/sys/class/hidraw")
            .join(path.file_name().expect("a node"))
            .join("device/uevent"),
    )
    .ok()
    .and_then(|u| u.lines().find_map(|l| l.strip_prefix("HID_NAME=").map(str::to_string)))
    .unwrap_or_else(|| "FIDO2 security key".into());
    Ok((cred, name))
}

/// Checks one assertion: the relying party, user presence when asked
/// for, and the signature over `authData || clientDataHash`. Returns the
/// signature counter.
pub fn verify(cred: &Credential, reply: &Cbor, client_hash: &[u8; 32], touched: bool) -> Option<u32> {
    use p256::ecdsa::signature::Verifier;
    let auth = reply.get(2)?.bytes()?;
    let sig = reply.get(3)?.bytes()?;
    if let Some(c) = reply.get(1)
        && let Cbor::Map(_) = c
        && c.get_text("id").is_some_and(|id| id != cred.id.as_slice())
    {
        return None;
    }
    if auth.len() < 37 || auth[..32] != rp_hash() || (touched && auth[32] & 1 == 0) {
        return None;
    }
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&cred.key).ok()?;
    let sig = p256::ecdsa::Signature::from_der(sig).ok()?;
    let mut msg = auth.to_vec();
    msg.extend_from_slice(client_hash);
    key.verify(&msg, &sig).ok()?;
    Some(u32::from_be_bytes(auth[33..37].try_into().ok()?))
}

impl Cbor {
    fn get_text(&self, k: &str) -> Option<&[u8]> {
        let Cbor::Map(m) = self else { return None };
        m.iter().find(|(key, _)| *key == Cbor::text(k)).and_then(|(_, v)| v.bytes())
    }
}

/// A tether: the open key, the credential, and what this mount binds into
/// every challenge.
pub struct Tether {
    dev: Dev,
    cred: Credential,
    binding: [u8; 32],
    counter: u32,
    deadline: Duration,
}

impl Tether {
    /// Finds the key holding `cred` and proves it with a touch.
    pub fn start(cred: Credential, binding: &[u8], deadline: Duration) -> Result<Tether> {
        let mut last = Error::new("no FIDO2 security key is attached");
        for path in devices() {
            let dev = match Dev::open(&path) {
                Ok(d) => d,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            let mut t = Tether {
                dev,
                cred: cred.clone(),
                binding: Sha256::digest(binding).into(),
                counter: 0,
                deadline,
            };
            // Silently first: it finds the key holding the credential
            // without asking another key for a touch, and periodic checks
            // must work silently or this is no tether. Then one touch.
            match t.check(false, deadline) {
                Ok(()) => {
                    t.check(true, Duration::from_secs(30))?;
                    return Ok(t);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// One assertion over a fresh challenge.
    pub fn check(&mut self, touch: bool, deadline: Duration) -> Result<()> {
        let nonce: [u8; 32] = crate::rng::os().array();
        let mut h = Sha256::new();
        h.update(b"vault tether v1\0");
        h.update(self.binding);
        h.update(nonce);
        let client: [u8; 32] = h.finalize().into();
        let params = Cbor::Map(vec![
            (Cbor::int(1), Cbor::text(RP_ID)),
            (Cbor::int(2), Cbor::Bytes(client.to_vec())),
            (
                Cbor::int(3),
                Cbor::Array(vec![Cbor::Map(vec![
                    (Cbor::text("id"), Cbor::Bytes(self.cred.id.clone())),
                    (Cbor::text("type"), Cbor::text("public-key")),
                ])]),
            ),
            (Cbor::int(5), Cbor::Map(vec![(Cbor::text("up"), Cbor::Bool(touch))])),
        ]);
        let r = self.dev.ctap(0x02, &params, Instant::now() + deadline)?;
        let n = verify(&self.cred, &r, &client, touch).ok_or("the security key's signature did not verify")?;
        // A counter that does not move forward means a cloned key; zero
        // means the key keeps none.
        if n != 0 && n <= self.counter {
            crate::bail!("the security key's signature counter went backwards");
        }
        self.counter = n;
        Ok(())
    }

    /// Checks every `every` until one fails, then calls `gone` once.
    pub fn watch(mut self, every: Duration, gone: Box<dyn Fn() + Send>) -> Result<()> {
        std::thread::Builder::new()
            .name("fido-tether".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(every);
                    let d = self.deadline;
                    if self.check(false, d).is_err() {
                        return gone();
                    }
                }
            })
            .map_err(|e| Error::new(format!("cannot start the security key check: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbor_round_trip_and_bounds() {
        let v = Cbor::Map(vec![
            (Cbor::int(1), Cbor::text("vault.tether")),
            (Cbor::int(-7), Cbor::Bytes(vec![1; 300])),
            (Cbor::int(5), Cbor::Array(vec![Cbor::Bool(true), Cbor::Null, Cbor::Uint(70000)])),
        ]);
        let mut b = Vec::new();
        encode(&v, &mut b);
        let mut pos = 0;
        assert_eq!(decode(&b, &mut pos, 0), Some(v));
        assert_eq!(pos, b.len());
        // Truncated, indefinite length, too deep, too many items.
        let mut pos = 0;
        assert_eq!(decode(&b[..b.len() - 1], &mut pos, 0), None);
        assert_eq!(decode(&[0x9f, 0xff], &mut 0, 0), None);
        let deep = [0x81u8; 20].iter().copied().chain([0x00]).collect::<Vec<_>>();
        assert_eq!(decode(&deep, &mut 0, 0), None);
        assert_eq!(decode(&[0x9a, 0xff, 0xff, 0xff, 0xff], &mut 0, 0), None);
        // A byte string claiming more than there is.
        assert_eq!(decode(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], &mut 0, 0), None);
    }

    /// A software authenticator's answers, verified as a real key's would be.
    #[test]
    fn enrolment_and_assertion_verify() {
        use p256::ecdsa::{SigningKey, signature::Signer};
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let point = sk.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        let cose = Cbor::Map(vec![
            (Cbor::int(1), Cbor::Uint(2)),
            (Cbor::int(3), Cbor::int(-7)),
            (Cbor::int(-1), Cbor::Uint(1)),
            (Cbor::int(-2), Cbor::Bytes(point[1..33].to_vec())),
            (Cbor::int(-3), Cbor::Bytes(point[33..].to_vec())),
        ]);
        let mut auth = rp_hash().to_vec();
        auth.push(0x41);
        auth.extend(1u32.to_be_bytes());
        auth.extend([0u8; 16]);
        auth.extend(3u16.to_be_bytes());
        auth.extend([9, 9, 9]);
        encode(&cose, &mut auth);
        let cred = parse_attested(&auth).unwrap();
        assert_eq!((cred.id.as_slice(), &cred.key[..]), (&[9u8, 9, 9][..], point));
        assert_eq!(Credential::decode(&cred.encode()), Some(cred.clone()));

        let client = [5u8; 32];
        let mut a = rp_hash().to_vec();
        a.push(0x00); // no user presence: a silent check
        a.extend(2u32.to_be_bytes());
        let mut msg = a.clone();
        msg.extend(client);
        let sig: p256::ecdsa::Signature = sk.sign(&msg);
        let reply = |sig: Vec<u8>, a: Vec<u8>| Cbor::Map(vec![(Cbor::int(2), Cbor::Bytes(a)), (Cbor::int(3), Cbor::Bytes(sig))]);
        let der = sig.to_der().as_bytes().to_vec();
        assert_eq!(verify(&cred, &reply(der.clone(), a.clone()), &client, false), Some(2));
        // Asked for a touch that did not happen; another challenge; another key.
        assert_eq!(verify(&cred, &reply(der.clone(), a.clone()), &client, true), None);
        assert_eq!(verify(&cred, &reply(der.clone(), a.clone()), &[6u8; 32], false), None);
        let mut other = cred.clone();
        other.key = {
            let p = SigningKey::from_slice(&[8u8; 32]).unwrap().verifying_key().to_sec1_point(false);
            p.as_bytes().try_into().unwrap()
        };
        assert_eq!(verify(&other, &reply(der, a), &client, false), None);
    }
}
