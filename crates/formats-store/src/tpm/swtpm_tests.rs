//! End-to-end tests against the software TPM `swtpm`.
//!
//! Each test starts its own `swtpm` on Unix sockets, with its state in a
//! fresh temporary directory, and stops it at the end. No test names, opens
//! or searches for a TPM device; the `tpm2-tools` always receive an explicit
//! `swtpm:` TCTI. Without `swtpm` the tests are skipped with a message
//! (with `OPENTLS_REQUIRE_ORACLES`, they fail).

use super::*;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Secret of the tests.
const SECRET: &[u8] = b"correct horse battery staple, at rest";
/// Transport used by the tests.
type Link = StreamTransport<UnixStream>;

/// Whether `program` is installed (searched, not run: the `tpm2-tools` must
/// never start without an explicit TCTI); prints why a test is skipped.
fn available(program: &str) -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let ok = std::env::split_paths(&path).any(|d| d.join(program).is_file());
    if !ok {
        assert!(
            std::env::var_os("OPENTLS_REQUIRE_ORACLES").is_none(),
            "{program} required but not found"
        );
        eprintln!("{program} not found: test skipped");
    }
    ok
}

/// Software TPM with its own state directory.
struct Swtpm {
    /// State and socket directory.
    dir: PathBuf,
    /// Running process.
    child: Child,
}

impl Swtpm {
    /// New TPM with fresh state; `None` if `swtpm` is not installed.
    fn new() -> Option<Self> {
        static N: AtomicUsize = AtomicUsize::new(0);
        if !available("swtpm") {
            return None;
        }
        // Short name: a Unix socket path is limited to 107 bytes.
        let dir = std::env::temp_dir().join(format!(
            "otls-tpm-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let child = Self::spawn(&dir);
        Some(Self { dir, child })
    }

    /// Starts the process on the state of `dir`.
    fn spawn(dir: &Path) -> Child {
        let d = dir.display();
        for s in ["s", "s.ctrl"] {
            let _ = std::fs::remove_file(dir.join(s));
        }
        Command::new("swtpm")
            .args(["socket", "--tpm2", "--tpmstate"])
            .arg(format!("dir={d}"))
            .arg("--server")
            .arg(format!("type=unixio,path={d}/s"))
            .arg("--ctrl")
            .arg(format!("type=unixio,path={d}/s.ctrl"))
            .args(["--flags", "not-need-init,startup-clear"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    /// Power cut, then restart on the same state.
    fn restart(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        self.child = Self::spawn(&self.dir);
    }

    /// New connection (`swtpm` serves one at a time).
    fn link(&self) -> Link {
        for _ in 0..500 {
            if let Ok(s) = UnixStream::connect(self.dir.join("s")) {
                s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
                return StreamTransport::new(s);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("swtpm does not answer");
    }

    /// Runs a `tpm2-tools` program on this TPM, in its directory.
    fn tool(&self, args: &[&str]) -> Vec<u8> {
        let out = Command::new(args[0])
            .args(&args[1..])
            .current_dir(&self.dir)
            .env(
                "TPM2TOOLS_TCTI",
                format!("swtpm:path={}/s", self.dir.display()),
            )
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Raw command; body of its successful response.
fn raw(t: &mut dyn Transport, tag: u16, code: u32, parts: &[&[u8]]) -> Vec<u8> {
    let resp = transport::transact(t, &wire::command(tag, code, parts).unwrap()).unwrap();
    wire::response_body(&resp, tag).unwrap().to_vec()
}

/// Authorization area with an empty password (`TPM_RS_PW`).
const EMPTY_PASSWORD: [u8; 13] = [0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0, 0, 0];

/// `TPM2_PCR_Extend` of PCR `pcr` in the SHA-256 bank.
fn extend(t: &mut dyn Transport, pcr: u8) {
    let digest = [&[0, 0, 0, 1, 0, 0x0B][..], &[0x42; 32]].concat();
    let handle = u32::from(pcr).to_be_bytes();
    raw(t, 0x8002, 0x182, &[&handle, &EMPTY_PASSWORD, &digest]);
}

/// Handles present in the TPM: transient objects, loaded and saved sessions.
fn handles(t: &mut dyn Transport) -> Vec<u32> {
    let mut out = Vec::new();
    for first in [0x8000_0000u32, 0x0200_0000, 0x0300_0000] {
        // TPM2_GetCapability(TPM_CAP_HANDLES, first, 64).
        let v = raw(
            t,
            0x8001,
            0x17A,
            &[
                &1u32.to_be_bytes(),
                &first.to_be_bytes(),
                &64u32.to_be_bytes(),
            ],
        );
        out.extend(
            v[9..]
                .chunks(4)
                .map(|c| u32::from_be_bytes(c.try_into().unwrap())),
        );
    }
    out
}

/// Flushes everything (after a test that breaks responses on purpose).
fn flush_all(t: &mut dyn Transport) {
    for h in handles(t) {
        raw(t, 0x8001, wire::cc::FLUSH_CONTEXT, &[&h.to_be_bytes()]);
    }
}

/// Error of opening `blob`.
fn open_err(t: &mut dyn Transport, blob: &[u8], a: &Access<'_>) -> Error {
    open(t, blob, a).map(|_| ()).unwrap_err()
}

/// PCR sets, alone and with an authorization value; more than 8 PCRs need
/// several reads.
fn pcr_sets() -> [Option<PcrSelection>; 3] {
    [
        None,
        PcrSelection::new(&[16]),
        PcrSelection::new(&[0, 1, 2, 3, 4, 5, 6, 7, 9, 14, 16, 23]),
    ]
}

#[test]
fn seal_open_and_restart() {
    let Some(mut tpm) = Swtpm::new() else { return };
    let mut blobs = Vec::new();
    let mut t = tpm.link();
    for pcrs in pcr_sets() {
        for auth in [None, Some(&b"1234"[..])] {
            let a = Access {
                auth,
                context: b"unit test",
                ..Access::default()
            };
            let blob = seal(&mut t, SECRET, pcrs, &a).unwrap();
            let parsed = SealedBlob::parse(&blob).unwrap();
            assert_eq!(parsed.pcrs(), pcrs);
            assert_eq!(parsed.requires_auth(), auth.is_some());
            assert_eq!(open(&mut t, &blob, &a).unwrap().expose_secret(), SECRET);
            let other = Access { context: b"", ..a };
            assert_eq!(open_err(&mut t, &blob, &other), Error::DecryptionFailed);
            blobs.push((blob, a));
        }
    }
    let large = vec![0xA7; MAX_SECRET_LEN];
    let blob = seal(&mut t, &large, None, &Access::default()).unwrap();
    assert_eq!(
        open(&mut t, &blob, &Access::default())
            .unwrap()
            .expose_secret(),
        large
    );
    drop(t);
    tpm.restart();
    let mut t = tpm.link();
    for (blob, a) in &blobs {
        assert_eq!(open(&mut t, blob, a).unwrap().expose_secret(), SECRET);
    }
    assert_eq!(handles(&mut t), []);
}

#[test]
fn another_tpm_is_refused() {
    let (Some(one), Some(two)) = (Swtpm::new(), Swtpm::new()) else {
        return;
    };
    let (mut t1, mut t2) = (one.link(), two.link());
    let a = Access::default();
    let blob = seal(&mut t1, SECRET, None, &a).unwrap();
    assert_eq!(open_err(&mut t2, &blob, &a), TpmError::WrongTpm.into());

    // Name recorded in advance, also enforced when sealing.
    let name = primary_name(&mut t1, b"").unwrap();
    assert_eq!(SealedBlob::parse(&blob).unwrap().primary_name(), name);
    assert_eq!(PrimaryName::from_bytes(name.as_bytes()), Ok(name));
    let pinned = Access {
        primary: Some(name),
        ..a
    };
    assert!(seal(&mut t1, SECRET, None, &pinned).is_ok());
    assert_eq!(
        seal(&mut t2, SECRET, None, &pinned),
        Err(TpmError::WrongTpm.into())
    );
    // Blob relabelled with the name of the second TPM: its own integrity
    // check refuses the object.
    let name2 = primary_name(&mut t2, b"").unwrap();
    let mut relabelled = blob.clone();
    relabelled[8..42].copy_from_slice(name2.as_bytes());
    assert_eq!(
        open_err(&mut t2, &relabelled, &a),
        TpmError::Integrity.into()
    );
    for t in [&mut t1, &mut t2] {
        assert_eq!(handles(t), []);
    }
}

#[test]
fn every_tampered_byte_is_refused() {
    let Some(tpm) = Swtpm::new() else { return };
    let mut t = tpm.link();
    let a = Access::default();
    for pcrs in [None, PcrSelection::new(&[7])] {
        let blob = seal(&mut t, SECRET, pcrs, &a).unwrap();
        for i in 0..blob.len() {
            let mut bad = blob.clone();
            bad[i] ^= 1;
            assert!(open(&mut t, &bad, &a).is_err(), "byte {i}");
        }
        assert!(open(&mut t, &blob, &a).is_ok());
    }
    // Typed errors, field by field (no PCR policy).
    let blob = seal(&mut t, SECRET, None, &a).unwrap();
    let private = 45 + 2 + 46;
    let nonce = blob.len() - SECRET.len() - TAG_LEN - 4 - NONCE_LEN;
    for (at, e) in [
        (0, TpmError::InvalidBlob.into()),
        (4, Error::UnsupportedVersion(0)),
        (20, TpmError::WrongTpm.into()),
        (43, TpmError::InvalidBlob.into()),
        (private - 1, TpmError::Integrity.into()),
        (private + 2 + 10, TpmError::Integrity.into()),
        (nonce, Error::DecryptionFailed),
        (blob.len() - TAG_LEN - 1, Error::DecryptionFailed),
        (blob.len() - 1, Error::DecryptionFailed),
    ] {
        let mut bad = blob.clone();
        bad[at] ^= 1;
        assert_eq!(open_err(&mut t, &bad, &a), e, "byte {at}");
    }
    assert_eq!(handles(&mut t), []);
}

#[test]
fn changed_pcr_is_refused() {
    let Some(tpm) = Swtpm::new() else { return };
    let mut t = tpm.link();
    let many = pcr_sets()[2];
    for auth in [None, Some(&b"pin"[..])] {
        let a = Access {
            auth,
            ..Access::default()
        };
        let bound = seal(&mut t, SECRET, many, &a).unwrap();
        let free = seal(&mut t, SECRET, None, &a).unwrap();
        assert!(open(&mut t, &bound, &a).is_ok());
        extend(&mut t, 10); // not in the set
        assert!(open(&mut t, &bound, &a).is_ok());
        extend(&mut t, 14);
        assert_eq!(open_err(&mut t, &bound, &a), TpmError::PolicyFailed.into());
        assert!(open(&mut t, &free, &a).is_ok());
    }
    assert_eq!(handles(&mut t), []);
}

#[test]
fn authorization_values_and_lockout() {
    let Some(tpm) = Swtpm::new() else { return };
    let mut t = tpm.link();
    let none = Access::default();
    let pin = |auth| Access {
        auth: Some(auth),
        ..none
    };
    let long = [0x31; 300];
    for pcrs in pcr_sets() {
        let blob = seal(&mut t, SECRET, pcrs, &pin(&long)).unwrap();
        assert!(open(&mut t, &blob, &pin(&long)).is_ok());
        assert_eq!(open_err(&mut t, &blob, &none), Error::PasswordRequired);
    }
    let free = seal(&mut t, SECRET, None, &none).unwrap();
    assert_eq!(
        open_err(&mut t, &free, &pin(b"1")),
        TpmError::AuthNotExpected.into()
    );

    // Wrong values until the lockout.
    let blob = seal(&mut t, SECRET, None, &pin(b"right")).unwrap();
    let mut refused = 0;
    let last = loop {
        match open_err(&mut t, &blob, &pin(b"wrong")) {
            Error::Tpm(TpmError::AuthFailed) if refused < 100 => refused += 1,
            e => break e,
        }
    };
    assert!(refused > 0);
    assert_eq!(last, TpmError::Lockout.into());
    assert_eq!(
        open_err(&mut t, &blob, &pin(b"right")),
        TpmError::Lockout.into()
    );
    // A blob without authorization value is not affected.
    assert!(open(&mut t, &free, &none).is_ok());
    assert_eq!(handles(&mut t), []);
}

#[test]
fn owner_authorization() {
    let Some(tpm) = Swtpm::new() else { return };
    let mut t = tpm.link();
    // TPM2_HierarchyChangeAuth(owner), with a trailing zero.
    raw(
        &mut t,
        0x8002,
        0x129,
        &[
            &wire::RH_OWNER.to_be_bytes(),
            &EMPTY_PASSWORD,
            b"\0\x06owner\0",
        ],
    );
    let owner = |owner_auth| Access {
        owner_auth,
        ..Access::default()
    };
    let blob = seal(&mut t, SECRET, None, &owner(b"owner\0")).unwrap();
    assert!(open(&mut t, &blob, &owner(b"owner")).is_ok());
    for wrong in [&b""[..], b"other"] {
        assert_eq!(
            open_err(&mut t, &blob, &owner(wrong)),
            TpmError::OwnerAuthFailed.into()
        );
    }
    assert_eq!(handles(&mut t), []);
}

/// 50 cycles of success and of each kind of late failure leave no handle.
#[test]
fn no_handle_is_leaked() {
    let Some(tpm) = Swtpm::new() else { return };
    let mut t = tpm.link();
    let a = Access::default();
    let pcrs = PcrSelection::new(&[16]);
    let stale = seal(&mut t, SECRET, pcrs, &a).unwrap();
    extend(&mut t, 16);
    for i in 0..50 {
        let blob = seal(&mut t, SECRET, if i % 2 == 0 { pcrs } else { None }, &a).unwrap();
        assert!(open(&mut t, &blob, &a).is_ok());
        assert!(open(&mut t, &stale, &a).is_err());
        let mut bad = blob;
        bad[150] ^= 1;
        assert!(open(&mut t, &bad, &a).is_err());
        assert_eq!(handles(&mut t), [], "cycle {i}");
    }
}

/// What a passive observer of the bus sees, or an active one changes.
struct Bus<'a> {
    /// Real transport.
    inner: &'a mut dyn Transport,
    /// Everything exchanged.
    log: Vec<u8>,
    /// Bytes of responses seen.
    seen: usize,
    /// Position, in the sequence of response bytes, of the byte to flip.
    flip: Option<usize>,
}

impl Transport for Bus<'_> {
    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Error> {
        let n = self.inner.transmit(command, response)?;
        self.log.extend_from_slice(command);
        self.log.extend_from_slice(&response[..n]);
        if let Some(i) = self.flip.and_then(|f| f.checked_sub(self.seen))
            && i < n
        {
            response[i] ^= 1;
        }
        self.seen += n;
        Ok(n)
    }
}

/// Bus observer over `inner`.
fn bus(inner: &mut dyn Transport, flip: Option<usize>) -> Bus<'_> {
    Bus {
        inner,
        log: Vec::new(),
        seen: 0,
        flip,
    }
}

#[test]
fn no_secret_on_the_bus() {
    let Some(tpm) = Swtpm::new() else { return };
    let mut t = tpm.link();
    let contains = |log: &[u8], s: &[u8]| log.windows(s.len()).any(|w| w == s);
    for pcrs in pcr_sets() {
        let a = Access {
            auth: Some(b"my secret pin"),
            ..Access::default()
        };
        let mut b = bus(&mut t, None);
        let blob = seal(&mut b, SECRET, pcrs, &a).unwrap();
        let sealing = b.log.len();
        open(&mut b, &blob, &a).unwrap();
        let log = b.log;
        assert!(log.len() > sealing + 500);
        // The key really exchanged, 8 bytes at a time: no fragment either.
        let blob = SealedBlob::parse(&blob).unwrap();
        let key = unseal_key(&mut t, &blob, &a).unwrap();
        let auth = a.tpm_auth().unwrap().unwrap();
        for secret in [
            key.expose_secret(),
            auth.expose_secret(),
            SECRET,
            a.auth.unwrap(),
        ] {
            for part in secret.windows(8) {
                assert!(!contains(&log, part));
            }
        }
        // Control: the log does hold what is public.
        for public in [blob.public, blob.private, blob.primary.as_bytes()] {
            assert!(contains(&log[..sealing], public) || public == blob.primary.as_bytes());
            assert!(contains(&log[sealing..], public));
        }
    }
}

/// A response changed on the bus never yields a wrong secret, nor a panic.
#[test]
fn tampered_responses_are_refused() {
    let Some(tpm) = Swtpm::new() else { return };
    let mut t = tpm.link();
    let a = Access::default();
    for pcrs in [None, PcrSelection::new(&[7])] {
        let blob = seal(&mut t, SECRET, pcrs, &a).unwrap();
        let mut b = bus(&mut t, None);
        open(&mut b, &blob, &a).unwrap();
        let total = b.seen;
        let mut authentic = 0;
        for i in (0..total).step_by(3) {
            match open(&mut bus(&mut t, Some(i)), &blob, &a) {
                // Bytes without effect: creation data, public by nature.
                Ok(s) => assert_eq!(s.expose_secret(), SECRET, "byte {i}"),
                Err(Error::Tpm(TpmError::ResponseAuthentication)) => authentic += 1,
                Err(_) => {}
            }
            flush_all(&mut t);
        }
        assert!(authentic > 50, "{authentic}");
        // Sealing: an altered exchange gives an error or a blob that opens.
        for i in (0..total).step_by(7) {
            if let Ok(blob) = seal(&mut bus(&mut t, Some(i)), SECRET, pcrs, &a) {
                flush_all(&mut t);
                assert_eq!(open(&mut t, &blob, &a).unwrap().expose_secret(), SECRET);
            }
            flush_all(&mut t);
        }
    }
}

/// Protection by the TPM behind `transport`, without option.
fn with_tpm(transport: &mut Link) -> Protection<'_> {
    Protection::Tpm {
        transport,
        pcrs: None,
        access: Access::default(),
    }
}

#[test]
fn files_and_protection_choice() {
    let Some(tpm) = Swtpm::new() else { return };
    let mut t = tpm.link();
    let a = Access::default();
    let path = tpm.dir.join("key");
    let key = crate::key::PrivateKey::generate(crate::key::KeySpec::Ed25519).unwrap();
    let der = key.to_der().unwrap();
    let der = der.expose_secret();
    let with_password = |password| Protection::Passphrase {
        password,
        params: crate::pkcs5::Pbes2Params {
            kdf: crate::pkcs5::Kdf::Pbkdf2 {
                prf: crate::pkcs5::Prf::HmacSha256,
                iterations: 1000,
            },
            ..crate::pkcs5::Pbes2Params::recommended()
        },
    };

    // The TPM stops answering: error, nothing written.
    let (dead, peer) = UnixStream::pair().unwrap();
    drop(peer);
    let mut dead = StreamTransport::new(dead);
    assert!(matches!(
        save_pkcs8(&path, der, with_tpm(&mut dead)),
        Err(Error::Io(_))
    ));
    assert!(!path.exists());

    save_pkcs8(&path, der, with_tpm(&mut t)).unwrap();
    let stored = std::fs::read(&path).unwrap();
    assert!(stored.starts_with(b"OTPM"));
    let got = load_pkcs8(&path, with_tpm(&mut t)).unwrap();
    assert_eq!(got.expose_secret(), der);
    // No fallback in either direction, and a failure keeps the old file.
    assert!(load_pkcs8(&path, with_password(b"pw")).is_err());
    assert!(save_pkcs8(&path, der, with_tpm(&mut dead)).is_err());
    assert_eq!(
        save_pkcs8(&path, der, with_password(b"")),
        Err(Error::PasswordRequired)
    );
    assert!(save_pkcs8(&path, b"not a key", with_tpm(&mut t)).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), stored);

    save_pkcs8(&path, der, with_password(b"pw")).unwrap();
    let got = load_pkcs8(&path, with_password(b"pw")).unwrap();
    assert_eq!(got.expose_secret(), der);
    assert!(load_pkcs8(&path, with_password(b"no")).is_err());
    assert_eq!(
        load_pkcs8(&path, with_tpm(&mut t)).map(|_| ()),
        Err(TpmError::InvalidBlob.into())
    );
    std::fs::write(&path, vec![0; MAX_BLOB_LEN + 1]).unwrap();
    assert_eq!(
        open_file(&mut t, &path, &a).map(|_| ()),
        Err(Error::TooLarge)
    );
}

#[test]
fn vault_keys() {
    let Some(tpm) = Swtpm::new() else { return };
    let mut t = tpm.link();
    let a = Access::default();
    let mut vault = SecretVault::new().unwrap();
    let id = vault.generate_symmetric(32, Export::Allowed).unwrap();
    let private = vault.generate_symmetric(32, Export::Never).unwrap();
    assert_eq!(
        seal_from_vault(&mut t, &vault, private, None, &a),
        Err(crypto_core::Error::Unsupported.into())
    );
    let blob = seal_from_vault(&mut t, &vault, id, None, &a).unwrap();
    let back = open_into_vault(&mut t, &blob, &a, &mut vault, Export::Never).unwrap();
    let original = vault.export(id).unwrap();
    assert!(vault.ct_eq(back, original.expose_secret()).unwrap());
    assert!(vault.export(back).is_err());
}

/// The sealed key of a blob, loaded and unsealed by `tpm2-tools` on the same
/// software TPM under a primary key made by `tpm2-tools`, decrypts the blob.
#[test]
fn tpm2_tools_agree() {
    let Some(tpm) = Swtpm::new() else { return };
    if !available("tpm2_createprimary") {
        return;
    }
    let mut t = tpm.link();
    let blob = seal(&mut t, SECRET, None, &Access::default()).unwrap();
    drop(t); // `swtpm` serves one connection at a time
    let p = SealedBlob::parse(&blob).unwrap();
    let write = |name: &str, data: &[u8]| std::fs::write(tpm.dir.join(name), data).unwrap();
    for (name, area) in [("pub", p.public), ("priv", p.private)] {
        let mut v = Vec::new();
        wire::put_sized(&mut v, area).unwrap();
        write(name, &v);
    }
    // TPMU_PUBLIC_ID of ECC in host order: two 32-byte zero coordinates.
    let mut unique = vec![0; 2 * 130];
    unique[0] = 32;
    unique[130] = 32;
    write("unique", &unique);
    tpm.tool(&[
        "tpm2_createprimary",
        "-Q",
        "-C",
        "o",
        "-g",
        "sha256",
        "-G",
        "ecc256:null:aes128cfb",
        "-u",
        "unique",
        "-c",
        "primary.ctx",
        "-a",
        "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|restricted|decrypt",
    ]);
    tpm.tool(&[
        "tpm2_readpublic",
        "-Q",
        "-c",
        "primary.ctx",
        "-n",
        "primary.name",
    ]);
    assert_eq!(
        std::fs::read(tpm.dir.join("primary.name")).unwrap(),
        p.primary.as_bytes()
    );
    tpm.tool(&["tpm2_flushcontext", "-t"]);
    tpm.tool(&[
        "tpm2_load",
        "-Q",
        "-C",
        "primary.ctx",
        "-u",
        "pub",
        "-r",
        "priv",
        "-c",
        "key.ctx",
    ]);
    tpm.tool(&["tpm2_flushcontext", "-t"]);
    let key = tpm.tool(&["tpm2_unseal", "-Q", "-c", "key.ctx"]);
    assert_eq!(key.len(), KEY_LEN);
    let (ct, tag) = p.ciphertext.split_at(p.ciphertext.len() - TAG_LEN);
    let mut out = ct.to_vec();
    AesGcm::new(Aes::new(&key).unwrap())
        .open_in_place(&p.nonce, p.header, &mut out, tag)
        .unwrap();
    assert_eq!(out, SECRET);
}
