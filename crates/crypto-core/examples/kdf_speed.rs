//! Argon2id duration on common parameters (scrypt is retired,
//! `docs/specs/decisions.md` §1.12).

use std::time::Instant;

use crypto_core::kdf::{Argon2Params, Argon2Variant, argon2};

fn main() -> Result<(), crypto_core::Error> {
    let mut out = [0u8; 32];
    for threads in [1, 4] {
        let mut p = Argon2Params::new(Argon2Variant::Argon2id, b"password", b"somesalt");
        p.memory_kib = 65536;
        p.iterations = 3;
        p.lanes = 4;
        p.threads = threads;
        let t = Instant::now();
        argon2(&p, &mut out)?;
        println!(
            "Argon2id m=64 Mio t=3 p=4, {threads} fil(s) : {:?}",
            t.elapsed()
        );
    }
    Ok(())
}
