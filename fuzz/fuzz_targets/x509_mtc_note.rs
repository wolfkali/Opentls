//! Merkle Tree Certificates log side (experimental): signed notes (C2SP
//! signed-note), checkpoints (tlog-checkpoint), signature line blocks and
//! MTC cosignature lines must parse without panicking, and whatever parses
//! re-encodes to the same bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pki_x509::experimental::mtc::note::{
    Checkpoint, Note, checkpoint_signature, parse_signature_lines,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(n) = Note::parse(data) {
        assert_eq!(n.encode().expect("a parsed note re-encodes"), data);
        if let Ok(cp) = Checkpoint::parse_text(n.text()) {
            assert_eq!(cp.to_text().expect("a parsed checkpoint re-encodes"), n.text());
        }
        for s in n.signatures() {
            let _ = checkpoint_signature(s);
        }
    }
    if let Ok(lines) = parse_signature_lines(data) {
        let enc: String = lines.iter().map(|l| l.to_line().expect("line")).collect();
        assert_eq!(enc.as_bytes(), data);
    }
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = Checkpoint::parse_text(s);
    }
});
