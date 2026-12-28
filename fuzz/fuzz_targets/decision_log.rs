#![no_main]
//! The decision log, approval and digest readers must never panic; a log not
//! signed by the trusted operator must never verify unless it is empty.
use attestix_core::decision;
use libfuzzer_sys::fuzz_target;

const OP: &str = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp";

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let v = decision::verify_log(text, &[OP.to_string()]);
    assert!(v["valid"] == false || v["count"] == 0);
    let _ = decision::verify_approval(text, &[OP.to_string()], text, 0);
    let _ = decision::digest(data);
    let _ = decision::record_hash(data);
    let _ = decision::signing_bytes(data);
});
