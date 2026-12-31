#![no_main]
//! Any input to the chain verifier and call check must return a verdict, never
//! panic, and never verify (no input here is signed by the trusted root).
use attestix_core::chain;
use libfuzzer_sys::fuzz_target;

const ROOT: &str = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp";

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let (token, rest) = text.split_once('\n').unwrap_or((text, ""));
    let roots = [ROOT.to_string()];
    let revs = [rest.to_string()];
    let v = chain::verify_json(token, &roots, Some(&revs), 1_800_000_000, None);
    assert_eq!(v["valid"], false);
    let _ = chain::check_call_json(token, &roots, None, 1_800_000_000, Some(ROOT), rest, rest);
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(rest) {
        let _ = chain::constraints(&value);
    }
});
