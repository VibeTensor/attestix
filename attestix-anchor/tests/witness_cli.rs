//! `attestix-witness keygen` works on every platform (0.6.0 failed on Linux:
//! it read /dev/null as a state file).
use std::process::Command;

#[test]
fn keygen_writes_a_seed_and_prints_the_verifier_key() {
    let dir = std::env::temp_dir().join(format!("atx-keygen-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("witness.key");
    let out = Command::new(env!("CARGO_BIN_EXE_attestix-witness"))
        .args(["keygen", key.to_str().unwrap(), "witness.example"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let seed = std::fs::read_to_string(&key).unwrap();
    assert_eq!(seed.len(), 64);
    assert!(seed.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("witness.example+"));
    std::fs::remove_dir_all(&dir).unwrap();
}
