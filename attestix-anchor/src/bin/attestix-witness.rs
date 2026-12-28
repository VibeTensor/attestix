//! attestix-witness: a customer-run co-signing witness for Attestix tick records.
//!
//!   attestix-witness keygen KEYFILE
//!   attestix-witness serve --key KEYFILE --allow DID[,DID] --log FILE [--listen 127.0.0.1:8088]
//!
//! Serves POST /v1/cosign and GET /v1/health. Put TLS in front of it. Prints
//! the witness DID, never the key.

use std::sync::Arc;

use attestix_anchor::read_seed;
use attestix_anchor::witness::WitnessService;

fn die(m: &str) -> ! {
    eprintln!("attestix-witness: {m}");
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opt = |k: &str| {
        args.iter()
            .position(|a| a == k)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let path = args.get(1).unwrap_or_else(|| die("usage: keygen KEYFILE"));
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).unwrap_or_else(|_| die("no OS randomness"));
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            let mut f = o.open(path).unwrap_or_else(|_| die("cannot create key file (exists?)"));
            std::io::Write::write_all(&mut f, hex::encode(seed).as_bytes()).unwrap_or_else(|_| die("cannot write key file"));
            let did = WitnessService::new(seed, vec![], "/dev/null").map(|s| s.did().to_string()).unwrap_or_default();
            println!("{did}");
        }
        Some("serve") => {
            let key = opt("--key").unwrap_or_else(|| die("--key is required"));
            let allow: Vec<String> = opt("--allow").unwrap_or_else(|| die("--allow is required")).split(',').map(str::to_string).collect();
            let log = opt("--log").unwrap_or_else(|| die("--log is required"));
            let listen = opt("--listen").unwrap_or_else(|| "127.0.0.1:8088".into());
            let svc = Arc::new(WitnessService::new(read_seed(&key).unwrap_or_else(|e| die(&e)), allow, &log).unwrap_or_else(|e| die(&e)));
            let did = svc.did().to_string();
            let addr = svc.spawn(&listen).unwrap_or_else(|e| die(&e));
            println!("witness {did} listening on {addr}");
            loop {
                std::thread::park();
            }
        }
        _ => die("usage: attestix-witness keygen KEYFILE | serve --key KEYFILE --allow DID[,DID] --log FILE [--listen ADDR]"),
    }
}
