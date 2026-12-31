//! attestix-witness: a small C2SP tlog-witness for Attestix deployment logs.
//!
//!   attestix-witness keygen KEYFILE NAME
//!   attestix-witness serve --key KEYFILE --name NAME --log-key VKEY[,VKEY] \
//!       --state FILE --log FILE [--listen 127.0.0.1:8088]
//!
//! Serves POST <prefix>/add-checkpoint (any prefix) and GET /health. Put TLS
//! in front of it. Behind a proxy, use attestix-core 0.1.3 or later (tiny_http
//! 0.12.2 reads Transfer-Encoding; earlier builds could be sent a smuggled
//! request), or a proxy that refuses non-chunked Transfer-Encoding. Prints the
//! witness verifier key, never the private key.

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
            let (Some(path), Some(name)) = (args.get(1), args.get(2)) else { die("usage: keygen KEYFILE NAME") };
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).unwrap_or_else(|_| die("no OS randomness"));
            // No state file is read: on Linux /dev/null reads as empty, which a
            // serving witness must refuse as corrupt.
            let vkey = WitnessService::verifier_key(seed, name).unwrap_or_else(|e| die(&e));
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            let mut f = o.open(path).unwrap_or_else(|_| die("cannot create key file (exists?)"));
            std::io::Write::write_all(&mut f, hex::encode(seed).as_bytes()).unwrap_or_else(|_| die("cannot write key file"));
            println!("{vkey}");
        }
        Some("serve") => {
            let need = |k: &str| opt(k).unwrap_or_else(|| die(&format!("{k} is required")));
            let logs: Vec<String> = need("--log-key").split(',').map(str::to_string).collect();
            let svc = WitnessService::new(read_seed(&need("--key")).unwrap_or_else(|e| die(&e)), &need("--name"), logs, &need("--state"), &need("--log")).unwrap_or_else(|e| die(&e));
            let svc = Arc::new(svc);
            let vkey = svc.vkey();
            let addr = svc.spawn(&opt("--listen").unwrap_or_else(|| "127.0.0.1:8088".into())).unwrap_or_else(|e| die(&e));
            println!("witness {vkey} listening on {addr}");
            loop {
                std::thread::park();
            }
        }
        _ => die("usage: attestix-witness keygen KEYFILE NAME | serve --key KEYFILE --name NAME --log-key VKEY --state FILE --log FILE [--listen ADDR]"),
    }
}
