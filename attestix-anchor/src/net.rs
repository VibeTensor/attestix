//! Blocking HTTP with an SSRF guard, and a JSON-RPC client.
//!
//! Errors never carry the URL: RPC URLs often embed API keys.

use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::Duration;

use serde_json::{json, Value};

#[derive(Clone, Debug, PartialEq)]
pub enum NetError {
    /// The request certainly did not reach the server.
    NotSent(String),
    /// It may have been processed; the answer was lost.
    Ambiguous(String),
    Status(u16),
    Refused(String),
}

impl NetError {
    pub fn text(&self) -> String {
        match self {
            NetError::NotSent(k) => format!("not sent ({k})"),
            NetError::Ambiguous(k) => format!("no answer ({k})"),
            NetError::Status(c) => format!("HTTP status {c}"),
            NetError::Refused(m) => m.clone(),
        }
    }
}

pub fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_unspecified()
                || v.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 198 && (o[1] & 0xfe) == 18))
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return public_ip(IpAddr::V4(v4));
            }
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// Checked at connect time, so DNS rebinding cannot swap in a private address.
struct Guard {
    allow_private: bool,
}

impl ureq::Resolver for Guard {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
        if self.allow_private {
            return Ok(addrs);
        }
        let ok: Vec<SocketAddr> = addrs.into_iter().filter(|a| public_ip(a.ip())).collect();
        if ok.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "destination is not a public address",
            ));
        }
        Ok(ok)
    }
}

fn classify(t: &ureq::Transport) -> NetError {
    use ureq::ErrorKind::*;
    let kind = format!("{:?}", t.kind()).to_lowercase();
    match t.kind() {
        InvalidUrl
        | UnknownScheme
        | Dns
        | InsecureRequestHttpsOnly
        | ConnectionFailed
        | ProxyConnect
        | InvalidProxyUrl
        | ProxyUnauthorized => NetError::NotSent(kind),
        _ => NetError::Ambiguous(kind),
    }
}

pub struct Http {
    agent: ureq::Agent,
}

impl Http {
    pub fn new(allow_private: bool, timeout: Duration) -> Http {
        let agent = ureq::AgentBuilder::new()
            .resolver(Guard { allow_private })
            .redirects(0)
            .timeout_connect(timeout)
            .timeout(timeout)
            .build();
        Http { agent }
    }

    /// Operator-configured URLs only. Plain http is allowed only with allow_private.
    pub fn check_url(url: &str, allow_private: bool) -> Result<(), String> {
        let ok = url.starts_with("https://") || (allow_private && url.starts_with("http://"));
        if !ok || url.len() > 2048 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(
                "provider URL must be https:// (http:// only with allow_private = true)".into(),
            );
        }
        Ok(())
    }

    pub fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<(&str, &[u8])>,
        limit: u64,
    ) -> Result<Vec<u8>, NetError> {
        let mut req = self.agent.request(method, url);
        for (k, v) in headers {
            req = req.set(k, v);
        }
        let res = match body {
            Some((ct, b)) => req.set("Content-Type", ct).send_bytes(b),
            None => req.call(),
        };
        match res {
            Ok(resp) => {
                let mut out = Vec::new();
                resp.into_reader()
                    .take(limit + 1)
                    .read_to_end(&mut out)
                    .map_err(|_| NetError::Ambiguous("read".into()))?;
                if out.len() as u64 > limit {
                    return Err(NetError::Refused("response too large".into()));
                }
                Ok(out)
            }
            Err(ureq::Error::Status(code, _)) => Err(NetError::Status(code)),
            Err(ureq::Error::Transport(t)) => Err(classify(&t)),
        }
    }

    /// Like `post`, but any HTTP status comes back with its (bounded) body.
    pub fn post_any(
        &self,
        url: &str,
        content_type: &str,
        body: &[u8],
        limit: u64,
    ) -> Result<(u16, Vec<u8>), NetError> {
        match self
            .agent
            .post(url)
            .set("Content-Type", content_type)
            .send_bytes(body)
        {
            Ok(r) | Err(ureq::Error::Status(_, r)) => {
                let code = r.status();
                let mut out = Vec::new();
                r.into_reader()
                    .take(limit)
                    .read_to_end(&mut out)
                    .map_err(|_| NetError::Ambiguous("read".into()))?;
                Ok((code, out))
            }
            Err(ureq::Error::Transport(t)) => Err(classify(&t)),
        }
    }

    pub fn post(
        &self,
        url: &str,
        content_type: &str,
        body: &[u8],
        limit: u64,
    ) -> Result<Vec<u8>, NetError> {
        self.request("POST", url, &[], Some((content_type, body)), limit)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum RpcError {
    Net(NetError),
    Node(i64, String),
    Bad(String),
}

impl RpcError {
    pub fn text(&self) -> String {
        match self {
            RpcError::Net(n) => format!("RPC {}", n.text()),
            RpcError::Node(c, m) => format!("RPC error {c}: {m}"),
            RpcError::Bad(m) => format!("RPC: {m}"),
        }
    }
}

pub struct Rpc {
    http: Http,
    url: String,
}

impl Rpc {
    pub fn new(url: String, allow_private: bool, timeout: Duration) -> Result<Rpc, String> {
        Http::check_url(&url, allow_private)?;
        Ok(Rpc {
            http: Http::new(allow_private, timeout),
            url,
        })
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let body =
            json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let out = self
            .http
            .post(&self.url, "application/json", body.as_bytes(), 16 << 20)
            .map_err(RpcError::Net)?;
        let v: Value = serde_json::from_slice(&out)
            .map_err(|_| RpcError::Bad("response is not JSON".into()))?;
        if let Some(e) = v.get("error") {
            let msg: String = e
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .chars()
                .take(200)
                .collect();
            return Err(RpcError::Node(
                e.get("code").and_then(Value::as_i64).unwrap_or(0),
                msg,
            ));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }
}

/// `env:NAME` reads the value from the environment, so the file holds no secret.
pub fn resolve_ref(s: &str) -> Result<String, String> {
    match s.strip_prefix("env:") {
        Some(name) => {
            std::env::var(name).map_err(|_| format!("environment variable {name:.64} is not set"))
        }
        None => Ok(s.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_blocks_private_ranges() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "198.18.0.1",
        ] {
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
            assert!(public_ip(ip.parse().unwrap()), "{ip}");
        }
        let h = Http::new(false, Duration::from_secs(2));
        let e = h
            .post("http://127.0.0.1:9/x?key=SECRET", "a/b", b"", 10)
            .unwrap_err();
        assert!(matches!(e, NetError::NotSent(_)), "{e:?}");
        assert!(!e.text().contains("SECRET") && !e.text().contains("127.0.0.1"));
        assert!(Http::check_url("http://x", false).is_err());
        assert!(Http::check_url("http://x", true).is_ok());
        assert!(Http::check_url("file:///etc/passwd", true).is_err());
    }

    #[test]
    fn env_refs() {
        std::env::set_var("ATX_TEST_REF", "v");
        assert_eq!(resolve_ref("env:ATX_TEST_REF").unwrap(), "v");
        assert_eq!(resolve_ref("https://x").unwrap(), "https://x");
        assert!(resolve_ref("env:ATX_NOT_SET_REF").is_err());
    }
}
