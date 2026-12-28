//! The verifier's trust file and the multi-anchor verify policy. The writer's
//! config never decides what counts.

use serde::{Deserialize, Serialize};

use crate::provider::{Status, Verification};
use crate::receipt::parse_time;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    /// Deployment logs whose checkpoints count: C2SP verifier keys (`origin+id+key`).
    #[serde(default)]
    pub log: Vec<TrustedLog>,
    #[serde(default)]
    pub witness: Vec<TrustedWitness>,
    #[serde(default)]
    pub rfc3161: Vec<TrustedTsa>,
    #[serde(default)]
    pub evm: Vec<TrustedChain>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedLog {
    pub vkey: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedWitness {
    /// C2SP cosignature/v1 verifier key (`name+id+base64(0x04 || key)`).
    pub vkey: String,
    #[serde(default)]
    pub valid_from: Option<String>,
    #[serde(default)]
    pub valid_to: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedTsa {
    #[serde(default)]
    pub name: Option<String>,
    /// PEM text of the trusted TSA root certificates.
    pub roots: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedChain {
    pub chain_id: u64,
    /// The verifier's own RPC. Falls back to env ATTESTIX_ANCHOR_RPC_<chain_id>.
    #[serde(default)]
    pub rpc_url: Option<String>,
    #[serde(default)]
    pub allow_private: bool,
    /// Blocks after inclusion to count as final; default is the `finalized` tag.
    #[serde(default)]
    pub confirmations: Option<u64>,
    #[serde(default)]
    pub attesters: Vec<Attester>,
    /// Trusted AnchorLog contract addresses (contract mode).
    #[serde(default)]
    pub anchor_log: Vec<String>,
    #[serde(default)]
    pub eas: Vec<EasTrust>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attester {
    pub address: String,
    #[serde(default)]
    pub valid_from: Option<String>,
    #[serde(default)]
    pub valid_to: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EasTrust {
    pub contract: String,
    pub schema_uid: String,
}

/// Key rotation must not break old anchors: each key has its own window.
pub fn valid_at(from: &Option<String>, to: &Option<String>, t: i64) -> Result<bool, String> {
    let after = match from {
        Some(f) => t >= parse_time(f)?,
        None => true,
    };
    let before = match to {
        Some(x) => t <= parse_time(x)?,
        None => true,
    };
    Ok(after && before)
}

impl Trust {
    pub fn parse(json: &str) -> Result<Trust, String> {
        serde_json::from_str(json).map_err(|e| format!("trust file: {}", crate::receipt::clean(&e)))
    }

    pub fn chain(&self, chain_id: u64) -> Option<&TrustedChain> {
        self.evm.iter().find(|c| c.chain_id == chain_id)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// "any" (one Verified receipt is enough) or "all".
    #[serde(default = "any")]
    pub policy: String,
    #[serde(default)]
    pub at_least: Option<usize>,
    /// Provider types or instance names that must each have a Verified receipt.
    #[serde(default)]
    pub require: Vec<String>,
    /// Any Invalid receipt fails, even when another one verifies.
    #[serde(default)]
    pub strict: bool,
}

fn any() -> String {
    "any".into()
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            policy: any(),
            at_least: None,
            require: vec![],
            strict: false,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct PolicyResult {
    pub satisfied: bool,
    /// verified, pending, invalid, unverified or not_anchored.
    pub status: &'static str,
    pub verified: usize,
    pub invalid: usize,
    pub problems: Vec<String>,
}

pub fn evaluate(results: &[Verification], p: &Policy) -> PolicyResult {
    let verified: Vec<&Verification> = results
        .iter()
        .filter(|v| v.status == Status::Verified)
        .collect();
    let invalid = results
        .iter()
        .filter(|v| v.status == Status::Invalid)
        .count();
    let mut problems = Vec::new();
    let mut ok = match p.policy.as_str() {
        "any" => !verified.is_empty(),
        "all" => !results.is_empty() && verified.len() == results.len(),
        other => {
            problems.push(format!("unknown verify policy {other:.20}"));
            false
        }
    };
    if let Some(n) = p.at_least {
        if verified.len() < n {
            problems.push(format!(
                "{} of at least {n} anchors verified",
                verified.len()
            ));
            ok = false;
        }
    }
    for name in &p.require {
        if !verified
            .iter()
            .any(|v| &v.provider == name || &v.instance == name)
        {
            problems.push(format!("required anchor {name:.40} is not verified"));
            ok = false;
        }
    }
    for v in results.iter().filter(|v| v.status == Status::Invalid) {
        problems.push(format!(
            "{} ({}) INVALID: {}",
            v.instance, v.provider, v.detail
        ));
    }
    if invalid > 0 && p.strict {
        ok = false;
    }
    let status = if invalid > 0 && p.strict {
        "invalid"
    } else if ok {
        "verified"
    } else if results.iter().any(|v| v.status == Status::Pending) {
        "pending"
    } else if results.is_empty() || results.iter().all(|v| v.status == Status::Unsupported) {
        "not_anchored"
    } else {
        "unverified"
    };
    PolicyResult {
        satisfied: ok,
        status,
        verified: verified.len(),
        invalid,
        problems,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::Mode;

    fn v(provider: &str, status: Status) -> Verification {
        Verification {
            provider: provider.into(),
            instance: format!("{provider}-1"),
            status,
            proven_time: None,
            time_source: None,
            mode: Mode::Offline,
            detail: String::new(),
        }
    }

    #[test]
    fn policies() {
        let rs = vec![
            v("witness", Status::Verified),
            v("evm", Status::Unavailable),
            v("rfc3161", Status::Invalid),
        ];
        let any = evaluate(&rs, &Policy::default());
        assert!(any.satisfied && any.status == "verified" && any.invalid == 1);
        assert!(
            any.problems.iter().any(|p| p.contains("INVALID")),
            "invalid is always shown"
        );
        let strict = evaluate(
            &rs,
            &Policy {
                strict: true,
                ..Policy::default()
            },
        );
        assert!(!strict.satisfied && strict.status == "invalid");
        assert!(
            !evaluate(
                &rs,
                &Policy {
                    policy: "all".into(),
                    ..Policy::default()
                }
            )
            .satisfied
        );
        assert!(
            !evaluate(
                &rs,
                &Policy {
                    at_least: Some(2),
                    ..Policy::default()
                }
            )
            .satisfied
        );
        assert!(
            !evaluate(
                &rs,
                &Policy {
                    require: vec!["rfc3161".into()],
                    ..Policy::default()
                }
            )
            .satisfied
        );
        assert!(
            evaluate(
                &rs,
                &Policy {
                    require: vec!["witness-1".into()],
                    ..Policy::default()
                }
            )
            .satisfied
        );
        assert!(
            !evaluate(
                &rs,
                &Policy {
                    policy: "most".into(),
                    ..Policy::default()
                }
            )
            .satisfied
        );
        assert_eq!(evaluate(&[], &Policy::default()).status, "not_anchored");
        assert_eq!(
            evaluate(&[v("evm", Status::Pending)], &Policy::default()).status,
            "pending"
        );
        assert_eq!(
            evaluate(&[v("evm", Status::Unavailable)], &Policy::default()).status,
            "unverified"
        );
    }

    #[test]
    fn validity_windows() {
        let (f, t) = (
            Some("2026-01-01".to_string()),
            Some("2026-12-31T23:59:59Z".to_string()),
        );
        assert!(valid_at(&f, &t, parse_time("2026-06-01T00:00:00Z").unwrap()).unwrap());
        assert!(!valid_at(&f, &t, parse_time("2027-01-01T00:00:00Z").unwrap()).unwrap());
        assert!(!valid_at(&f, &None, parse_time("2025-01-01T00:00:00Z").unwrap()).unwrap());
        assert!(valid_at(&None, &None, 0).unwrap());
        assert!(valid_at(&Some("bad".into()), &None, 0).is_err());
    }
}
