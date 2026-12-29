//! RFC 3161 timestamping. The 32-byte root is the SHA-256 message imprint; a
//! random nonce is sent and the TSA certificate requested.
//!
//! Verification checks imprint, nonce, the CMS signature over the signed
//! attributes, the chain to a root from the verifier's trust file at genTime,
//! and the critical time-stamping EKU. Offline.
//! ponytail: revocation is not checked or stored yet; add CRL/OCSP capture at
//! issue time and `attestix anchor renew` before claiming long-term validity.

use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier};
use der::asn1::{ObjectIdentifier as Oid, OctetString};
use der::{Decode, Encode};
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::Digest;
use x509_cert::Certificate;
use x509_tsp::{TimeStampResp, TstInfo};

use crate::journal::{Entry, Journal, State};
use crate::net::Http;
use crate::provider::*;
use crate::receipt::*;
use crate::trust::Trust;

const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.2");
const SHA512: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.3");
const SIGNED_DATA: Oid = Oid::new_unwrap("1.2.840.113549.1.7.2");
const TST_INFO: Oid = Oid::new_unwrap("1.2.840.113549.1.9.16.1.4");
const CONTENT_TYPE: Oid = Oid::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: Oid = Oid::new_unwrap("1.2.840.113549.1.9.4");
const EXT_EKU: Oid = Oid::new_unwrap("2.5.29.37");
const EXT_SKI: Oid = Oid::new_unwrap("2.5.29.14");
/// id-kp-timeStamping (1.3.6.1.5.5.7.3.8), OID value bytes.
const EKU_TIMESTAMPING: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 8];

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 128 {
        out.push(n as u8);
    } else {
        let b: Vec<u8> = (n as u64)
            .to_be_bytes()
            .into_iter()
            .skip_while(|x| *x == 0)
            .collect();
        out.push(0x80 | b.len() as u8);
        out.extend(b);
    }
    out.extend_from_slice(content);
    out
}

/// A fresh positive nonce with no leading zero byte, so its DER is exactly these bytes.
pub fn new_nonce() -> [u8; 16] {
    let mut n = [0u8; 16];
    getrandom::getrandom(&mut n).expect("OS randomness");
    n[0] = (n[0] & 0x7f).max(1);
    n
}

/// DER TimeStampReq: v1, SHA-256 imprint, nonce, certReq TRUE.
pub fn request(root: &[u8; 32], nonce: &[u8]) -> Vec<u8> {
    let alg = tlv(
        0x30,
        &[tlv(0x06, SHA256.as_bytes()), vec![0x05, 0x00]].concat(),
    );
    let imprint = tlv(0x30, &[alg, tlv(0x04, root)].concat());
    tlv(
        0x30,
        &[
            tlv(0x02, &[1]),
            imprint,
            tlv(0x02, nonce),
            tlv(0x01, &[0xff]),
        ]
        .concat(),
    )
}

fn digest(alg: &Oid, data: &[u8]) -> Option<Vec<u8>> {
    if *alg == SHA256 {
        Some(sha2::Sha256::digest(data).to_vec())
    } else if *alg == SHA384 {
        Some(sha2::Sha384::digest(data).to_vec())
    } else if *alg == SHA512 {
        Some(sha2::Sha512::digest(data).to_vec())
    } else {
        None
    }
}

fn sig_algs(sig: &Oid, dig: &Oid) -> Vec<&'static dyn SignatureVerificationAlgorithm> {
    use webpki::ring::*;
    let d = if *dig == SHA256 {
        256
    } else if *dig == SHA384 {
        384
    } else if *dig == SHA512 {
        512
    } else {
        0
    };
    match (sig.to_string().as_str(), d) {
        ("1.2.840.113549.1.1.11", _) | ("1.2.840.113549.1.1.1", 256) => {
            vec![RSA_PKCS1_2048_8192_SHA256]
        }
        ("1.2.840.113549.1.1.12", _) | ("1.2.840.113549.1.1.1", 384) => {
            vec![RSA_PKCS1_2048_8192_SHA384]
        }
        ("1.2.840.113549.1.1.13", _) | ("1.2.840.113549.1.1.1", 512) => {
            vec![RSA_PKCS1_2048_8192_SHA512]
        }
        ("1.2.840.10045.4.3.2", _) | ("1.2.840.10045.2.1", 256) => {
            vec![ECDSA_P256_SHA256, ECDSA_P384_SHA256]
        }
        ("1.2.840.10045.4.3.3", _) | ("1.2.840.10045.2.1", 384) => {
            vec![ECDSA_P384_SHA384, ECDSA_P256_SHA384]
        }
        ("1.3.101.112", _) => vec![ED25519],
        _ => vec![],
    }
}

fn ski(c: &Certificate) -> Option<Vec<u8>> {
    let ext = c
        .tbs_certificate
        .extensions
        .as_ref()?
        .iter()
        .find(|e| e.extn_id == EXT_SKI)?;
    OctetString::from_der(ext.extn_value.as_bytes())
        .ok()
        .map(|o| o.as_bytes().to_vec())
}

pub struct Checked {
    pub gen_time: i64,
    pub policy: String,
    pub subject: String,
}

type Fail = (Status, String);

fn bad(m: impl Into<String>) -> Fail {
    (Status::Invalid, m.into())
}

/// Check a TimeStampToken (CMS ContentInfo, DER). `roots` None skips the chain
/// check (the publisher has no trust file; the verifier always passes roots).
pub fn check_token(
    token: &[u8],
    root: &[u8; 32],
    nonce: &[u8],
    roots: Option<&[Vec<u8>]>,
) -> Result<Checked, Fail> {
    let ci = ContentInfo::from_der(token).map_err(|_| bad("token is not a CMS ContentInfo"))?;
    if ci.content_type != SIGNED_DATA {
        return Err(bad("token is not SignedData"));
    }
    let sd: SignedData = ci
        .content
        .decode_as()
        .map_err(|_| bad("token SignedData does not parse"))?;
    if sd.encap_content_info.econtent_type != TST_INFO {
        return Err(bad("token does not contain a TSTInfo"));
    }
    let econtent = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| bad("token has no TSTInfo"))?;
    let tst_der = econtent
        .decode_as::<OctetString>()
        .map_err(|_| bad("TSTInfo is not an OCTET STRING"))?
        .as_bytes()
        .to_vec();
    let tst = TstInfo::from_der(&tst_der).map_err(|_| bad("TSTInfo does not parse"))?;
    if tst.message_imprint.hash_algorithm.oid != SHA256
        || tst.message_imprint.hashed_message.as_bytes() != root
    {
        return Err(bad("token imprint is not this root"));
    }
    if tst.nonce.as_ref().map(|n| n.as_bytes()) != Some(nonce) {
        return Err(bad("token nonce does not match"));
    }
    let infos: Vec<_> = sd.signer_infos.0.iter().collect();
    if infos.len() != 1 {
        return Err(bad("token must have exactly one signer"));
    }
    let si = infos[0];
    let attrs = si
        .signed_attrs
        .as_ref()
        .ok_or_else(|| bad("token has no signed attributes"))?;
    let one = |oid: Oid| {
        attrs
            .iter()
            .find(|a| a.oid == oid)
            .filter(|a| a.values.len() == 1)
            .and_then(|a| a.values.iter().next().cloned())
    };
    if one(CONTENT_TYPE).and_then(|v| v.decode_as::<Oid>().ok()) != Some(TST_INFO) {
        return Err(bad("contentType attribute is missing or wrong"));
    }
    let md = one(MESSAGE_DIGEST)
        .and_then(|v| v.decode_as::<OctetString>().ok())
        .map(|o| o.as_bytes().to_vec());
    if md.is_none() || md != digest(&si.digest_alg.oid, &tst_der) {
        return Err(bad("messageDigest does not match the TSTInfo"));
    }
    let certs: Vec<Certificate> = sd
        .certificates
        .as_ref()
        .map(|c| {
            c.0.iter()
                .filter_map(|c| {
                    if let CertificateChoices::Certificate(c) = c {
                        Some(c.clone())
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let signer = certs
        .iter()
        .find(|c| match &si.sid {
            SignerIdentifier::IssuerAndSerialNumber(is) => {
                c.tbs_certificate.issuer == is.issuer
                    && c.tbs_certificate.serial_number == is.serial_number
            }
            SignerIdentifier::SubjectKeyIdentifier(k) => ski(c).as_deref() == Some(k.0.as_bytes()),
        })
        .ok_or_else(|| bad("signer certificate is not in the token"))?;
    let signer_der = CertificateDer::from(signer.to_der().map_err(|_| bad("signer certificate"))?);
    let ee = webpki::EndEntityCert::try_from(&signer_der)
        .map_err(|e| bad(format!("TSA certificate: {e:?}")))?;
    let signed = attrs.to_der().map_err(|_| bad("signed attributes"))?;
    let sig = si.signature.as_bytes();
    if !sig_algs(&si.signature_algorithm.oid, &si.digest_alg.oid)
        .iter()
        .any(|a| ee.verify_signature(*a, &signed, sig).is_ok())
    {
        return Err(bad("token signature does not verify"));
    }
    // RFC 3161 2.3: exactly one, critical, time-stamping EKU.
    let eku = signer
        .tbs_certificate
        .extensions
        .as_ref()
        .and_then(|x| x.iter().find(|e| e.extn_id == EXT_EKU));
    let want = tlv(0x30, &tlv(0x06, EKU_TIMESTAMPING));
    if !eku.is_some_and(|e| e.critical && e.extn_value.as_bytes() == want.as_slice()) {
        return Err(bad(
            "TSA certificate lacks the sole critical time-stamping EKU",
        ));
    }
    let gen_time = tst.gen_time.to_unix_duration().as_secs() as i64;
    if let Some(roots) = roots {
        let root_ders: Vec<CertificateDer> = roots
            .iter()
            .map(|r| CertificateDer::from(r.as_slice()))
            .collect();
        let anchors: Vec<_> = root_ders
            .iter()
            .filter_map(|d| webpki::anchor_from_trusted_cert(d).ok())
            .collect();
        if anchors.is_empty() {
            return Err((
                Status::Untrusted,
                "no usable TSA root in the trust file".into(),
            ));
        }
        let inter: Vec<CertificateDer> = certs
            .iter()
            .filter(|c| *c != signer)
            .filter_map(|c| c.to_der().ok())
            .map(CertificateDer::from)
            .collect();
        let at = UnixTime::since_unix_epoch(Duration::from_secs(gen_time.max(0) as u64));
        match ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &inter,
            at,
            // The TSA certificate EKU is enforced above; here it constrains intermediates.
            webpki::KeyUsage::required_if_present(EKU_TIMESTAMPING),
            None,
            None,
        ) {
            Ok(_) => {}
            Err(webpki::Error::UnknownIssuer) => {
                return Err((
                    Status::Untrusted,
                    "TSA chain does not reach a trusted root".into(),
                ))
            }
            Err(e) => return Err(bad(format!("TSA certificate path at genTime: {e:?}"))),
        }
    }
    Ok(Checked {
        gen_time,
        policy: tst.policy.to_string(),
        subject: signer.tbs_certificate.subject.to_string(),
    })
}

/// The token (CMS ContentInfo, DER) of a granted TimeStampResp.
pub fn token_from_reply(der: &[u8]) -> Result<Vec<u8>, String> {
    let resp =
        TimeStampResp::from_der(der).map_err(|_| "TSA reply is not a TimeStampResp".to_string())?;
    if !matches!(
        format!("{:?}", resp.status.status).as_str(),
        "Accepted" | "GrantedWithMods"
    ) {
        return Err("TSA rejected the request".into());
    }
    resp.time_stamp_token
        .and_then(|t| t.to_der().ok())
        .ok_or_else(|| "TSA reply has no token".into())
}

pub fn pem_certs(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for l in pem.lines().map(str::trim) {
        if l == "-----BEGIN CERTIFICATE-----" {
            cur = Some(String::new());
        } else if l == "-----END CERTIFICATE-----" {
            let b = cur.take().ok_or("bad PEM")?;
            out.push(STANDARD.decode(b).map_err(|_| "bad PEM base64")?);
        } else if let Some(c) = cur.as_mut() {
            c.push_str(l);
        }
    }
    if out.is_empty() {
        return Err("no certificate in PEM".into());
    }
    Ok(out)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TsaConfig {
    pub url: String,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default = "crate::witness::thirty")]
    pub timeout_secs: u64,
}

pub struct TsaPublisher {
    name: String,
    url: String,
    http: Http,
}

impl TsaPublisher {
    pub fn new(name: &str, cfg: TsaConfig) -> Result<TsaPublisher, String> {
        Http::check_url(&cfg.url, cfg.allow_private)?;
        Ok(TsaPublisher {
            name: name.into(),
            http: Http::new(cfg.allow_private, Duration::from_secs(cfg.timeout_secs)),
            url: cfg.url,
        })
    }
}

fn entry(name: &str, root: &str, state: State, data: Map<String, Value>) -> Entry {
    Entry {
        instance: name.into(),
        root: root.into(),
        state,
        at: now(),
        data,
    }
}

impl AnchorPublisher for TsaPublisher {
    fn describe(&self) -> Description {
        Description {
            provider: "rfc3161".into(),
            instance: self.name.clone(),
            params: Default::default(),
            needs: Needs {
                key: false,
                funds: false,
                account: false,
            },
            offline_verify: true,
        }
    }

    fn publish(
        &self,
        cp: &PublicCheckpoint,
        journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        // The imprint is SHA-256 of the checkpoint body (origin, size, root).
        let root = Root(cp.digest);
        let key = cp.key();
        let prev = journal.latest(&self.name, &key);
        if let Some(e) = prev.as_ref().filter(|e| e.state == State::Final) {
            let r: Receipt = serde_json::from_value(e.data["receipt"].clone())
                .map_err(|_| AnchorError::Permanent("journal receipt is corrupt".into()))?;
            return Ok(Outcome::Final(r));
        }
        // Resend the same request (same nonce) after a crash or timeout.
        let nonce = match prev
            .as_ref()
            .filter(|e| e.state == State::Prepared)
            .and_then(|e| e.data.get("nonce")?.as_str().map(str::to_string))
        {
            Some(n) => hex::decode(n)
                .map_err(|_| AnchorError::Permanent("journal nonce is corrupt".into()))?,
            None => {
                let n = new_nonce().to_vec();
                let mut d = Map::new();
                d.insert("nonce".into(), json!(hex::encode(&n)));
                journal
                    .record(entry(&self.name, &key, State::Prepared, d))
                    .map_err(AnchorError::Retryable)?;
                n
            }
        };
        let out = self
            .http
            .request(
                "POST",
                &self.url,
                &[("Accept", "application/timestamp-reply")],
                Some(("application/timestamp-query", &request(&root.0, &nonce))),
                1 << 20,
            )
            .map_err(|e| AnchorError::Retryable(format!("TSA {}", e.text())))?;
        let fail = |journal: &mut dyn Journal, m: String| {
            let _ = journal.record(entry(&self.name, &key, State::Failed, Map::new()));
            AnchorError::Permanent(m)
        };
        let token = token_from_reply(&out).map_err(|m| fail(journal, m))?;
        let c = check_token(&token, &root.0, &nonce, None)
            .map_err(|(_, m)| fail(journal, format!("TSA token: {m}")))?;
        let mut proof = Map::new();
        proof.insert("token".into(), json!(STANDARD.encode(&token)));
        proof.insert("nonce".into(), json!(hex::encode(&nonce)));
        proof.insert("policy".into(), json!(c.policy));
        proof.insert("gen_time".into(), json!(rfc3339(c.gen_time)));
        let receipt = Receipt::new("rfc3161", &self.name, cp, true, proof);
        let mut d = Map::new();
        d.insert("receipt".into(), serde_json::to_value(&receipt).unwrap());
        journal
            .record(entry(&self.name, &key, State::Final, d))
            .map_err(AnchorError::Retryable)?;
        Ok(Outcome::Final(receipt))
    }
}

/// `digest` is the anchored value (SHA-256 of the checkpoint body).
pub fn verify(r: &Receipt, digest: &[u8; 32], trust: &Trust) -> Verification {
    let v = |s, d: &str| Verification::of(r, Mode::Offline, s, d);
    let (Ok(token), Ok(nonce), Ok(policy), Ok(gen)) = (
        r.proof_str("token"),
        r.proof_str("nonce"),
        r.proof_str("policy"),
        r.proof_str("gen_time"),
    ) else {
        return v(Status::Invalid, "rfc3161 proof is incomplete");
    };
    if r.proof.len() != 4 {
        return v(Status::Invalid, "rfc3161 proof has unknown fields");
    }
    let root = Root(*digest);
    let (Ok(token), Ok(nonce)) = (STANDARD.decode(token), hex::decode(nonce)) else {
        return v(Status::Invalid, "rfc3161 proof is not well encoded");
    };
    let mut roots = Vec::new();
    for t in &trust.rfc3161 {
        for pem in &t.roots {
            match pem_certs(pem) {
                Ok(c) => roots.extend(c),
                Err(e) => return v(Status::Untrusted, &format!("trust file TSA root: {e}")),
            }
        }
    }
    if roots.is_empty() {
        return v(Status::Untrusted, "no TSA roots in the trust file");
    }
    match check_token(&token, &root.0, &nonce, Some(&roots)) {
        Err((s, m)) => v(s, &m),
        Ok(c) if c.policy != policy || rfc3339(c.gen_time) != gen => {
            v(Status::Invalid, "proof fields do not match the token")
        }
        Ok(c) => v(Status::Verified, "RFC 3161 token; revocation not checked")
            .at(rfc3339(c.gen_time), format!("rfc3161 {}", c.subject)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_der_shape() {
        let req = request(&[0xab; 32], &[0x11; 16]);
        // SEQ { INT 1, SEQ { SEQ { OID sha256, NULL }, OCTET 32 }, INT nonce, BOOL TRUE }
        assert_eq!(&req[..5], &[0x30, 0x4b, 0x02, 0x01, 0x01]);
        assert_eq!(req.len(), 0x4d);
        assert!(req.ends_with(&[0x01, 0x01, 0xff]));
        let n = new_nonce();
        assert!(n[0] >= 1 && n[0] < 0x80);
        assert!(pem_certs("nope").is_err());
        let r = check_token(b"\x30\x00", &[0; 32], &[1], None);
        assert!(matches!(r, Err((Status::Invalid, _))));
    }

    // Fixed token from the repo's own test TSA, so these run without infra:
    // tests/infra/gen_certs.py, then request(fixture_root(), NONCE) POSTed to
    // tests/infra/tsa_server.py /good, token taken with `openssl ts -reply
    // -token_out`; the root is that run's ca.crt. The chain is checked at the
    // token's genTime, not now, so the fixture does not expire.
    const TOKEN: &[u8] = include_bytes!("../tests/fixtures/rfc3161_token.der");
    const ROOT_PEM: &str = include_str!("../tests/fixtures/rfc3161_root.pem");
    const NONCE: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    fn fixture_root() -> [u8; 32] {
        sha2::Sha256::digest(b"attestix rfc3161 fixture").into()
    }

    fn check(token: &[u8], root: &[u8; 32]) -> Result<Checked, Fail> {
        check_token(token, root, &NONCE, Some(&pem_certs(ROOT_PEM).unwrap()))
    }

    fn refused(token: &[u8], root: &[u8; 32], why: &str) {
        match check(token, root) {
            Err((Status::Invalid, m)) => assert!(m.contains(why), "{m}"),
            Err((s, m)) => panic!("{s:?} {m}, want Invalid: {why}"),
            Ok(_) => panic!("accepted, want refusal: {why}"),
        }
    }

    /// TOKEN with `f` applied to the first occurrence of `part`.
    fn tampered(part: &[u8], f: impl FnOnce(&mut [u8])) -> Vec<u8> {
        let mut t = TOKEN.to_vec();
        let i = t.windows(part.len()).position(|w| w == part).unwrap();
        f(&mut t[i..i + part.len()]);
        t
    }

    fn signed_data() -> SignedData {
        ContentInfo::from_der(TOKEN)
            .unwrap()
            .content
            .decode_as()
            .unwrap()
    }

    #[test]
    fn fixture_token_verifies() {
        let c = check(TOKEN, &fixture_root()).map_err(|(_, m)| m).unwrap();
        assert_eq!(c.policy, "1.2.3.4.1");
        assert!(
            c.subject.contains("Attestix Test TSA (tsa)"),
            "{}",
            c.subject
        );
    }

    #[test]
    fn fixture_token_refuses_other_digest() {
        let mut other = fixture_root();
        other[0] ^= 1;
        refused(TOKEN, &other, "imprint is not this root");
    }

    #[test]
    fn fixture_token_refuses_changed_tstinfo() {
        // One genTime digit changed inside the eContent; signed attrs (messageDigest) kept.
        let sd = signed_data();
        let e = sd.encap_content_info.econtent.unwrap();
        let tst = TstInfo::from_der(e.decode_as::<OctetString>().unwrap().as_bytes()).unwrap();
        let gen = tst.gen_time.to_der().unwrap();
        let t = tampered(&gen, |b| b[b.len() - 2] ^= 1);
        refused(&t, &fixture_root(), "messageDigest does not match");
    }

    #[test]
    fn fixture_token_refuses_bad_signature() {
        let sd = signed_data();
        let sig = sd
            .signer_infos
            .0
            .iter()
            .next()
            .unwrap()
            .signature
            .as_bytes();
        let t = tampered(sig, |b| *b.last_mut().unwrap() ^= 1);
        refused(&t, &fixture_root(), "signature does not verify");
    }
}
