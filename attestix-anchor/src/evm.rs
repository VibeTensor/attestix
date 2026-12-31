//! Generic EVM anchoring by configuration: calldata (default, a self-send of
//! "ATX1" || root), contract (`AnchorLog.anchor(root)`) and eas (`attest()` with
//! the existing schema). Also the read-only verifier for legacy EAS anchors.
//!
//! Verification is online against an RPC the verifier chooses; it is never
//! called offline-verifiable. ponytail: a receipts-trie proof against a trusted
//! header would make it offline.

use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::journal::{spend, Entry, Journal, State};
use crate::net::{resolve_ref, NetError, Rpc, RpcError};
use crate::provider::*;
use crate::receipt::*;
use crate::signer::{from_reference, keccak, ExternalSigner, TEST_CHAIN_IDS};
use crate::trust::{valid_at, Trust, TrustedChain};

pub const MAGIC: &[u8; 4] = b"ATX1";
pub const OP_STACK_EAS: &str = "0x4200000000000000000000000000000000000021";
/// Legacy `ATTESTIX_SCHEMA` in `attestix/blockchain/abi.py`.
pub const LEGACY_SCHEMA: &str =
    "bytes32 artifactHash, string artifactType, string artifactId, string issuerDid";

/// (name, chain id, default public RPC, EAS address). Presets are data, not code.
const PRESETS: &[(&str, u64, Option<&str>, Option<&str>)] = &[
    (
        "base",
        8453,
        Some("https://mainnet.base.org"),
        Some(OP_STACK_EAS),
    ),
    (
        "base-sepolia",
        84532,
        Some("https://sepolia.base.org"),
        Some(OP_STACK_EAS),
    ),
    ("optimism", 10, None, Some(OP_STACK_EAS)),
    ("ethereum", 1, None, None),
    ("arbitrum", 42161, None, None),
    ("polygon", 137, None, None),
];

// --- encoding helpers ----------------------------------------------------------

pub(crate) fn qty(v: &Value) -> Result<u128, String> {
    let s = v
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .ok_or("expected a hex quantity")?;
    u128::from_str_radix(if s.is_empty() { "0" } else { s }, 16)
        .map_err(|_| "bad hex quantity".into())
}

pub(crate) fn hexq(n: u128) -> String {
    format!("0x{n:x}")
}

pub(crate) fn unhex(s: &str) -> Result<Vec<u8>, String> {
    hex::decode(s.strip_prefix("0x").ok_or("hex value needs 0x")?).map_err(|_| "bad hex".into())
}

pub fn addr(s: &str) -> Result<[u8; 20], String> {
    unhex(s)?
        .try_into()
        .map_err(|_| "address must be 20 bytes".into())
}

pub(crate) fn h32(s: &str) -> Result<[u8; 32], String> {
    unhex(s)?
        .try_into()
        .map_err(|_| "value must be 32 bytes".into())
}

pub(crate) fn ahex(a: &[u8]) -> String {
    format!("0x{}", hex::encode(a))
}

fn be(n: u128) -> Vec<u8> {
    n.to_be_bytes()
        .into_iter()
        .skip_while(|b| *b == 0)
        .collect()
}

fn rlp_len(len: usize, off: u8) -> Vec<u8> {
    if len < 56 {
        return vec![off + len as u8];
    }
    let b = be(len as u128);
    let mut o = vec![off + 55 + b.len() as u8];
    o.extend(b);
    o
}

fn rlp_bytes(b: &[u8]) -> Vec<u8> {
    if b.len() == 1 && b[0] < 0x80 {
        return b.to_vec();
    }
    let mut o = rlp_len(b.len(), 0x80);
    o.extend_from_slice(b);
    o
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let body = items.concat();
    let mut o = rlp_len(body.len(), 0xc0);
    o.extend(body);
    o
}

fn rlp_u(n: u128) -> Vec<u8> {
    rlp_bytes(&be(n))
}

fn trim(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    &b[i..]
}

/// EIP-1559 (type 2) transaction.
pub struct Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub tip: u128,
    pub max_fee: u128,
    pub gas: u64,
    pub to: [u8; 20],
    pub data: Vec<u8>,
}

impl Tx {
    fn fields(&self) -> Vec<Vec<u8>> {
        vec![
            rlp_u(self.chain_id.into()),
            rlp_u(self.nonce.into()),
            rlp_u(self.tip),
            rlp_u(self.max_fee),
            rlp_u(self.gas.into()),
            rlp_bytes(&self.to),
            rlp_u(0),
            rlp_bytes(&self.data),
            rlp_list(&[]),
        ]
    }

    pub fn sighash(&self) -> [u8; 32] {
        keccak(&[&[2u8][..], &rlp_list(&self.fields())].concat())
    }

    pub fn signed(&self, sig: &[u8; 65]) -> Vec<u8> {
        let mut f = self.fields();
        f.push(rlp_u(sig[64].into()));
        f.push(rlp_bytes(trim(&sig[..32])));
        f.push(rlp_bytes(trim(&sig[32..64])));
        [&[2u8][..], &rlp_list(&f)].concat()
    }
}

pub fn selector(sig: &str) -> [u8; 4] {
    keccak(sig.as_bytes())[..4].try_into().unwrap()
}

pub(crate) fn word(n: usize) -> Vec<u8> {
    let mut w = vec![0u8; 32];
    w[24..].copy_from_slice(&(n as u64).to_be_bytes());
    w
}

pub(crate) fn word_addr(a: &[u8; 20]) -> Vec<u8> {
    [vec![0u8; 12], a.to_vec()].concat()
}

pub(crate) fn tail(b: &[u8]) -> Vec<u8> {
    let mut p = b.to_vec();
    p.resize(b.len().div_ceil(32) * 32, 0);
    [word(b.len()), p].concat()
}

/// abi.encode(bytes32 artifactHash, string artifactType, string artifactId, string issuerDid)
pub fn eas_data(root: &[u8; 32], kind: &str, id: &str, did: &str) -> Vec<u8> {
    let (t1, t2, t3) = (
        tail(kind.as_bytes()),
        tail(id.as_bytes()),
        tail(did.as_bytes()),
    );
    [
        root.to_vec(),
        word(128),
        word(128 + t1.len()),
        word(128 + t1.len() + t2.len()),
        t1,
        t2,
        t3,
    ]
    .concat()
}

/// attest((bytes32 schema, (address recipient, uint64 expirationTime, bool revocable, bytes32 refUID, bytes data, uint256 value)))
pub fn eas_attest_call(schema: &[u8; 32], recipient: &[u8; 20], data: &[u8]) -> Vec<u8> {
    let inner = [
        word_addr(recipient),
        word(0),
        word(1),
        vec![0u8; 32],
        word(6 * 32),
        word(0),
        tail(data),
    ]
    .concat();
    [
        selector("attest((bytes32,(address,uint64,bool,bytes32,bytes,uint256)))").to_vec(),
        word(32),
        schema.to_vec(),
        word(64),
        inner,
    ]
    .concat()
}

/// keccak256(abi.encodePacked(schema, resolver, revocable)), as EAS computes it.
pub fn eas_schema_uid(schema: &str, resolver: &[u8; 20], revocable: bool) -> [u8; 32] {
    keccak(&[schema.as_bytes(), resolver, &[revocable as u8]].concat())
}

pub struct Attestation {
    pub uid: [u8; 32],
    pub schema: [u8; 32],
    pub time: u64,
    pub revocation_time: u64,
    pub attester: [u8; 20],
    pub data: Vec<u8>,
}

fn small(w: &[u8]) -> Result<u64, String> {
    if w.len() != 32 || w[..24].iter().any(|b| *b != 0) {
        return Err("ABI word out of range".into());
    }
    Ok(u64::from_be_bytes(w[24..].try_into().unwrap()))
}

pub fn decode_attestation(ret: &[u8]) -> Result<Attestation, String> {
    let e = || "getAttestation returned a malformed tuple".to_string();
    let off = small(ret.get(..32).ok_or_else(e)?)? as usize;
    let t = ret.get(off..).ok_or_else(e)?;
    let w = |i: usize| t.get(i * 32..(i + 1) * 32).ok_or_else(e);
    let doff = small(w(9)?)? as usize;
    let len = small(t.get(doff..doff + 32).ok_or_else(e)?)? as usize;
    Ok(Attestation {
        uid: w(0)?.try_into().unwrap(),
        schema: w(1)?.try_into().unwrap(),
        time: small(w(2)?)?,
        revocation_time: small(w(4)?)?,
        attester: w(7)?[12..].try_into().unwrap(),
        data: t.get(doff + 32..doff + 32 + len).ok_or_else(e)?.to_vec(),
    })
}

pub fn anchored_topic() -> String {
    ahex(&keccak(b"Anchored(address,bytes32)"))
}

pub fn attested_topic() -> String {
    ahex(&keccak(b"Attested(address,address,bytes32,bytes32)"))
}

pub(crate) fn lc(v: &Value) -> String {
    v.as_str().unwrap_or("").to_ascii_lowercase()
}

/// An address as a 32-byte log topic.
pub(crate) fn pad(a: &[u8; 20]) -> String {
    format!("0x{:0>64}", hex::encode(a))
}

// --- publisher -------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvmConfig {
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub chain_id: Option<u64>,
    /// Literal URL or `env:NAME`. Never stored in receipts, logs or errors.
    #[serde(default)]
    pub rpc_url: Option<String>,
    #[serde(default = "calldata")]
    pub mode: String,
    pub signer: String,
    #[serde(default)]
    pub contract: Option<String>,
    #[serde(default)]
    pub schema_uid: Option<String>,
    #[serde(default = "per_day")]
    pub max_anchors_per_day: u64,
    #[serde(default)]
    pub max_fee_per_day_wei: Option<String>,
    #[serde(default)]
    pub max_fee_per_gas_wei: Option<String>,
    #[serde(default)]
    pub confirmations: Option<u64>,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default = "crate::witness::thirty")]
    pub timeout_secs: u64,
    #[serde(default = "sixty")]
    pub receipt_wait_secs: u64,
}

fn calldata() -> String {
    "calldata".into()
}
pub(crate) fn per_day() -> u64 {
    48
}
pub(crate) fn sixty() -> u64 {
    60
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum EvmMode {
    Calldata,
    Contract,
    Eas,
}

pub struct EvmPublisher {
    pub(crate) name: String,
    pub(crate) chain_id: u64,
    mode: EvmMode,
    contract: Option<[u8; 20]>,
    schema_uid: Option<[u8; 32]>,
    pub(crate) max_per_day: u64,
    pub(crate) max_fee_day: Option<u128>,
    max_fee_per_gas: Option<u128>,
    confirmations: Option<u64>,
    pub(crate) receipt_wait: Duration,
    rpc: Rpc,
    pub(crate) signer: Box<dyn ExternalSigner>,
    /// The sender AnchorLog sees, when it is not the signer (a smart account).
    pub(crate) account: std::sync::OnceLock<[u8; 20]>,
}

fn read(e: RpcError) -> AnchorError {
    AnchorError::Retryable(e.text())
}

fn dec(s: &Option<String>, what: &str) -> Result<Option<u128>, String> {
    s.as_ref()
        .map(|v| {
            v.parse::<u128>()
                .map_err(|_| format!("{what} must be a decimal integer"))
        })
        .transpose()
}

impl EvmPublisher {
    pub fn new(name: &str, cfg: EvmConfig) -> Result<EvmPublisher, String> {
        let preset = match &cfg.preset {
            Some(p) => Some(
                *PRESETS
                    .iter()
                    .find(|x| x.0 == p)
                    .ok_or("unknown chain preset")?,
            ),
            None => None,
        };
        let chain_id = cfg
            .chain_id
            .or(preset.map(|p| p.1))
            .ok_or("chain_id or preset is required")?;
        if preset.is_some_and(|p| p.1 != chain_id) {
            return Err("chain_id does not match the preset".into());
        }
        let rpc_url = match &cfg.rpc_url {
            Some(u) => resolve_ref(u)?,
            None => preset
                .and_then(|p| p.2)
                .ok_or("rpc_url is required for this chain")?
                .to_string(),
        };
        let mode = match cfg.mode.as_str() {
            "calldata" => EvmMode::Calldata,
            "contract" => EvmMode::Contract,
            "eas" => EvmMode::Eas,
            _ => return Err("mode must be calldata, contract or eas".into()),
        };
        let contract = match (&cfg.contract, mode) {
            (Some(c), _) => Some(addr(c)?),
            (None, EvmMode::Eas) => preset.and_then(|p| p.3).map(addr).transpose()?,
            _ => None,
        };
        if mode != EvmMode::Calldata && contract.is_none() {
            return Err("contract is required for contract and eas modes".into());
        }
        let schema_uid = cfg.schema_uid.as_deref().map(h32).transpose()?;
        if mode == EvmMode::Eas && schema_uid.is_none() {
            return Err("schema_uid is required for eas mode".into());
        }
        let max_fee_day = dec(&cfg.max_fee_per_day_wei, "max_fee_per_day_wei")?;
        if max_fee_day.is_none() && !TEST_CHAIN_IDS.contains(&chain_id) {
            return Err("max_fee_per_day_wei is required on non-test chains".into());
        }
        let timeout = Duration::from_secs(cfg.timeout_secs);
        Ok(EvmPublisher {
            name: name.into(),
            chain_id,
            mode,
            contract,
            schema_uid,
            max_per_day: cfg.max_anchors_per_day,
            max_fee_day,
            max_fee_per_gas: dec(&cfg.max_fee_per_gas_wei, "max_fee_per_gas_wei")?,
            confirmations: cfg.confirmations,
            receipt_wait: Duration::from_secs(cfg.receipt_wait_secs),
            rpc: Rpc::new(rpc_url, cfg.allow_private, timeout)?,
            signer: from_reference(&cfg.signer, chain_id, timeout)?,
            account: std::sync::OnceLock::new(),
        })
    }

    pub(crate) fn attester(&self) -> [u8; 20] {
        self.account
            .get()
            .copied()
            .unwrap_or_else(|| self.signer.address())
    }

    pub(crate) fn call(&self, method: &str, params: Value) -> Result<Value, AnchorError> {
        self.rpc.call(method, params).map_err(read)
    }

    pub(crate) fn check_chain(&self) -> Result<(), AnchorError> {
        let id = qty(&self.call("eth_chainId", json!([]))?).map_err(AnchorError::Retryable)?;
        if id != u128::from(self.chain_id) {
            return Err(AnchorError::Permanent(format!(
                "RPC reports chain {id}, config says {}",
                self.chain_id
            )));
        }
        Ok(())
    }

    fn tx_receipt(&self, hash: &str) -> Result<Option<Value>, AnchorError> {
        let v = self.call("eth_getTransactionReceipt", json!([hash]))?;
        Ok(if v.is_null() { None } else { Some(v) })
    }

    fn call_data(&self, root: &Root) -> ([u8; 20], Vec<u8>) {
        match self.mode {
            EvmMode::Calldata => (self.signer.address(), [&MAGIC[..], &root.0].concat()),
            EvmMode::Contract => (
                self.contract.unwrap(),
                [&selector("anchor(bytes32)")[..], &root.0].concat(),
            ),
            EvmMode::Eas => {
                // Only the checkpoint digest; the legacy id and DID fields stay empty.
                let data = eas_data(&root.0, "attestix_checkpoint", "", "");
                (
                    self.contract.unwrap(),
                    eas_attest_call(&self.schema_uid.unwrap(), &self.signer.address(), &data),
                )
            }
        }
    }

    fn mode_name(&self) -> &'static str {
        match self.mode {
            EvmMode::Calldata => "calldata",
            EvmMode::Contract => "contract",
            EvmMode::Eas => "eas",
        }
    }

    pub(crate) fn entry(&self, root: &str, state: State, data: &Map<String, Value>) -> Entry {
        Entry {
            instance: self.name.clone(),
            root: root.into(),
            state,
            at: now(),
            data: data.clone(),
        }
    }

    pub(crate) fn receipt(
        &self,
        base: &Receipt,
        d: &Map<String, Value>,
        extra: Map<String, Value>,
        final_: bool,
    ) -> Receipt {
        let mut p = Map::new();
        p.insert("chain_id".into(), json!(self.chain_id));
        p.insert("mode".into(), json!(self.mode_name()));
        p.insert(
            "tx_hash".into(),
            d.get("tx_hash").cloned().unwrap_or(Value::Null),
        );
        p.insert("attester".into(), json!(ahex(&self.attester())));
        if let Some(c) = self.contract {
            p.insert("contract".into(), json!(ahex(&c)));
        }
        if let Some(s) = self.schema_uid {
            p.insert("schema_uid".into(), json!(ahex(&s)));
        }
        p.extend(extra);
        let mut r = base.clone();
        r.proof = p;
        r.status = if final_ { "final" } else { "pending" }.into();
        r.created = rfc3339(now());
        r
    }

    fn is_final(&self, block: u64) -> Result<bool, AnchorError> {
        match self.confirmations {
            Some(c) => Ok(qty(&self.call("eth_blockNumber", json!([]))?)
                .map_err(AnchorError::Retryable)?
                >= u128::from(block + c)),
            None => {
                let b = self.call("eth_getBlockByNumber", json!(["finalized", false]))?;
                Ok(!b.is_null()
                    && qty(&b["number"]).map_err(AnchorError::Retryable)? >= u128::from(block))
            }
        }
    }

    pub(crate) fn finish(
        &self,
        base: &Receipt,
        key: &str,
        d: &Map<String, Value>,
        rcpt: &Value,
        journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        if qty(&rcpt["status"]).ok() != Some(1) {
            let _ = journal.record(self.entry(key, State::Failed, d));
            return Err(AnchorError::Permanent("anchor transaction reverted".into()));
        }
        let block = qty(&rcpt["blockNumber"]).map_err(AnchorError::Retryable)? as u64;
        let mut extra = Map::new();
        extra.insert("block_number".into(), json!(block));
        extra.insert("block_hash".into(), json!(lc(&rcpt["blockHash"])));
        if let Some(c) = self.contract {
            let topic = if self.mode == EvmMode::Eas {
                attested_topic()
            } else {
                anchored_topic()
            };
            let log = rcpt["logs"].as_array().into_iter().flatten().find(|l| {
                lc(&l["address"]) == ahex(&c)
                    && lc(&l["topics"][0]) == topic
                    && (self.mode == EvmMode::Eas || lc(&l["topics"][1]) == pad(&self.attester()))
            });
            let log = log.ok_or_else(|| {
                AnchorError::Permanent("anchor event not found in the receipt".into())
            })?;
            extra.insert(
                "log_index".into(),
                json!(qty(&log["logIndex"]).map_err(AnchorError::Retryable)? as u64),
            );
            if self.mode == EvmMode::Eas {
                extra.insert("attestation_uid".into(), json!(lc(&log["data"])));
            }
        }
        let fin = self.is_final(block)?;
        let receipt = self.receipt(base, d, extra, fin);
        let mut d2 = d.clone();
        d2.insert("receipt".into(), serde_json::to_value(&receipt).unwrap());
        journal
            .record(self.entry(key, if fin { State::Final } else { State::Pending }, &d2))
            .map_err(AnchorError::Retryable)?;
        Ok(if fin {
            Outcome::Final(receipt)
        } else {
            Outcome::Pending(receipt)
        })
    }

    /// (tip, max fee) per gas: twice the base fee plus the tip, within max_fee_per_gas_wei.
    pub(crate) fn fees(&self) -> Result<(u128, u128), AnchorError> {
        let base =
            qty(&self.call("eth_getBlockByNumber", json!(["latest", false]))?["baseFeePerGas"])
                .map_err(AnchorError::Retryable)?;
        let tip = qty(&self.call("eth_maxPriorityFeePerGas", json!([]))?)
            .map_err(AnchorError::Retryable)?;
        let max_fee = base.saturating_mul(2).saturating_add(tip);
        if self.max_fee_per_gas.is_some_and(|cap| max_fee > cap) {
            return Err(AnchorError::Retryable(format!(
                "fee {max_fee} wei/gas is above max_fee_per_gas_wei; skipped this tick"
            )));
        }
        Ok((tip, max_fee))
    }

    /// Send the journalled bytes. Safe to repeat: same bytes, same nonce, same hash.
    fn send(
        &self,
        base: &Receipt,
        key: &str,
        d: &Map<String, Value>,
        journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        let hash = d["tx_hash"].as_str().unwrap_or_default().to_string();
        match self.rpc.call("eth_sendRawTransaction", json!([d["raw"]])) {
            Ok(_) => {}
            Err(RpcError::Node(_, m)) => {
                let m = m.to_ascii_lowercase();
                let known = [
                    "already known",
                    "known transaction",
                    "already imported",
                    "already exists",
                ]
                .iter()
                .any(|k| m.contains(k));
                if !known {
                    if let Some(r) = self.tx_receipt(&hash)? {
                        return self.finish(base, key, d, &r, journal);
                    }
                    let _ = journal.record(self.entry(key, State::Failed, d));
                    return Err(AnchorError::Permanent(format!(
                        "node rejected the anchor transaction: {m}"
                    )));
                }
            }
            Err(RpcError::Net(NetError::NotSent(k))) => {
                return Err(AnchorError::Retryable(format!(
                    "RPC not reached ({k}); will resend the same bytes"
                )))
            }
            Err(e) => {
                journal
                    .record(self.entry(key, State::Submitted, d))
                    .map_err(AnchorError::Retryable)?;
                return Err(AnchorError::Unknown(format!(
                    "{}; will look the transaction up before any resend",
                    e.text()
                )));
            }
        }
        journal
            .record(self.entry(key, State::Submitted, d))
            .map_err(AnchorError::Retryable)?;
        let deadline = Instant::now() + self.receipt_wait;
        loop {
            if let Some(r) = self.tx_receipt(&hash)? {
                return self.finish(base, key, d, &r, journal);
            }
            if Instant::now() >= deadline {
                return Ok(Outcome::Pending(self.receipt(base, d, Map::new(), false)));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

pub(crate) fn journal_receipt(e: &Entry) -> Result<Receipt, AnchorError> {
    serde_json::from_value(e.data.get("receipt").cloned().unwrap_or(Value::Null))
        .map_err(|_| AnchorError::Permanent("journal receipt is corrupt".into()))
}

impl AnchorPublisher for EvmPublisher {
    fn describe(&self) -> Description {
        let mut params = std::collections::BTreeMap::new();
        params.insert("chain_id".into(), self.chain_id.to_string());
        params.insert("mode".into(), self.mode_name().into());
        params.insert("attester".into(), ahex(&self.signer.address()));
        if let Some(c) = self.contract {
            params.insert("contract".into(), ahex(&c));
        }
        Description {
            provider: "evm".into(),
            instance: self.name.clone(),
            params,
            needs: Needs {
                key: true,
                funds: true,
                account: false,
            },
            offline_verify: false,
        }
    }

    fn publish(
        &self,
        cp: &PublicCheckpoint,
        journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        // Anchor SHA-256 of the checkpoint body (origin, size, root).
        let root = Root(cp.digest);
        let key = cp.key();
        let tmpl = Receipt::new("evm", &self.name, cp, false, Map::new());
        self.check_chain()?;
        if let Some(e) = journal.latest(&self.name, &key) {
            match e.state {
                State::Final => return journal_receipt(&e).map(Outcome::Final),
                State::Failed => {}
                // Look up by hash before doing anything; resend only the same bytes.
                _ => {
                    if let Some(r) =
                        self.tx_receipt(e.data["tx_hash"].as_str().unwrap_or_default())?
                    {
                        return self.finish(&tmpl, &key, &e.data, &r, journal);
                    }
                    return self.send(&tmpl, &key, &e.data, journal);
                }
            }
        }
        let (count, spent) = spend(journal, &self.name, now() - 86_400);
        if count >= self.max_per_day {
            return Err(AnchorError::BudgetExceeded(format!(
                "{count} anchors in 24 h reaches max_anchors_per_day"
            )));
        }
        let from = self.signer.address();
        let (to, data) = self.call_data(&root);
        let nonce = qty(&self.call("eth_getTransactionCount", json!([ahex(&from), "pending"]))?)
            .map_err(AnchorError::Retryable)? as u64;
        let (tip, max_fee) = self.fees()?;
        let call = json!({"from": ahex(&from), "to": ahex(&to), "data": ahex(&data)});
        let est =
            qty(&self.call("eth_estimateGas", json!([call]))?).map_err(AnchorError::Retryable)?;
        let gas = (est * 6 / 5 + 1) as u64;
        let cost = u128::from(gas).saturating_mul(max_fee);
        if self
            .max_fee_day
            .is_some_and(|cap| spent.saturating_add(cost) > cap)
        {
            return Err(AnchorError::BudgetExceeded(format!(
                "worst-case fee {cost} wei would pass max_fee_per_day_wei"
            )));
        }
        let tx = Tx {
            chain_id: self.chain_id,
            nonce,
            tip,
            max_fee,
            gas,
            to,
            data,
        };
        let sig = self
            .signer
            .secp256k1_sign(tx.sighash())
            .map_err(AnchorError::Permanent)?;
        let raw = tx.signed(&sig);
        let mut d = Map::new();
        d.insert("raw".into(), json!(ahex(&raw)));
        d.insert("tx_hash".into(), json!(ahex(&keccak(&raw))));
        d.insert("nonce".into(), json!(nonce));
        d.insert("max_cost_wei".into(), json!(cost.to_string()));
        journal
            .record(self.entry(&key, State::Prepared, &d))
            .map_err(AnchorError::Retryable)?;
        self.send(&tmpl, &key, &d, journal)
    }

    fn refresh(
        &self,
        pending: &Receipt,
        journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        let note = pending
            .checkpoint
            .as_deref()
            .ok_or_else(|| AnchorError::Permanent("receipt has no checkpoint".into()))?;
        let key = hex::encode(
            crate::note::parse(note)
                .map_err(|(_, m)| AnchorError::Permanent(m))?
                .1
                .digest(),
        );
        self.check_chain()?;
        let hash = pending
            .proof_str("tx_hash")
            .map_err(AnchorError::Permanent)?;
        let d = journal
            .latest(&self.name, &key)
            .map(|e| e.data)
            .unwrap_or_else(|| {
                let mut m = Map::new();
                m.insert("tx_hash".into(), json!(hash));
                m
            });
        match self.tx_receipt(hash)? {
            Some(r) => self.finish(pending, &key, &d, &r, journal),
            None => Err(AnchorError::Retryable("transaction not found (dropped or reorged); the next publish resends the same bytes".into())),
        }
    }
}

// --- verifier --------------------------------------------------------------------

enum VErr {
    Down(String),
    Fail(Status, String),
}

fn down(e: RpcError) -> VErr {
    VErr::Down(e.text())
}

fn fail(s: Status, m: &str) -> VErr {
    VErr::Fail(s, m.into())
}

const CALLDATA_KEYS: &[&str] = &[
    "chain_id",
    "mode",
    "tx_hash",
    "attester",
    "block_number",
    "block_hash",
];
const CONTRACT_KEYS: &[&str] = &[
    "chain_id",
    "mode",
    "tx_hash",
    "attester",
    "block_number",
    "block_hash",
    "contract",
    "log_index",
];
const EAS_KEYS: &[&str] = &[
    "chain_id",
    "mode",
    "tx_hash",
    "attester",
    "block_number",
    "block_hash",
    "contract",
    "log_index",
    "schema_uid",
    "attestation_uid",
];

/// `digest` is the anchored value: SHA-256 of the checkpoint body, or the
/// artifact hash for legacy anchors.
pub fn verify(r: &Receipt, digest: &[u8; 32], trust: &Trust, offline: bool) -> Verification {
    let Ok(chain_id) = r.proof_u64("chain_id") else {
        return Verification::of(r, Mode::Online, Status::Invalid, "proof.chain_id missing");
    };
    let Some(chain) = trust.chain(chain_id) else {
        return Verification::of(
            r,
            Mode::Online,
            Status::Untrusted,
            "chain is not in the trust file",
        );
    };
    if offline {
        return Verification::of(
            r,
            Mode::Offline,
            Status::Unavailable,
            "EVM receipts verify online, against an RPC you choose",
        );
    }
    let on = |s, d: &str| Verification::of(r, Mode::Online, s, d);
    let Some(url) = chain
        .rpc_url
        .clone()
        .or_else(|| std::env::var(format!("ATTESTIX_ANCHOR_RPC_{chain_id}")).ok())
    else {
        return on(
            Status::Unavailable,
            "no RPC configured for this chain in the trust file",
        );
    };
    let rpc = match resolve_ref(&url)
        .and_then(|u| Rpc::new(u, chain.allow_private, Duration::from_secs(30)))
    {
        Ok(rpc) => rpc,
        Err(e) => return on(Status::Unavailable, &e),
    };
    match verify_online(r, digest, chain, &rpc) {
        Ok(v) => v,
        Err(VErr::Down(m)) => on(Status::Unavailable, &m),
        Err(VErr::Fail(s, m)) => on(s, &m),
    }
}

/// Highest block that counts as final under the verifier's rule.
fn final_block(rpc: &Rpc, confirmations: Option<u64>) -> Result<Option<u64>, VErr> {
    match confirmations {
        Some(c) => Ok((qty(&rpc.call("eth_blockNumber", json!([])).map_err(down)?)
            .map_err(VErr::Down)? as u64)
            .checked_sub(c)),
        None => {
            let b = rpc
                .call("eth_getBlockByNumber", json!(["finalized", false]))
                .map_err(down)?;
            if b.is_null() {
                return Ok(None);
            }
            Ok(Some(qty(&b["number"]).map_err(VErr::Down)? as u64))
        }
    }
}

struct TxFacts {
    from: String,
    to: String,
    input: String,
    block: u64,
    ts: i64,
    logs: Vec<Value>,
}

fn tx_facts(r: &Receipt, rpc: &Rpc) -> Result<Option<TxFacts>, VErr> {
    let Some(hash) = r.proof.get("tx_hash").and_then(Value::as_str) else {
        return Ok(None);
    };
    let tx = rpc
        .call("eth_getTransactionByHash", json!([hash]))
        .map_err(down)?;
    if tx.is_null() {
        let s = if r.status == "pending" {
            Status::Pending
        } else {
            Status::Invalid
        };
        return Err(fail(s, "transaction not found on this chain"));
    }
    let rc = rpc
        .call("eth_getTransactionReceipt", json!([hash]))
        .map_err(down)?;
    if rc.is_null() {
        return Err(fail(Status::Pending, "transaction not yet mined"));
    }
    if qty(&rc["status"]).ok() != Some(1) {
        return Err(fail(Status::Invalid, "transaction reverted"));
    }
    let block = qty(&rc["blockNumber"]).map_err(VErr::Down)? as u64;
    if r.proof
        .get("block_number")
        .is_some_and(|b| b.as_u64() != Some(block))
    {
        return Err(fail(
            Status::Invalid,
            "block number does not match (reorg?)",
        ));
    }
    let bh = lc(&rc["blockHash"]);
    if r.proof
        .get("block_hash")
        .is_some_and(|b| b.as_str() != Some(bh.as_str()))
    {
        return Err(fail(Status::Invalid, "block hash does not match (reorg?)"));
    }
    let b = rpc
        .call("eth_getBlockByNumber", json!([hexq(block.into()), false]))
        .map_err(down)?;
    if lc(&b["hash"]) != bh {
        return Err(fail(Status::Invalid, "block is no longer canonical"));
    }
    let from = lc(&tx["from"]);
    // Contract mode: the attester is the Anchored event's sender (an EOA or a smart
    // account sent through a bundler), checked against the log, not tx.from.
    if r.proof.get("mode").and_then(Value::as_str) != Some("contract")
        && r.proof
            .get("attester")
            .is_some_and(|a| a.as_str() != Some(from.as_str()))
    {
        return Err(fail(
            Status::Invalid,
            "attester is not the transaction sender",
        ));
    }
    Ok(Some(TxFacts {
        from,
        to: lc(&tx["to"]),
        input: lc(&tx["input"]),
        block,
        ts: qty(&b["timestamp"]).map_err(VErr::Down)? as i64,
        logs: rc["logs"].as_array().cloned().unwrap_or_default(),
    }))
}

fn trusted_attester(chain: &TrustedChain, who: &str, t: i64) -> bool {
    chain.attesters.iter().any(|a| {
        a.address.eq_ignore_ascii_case(who)
            && valid_at(&a.valid_from, &a.valid_to, t).unwrap_or(false)
    })
}

fn verify_online(
    r: &Receipt,
    digest: &[u8; 32],
    chain: &TrustedChain,
    rpc: &Rpc,
) -> Result<Verification, VErr> {
    let id = qty(&rpc.call("eth_chainId", json!([])).map_err(down)?).map_err(VErr::Down)?;
    if id != u128::from(chain.chain_id) {
        return Err(VErr::Down(format!(
            "RPC reports chain {id}, receipt is for chain {}",
            chain.chain_id
        )));
    }
    let root = Root(*digest);
    let mode = r.proof_str("mode").map_err(|e| fail(Status::Invalid, &e))?;
    let keys = match mode {
        "calldata" => CALLDATA_KEYS,
        "contract" => CONTRACT_KEYS,
        "eas" => EAS_KEYS,
        _ => return Err(fail(Status::Unsupported, "unknown evm mode")),
    };
    if r.proof.keys().any(|k| !keys.contains(&k.as_str())) {
        return Err(fail(
            Status::Invalid,
            "proof has fields that do not belong to this mode",
        ));
    }
    let fb = final_block(rpc, chain.confirmations)?;
    let facts = tx_facts(r, rpc)?;
    let ok = |t: i64, block: Option<u64>| -> Verification {
        let src = match block {
            Some(b) => format!("evm chain {} block {b}", chain.chain_id),
            None => format!("evm chain {} attestation time", chain.chain_id),
        };
        let detail = if r.provider == "legacy_eas" {
            "legacy EAS anchor (published ids in clear)"
        } else {
            "on chain"
        };
        Verification::of(r, Mode::Online, Status::Verified, detail).at(rfc3339(t), src)
    };
    if mode == "eas" {
        return verify_eas(r, chain, rpc, &root, fb, facts.as_ref()).map(|(t, b)| ok(t, b));
    }
    let Some(f) = facts else {
        return Err(if r.status == "pending" {
            fail(Status::Pending, "not yet included in a transaction")
        } else {
            fail(Status::Invalid, "proof.tx_hash missing")
        });
    };
    let who = if mode == "contract" {
        r.proof_str("attester")
            .map_err(|e| fail(Status::Invalid, &e))?
            .to_ascii_lowercase()
    } else {
        f.from.clone()
    };
    if !trusted_attester(chain, &who, f.ts) {
        return Err(fail(
            Status::Untrusted,
            "sender is not a trusted attester at that block time",
        ));
    }
    if mode == "calldata" {
        if f.to != f.from || f.input != ahex(&[&MAGIC[..], &root.0].concat()) {
            return Err(fail(Status::Invalid, "transaction data is not this root"));
        }
    } else {
        let c = r
            .proof_str("contract")
            .map_err(|e| fail(Status::Invalid, &e))?
            .to_ascii_lowercase();
        if !chain.anchor_log.iter().any(|a| a.eq_ignore_ascii_case(&c)) {
            return Err(fail(
                Status::Untrusted,
                "AnchorLog contract is not in the trust file",
            ));
        }
        let want = [
            anchored_topic(),
            format!("0x{:0>64}", who.trim_start_matches("0x")),
            ahex(&root.0),
        ];
        let idx = r.proof.get("log_index").and_then(Value::as_u64);
        let found = f.logs.iter().any(|l| {
            let topics: Vec<String> = l["topics"]
                .as_array()
                .into_iter()
                .flatten()
                .map(lc)
                .collect();
            lc(&l["address"]) == c
                && topics == want
                && qty(&l["logIndex"]).ok().map(|i| i as u64) == idx
        });
        if !found {
            return Err(fail(
                Status::Invalid,
                "no Anchored event for this root from the contract",
            ));
        }
    }
    if fb.map_or(true, |fb| f.block > fb) {
        return Err(fail(Status::Pending, "block is not final yet"));
    }
    Ok(ok(f.ts, Some(f.block)))
}

fn verify_eas(
    r: &Receipt,
    chain: &TrustedChain,
    rpc: &Rpc,
    root: &Root,
    fb: Option<u64>,
    f: Option<&TxFacts>,
) -> Result<(i64, Option<u64>), VErr> {
    let c = r
        .proof_str("contract")
        .map_err(|e| fail(Status::Invalid, &e))?
        .to_ascii_lowercase();
    let schemas: Vec<String> = chain
        .eas
        .iter()
        .filter(|e| e.contract.eq_ignore_ascii_case(&c))
        .map(|e| e.schema_uid.to_ascii_lowercase())
        .collect();
    if schemas.is_empty() {
        return Err(fail(
            Status::Untrusted,
            "EAS contract is not in the trust file",
        ));
    }
    let Some(uid) = r.proof.get("attestation_uid").and_then(Value::as_str) else {
        return Err(fail(Status::Pending, "attestation uid not known yet"));
    };
    let uid_b = h32(uid).map_err(|e| fail(Status::Invalid, &e))?;
    let data = ahex(&[&selector("getAttestation(bytes32)")[..], &uid_b].concat());
    let get = |tag: String| -> Result<Attestation, VErr> {
        let ret = rpc
            .call("eth_call", json!([{"to": c, "data": data}, tag]))
            .map_err(down)?;
        decode_attestation(&unhex(ret.as_str().unwrap_or("")).map_err(VErr::Down)?)
            .map_err(|e| fail(Status::Invalid, &e))
    };
    let Some(fb) = fb else {
        return Err(fail(Status::Pending, "no final block yet"));
    };
    let a = get(hexq(fb.into()))?;
    if a.uid == [0u8; 32] {
        let latest = get("latest".into())?;
        return Err(if latest.uid != [0u8; 32] {
            fail(Status::Pending, "attestation is not final yet")
        } else {
            fail(Status::Invalid, "attestation not found")
        });
    }
    if a.uid != uid_b {
        return Err(fail(
            Status::Invalid,
            "EAS returned a different attestation",
        ));
    }
    let schema = ahex(&a.schema);
    if r.proof
        .get("schema_uid")
        .is_some_and(|s| s.as_str().map(str::to_ascii_lowercase) != Some(schema.clone()))
    {
        return Err(fail(
            Status::Invalid,
            "schema does not match the attestation",
        ));
    }
    if !schemas.contains(&schema) {
        return Err(fail(
            Status::Untrusted,
            "attestation schema is not in the trust file",
        ));
    }
    let attester = ahex(&a.attester);
    if r.proof
        .get("attester")
        .is_some_and(|s| s.as_str().map(str::to_ascii_lowercase) != Some(attester.clone()))
    {
        return Err(fail(
            Status::Invalid,
            "attester does not match the attestation",
        ));
    }
    if !trusted_attester(chain, &attester, a.time as i64) {
        return Err(fail(
            Status::Untrusted,
            "attester is not trusted at the attestation time",
        ));
    }
    if a.revocation_time != 0 {
        return Err(fail(Status::Invalid, "attestation was revoked"));
    }
    if a.data.get(..32) != Some(&root.0[..]) {
        return Err(fail(Status::Invalid, "attestation data is not this root"));
    }
    if let Some(f) = f {
        let idx = r.proof.get("log_index").and_then(Value::as_u64);
        let logged = f.logs.iter().any(|l| {
            lc(&l["address"]) == c
                && lc(&l["topics"][0]) == attested_topic()
                && lc(&l["data"]) == uid.to_ascii_lowercase()
                && (idx.is_none() || qty(&l["logIndex"]).ok().map(|i| i as u64) == idx)
        });
        if f.to != c || !logged {
            return Err(fail(
                Status::Invalid,
                "transaction did not create this attestation",
            ));
        }
        return Ok((a.time as i64, Some(f.block)));
    }
    Ok((a.time as i64, None))
}

/// Read an entry of the legacy `anchors.json` as a receipt, so old anchors keep
/// verifying. `tx_hash` is normalised to 0x; a uid alone is enough if the file is lost.
pub fn legacy_receipt(entry: &Value) -> Result<Receipt, String> {
    let s = |k: &str| entry.get(k).and_then(Value::as_str);
    let root = s("artifact_hash")
        .ok_or("artifact_hash missing")?
        .to_ascii_lowercase();
    Root::from_hex(&root)?;
    let uid = s("attestation_uid")
        .ok_or("attestation_uid missing")?
        .to_ascii_lowercase();
    h32(&uid)?;
    let chain_id = entry
        .get("chain_id")
        .and_then(Value::as_u64)
        .ok_or("chain_id missing")?;
    let contract = match s("eas_contract") {
        Some(c) => c.to_ascii_lowercase(),
        None if chain_id == 8453 || chain_id == 84532 => OP_STACK_EAS.to_ascii_lowercase(),
        None => return Err("eas_contract is required outside Base".into()),
    };
    addr(&contract)?;
    let mut p = Map::new();
    p.insert("chain_id".into(), json!(chain_id));
    p.insert("mode".into(), json!("eas"));
    p.insert("contract".into(), json!(contract));
    p.insert("attestation_uid".into(), json!(uid));
    if let Some(v) = s("schema_uid") {
        p.insert(
            "schema_uid".into(),
            json!(ahex(&h32(&format!("0x{}", v.trim_start_matches("0x")))?)),
        );
    }
    if let Some(v) = s("tx_hash") {
        let t = format!("0x{}", v.trim_start_matches("0x").to_ascii_lowercase());
        h32(&t)?;
        p.insert("tx_hash".into(), json!(t));
    }
    if let Some(v) = s("attester") {
        p.insert("attester".into(), json!(ahex(&addr(v)?)));
    }
    if let Some(v) = entry.get("block_number").and_then(Value::as_u64) {
        p.insert("block_number".into(), json!(v));
    }
    Ok(Receipt {
        receipt_type: RECEIPT_TYPE.into(),
        provider: "legacy_eas".into(),
        provider_version: 1,
        instance: "legacy".into(),
        root,
        hash_alg: "sha-256".into(),
        checkpoint: None,
        inclusion: None,
        status: "final".into(),
        created: s("anchored_at").unwrap_or("").chars().take(64).collect(),
        proof: p,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rlp_vectors() {
        assert_eq!(rlp_bytes(b"dog"), vec![0x83, b'd', b'o', b'g']);
        assert_eq!(rlp_list(&[]), vec![0xc0]);
        assert_eq!(rlp_u(0), vec![0x80]);
        assert_eq!(rlp_u(15), vec![0x0f]);
        assert_eq!(rlp_u(1024), vec![0x82, 0x04, 0x00]);
        let long = vec![b'a'; 56];
        assert_eq!(&rlp_bytes(&long)[..2], &[0xb8, 56]);
        assert_eq!(
            selector("transfer(address,uint256)"),
            [0xa9, 0x05, 0x9c, 0xbb]
        );
    }

    #[test]
    fn eas_abi_round_trip() {
        // A getAttestation return built by hand: offset, 10 head words, data tail.
        let mut t = vec![];
        t.extend([1u8; 32]);
        t.extend([2u8; 32]);
        t.extend(word(1_700_000_000));
        t.extend(word(0));
        t.extend(word(0));
        t.extend([0u8; 32]);
        t.extend(word_addr(&[3u8; 20]));
        t.extend(word_addr(&[4u8; 20]));
        t.extend(word(1));
        t.extend(word(320));
        t.extend(tail(&eas_data(&[9u8; 32], "anchor_tick", "", "did:key:z")));
        let ret = [word(32), t].concat();
        let a = decode_attestation(&ret).unwrap();
        assert_eq!(
            (a.uid, a.schema, a.time, a.attester),
            ([1u8; 32], [2u8; 32], 1_700_000_000, [4u8; 20])
        );
        assert_eq!(&a.data[..32], &[9u8; 32]);
        assert!(decode_attestation(&ret[..100]).is_err());
        let call = eas_attest_call(&[2u8; 32], &[3u8; 20], &[0xaa; 5]);
        assert_eq!(
            &call[..4],
            &selector("attest((bytes32,(address,uint64,bool,bytes32,bytes,uint256)))")
        );
        assert_eq!(call.len(), 4 + 32 * 3 + 32 * 6 + 32 + 32);
    }

    #[test]
    fn legacy_entries_normalise() {
        let e = json!({"artifact_hash": "ab".repeat(32), "attestation_uid": format!("0x{}", "cd".repeat(32)), "chain_id": 84532,
                       "tx_hash": "ef".repeat(32), "attester": "0xF39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "schema_uid": format!("0x{}", "11".repeat(32)), "block_number": 7});
        let r = legacy_receipt(&e).unwrap();
        assert_eq!(r.proof["tx_hash"], json!(format!("0x{}", "ef".repeat(32))));
        assert_eq!(
            r.proof["contract"],
            json!(OP_STACK_EAS.to_ascii_lowercase())
        );
        assert!(Receipt::parse(&r.to_json()).is_ok());
        assert!(legacy_receipt(
            &json!({"artifact_hash": "ab".repeat(32), "attestation_uid": "0x00", "chain_id": 1})
        )
        .is_err());
        assert!(legacy_receipt(&json!({"artifact_hash": "ab".repeat(32), "attestation_uid": format!("0x{}", "cd".repeat(32)), "chain_id": 1})).is_err());
    }
}
