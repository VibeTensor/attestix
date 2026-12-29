//! ERC-4337 publisher (cargo feature `erc4337`): `AnchorLog.anchor(root)` called
//! through `SimpleAccount.execute`, sent to a bundler as an EntryPoint v0.7
//! UserOperation, gas optionally sponsored by an ERC-7677 paymaster.
//!
//! Receipts are plain evm contract-mode receipts whose attester is the smart
//! account (AnchorLog's `Anchored(sender, root)`), so the generic evm verifier
//! checks them and this module can be removed without breaking any receipt. The
//! userOpHash stays in the journal. Bundler and paymaster URLs are config (`env:`
//! refs, SSRF guard) and never reach receipts, logs or errors.
//!
//! One op per root: its nonce key is the first 24 bytes of the anchored digest, so
//! the EntryPoint itself refuses a second op for a root once one has landed.

use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::evm::{
    addr, ahex, hexq, journal_receipt, lc, qty, selector, tail, unhex, word, word_addr, EvmConfig,
    EvmPublisher,
};
use crate::journal::{spend, Journal, State};
use crate::net::{resolve_ref, NetError, Rpc, RpcError};
use crate::provider::*;
use crate::receipt::*;
use crate::signer::keccak;

/// EntryPoint v0.7 (eth-infinitism release v0.7.0).
pub const ENTRY_POINT: &str = "0x0000000071727de22e5e9d8baf0edac6f37da032";
/// Valid shape (low s, v = 28) so SimpleAccount's ECDSA.recover returns during estimation.
const DUMMY_SIG: &str = "0xfffffffffffffffffffffffffffffff0000000000000000000000000000000007aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1c";
const GAS_FIELDS: &[&str] = &[
    "preVerificationGas",
    "verificationGasLimit",
    "callGasLimit",
    "paymasterVerificationGasLimit",
    "paymasterPostOpGasLimit",
];

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Erc4337Config {
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub chain_id: Option<u64>,
    #[serde(default)]
    pub rpc_url: Option<String>,
    pub bundler_url: String,
    #[serde(default)]
    pub paymaster_url: Option<String>,
    #[serde(default)]
    pub paymaster_context: Map<String, Value>,
    pub signer: String,
    pub anchor_log: String,
    pub factory: String,
    #[serde(default)]
    pub salt: u64,
    #[serde(default)]
    pub max_anchors_per_day: Option<u64>,
    #[serde(default)]
    pub max_fee_per_day_wei: Option<String>,
    #[serde(default)]
    pub max_fee_per_gas_wei: Option<String>,
    #[serde(default)]
    pub confirmations: Option<u64>,
    #[serde(default)]
    pub allow_private: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub receipt_wait_secs: Option<u64>,
}

pub struct Erc4337Publisher {
    evm: EvmPublisher,
    bundler: Rpc,
    paymaster: Option<Rpc>,
    context: Value,
    factory: [u8; 20],
    anchor_log: [u8; 20],
    salt: u64,
}

fn read(e: RpcError) -> AnchorError {
    AnchorError::Retryable(e.text())
}

fn w128(n: u128) -> Vec<u8> {
    [[0u8; 16], n.to_be_bytes()].concat()
}

fn present(op: &Map<String, Value>, k: &str) -> bool {
    op.get(k).and_then(Value::as_str).is_some_and(|v| v != "0x")
}

/// The v0.7 userOpHash: keccak(abi.encode(keccak(pack(op)), entryPoint, chainId)),
/// from the bundler-RPC (unpacked) form of the op.
pub fn user_op_hash(op: &Map<String, Value>, chain_id: u64) -> Result<[u8; 32], String> {
    let g = |k: &str| op.get(k).map_or(Ok(0), qty);
    let b = |k: &str| op.get(k).and_then(Value::as_str).map_or(Ok(vec![]), unhex);
    let n = op
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or("op.nonce missing")?;
    let mut nonce = [0u8; 32];
    hex::decode_to_slice(
        format!("{:0>64}", n.strip_prefix("0x").ok_or("nonce needs 0x")?),
        &mut nonce,
    )
    .map_err(|_| "bad nonce")?;
    let init = if present(op, "factory") {
        [b("factory")?, b("factoryData")?].concat()
    } else {
        vec![]
    };
    let pnd = if present(op, "paymaster") {
        [
            b("paymaster")?,
            g("paymasterVerificationGasLimit")?.to_be_bytes().to_vec(),
            g("paymasterPostOpGasLimit")?.to_be_bytes().to_vec(),
            b("paymasterData")?,
        ]
        .concat()
    } else {
        vec![]
    };
    let sender = addr(
        op.get("sender")
            .and_then(Value::as_str)
            .ok_or("op.sender missing")?,
    )?;
    let packed = [
        word_addr(&sender),
        nonce.to_vec(),
        keccak(&init).to_vec(),
        keccak(&b("callData")?).to_vec(),
        [
            g("verificationGasLimit")?.to_be_bytes(),
            g("callGasLimit")?.to_be_bytes(),
        ]
        .concat(),
        w128(g("preVerificationGas")?),
        [
            g("maxPriorityFeePerGas")?.to_be_bytes(),
            g("maxFeePerGas")?.to_be_bytes(),
        ]
        .concat(),
        keccak(&pnd).to_vec(),
    ]
    .concat();
    Ok(keccak(
        &[
            keccak(&packed).to_vec(),
            word_addr(&addr(ENTRY_POINT)?),
            w128(chain_id.into()),
        ]
        .concat(),
    ))
}

fn merge(op: &mut Map<String, Value>, from: &Value, keys: &[&str]) {
    for k in keys {
        if let Some(v) = from.get(*k).filter(|v| !v.is_null()) {
            op.insert((*k).into(), v.clone());
        }
    }
}

impl Erc4337Publisher {
    pub fn new(name: &str, c: Erc4337Config) -> Result<Erc4337Publisher, String> {
        let timeout = c.timeout_secs.unwrap_or(30);
        let evm = EvmPublisher::new(
            name,
            EvmConfig {
                preset: c.preset,
                chain_id: c.chain_id,
                rpc_url: c.rpc_url,
                mode: "contract".into(),
                signer: c.signer,
                contract: Some(c.anchor_log.clone()),
                schema_uid: None,
                max_anchors_per_day: c.max_anchors_per_day.unwrap_or(48),
                max_fee_per_day_wei: c.max_fee_per_day_wei,
                max_fee_per_gas_wei: c.max_fee_per_gas_wei,
                confirmations: c.confirmations,
                allow_private: c.allow_private,
                timeout_secs: timeout,
                receipt_wait_secs: c.receipt_wait_secs.unwrap_or(60),
            },
        )?;
        let rpc = |u: &str| {
            resolve_ref(u).and_then(|u| Rpc::new(u, c.allow_private, Duration::from_secs(timeout)))
        };
        Ok(Erc4337Publisher {
            evm,
            bundler: rpc(&c.bundler_url)?,
            paymaster: c.paymaster_url.as_deref().map(rpc).transpose()?,
            context: Value::Object(c.paymaster_context),
            factory: addr(&c.factory)?,
            anchor_log: addr(&c.anchor_log)?,
            salt: c.salt,
        })
    }

    fn bcall(&self, m: &str, p: Value) -> Result<Value, AnchorError> {
        self.bundler.call(m, p).map_err(read)
    }

    fn check_bundler(&self) -> Result<(), AnchorError> {
        let id = qty(&self.bcall("eth_chainId", json!([]))?).map_err(AnchorError::Retryable)?;
        if id != u128::from(self.evm.chain_id) {
            return Err(AnchorError::Permanent(format!(
                "bundler reports chain {id}, config says {}",
                self.evm.chain_id
            )));
        }
        let eps = self.bcall("eth_supportedEntryPoints", json!([]))?;
        if !eps
            .as_array()
            .into_iter()
            .flatten()
            .any(|e| lc(e) == ENTRY_POINT)
        {
            return Err(AnchorError::Permanent(
                "bundler does not support EntryPoint v0.7".into(),
            ));
        }
        Ok(())
    }

    /// The counterfactual SimpleAccount for (owner, salt), from the factory.
    fn account(&self) -> Result<[u8; 20], AnchorError> {
        if let Some(a) = self.evm.account.get() {
            return Ok(*a);
        }
        let data = [
            selector("getAddress(address,uint256)").to_vec(),
            word_addr(&self.evm.signer.address()),
            word(self.salt as usize),
        ]
        .concat();
        let ret = self.evm.call(
            "eth_call",
            json!([{"to": ahex(&self.factory), "data": ahex(&data)}, "latest"]),
        )?;
        let w = unhex(ret.as_str().unwrap_or("")).map_err(AnchorError::Retryable)?;
        let a: [u8; 20] = w
            .get(12..32)
            .and_then(|s| s.try_into().ok())
            .filter(|a| *a != [0u8; 20])
            .ok_or_else(|| AnchorError::Permanent("factory returned no account address".into()))?;
        let _ = self.evm.account.set(a);
        Ok(a)
    }

    /// Sequence number of the account's nonce key for this root (EntryPoint.getNonce).
    fn nonce_seq(&self, account: &[u8; 20], key: &str) -> Result<u64, AnchorError> {
        let data = [
            selector("getNonce(address,uint192)").to_vec(),
            word_addr(account),
            vec![0u8; 8],
            hex::decode(&key[..48]).unwrap_or_default(),
        ]
        .concat();
        let ret = self.evm.call(
            "eth_call",
            json!([{"to": ENTRY_POINT, "data": ahex(&data)}, "latest"]),
        )?;
        let w = unhex(ret.as_str().unwrap_or("")).map_err(AnchorError::Retryable)?;
        w.get(24..32)
            .map(|s| u64::from_be_bytes(s.try_into().unwrap()))
            .ok_or_else(|| AnchorError::Retryable("EntryPoint getNonce returned nothing".into()))
    }

    fn op_receipt(&self, hash: &str) -> Result<Option<Value>, AnchorError> {
        let v = self.bcall("eth_getUserOperationReceipt", json!([hash]))?;
        Ok(if v.is_null() { None } else { Some(v) })
    }

    /// Fill gas through the bundler and paymaster, check the fee budget, sign.
    fn build_op(
        &self,
        root: &Root,
        account: &[u8; 20],
        key: &str,
        seq: u64,
        spent: u128,
    ) -> Result<(Map<String, Value>, [u8; 32], u128), AnchorError> {
        let (tip, max_fee) = self.evm.fees()?;
        let anchor = [&selector("anchor(bytes32)")[..], &root.0].concat();
        let call = [
            selector("execute(address,uint256,bytes)").to_vec(),
            word_addr(&self.anchor_log),
            word(0),
            word(96),
            tail(&anchor),
        ]
        .concat();
        let nonce = format!("{}{seq:016x}", &key[..48]);
        let mut op = Map::new();
        op.insert("sender".into(), json!(ahex(account)));
        let nonce = nonce.trim_start_matches('0');
        op.insert(
            "nonce".into(),
            json!(format!("0x{}", if nonce.is_empty() { "0" } else { nonce })),
        );
        op.insert("callData".into(), json!(ahex(&call)));
        op.insert("maxFeePerGas".into(), json!(hexq(max_fee)));
        op.insert("maxPriorityFeePerGas".into(), json!(hexq(tip)));
        for k in &GAS_FIELDS[..3] {
            op.insert((*k).into(), json!("0x0"));
        }
        op.insert("signature".into(), json!(DUMMY_SIG));
        let code = self
            .evm
            .call("eth_getCode", json!([ahex(account), "latest"]))?;
        if code.as_str().is_none_or(|c| c == "0x") {
            let data = [
                selector("createAccount(address,uint256)").to_vec(),
                word_addr(&self.evm.signer.address()),
                word(self.salt as usize),
            ]
            .concat();
            op.insert("factory".into(), json!(ahex(&self.factory)));
            op.insert("factoryData".into(), json!(ahex(&data)));
        }
        let (ep, chain) = (json!(ENTRY_POINT), json!(hexq(self.evm.chain_id.into())));
        let pm_keys = ["paymaster", "paymasterData"];
        let mut is_final = true;
        if let Some(pm) = &self.paymaster {
            let stub = pm
                .call(
                    "pm_getPaymasterStubData",
                    json!([op, ep, chain, self.context]),
                )
                .map_err(read)?;
            merge(&mut op, &stub, &pm_keys);
            merge(&mut op, &stub, &GAS_FIELDS[3..]);
            is_final = stub["isFinal"] == json!(true);
        }
        let est = self.bcall("eth_estimateUserOperationGas", json!([op, ep]))?;
        merge(&mut op, &est, GAS_FIELDS);
        let gas: u128 = GAS_FIELDS
            .iter()
            .map(|k| op.get(*k).and_then(|v| qty(v).ok()).unwrap_or(0))
            .sum();
        let cost = gas.saturating_mul(max_fee);
        if self
            .evm
            .max_fee_day
            .is_some_and(|cap| spent.saturating_add(cost) > cap)
        {
            return Err(AnchorError::BudgetExceeded(format!(
                "worst-case fee {cost} wei would pass max_fee_per_day_wei"
            )));
        }
        if let (Some(pm), false) = (&self.paymaster, is_final) {
            let data = pm
                .call("pm_getPaymasterData", json!([op, ep, chain, self.context]))
                .map_err(read)?;
            merge(&mut op, &data, &pm_keys);
        }
        let hash = user_op_hash(&op, self.evm.chain_id).map_err(AnchorError::Permanent)?;
        // SimpleAccount v0.7: owner == ECDSA.recover(toEthSignedMessageHash(userOpHash), sig).
        let digest = keccak(&[&b"\x19Ethereum Signed Message:\n32"[..], &hash].concat());
        let mut sig = self
            .evm
            .signer
            .secp256k1_sign(digest)
            .map_err(AnchorError::Permanent)?;
        sig[64] += 27;
        op.insert("signature".into(), json!(ahex(&sig)));
        Ok((op, hash, cost))
    }

    fn finish(
        &self,
        base: &Receipt,
        key: &str,
        d: &Map<String, Value>,
        rc: &Value,
        journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        if rc["success"] != json!(true) {
            let _ = journal.record(self.evm.entry(key, State::Failed, d));
            return Err(AnchorError::Permanent(
                "user operation reverted; its nonce is spent, so the next publish builds a new one"
                    .into(),
            ));
        }
        let tx = &rc["receipt"];
        let mut d2 = d.clone();
        d2.insert("tx_hash".into(), json!(lc(&tx["transactionHash"])));
        self.evm.finish(base, key, &d2, tx, journal)
    }

    /// Look up by userOpHash first; resend the same signed op only if the bundler
    /// does not know it.
    fn resume(
        &self,
        base: &Receipt,
        key: &str,
        d: &Map<String, Value>,
        journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        let hash = d["userop_hash"].as_str().unwrap_or_default();
        if let Some(rc) = self.op_receipt(hash)? {
            return self.finish(base, key, d, &rc, journal);
        }
        if !self
            .bcall("eth_getUserOperationByHash", json!([hash]))?
            .is_null()
        {
            return Ok(Outcome::Pending(self.evm.receipt(
                base,
                d,
                Map::new(),
                false,
            )));
        }
        self.send(base, key, d, journal)
    }

    fn send(
        &self,
        base: &Receipt,
        key: &str,
        d: &Map<String, Value>,
        journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        let hash = d["userop_hash"].as_str().unwrap_or_default().to_string();
        let submitted = |journal: &mut dyn Journal| {
            journal
                .record(self.evm.entry(key, State::Submitted, d))
                .map_err(AnchorError::Retryable)
        };
        match self
            .bundler
            .call("eth_sendUserOperation", json!([d["op"], ENTRY_POINT]))
        {
            Ok(h) if lc(&h) == hash => {}
            Ok(_) => {
                return Err(AnchorError::Permanent(
                    "bundler returned a different userOpHash".into(),
                ))
            }
            Err(RpcError::Net(NetError::NotSent(k))) => {
                return Err(AnchorError::Retryable(format!(
                    "bundler not reached ({k}); will resend the same op"
                )))
            }
            // The same signed op resent while still in the mempool.
            Err(RpcError::Node(_, m)) if m.to_ascii_lowercase().contains("already known") => {}
            Err(RpcError::Node(_, m)) => {
                if let Some(rc) = self.op_receipt(&hash)? {
                    return self.finish(base, key, d, &rc, journal);
                }
                let account =
                    addr(d["account"].as_str().unwrap_or("")).map_err(AnchorError::Permanent)?;
                let seq = d["seq"].as_u64().unwrap_or(0);
                if self.nonce_seq(&account, key)? > seq
                    || !self
                        .bcall("eth_getUserOperationByHash", json!([hash]))?
                        .is_null()
                {
                    submitted(journal)?;
                    return Err(AnchorError::Unknown(format!(
                        "bundler: {m}; the op may be included, will look it up"
                    )));
                }
                let _ = journal.record(self.evm.entry(key, State::Failed, d));
                return Err(AnchorError::Permanent(format!(
                    "bundler rejected the user operation: {m}"
                )));
            }
            Err(e) => {
                submitted(journal)?;
                return Err(AnchorError::Unknown(format!(
                    "bundler {}; will look the op up before any resend",
                    e.text()
                )));
            }
        }
        submitted(journal)?;
        let deadline = Instant::now() + self.evm.receipt_wait;
        loop {
            if let Some(rc) = self.op_receipt(&hash)? {
                return self.finish(base, key, d, &rc, journal);
            }
            if Instant::now() >= deadline {
                return Ok(Outcome::Pending(self.evm.receipt(
                    base,
                    d,
                    Map::new(),
                    false,
                )));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

impl AnchorPublisher for Erc4337Publisher {
    fn describe(&self) -> Description {
        let mut params = std::collections::BTreeMap::new();
        params.insert("chain_id".into(), self.evm.chain_id.to_string());
        params.insert("entry_point".into(), ENTRY_POINT.into());
        params.insert("factory".into(), ahex(&self.factory));
        params.insert("salt".into(), self.salt.to_string());
        params.insert("owner".into(), ahex(&self.evm.signer.address()));
        params.insert("contract".into(), ahex(&self.anchor_log));
        Description {
            provider: "erc4337".into(),
            instance: self.evm.name.clone(),
            params,
            needs: Needs {
                key: true,
                funds: self.paymaster.is_none(),
                account: true,
            },
            offline_verify: false,
        }
    }

    fn publish(
        &self,
        cp: &PublicCheckpoint,
        journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        let key = cp.key();
        let tmpl = Receipt::new("evm", &self.evm.name, cp, false, Map::new());
        self.evm.check_chain()?;
        self.check_bundler()?;
        let account = self.account()?;
        let latest = journal.latest(&self.evm.name, &key);
        match latest.as_ref().map(|e| e.state) {
            Some(State::Final) => {
                return journal_receipt(latest.as_ref().unwrap()).map(Outcome::Final)
            }
            Some(State::Failed) | None => {}
            Some(_) => return self.resume(&tmpl, &key, &latest.unwrap().data, journal),
        }
        let seq = self.nonce_seq(&account, &key)?;
        if seq > 0 && latest.is_none() {
            return Err(AnchorError::Permanent(
                "the account already sent an op for this root and the journal has no entry; not sending another".into(),
            ));
        }
        let (count, spent) = spend(journal, &self.evm.name, now() - 86_400);
        if count >= self.evm.max_per_day {
            return Err(AnchorError::BudgetExceeded(format!(
                "{count} anchors in 24 h reaches max_anchors_per_day"
            )));
        }
        let (op, hash, cost) = self.build_op(&Root(cp.digest), &account, &key, seq, spent)?;
        let mut d = Map::new();
        d.insert("op".into(), Value::Object(op));
        d.insert("userop_hash".into(), json!(ahex(&hash)));
        d.insert("account".into(), json!(ahex(&account)));
        d.insert("seq".into(), json!(seq));
        d.insert("max_cost_wei".into(), json!(cost.to_string()));
        journal
            .record(self.evm.entry(&key, State::Prepared, &d))
            .map_err(AnchorError::Retryable)?;
        self.send(&tmpl, &key, &d, journal)
    }

    /// Finish a pending receipt by lookup. Never resubmits.
    fn refresh(
        &self,
        pending: &Receipt,
        journal: &mut dyn Journal,
    ) -> Result<Outcome, AnchorError> {
        self.account()?;
        if pending
            .proof
            .get("tx_hash")
            .and_then(Value::as_str)
            .is_some()
        {
            return self.evm.refresh(pending, journal);
        }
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
        let d = journal
            .latest(&self.evm.name, &key)
            .map(|e| e.data)
            .ok_or_else(|| AnchorError::Retryable("no journal entry for this receipt".into()))?;
        match self.op_receipt(d["userop_hash"].as_str().unwrap_or_default())? {
            Some(rc) => self.finish(pending, &key, &d, &rc, journal),
            None => Err(AnchorError::Retryable(
                "user operation not yet included".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg(chain_id: u64, signer: &str) -> Erc4337Config {
        serde_json::from_value(json!({"chain_id": chain_id, "rpc_url": "https://rpc.invalid", "bundler_url": "https://bundler.invalid",
            "signer": signer, "anchor_log": format!("0x{}", "11".repeat(20)), "factory": format!("0x{}", "22".repeat(20)),
            "max_fee_per_day_wei": "1"})).unwrap()
    }

    #[test]
    fn mainnet_chain_ids_refuse_test_keys() {
        let key = std::env::temp_dir().join(format!("atx-aa-key-{}", std::process::id()));
        std::fs::write(&key, "11".repeat(32)).unwrap();
        std::env::set_var("EVM_PRIVATE_KEY", "11".repeat(32));
        for chain in [8453, 1, 10, 42161, 137] {
            for signer in [
                format!("keyfile:{}", key.display()),
                "env:EVM_PRIVATE_KEY".into(),
            ] {
                let e = Erc4337Publisher::new("aa", cfg(chain, &signer))
                    .err()
                    .unwrap();
                assert!(e.contains("test chain"), "{chain}: {e}");
            }
        }
        // Test chains accept them (construction needs no network).
        assert!(
            Erc4337Publisher::new("aa", cfg(84532, &format!("keyfile:{}", key.display()))).is_ok()
        );
        let _ = std::fs::remove_file(&key);
    }

    #[test]
    fn config_is_strict() {
        let mut c = serde_json::to_value(json!({"chain_id": 31337, "bundler_url": "http://127.0.0.1:1", "signer": "x",
            "anchor_log": format!("0x{}", "11".repeat(20)), "factory": format!("0x{}", "22".repeat(20)), "rpc_url": "http://127.0.0.1:2"})).unwrap();
        let k = "keyfile:/nonexistent";
        c["signer"] = json!(k);
        let parsed: Erc4337Config = serde_json::from_value(c.clone()).unwrap();
        assert!(
            Erc4337Publisher::new("aa", parsed)
                .err()
                .unwrap()
                .contains("https"),
            "plain http needs allow_private"
        );
        c["mode"] = json!("calldata");
        assert!(
            serde_json::from_value::<Erc4337Config>(c).is_err(),
            "unknown fields are refused"
        );
    }
}
