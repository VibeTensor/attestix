//! ERC-4337 publisher (cargo feature `erc4337`): `AnchorLog.anchor(root)` called
//! through `SimpleAccount.execute`, sent as an EntryPoint v0.7 UserOperation.

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::journal::Journal;
use crate::provider::*;
use crate::receipt::PublicCheckpoint;

pub const ENTRY_POINT: &str = "0x0000000071727de22e5e9d8baf0edac6f37da032";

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

pub struct Erc4337Publisher;

impl Erc4337Publisher {
    pub fn new(_name: &str, _cfg: Erc4337Config) -> Result<Erc4337Publisher, String> {
        Err("erc4337 provider not implemented yet".into())
    }
}

impl AnchorPublisher for Erc4337Publisher {
    fn describe(&self) -> Description {
        unimplemented!()
    }
    fn publish(&self, _cp: &PublicCheckpoint, _j: &mut dyn Journal) -> Result<Outcome, AnchorError> {
        unimplemented!()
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
            for signer in [format!("keyfile:{}", key.display()), "env:EVM_PRIVATE_KEY".into()] {
                let e = Erc4337Publisher::new("aa", cfg(chain, &signer)).err().unwrap();
                assert!(e.contains("test chain"), "{chain}: {e}");
            }
        }
        // Test chains accept them (construction needs no network).
        assert!(Erc4337Publisher::new("aa", cfg(84532, &format!("keyfile:{}", key.display()))).is_ok());
        let _ = std::fs::remove_file(&key);
    }

    #[test]
    fn config_is_strict() {
        let mut c = serde_json::to_value(json!({"chain_id": 31337, "bundler_url": "http://127.0.0.1:1", "signer": "x",
            "anchor_log": format!("0x{}", "11".repeat(20)), "factory": format!("0x{}", "22".repeat(20)), "rpc_url": "http://127.0.0.1:2"})).unwrap();
        let k = "keyfile:/nonexistent";
        c["signer"] = json!(k);
        let parsed: Erc4337Config = serde_json::from_value(c.clone()).unwrap();
        assert!(Erc4337Publisher::new("aa", parsed).err().unwrap().contains("https"), "plain http needs allow_private");
        c["mode"] = json!("calldata");
        assert!(serde_json::from_value::<Erc4337Config>(c).is_err(), "unknown fields are refused");
    }
}
