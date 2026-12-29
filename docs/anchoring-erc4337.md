# ERC-4337 anchoring (opt-in)

The `erc4337` anchor provider sends the anchor as an ERC-4337 UserOperation from a smart account, so a paymaster can pay the gas (for example with gas credits) instead of an externally owned account that holds funds.

Status: built and tested on local infrastructure only (Anvil, the Alto bundler and a test paymaster). It is not in the published `attestix-core` wheel, and it has not been run on any mainnet.

## How it works

1. The owner key signs a UserOperation from an eth-infinitism SimpleAccount, for EntryPoint v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`) or v0.6 (`0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789`). The two versions share everything except the operation layout, its hash and the paymaster fields.
2. The operation calls `SimpleAccount.execute(AnchorLog, 0, anchor(root))`. Here `root` is SHA-256 of the deployment checkpoint body, the same value every provider anchors.
3. On the first operation, the account is created through the factory you configure.
4. A bundler you choose submits the operation. If you configure an ERC-7677 paymaster (`pm_getPaymasterStubData`, `pm_getPaymasterData`), it pays the gas.

The receipt is an ordinary `evm` receipt in `contract` mode. Its `attester` is the smart account, the sender in AnchorLog's `Anchored(sender, root)` event. Verification therefore uses the generic EVM verifier and never needs this provider. Receipts keep verifying if the provider is removed from the config or compiled out. The userOpHash is kept only in the local journal.

## Build

```sh
cargo test -p attestix-anchor --features erc4337
maturin build --release -m crates/attestix-py/Cargo.toml --features erc4337
```

Without the feature, a config with `type = "erc4337"` is reported as not in this build, and nothing else changes.

## Configuration

```toml
[provider.base-aa]
type = "erc4337"
chain_id = 84532                       # Base Sepolia; 8453 is Base mainnet
rpc_url = "env:BASE_RPC_URL"           # node RPC
bundler_url = "env:AA_BUNDLER_URL"     # standard bundler RPC
paymaster_url = "env:AA_PAYMASTER_URL" # optional ERC-7677 paymaster; without it the account pays gas
paymaster_context = {}                 # optional, provider-defined ERC-7677 context
signer = "azurekv://VAULT/keys/NAME"   # owner key; keyfile: only on test chain ids
anchor_log = "0x..."                   # AnchorLog contract
entry_point_version = "auto"           # "0.6", "0.7" or "auto"
factory_v06 = "0x..."                  # SimpleAccountFactory v0.6 you have checked
factory_v07 = "0x..."                  # SimpleAccountFactory v0.7 you have checked
salt = 0                               # account = factory.getAddress(owner, salt)
max_anchors_per_day = 48
max_fee_per_day_wei = "200000000000000" # required on non-test chains
```

1. URLs are config only. Use `env:` references, because bundler and paymaster URLs usually carry an API key.
2. URLs pass the SSRF guard: https only, and public addresses unless `allow_private = true`.
3. URLs never appear in receipts, the journal, the provider description or error text.
4. `keyfile:` and `env:EVM_PRIVATE_KEY` signers are refused on any non-test chain id, including 8453, 1, 10, 42161 and 137.
5. `auto` asks the bundler (`eth_supportedEntryPoints`) once per process and takes v0.7 if it is offered and has a factory here, otherwise v0.6, otherwise refuses. An explicit version the bundler does not offer is refused.
6. Each version has its own account address (a different factory), so the trust file must list the account for the version in use. Do not change the version while an operation is pending: the journal entry finishes only under the version that built it.

## What the verifier checks

The verifier works from the receipt and its own trust file (`[[evm]]` with `chain_id`, its own `rpc_url`, `anchor_log`, and `attesters` set to the smart account with a validity window). It checks:

1. Its RPC reports the receipt's chain id.
2. The transaction succeeded, and its block is canonical and final under the verifier's rule (`finalized` tag by default).
3. The trusted AnchorLog emitted `Anchored(sender = account, root)` at the receipt's log index.
4. The account is a trusted attester at that block time.

Verification is online, against an RPC the verifier chooses. It is not offline verification.

## Failure and retry

1. Each root has its own EntryPoint nonce key: the first 24 bytes of the anchored value. Once an operation for a root has landed, the EntryPoint refuses any further operation for that root from the account at that nonce.
2. The signed operation is written to the journal before it is sent.
3. A retry resends the same operation.
4. An ambiguous timeout is looked up by userOpHash (`eth_getUserOperationReceipt`, `eth_getUserOperationByHash`) before anything is resent.
5. A new operation is built only after a definite rejection, or after an on-chain revert, which spends that nonce.
6. If the account has already used the nonce for a root and the journal has no entry for it, nothing is sent.
7. Local budgets apply as for `evm`: anchors per day, worst-case fee per day (sponsored gas is counted too), and fee per gas.

## Limits

1. Trusting the account means trusting whoever controls its owner key. SimpleAccount can also be upgraded by its owner. Give each account a validity window in the trust file.
2. Gas measured locally (Anvil, VerifyingPaymaster, `actualGasUsed`): v0.7 about 260,800 for the first operation, which creates the account, then 104,900 to 117,100 per anchor; v0.6 about 286,800 then 127,900. Part of that is the per-root nonce key's fresh storage slot. Base adds an L1 data fee that Anvil does not charge.
3. The bundler and the paymaster see the operation, which holds the anchored value, the account and the gas fields, and they also see your IP and timing. They never see the checkpoint, tick roots or any log content.
4. In local tests, one expired paymaster signature in a shared bundle stalled every operation in the Alto mempool until the bundler was restarted. Receipts stay `pending` and are refreshed later. Watch bundler health.
5. Only EntryPoint v0.6 and v0.7 with the matching SimpleAccount are supported.

## Go-live checklist (owner)

1. Confirm which EntryPoint versions Coinbase CDP serves. As of 29 December 2026 the CDP paymaster reference says "the only supported entrypoint is v0.6" ([JSON-RPC reference](https://docs.cdp.coinbase.com/api-reference/json-rpc-api/paymaster.md), [troubleshooting reference](https://docs.cdp.coinbase.com/paymaster/reference-troubleshooting/json-rpc-reference)).
    a. Call `eth_supportedEntryPoints` on your own CDP Base Sepolia endpoint (`https://api.developer.coinbase.com/rpc/v1/base-sepolia/<key>`).
    b. The v0.6 path removes the CDP blocker only if that call lists `0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789`. Then use `entry_point_version = "0.6"` (or `auto`) with `factory_v06`. If it lists neither version, use another ERC-7677 bundler and paymaster.
2. Owner key: create an Azure Key Vault P-256K key in the HSM tier, reached by managed identity, and set `signer = "azurekv://..."`. Never use a keyfile.
3. Factory: for the version you use, either check that the SimpleAccountFactory on Base runs the code of the eth-infinitism [v0.6.0](https://github.com/eth-infinitism/account-abstraction/releases/tag/v0.6.0) or [v0.7.0](https://github.com/eth-infinitism/account-abstraction/releases/tag/v0.7.0) build, or deploy your own from that source.
4. AnchorLog: deploy it on Base mainnet with CREATE2 at the same address as on Sepolia, and verify the source on the explorer.
5. Base gas credits: Pavan submits the YC Base form himself.
6. CDP project and policy:
    a. Allowlist only the AnchorLog contract and `anchor(bytes32)` ([policy guide](https://docs.cdp.coinbase.com/paymaster/guides/paymaster-masterclass.md)).
    b. Set global, per-user, per-operation and daily limits ([security page](https://docs.cdp.coinbase.com/paymaster/reference-troubleshooting/security.md)).
    c. The CDP docs do not say whether the allowlist checks the target inside `SimpleAccount.execute`. On Base Sepolia, confirm that an `execute` to another contract is refused.
    d. CDP charges gas plus 7 percent ([FAQ](https://docs.cdp.coinbase.com/paymaster/faqs)).
    e. CDP describes its paymaster as ERC-7677 compliant ([welcome page](https://docs.cdp.coinbase.com/paymaster/introduction/welcome)).
7. Local caps: set `max_anchors_per_day`, `max_fee_per_day_wei` and `max_fee_per_gas_wei`.
8. Base Sepolia rehearsal:
    a. Run the CDP endpoints and the Key Vault key end to end.
    b. Verify the receipt from a separate machine with a different RPC.
    c. Check that the CDP dashboard counts the operations.
9. Trust file for verifiers: chain 8453, `anchor_log`, and `attesters` set to the account with `valid_from`.
10. Build the wheel with `--features erc4337`. The published wheel does not include it.
11. Security review of the provider, the key setup and the paymaster policy before any mainnet key is configured.
12. Ask the CA about the tax and accounting treatment of credits and gas.

Wording: say "anchored on Base" only after the first mainnet anchor exists, and follow the public wording rules of the anchoring design (section 14).
