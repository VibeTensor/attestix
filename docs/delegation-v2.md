# Delegation v2: agent to agent to agent

A delegation v2 chain carries authority from a principal (a person or an organisation) through any number of agents, up to 64 hops. Each hop is signed by the delegator's own key, never by an Attestix server. Each hop narrows what it passes on: capabilities, and a signed constraint set with amount, payees, expiry, purpose and budget. A verifier holding only the root principal's public key checks the whole chain offline. Version 1 tokens (`DelegationService`, signed by the server key) keep verifying unchanged.

## Format

A chain is shipped once as a flat list: its hops, root first, joined by `~` (`hop1~hop2~hop3`). No hop embeds its parent. Each hop names its parent by digest (`prv`), so the chain grows linearly with depth: about 1 KB per hop with a full constraint set, and a hop's own size does not depend on its depth. Extending a chain appends one hop. A hop is a compact JWS with header exactly `{"alg": "EdDSA" | "ES256", "typ": "attestix-dlg+jwt"}`. The algorithm must match the signer's did:key: Ed25519 is `did:key:z6Mk...` and P-256 is `did:key:zDn...`, for managed keys such as Azure Key Vault. An ES256 signature is r||s with low S. The claims:

| Claim | Meaning |
|---|---|
| `iss` | did:key of the signer (the delegator) |
| `aud` | did:key of the agent receiving the grant |
| `sub` | the root principal, the same at every hop (RFC 8693 subject) |
| `act` | RFC 8693 current actor, `{"sub": aud}`. The verifier returns the whole nested actor chain, newest actor outermost: at hop 3, `{"sub": C, "act": {"sub": B, "act": {"sub": A}}}` |
| `rol` | role of the signer: `principal` at the root, `agent` below |
| `att` | capabilities in the AuthZEN shape: `{"action": {"name"}, "resource"?: {"type", "id"}}`; no resource means any resource for that action |
| `cst` | optional constraint set, see below |
| `iat`, `nbf`, `exp`, `jti` | Unix seconds and a unique id |
| `prv` | absent at the root, else `sha256:` plus the hex SHA-256 of the parent hop's ASCII |

Unknown claims, header fields or constraint members are refused, as are repeated JSON keys, integers outside plus or minus (2^53 - 1), and non-canonical base64url.

## Rules the verifier applies

1. Hop i's `prv` is the digest of hop i-1, and the root has none (`parent_mismatch` otherwise), so a removed, reordered or spliced hop fails.
2. The root hop has `iss == sub`, its `iss` is in the trust file, `rol` is `principal` and `act` is `{"sub": aud}`.
3. Every later hop is signed by the parent's `aud`, keeps `sub`, has `rol` `agent`, and has `act` `{"sub": aud}`.
4. Capabilities: each one must be covered by a parent capability with the same action and either no resource or the same resource.
5. Constraints narrow member by member. A child may add members but never drop one: dropping a limit widens it.
   a. `max_amount` and `budget` keep the same currency and a value no larger than the parent's.
   b. `payees` is a subset of the parent's.
   c. `not_after` is no later than the parent's.
   d. `purpose` is equal to the parent's.
6. Time: `iat` and `nbf` are no earlier than the parent's, `exp` no later. The current time is inside every hop, with 60 seconds of tolerance on `nbf` and `iat`.
7. Revocation: a statement (`attestix-rev+jwt`, `{"iss", "rev", "iat"}`) revokes hop `rev` and every hop below it, but only when it is signed by the delegator of that hop or of a hop above it. Other statements are ignored and counted.

## Downstream check of a call

`check_call` (and the pre-action check) takes the AuthZEN action and resource of the call and the structured call fields `amount` (`{"value", "currency"}`, integer minor units), `payee` and `purpose`. Every hop must grant the capability. Each hop's limits are checked in this order: per-call `max_amount`, `payees`, `not_after`, `purpose`. The budgets to charge are returned, and the pre-action check charges them in its signed log and refuses `over_budget`. A limit with no matching call field is `constraint_field_missing`, because a missing field must not pass. Prose handoffs between agents do not carry these limits. The next agent must receive the token, not only the text.

## Using it

```python
from attestix.services import chain_delegation as cd
p_key, principal = cd.generate_key()             # organisation
a_key, a = cd.generate_key(); b_key, b = cd.generate_key("ES256"); c_key, c = cd.generate_key()
t1 = cd.delegate(p_key, a, ["payments.send"], constraints={
    "max_amount": {"value": 500000, "currency": "USD"}, "payees": ["acct:vendor-1"],
    "purpose": "invoice-settlement", "budget": {"id": "q1", "value": 800000, "currency": "USD"}})
t2 = cd.delegate(a_key, b, ["payments.send"], parent=t1)          # inherits the constraints
t3 = cd.delegate(b_key, c, ["payments.send"], parent=t2,
                 constraints={...narrower...})
cd.verify_chain(t3, [principal], revocations=[])                   # offline, root key only
cd.revoke(a_key, cd.claims(t2)["jti"])                              # t2 and t3 fall
```

CLI: `attestix chain keygen --out k.pem [--alg ES256]`, `attestix chain delegate --key k.pem --audience DID --capability NAME --constraints JSON [--parent TOKEN]`, `attestix chain revoke --key k.pem --jti JTI`, `attestix chain verify TOKEN --trust trust.toml [--revocations FILE]`.

## Vectors

`spec/delegation/v2/chains.json` holds 34 multi-hop vectors: valid three-hop chains, a P-256 hop, removed, reordered and orphaned hops, revocation, widening, dropping, broken links, actor and principal swaps, time bounds, unknown members, big integers and call checks. The Rust core (`cargo test`), the Python package and the independent JavaScript verifier `spec/delegation/v2/verify.mjs` all check them. `spec/delegation/v2/generate.py` regenerates the file and refuses to write it when the core disagrees with a hand-written verdict. The other SDKs (Go, Java, JavaScript package, R) do not read v2 yet.

## Limits

1. The OAuth view is a profile: `sub` and nested `act` follow RFC 8693, but the token is not an OAuth access token, and a cross-organisation hop does not yet use RFC 10092 token exchange.
2. did:web and keys named in a trust bundle are not resolved; hop keys are did:key only.
3. A revocation reaches a verifier only if the verifier is given the statement. There is no status list for v2 hops yet.
