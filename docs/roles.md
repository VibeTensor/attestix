# Roles: who signs what, and how each one checks offline

Every new Attestix record says who signed it and in which role, so a verifier can tell a principal's grant from an agent's sub-grant and from the operator's decision record. The roles are listed in `attestix.services.chain_delegation.ROLES`.

| Role | Who | Holds | Signs | Where the role is recorded | Checks offline with |
|---|---|---|---|---|---|
| principal | Person or organisation that owns the task | Its own key (Ed25519 or P-256) | The root delegation hop; approvals of `ask` decisions; revocations of any hop of its chains | `rol: "principal"` and `iss == sub` in the root hop; `rol: "principal"` in an approval grant | Its own did:key: `attestix chain verify TOKEN --trust trust.toml` with itself as root shows every grant made under its name that it is given |
| agent | Each AI agent | Its own key | Lower delegation hops; revocations of the hops it issued and below | `rol: "agent"`, `iss`, and its place in `act` | Its incoming token and the principal's did:key: the same `chain verify`, with `--audience` set to itself |
| operator | Whoever runs the Attestix instance | The instance signing key | Decision records, action log entries and checkpoints | `signed_by: {"did", "role": "operator", "alg"}` in decision records; `logged_by` in log entries | Not applicable: the operator writes the records |
| witness | A C2SP witness, a timestamp authority or a chain | Its own key and state | Cosignatures and timestamps over checkpoints | The anchor receipt (unchanged in this release) | Its own last-seen tree size |
| verifier or auditor | Reviewer, client, marketplace | A trust file with public keys only | Nothing | Not applicable | A trust file and the artefacts. `[delegation] root_principals` for chains; `operators` for `attestix authz verify-log --operator DID`; `approvers` for who may approve. The anchoring `[verify]` trust file is unchanged |
| issuer | Credential issuer (the operator today) | Issuer key | Verifiable credentials and status lists | The credential `issuer` and proof (unchanged) | `verify_credential_external` with the issuer's did:key |

Trust file (TOML, unknown keys refused):

```toml
[delegation]
root_principals = ["did:key:z6Mk..."]
approvers = ["did:key:z6Mk..."]
operators = ["did:key:zDn..."]
```

## What each check proves, and what it does not

1. A chain check proves that the root principal signed the first grant, that each agent signed only within what it received, and that no hop was revoked by a statement the verifier was given. It does not prove the agents behaved well.
2. A decision log check proves that the operator recorded these decisions, in this order, with nothing removed, edited or inserted. It also proves that no approval was used twice and that no call has two effects. To show the newest records were not cut off, keep the log head (`verify-log` reports `head`) or a copy off the host, as for the action log checkpoint.
3. An approval proves that the approver signed for exactly that call. It does not prove the approver was entitled to approve; that is the verifier's `approvers` list.
4. Today one operator key signs decision records, action log entries and checkpoints. Separate keys per purpose and a published key history are planned with the key providers (design review 6.2).
