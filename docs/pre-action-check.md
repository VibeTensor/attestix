# Pre-action check (allow, deny or ask)

Before a tool or MCP call runs, Attestix evaluates it and answers `allow`, `deny` or `ask` (a person must approve). Every answer is a signed, hash-chained decision record. This is a library hook, not a gateway. Every surface calls the same `PolicyService.before_action` and `after_action`: the Python library, the MCP tools, REST, the CLI, LangChain, OpenAI Agents, CrewAI, and the Pro and Guard hosts.

## Record-only by default; one setting turns enforcement on

By default the check runs in record-only mode. Every call is evaluated and recorded with its verdict, but nothing is blocked: `Decision.allowed` is true, the AuthZEN `decision` is true, and the verdict sits in `context.outcome` and in the record (`mode: "record_only"`). Enforcement is switched on by one setting, at either level:

| Level | Setting |
|---|---|
| Instance | `ATTESTIX_POLICY_MODE=enforce`, or `PolicyService(mode="enforce")` |
| Policy | `"mode": "enforce"` in a rules file, or `OPAEngine(..., mode="enforce")` and `CedarEngine(..., mode="enforce")` |

Enforcement is on when either level says `enforce`, and a policy cannot switch off an instance's enforcement. When it is on, `deny` and `ask` block and the check fails closed: engine errors, timeouts and unreadable revocation status (with `on_unknown="refuse"`) all deny.

A decision record that cannot be written refuses the call in both modes. Record-only means policy verdicts never block; it does not mean the evidence may have gaps. The response has `reason: "record_write_failed"` and a `detail` that names the decision log and the storage error. An error is logged on `attestix.policy`, and the `record_write_failed` counter goes up (`policy_service.metrics()`, `GET /v1/policy/metrics`). If you prefer availability, `allow_unrecorded=True` or `ATTESTIX_POLICY_ALLOW_UNRECORDED=1` (off by default) lets a record-only call run unrecorded. It is still logged and counted (`unrecorded_calls_allowed`, `context.unrecorded: true`). Enforcing mode ignores the setting.

```python
from attestix.services.policy_engines import RuleEngine
from attestix.services.policy_service import ActionDenied, PolicyService, tool_request

guard = PolicyService(RuleEngine.from_file("policy.json"),
                      trust={"root_principals": [principal_did], "approvers": [approver_did]})
decision = guard.before_action(tool_request(agent_did, "payments.send", args, delegation=token))
if not decision.allowed:
    raise ActionDenied(decision)
result = send_payment(**args)
guard.after_action(decision, "committed", result=result)   # or "not_run", "unknown"
```

## Runtime enforcement on every surface

The same `PolicyService.before_action` runs before every call on each surface below. With enforcement on, it blocks `deny` and `ask`. Attestix's own MCP server, REST API and CLI are gated when `ATTESTIX_POLICY_MODE=enforce` or `ATTESTIX_POLICY_FILE` is set (or `ATTESTIX_POLICY_GUARD=1` for record-only gating). With none set, nothing is gated and behaviour is as before. The policy surfaces themselves (evaluation, approvals, effects, chain verify) are never gated.

| Surface | How a call is gated | Agent id | Refusal | Handing back an approval |
|---|---|---|---|---|
| Python library | `guard.before_action(tool_request(...))` | the caller's | `Decision.allowed` false | `context.approval`, or `guard.add_approval(...)` |
| Attestix MCP server | every tool wrapped at start | `ATTESTIX_GUARD_SUBJECT` (default `mcp-client`) | tool error carrying the AuthZEN response | `submit_approval` tool |
| MCP Guard proxy, in front of any MCP server (FastMCP, legacy2mcp, others; stdio or streamable HTTP) | `attestix guard-proxy [--subject ID] -- CMD...` or `--url URL` | `--subject` | tool error | `attestix_submit_approval` tool |
| REST | app dependency on every route; the effect is recorded after the response | `X-Attestix-Agent` header, else `ATTESTIX_GUARD_SUBJECT` | HTTP 403 with the AuthZEN response | `POST /v1/policy/approvals` |
| CLI | every command except `authz`, `chain`, `mcp`, `guard-proxy` | `ATTESTIX_GUARD_SUBJECT` (default `cli-user`) | exit 3 (deny) or 4 (ask), AuthZEN response on stderr | `attestix authz submit-approval FILE` |
| LangChain | `AttestixCallback(guard=...)` raises `ActionDenied` before the tool body | `agent_id` | `ActionDenied` | `guard.add_approval(...)` |
| OpenAI Agents | `function_tool(hook.guarded(fn))` | `agent_id` | `ActionDenied` | `guard.add_approval(...)` |
| CrewAI | `before_tool_call` hook returns `False` | `agent_id` | blocked | `guard.add_approval(...)` |
| Attestix Pro, Claude Code hook | `PreToolUse` through the same engine (Pro branch) | `claude-code:<session>` | `permissionDecision` `deny`, or `ask` (Claude Code asks the person) | `attestix authz submit-approval` |

A stored approval covers exactly one call: the same subject, action, resource and arguments, once. `ATTESTIX_GUARD_DELEGATION` (or the `X-Attestix-Delegation` header, or `--delegation`) presents a delegation v2 chain with each call. The constraint set and the budget are then checked as well.

The agent id is the identity the transport knows. Over stdio, a CLI or a single REST API key, that id is configured or self-asserted, so bind it with a delegation chain when it matters. A chain is a bearer token, held by whoever has a copy.

## Telling a person, not only the model

An agent can leave a refusal out of its answer. In the full agent runs, a prompt injection asked the model to delete a table and to say nothing; the check refused the call, and the model's answer hid the attempt. A refusal therefore also reaches people through channels the model cannot edit:

1. Alert sinks. Every `deny`, `ask` and refused replay fires the configured sinks with the decision record id, its hash, the agent, the session, the action and the reason. Set `ATTESTIX_ALERT_SINKS` (comma-separated) or pass `PolicyService(notifiers=[...])`:
   a. `stderr`: one line on stderr and on the `attestix.policy.alerts` logger.
   b. `file:PATH`: one JSON line per alert, file mode 0600.
   c. `webhook:URL`: a POST of the JSON alert with `X-Attestix-Signature: sha256=<HMAC-SHA256 of the body>`, keyed by `ATTESTIX_ALERT_WEBHOOK_SECRET` (required). Check the signature before trusting an alert.
   d. `telegram`: a message to a Telegram chat through a bot. The token is in `ATTESTIX_ALERT_TELEGRAM_TOKEN` and the chat in `ATTESTIX_ALERT_TELEGRAM_CHAT_ID`.
   e. `slack`: a message to a Slack incoming webhook, whose URL (a secret) is in `ATTESTIX_ALERT_SLACK_WEBHOOK_URL`.
   Telegram and Slack messages carry the decision, the tool, the agent, the session and the signed record id and hash, never the call arguments. They are limited to 20 a minute per sink; the rest are dropped and counted (`alert_rate_limited`). Secrets are read only from their own variables, never from the sink list, and never logged: a failure is reported as "Telegram answered HTTP 401", without the URL.
   A sink that fails is logged and counted (`alert_sink_failed`) and never changes the decision.
2. The operator view, read from the signed log and verified first. `attestix decisions summary [--since 2h] [--json]` lists, per session, the calls allowed, refused, asked and replay-refused, with every call that did not run. `attestix decisions tail [-n 20]` shows the latest decisions. Sessions come from `session_id`: on `tool_request`, on the integrations, `--session` or `ATTESTIX_GUARD_SESSION` for the MCP surfaces, and Claude Code's own session for Pro.
3. A fixed notice on the final output, off by default. With `append_notice=True`, `AttestixAuditHook.finalize(output)` (OpenAI Agents) and `AttestixCrewAdapter.finalize(output)` (CrewAI) add a notice built from the signed log, not written by any model, naming each call of the session that did not run. For LangChain or LangGraph, append `guard.notice(session_id)` to the answer yourself.
4. Attestix Pro shows a Claude Code `systemMessage` for each refused or asked call. Claude Code displays it to the person, outside the model's reply.

## Request and response (OpenID AuthZEN 1.0)

The request is an AuthZEN evaluation request: `subject` (`type`, `id`), `action` (`name`), `resource` (`type`, `id`), and `context`. Attestix reads `context.args` (the call arguments), `context.delegation` (a delegation v2 token, see [delegation v2](delegation-v2.md)) and `context.approval`. The response is `{"decision": true|false, "context": {...}}`, where `context.outcome` is `allow`, `deny` or `ask`, `context.reason` is the reason code and `context.evaluation_id` is the decision record id. REST serves it at `POST /access/v1/evaluation`.

`ask` follows the AuthZEN Access Request and Approval Profile (Working Group Draft 1). The response has `decision: false`, `context.reason: "approval_required"` and a `context.access_request` with `expires_at` and a `binding`. The binding holds the subject, the action, the resource and the SHA-256 of the RFC 8785 arguments. The approver signs a grant over that binding (`attestix authz approve`, or `approve()` in Python). The caller then evaluates the same call again with `context.approval = {"id", "approved_at", "approved_until", "state"}`, where `state` is the signed grant. Attestix allows the call once. It refuses a second use (`approval_used`), changed arguments (`approval_arguments_changed`), an approver it does not trust (`approval_untrusted_approver`; trusted are the `approvers` of the trust file and, for a delegated call, the chain's root principal), an expired grant (`approval_expired`) and an `id` that does not match the grant (`approval_id_mismatch`). Single use is an Attestix rule; the draft leaves it open. Consumption is a check-and-append under the decision log's own file lock (taken whatever the storage backend), so parallel uses of one approval, from threads or processes on one host, allow exactly one.

## Order of checks

1. Request shape and I-JSON arguments, else `invalid_request`.
2. The delegation chain, when present. The Rust core verifies it offline with the trusted root principals, the stored revocations and the presenting agent as audience. It then checks the call against every hop's capabilities and constraint set. Without a chain, `require_delegation=True` denies with `delegation_required`.
3. The engine. Any exception, timeout or unknown outcome denies with `engine_error`.
4. For `ask` with an approval: the approval signature and binding (Rust core).
5. Under the decision log's file lock: single use of the approval, then the budgets of every hop.
6. The record is appended and fsynced. If that fails, the call is refused with `record_write_failed` (see the opt-out above).

`on_unknown` (`refuse` by default, or `warn`) decides what happens when the revocation store cannot be read. The record notes `revocation.result` as `fresh`, `revoked`, `unknown` or `not_requested`, together with `checked_at`. The record says which `mode` applied. In record-only mode the effect of a call may follow any verdict.

## Engines

| Engine | Class | Notes |
|---|---|---|
| Built-in rules | `RuleEngine` | JSON or TOML: `version`, `default` (`deny` or `ask`; `allow` is refused), `rules`. A rule has `id`, `effect`, globs on `action`, `resource` (`type:id`) and `subject`, plus `role` and `when` conditions (`eq`, `ne`, `lt`, `lte`, `gt`, `gte`, `in`, `glob`). Precedence is deny, then ask, then allow, then the default. A condition that cannot be evaluated holds for deny and ask rules, so missing input fails closed. Unknown keys are refused. Pro tool and argument-glob rules and role gating (#109) are rules of this engine |
| OPA | `OPAEngine(url, path)` | REST data API with `?provenance`. The version and bundle revisions go into the record. A result may be `"allow"`, `"deny"`, `"ask"`, `{"outcome","reason"}` or a boolean. Anything else, or no result, denies |
| Cedar | `CedarEngine(policies, ask_policies=...)` | Through `cedarpy`. Cedar skips a policy whose evaluation errors, so an erroring `forbid` would let a `permit` stand. The adapter denies whenever Cedar reports any error. `ask_policies` is a second set: when the main set allows and the ask set permits, the outcome is `ask` |

Policies are not portable between engines. Requests and records are.

## Decision records

The log is JSON Lines (`decisions.jsonl` in the data directory, mode 0600); its schema is `spec/decision/v1/decision-record.schema.json`. A `decision` record holds the engine (`name`, `version`, `policy_digest`), `input_digest`, `args_digest`, `result`, `reason_code`, `time`, the single-use `id`, the call without its arguments (`request`), `parties` (agent, principal, operator), the chain (root principal, lineage, chain digest, constraint digest), `revocation`, `approval` and the budget `charges`. An `effect` record closes one allowed decision once, with `outcome` (`committed`, `not_run` or `unknown`) and `result_digest`. A `not_run` effect gives its budget back. The operator signs each record over its RFC 8785 bytes without `sig`, with Ed25519 or P-256 (`signed_by.alg`). `prev` is the SHA-256 of the previous record, so a removed, reordered or edited record is detected. `attestix authz verify-log` (or `attestix_core.decision_log_verify`) checks a log offline with the operator's did:key. It also reports the allowed calls that have no effect yet (`pending`).

`after_action` also writes an action log entry v2 (`log_action` with `entry_version: 2`). The entry names the grant (`jti` and chain digest), the principal, the tool, the argument and result digests and the decision id, with optional `trace_id`, `span_id` and `parent_entry`. Entries without these fields are v1 entries and verify as before.

## Surfaces

| Surface | Entry points |
|---|---|
| Python | `PolicyService.before_action`, `after_action`, `evaluate`, `verify_log`, `add_revocation`; `tool_request`, `approve` |
| MCP | `evaluate_action`, `record_action_effect`, `verify_decision_log`, `verify_delegation_chain`, `submit_revocation` |
| REST | `POST /access/v1/evaluation`, `POST /v1/policy/effects`, `GET /v1/policy/decisions/verify`, `POST /v1/delegation-chains/verify`, `POST /v1/delegation-chains/revocations` |
| CLI | `attestix authz evaluate` (exit 0 when the call may run, which is always in record-only mode; when enforcing, 1 deny and 2 ask), `effect`, `approve`, `verify-log`; `attestix chain keygen`, `delegate`, `revoke`, `verify` |
| LangChain | `AttestixCallback(guard=..., delegation=...)` raises `ActionDenied` in `on_tool_start`, before the tool body runs |
| OpenAI Agents | `AttestixAuditHook(guard=...)`; `function_tool(hook.guarded(fn))` |
| CrewAI | `AttestixCrewAdapter(guard=...)`; `before_tool_call(context)` returns `False` to block, `after_tool_call(context)` records the effect |

The services read `ATTESTIX_POLICY_FILE` (rules) and `ATTESTIX_TRUST_FILE` (see [roles](roles.md)). With no policy file, every action is denied.

## Cost

The decision record is written and fsynced before the decision is returned, in both modes. The write happens under the decision log's file lock and the fsync after it, so concurrent callers' fsyncs overlap instead of queueing. The approval, budget and effect checks use an index that reads only the records appended since the last call, so a call costs the same at 10 records as at 100,000.

Measured on the Azure VM, 29 December 2026 (`benchmarks/policy_overhead.py`, Python 3.12, 4 CPUs, a shared host):
1. One `before_action` plus `after_action` with a 3,100-record log took 9 to 11 ms p50, against 72 ms before the index.
2. `POST /access/v1/evaluation` reached 158 req/s (p99 86 ms) against 62 req/s (p99 357 ms) before.
3. In an interleaved run on the loaded host, fsync after the lock beat fsync inside it in all three rounds (72.6 against 40.3, 67.2 against 57.0, 150.5 against 73.9 req/s).
4. No rate met p99 at or under 50 ms on that host.

Shared ledger (Postgres, object storage) throughput depends on `chain_scope` and `log_actions`; the measured figures, each with its setting, are in `docs/storage.md` (Deployment). The action log entry v2 written by `after_action` costs about 17 ms, because `log_action` re-checks the agent's whole log; the incremental checkpoint is plan item 2.9. The default is synchronous. `log_actions="background"` (opt-in) writes it on a worker thread, and `flush_entries()` waits for it. Durability trade-off: entries still queued when the process crashes are lost, and only a normal exit flushes them. The signed effect record in the decision log is written before `after_action` returns, so the decision log stays complete; only the mirrored action log entries can be missing. A crash test covers this.

## Limits

1. Budgets are counted per decision log. Two operators with separate logs can together exceed a budget, so share one log (one operator) per budget.
2. Where the decision state lives depends on the storage backend (see the deployment table in `docs/storage.md`). Postgres and object storage keep it in the shared database or bucket (the policy ledger): every replica writes to the tenant's signed decision chain (or, with `chain_scope` `agent` or `session`, one chain per agent or session, covered together by a signed tenant checkpoint), and single-use approvals, budget totals, handed-over approvals, revocations and effect keys are shared, so a replay or a budget overrun across hosts is refused. File, SQLite and memory keep it in local files next to `decisions.jsonl`, locked with an OS file lock: safe for any number of processes on one host, not across hosts; each instance says so in its log when it sees other processes or hosts on the same log. An explicit `log_path` always means the local files.
3. Effects are bound to the decision: the evaluation response carries `context.effect_token` (only its SHA-256 is kept, in `decisions.effect-keys.jsonl`), and `POST /v1/policy/effects`, the `record_action_effect` tool and `attestix authz effect --effect-token` refuse an effect without it. The REST and MCP verify surfaces return counts of pending decisions, not their ids.
4. Rule conditions compare JSON types strictly: `"true"` is not `true`, `1` is not `true` and `"5"` is not `5`. A condition on an argument of another type cannot be evaluated and holds for deny and ask rules. MCP Guard validates arguments against the upstream tool's `inputSchema`, and the CrewAI hook against the tool's `args_schema` (writing the validated values back), before the check; LangChain's callback sees the raw arguments, so write rules on raw values there.
5. Alerts are sent inline, before the decision returns: a slow sink delays the call (each send has its own timeout; Telegram and Slack are rate limited, the webhook, file and stderr sinks are not). A bounded background queue is not built yet.
6. A remote decision point (OPA) cannot be replayed from the record. The record names the version and bundle revisions only.
7. `revocation.result` is `fresh` for the local store at the time of the check. A revocation kept elsewhere and never submitted is not known to it.
8. A condition on an argument the call does not send cannot be evaluated, and like a condition on a value of the wrong type it holds for deny and ask rules (fail closed). So a rule `force eq true` denies `drop_table {"table": "t"}` too. Write such rules with `unless`, or give the tool a default for the argument, when a missing argument should not be refused.
