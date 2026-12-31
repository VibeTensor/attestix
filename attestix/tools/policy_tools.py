"""Pre-action check and delegation v2 MCP tools for Attestix (6 tools).

The tools are the same ``PolicyService`` check every other surface uses.
Approving an ``ask`` and signing delegation hops need the approver's or the
delegator's own key, so they are client-side (library or CLI), never tools.
"""

import json


def _svc():
    from attestix.services.cache import get_service
    from attestix.services.policy_service import PolicyService
    return get_service(PolicyService)


def register(mcp):
    """Register the policy tools with the MCP server."""

    @mcp.tool()
    async def evaluate_action(request: str) -> str:
        """Check a tool call before it runs: allow, deny or ask (human approval).

        Args:
            request: OpenID AuthZEN evaluation request as JSON: subject, action,
                resource, context (context.args, context.delegation token,
                context.approval for an approved ask).
        """
        from attestix.auth.crypto import strict_json_loads
        try:
            req = strict_json_loads(request)
        except ValueError as e:
            return json.dumps({"decision": False, "context": {"reason": "invalid_request", "detail": str(e)}})
        return json.dumps(_svc().evaluate(req), indent=2)

    @mcp.tool()
    async def record_action_effect(evaluation_id: str, effect_token: str, outcome: str = "committed",
                                   result_digest: str = "") -> str:
        """Record what an allowed call did: committed, not_run or unknown (once per decision).

        Args:
            evaluation_id: The evaluation_id evaluate_action returned.
            effect_token: The context.effect_token evaluate_action returned.
            outcome: committed, not_run or unknown.
            result_digest: Optional sha256 digest of the call result (no raw result).
        """
        try:
            out = _svc().after_action(evaluation_id, outcome, effect_token=effect_token,
                                      result={"digest": result_digest} if result_digest else None)
        except ValueError as e:
            out = {"error": str(e)}
        return json.dumps(out, indent=2, default=str)

    @mcp.tool()
    async def verify_decision_log(operators: str = "") -> str:
        """Verify the signed, hash-chained decision log offline.

        Args:
            operators: Comma-separated operator did:keys to trust (default: this instance).
        """
        from attestix.services.policy_service import public_log_summary
        ops = [o.strip() for o in operators.split(",") if o.strip()] or None
        return json.dumps(public_log_summary(_svc().verify_log(ops)), indent=2)

    @mcp.tool()
    async def verify_delegation_chain(token: str, root_principals: str, revocations: str = "",
                                      expected_audience: str = "") -> str:
        """Verify a delegation v2 chain (agent to agent to agent) with only public keys.

        Args:
            token: The leaf delegation token.
            root_principals: Comma-separated trusted principal did:keys.
            revocations: Optional JSON list of signed revocation statements.
            expected_audience: The agent presenting the token, when known.
        """
        from attestix.services import chain_delegation as cd
        roots = [r.strip() for r in root_principals.split(",") if r.strip()]
        revs = json.loads(revocations) if revocations else None
        return json.dumps(cd.verify_chain(token, roots, revocations=revs,
                                          expected_audience=expected_audience or None), indent=2)

    @mcp.tool()
    async def submit_approval(approval: str) -> str:
        """Hand over a signed approval (context.approval JSON) for a call that was answered with ask.

        Args:
            approval: The approval object from approve() or `attestix authz approve`, as JSON.
        """
        try:
            return json.dumps(_svc().add_approval(json.loads(approval)))
        except ValueError as e:
            return json.dumps({"error": str(e)})

    @mcp.tool()
    async def submit_revocation(statement: str) -> str:
        """Store a signed revocation of a delegation hop; it revokes that hop and every hop below it.

        Args:
            statement: The compact JWS from chain_delegation.revoke (signed by the hop's delegator or one above).
        """
        try:
            return json.dumps(_svc().add_revocation(statement))
        except ValueError as e:
            return json.dumps({"error": str(e)})
