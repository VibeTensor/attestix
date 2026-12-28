"""Credential MCP tools for Attestix (8 tools).

W3C Verifiable Credentials (VC Data Model 1.1) issuance and verification.
"""

import json

from attestix.auth.crypto import strict_json_loads


def _validate_required(params: dict) -> str:
    for name, value in params.items():
        if not value or (isinstance(value, str) and not value.strip()):
            return json.dumps({"error": f"{name} cannot be empty"})
    return ""


def register(mcp):
    """Register credential tools with the MCP server."""

    @mcp.tool()
    async def issue_credential(
        agent_id: str,
        credential_type: str,
        issuer_name: str,
        claims_json: str,
        expiry_days: int = 365,
        vc_version: str = "2.0",
    ) -> str:
        """Issue a W3C Verifiable Credential (VC 2.0 with an eddsa-jcs-2022 proof by default).

        Args:
            agent_id: The Attestix agent ID this credential is about.
            credential_type: Credential type (e.g., EUAIActComplianceCredential, AgentIdentityCredential).
            issuer_name: Name of the issuing authority.
            claims_json: JSON string of credential claims (e.g., {"compliant": true, "risk_level": "high"}).
            expiry_days: Days until credential expires (default 365).
            vc_version: "2.0" (default) or "1.1" (legacy Ed25519Signature2020 form, for older verifiers).
        """
        err = _validate_required({"agent_id": agent_id,
                                   "credential_type": credential_type,
                                   "issuer_name": issuer_name, "claims_json": claims_json})
        if err:
            return err

        from attestix.services.cache import get_service
        from attestix.services.credential_service import CredentialService

        svc = get_service(CredentialService)
        try:
            claims = strict_json_loads(claims_json)
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON in claims_json"})

        result = svc.issue_credential(
            agent_id=agent_id,
            credential_type=credential_type,
            issuer_name=issuer_name,
            claims=claims,
            expiry_days=expiry_days,
            vc_version=vc_version,
        )
        return json.dumps(result, indent=2, default=str)

    @mcp.tool()
    async def verify_credential(credential_id: str) -> str:
        """Verify a Verifiable Credential: check signature, expiry, and revocation.

        Args:
            credential_id: The credential URN (e.g., urn:uuid:...).
        """
        from attestix.services.cache import get_service
        from attestix.services.credential_service import CredentialService

        svc = get_service(CredentialService)
        result = svc.verify_credential(credential_id)
        return json.dumps(result, indent=2, default=str)

    @mcp.tool()
    async def revoke_credential(credential_id: str, reason: str = "") -> str:
        """Revoke a Verifiable Credential.

        Args:
            credential_id: The credential URN to revoke.
            reason: Why the credential is being revoked.
        """
        from attestix.services.cache import get_service
        from attestix.services.credential_service import CredentialService

        svc = get_service(CredentialService)
        result = svc.revoke_credential(credential_id, reason)
        return json.dumps(result, indent=2, default=str)

    @mcp.tool()
    async def get_credential(credential_id: str) -> str:
        """Get full details of a Verifiable Credential.

        Args:
            credential_id: The credential URN.
        """
        from attestix.services.cache import get_service
        from attestix.services.credential_service import CredentialService

        svc = get_service(CredentialService)
        result = svc.get_credential(credential_id)
        if result is None:
            return json.dumps({"error": f"Credential {credential_id} not found"})
        return json.dumps(result, indent=2, default=str)

    @mcp.tool()
    async def list_credentials(
        agent_id: str = "",
        credential_type: str = "",
        valid_only: bool = False,
        limit: int = 50,
    ) -> str:
        """List Verifiable Credentials with optional filters.

        Args:
            agent_id: Filter by subject agent ID. Empty = all agents.
            credential_type: Filter by type (e.g., EUAIActComplianceCredential). Empty = all types.
            valid_only: Only return non-revoked, non-expired credentials.
            limit: Maximum number of results.
        """
        from attestix.services.cache import get_service
        from attestix.services.credential_service import CredentialService

        svc = get_service(CredentialService)
        results = svc.list_credentials(
            agent_id=agent_id or None,
            credential_type=credential_type or None,
            valid_only=valid_only,
            limit=limit,
        )
        return json.dumps(results, indent=2, default=str)

    @mcp.tool()
    async def verify_credential_external(credential_json: str) -> str:
        """Verify a Verifiable Credential provided as raw JSON.

        Use this when you receive a VC from another party and need to validate it
        without it being in local storage. Checks signature, expiry, and structure.
        ``valid: true`` with ``revocation_status: "unknown"`` means revocation
        was not checked (no status list for the credential was supplied).

        Args:
            credential_json: The full W3C Verifiable Credential as a JSON string.
        """
        from attestix.services.cache import get_service
        from attestix.services.credential_service import CredentialService

        svc = get_service(CredentialService)
        try:
            credential = strict_json_loads(credential_json)
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON in credential_json"})

        result = svc.verify_credential_external(credential)
        return json.dumps(result, indent=2, default=str)

    @mcp.tool()
    async def verify_presentation(
        presentation_json: str, expected_challenge: str = "", expected_domain: str = "",
    ) -> str:
        """Verify a Verifiable Presentation provided as raw JSON.

        Validates the VP signature and each contained credential. When the
        verifier supplies expected context, checks the signed challenge/domain.
        The verifier must separately consume challenges to prevent reuse.

        Args:
            presentation_json: The full W3C Verifiable Presentation as a JSON string.
            expected_challenge: Challenge issued by the verifier, when required.
            expected_domain: Intended verifier domain, when required.
        """
        from attestix.services.cache import get_service
        from attestix.services.credential_service import CredentialService

        svc = get_service(CredentialService)
        try:
            presentation = strict_json_loads(presentation_json)
        except json.JSONDecodeError:
            return json.dumps({"error": "Invalid JSON in presentation_json"})

        result = svc.verify_presentation(
            presentation, expected_challenge=expected_challenge or None,
            expected_domain=expected_domain or None,
        )
        return json.dumps(result, indent=2, default=str)

    @mcp.tool()
    async def create_verifiable_presentation(
        agent_id: str,
        credential_ids: str,
        audience_did: str = "",
        challenge: str = "",
    ) -> str:
        """Bundle multiple Verifiable Credentials into a Verifiable Presentation.

        Creates a signed VP that an agent can present to a verifier to prove compliance.

        Args:
            agent_id: The Attestix agent ID (holder/presenter).
            credential_ids: Comma-separated credential URNs to include.
            audience_did: DID of the intended verifier (optional).
            challenge: Nonce provided by the verifier for replay protection (optional).
        """
        from attestix.services.cache import get_service
        from attestix.services.credential_service import CredentialService

        svc = get_service(CredentialService)
        ids = [c.strip() for c in credential_ids.split(",") if c.strip()]
        if not ids:
            return json.dumps({"error": "No credential_ids provided"})

        result = svc.create_verifiable_presentation(
            agent_id=agent_id,
            credential_ids=ids,
            audience_did=audience_did,
            challenge=challenge,
        )
        return json.dumps(result, indent=2, default=str)
