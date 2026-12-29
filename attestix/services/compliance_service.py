"""Compliance service for Attestix.

EU AI Act compliance profiles, conformity assessments (Article 43),
and declarations of conformity (Annex V).
"""

from attestix.config import storage_transactional

import uuid
from copy import deepcopy
from datetime import datetime, timezone
from typing import Dict, List, Optional

from attestix.audit import AuditEventEmitter, resolve_emitter, safe_emit
from attestix.config import apply_ops, load_compliance
from attestix.storage.repository import ConflictError
from attestix.errors import ErrorCategory, log_and_format_error
from attestix.signing import Signer, select_signer
from attestix.storage.repository import DEFAULT_TENANT


class InvalidComplianceProfileError(ValueError):
    """Raised when a compliance profile is missing fields required to
    generate an Annex V declaration of conformity.

    v0.4.0-rc.3 (P0 #4 of the rc.2 RC validation): previously the service
    returned ``{"error": "...missing required fields..."}`` and the caller
    was expected to introspect the dict. For an EU AI Act compliance
    product, silent fall-through to ``declaration_id=None`` is the worst
    possible failure mode. The service now raises this exception on the
    Annex V missing-fields path so callers fail loudly.

    The exception's ``missing_fields`` attribute lists exactly the fields
    that need to be set on the compliance profile before the declaration
    can be issued.
    """

    def __init__(self, message: str, missing_fields: Optional[list] = None) -> None:
        super().__init__(message)
        self.missing_fields = list(missing_fields or [])


class MissingCompliancePrerequisiteError(InvalidComplianceProfileError):
    """Raised when a prerequisite for generating an Annex V declaration of
    conformity is not satisfied (no compliance profile exists for the agent,
    or no completed conformity assessment has been recorded).

    v0.4.0-rc.4 (P0 #4 finish of the Linux RC validation): the rc.3 fix made
    ``generate_declaration_of_conformity`` raise on the missing Annex V
    *content* fields path, but the **prerequisite** branches (no profile / no
    completed assessment) still returned ``{"error": "..."}`` (no
    ``declaration_id``), reproducing the exact "move forward with
    declaration_id=None" footgun the rc.3 docs claimed to have eliminated.
    Those branches now raise this exception so callers fail loudly on every
    path.

    Subclasses :class:`InvalidComplianceProfileError` so the existing MCP tool
    and REST router handlers (which already catch
    ``InvalidComplianceProfileError``) surface it as a structured 422 / error
    JSON without further changes.
    """


VALID_RISK_CATEGORIES = {"minimal", "limited", "high", "unacceptable"}
VALID_ASSESSMENT_TYPES = {"self", "third_party"}
VALID_ASSESSMENT_RESULTS = {"pass", "conditional", "fail"}

# EU AI Act Annex III high-risk category points (1 through 8).
# Per Article 43, different conformity assessment procedures apply based on
# which Annex III point the system falls under.
VALID_ANNEX_III_CATEGORIES = {1, 2, 3, 4, 5, 6, 7, 8}

# Human-readable descriptions of each Annex III point (Regulation (EU) 2024/1689).
ANNEX_III_DESCRIPTIONS = {
    1: "Biometrics (remote identification, categorisation, emotion recognition)",
    2: "Critical infrastructure (management and operation)",
    3: "Education and vocational training (access, evaluation, assessment)",
    4: "Employment, workers management, access to self-employment",
    5: "Access to essential private and public services and benefits",
    6: "Law enforcement",
    7: "Migration, asylum and border control management",
    8: "Administration of justice and democratic processes",
}

# Exception flags (within Points 2-8) that still mandate third-party assessment
# per Article 43. These are documented carve-outs in the Act where internal
# control (Annex VI) is NOT sufficient and notified body assessment (Annex VII)
# is required regardless of the headline Annex III point.
VALID_ANNEX_III_EXCEPTIONS = {
    # Biometric identification used by or on behalf of law enforcement
    # (Annex III Point 6 sub-use of biometrics).
    "biometric_identification_law_enforcement",
    # Detection of financial fraud affecting access to essential services
    # (Annex III Point 5 sub-use).
    "financial_fraud_detection",
    # Political campaign organization / influencing voter behaviour
    # (Annex III Point 8 sub-use).
    "political_campaign_organization",
}

# EU AI Act Annex V required fields for declaration of conformity
ANNEX_V_REQUIRED = [
    "provider_name",
    "intended_purpose",
    "risk_category",
    "conformity_assessment",
]


def _requires_third_party_assessment(
    annex_iii_category: Optional[int],
    annex_iii_exception: Optional[str],
) -> tuple:
    """Determine whether a high-risk system requires third-party assessment.

    Per EU AI Act Article 43:
      - Annex III Point 1 (biometrics): third-party (Annex VII) required.
      - Annex III Points 2 to 8: self-assessment via internal control (Annex VI)
        is permitted, EXCEPT for three documented carve-outs (biometric
        identification for law enforcement, financial fraud detection, and
        political campaign organization) which still require Annex VII.
      - Unspecified Annex III category: default to requiring third-party
        (fail-safe).

    Returns a tuple of (required: bool, reason: str). `reason` is a human
    readable explanation referencing the specific Annex III point.
    """
    if annex_iii_exception is not None:
        if annex_iii_exception not in VALID_ANNEX_III_EXCEPTIONS:
            # Unknown exception flag - fail safe.
            return (
                True,
                "Unknown Annex III exception flag; defaulting to third-party "
                "assessment (Article 43, fail-safe).",
            )
        return (
            True,
            f"Annex III exception '{annex_iii_exception}' requires third-party "
            f"conformity assessment per Article 43 (Annex VII procedure).",
        )

    if annex_iii_category is None:
        return (
            True,
            "Annex III category not specified for high-risk system; defaulting "
            "to third-party assessment per Article 43 (fail-safe).",
        )

    if annex_iii_category == 1:
        return (
            True,
            "Annex III Point 1 (biometrics) requires third-party conformity "
            "assessment via notified body per Article 43 (Annex VII procedure).",
        )

    if annex_iii_category in {2, 3, 4, 5, 6, 7, 8}:
        return (
            False,
            f"Annex III Point {annex_iii_category} "
            f"({ANNEX_III_DESCRIPTIONS[annex_iii_category]}) permits "
            f"self-assessment via internal control per Article 43 "
            f"(Annex VI procedure).",
        )

    return (
        True,
        f"Invalid Annex III category {annex_iii_category}; defaulting to "
        f"third-party assessment per Article 43 (fail-safe).",
    )


class ComplianceService:
    """Manages EU AI Act compliance profiles, assessments, and declarations."""

    def __init__(
        self,
        signer: Optional[Signer] = None,
        emitter: Optional[AuditEventEmitter] = None,
        tenant_id: str = DEFAULT_TENANT,
    ):
        # v0.4.0: sign through the pluggable Signer seam (default = in-process
        # Ed25519, byte-for-byte identical to v0.3.0).
        self._signer = signer or select_signer(purpose="credentials")
        self._server_did = self._signer.did
        self._identity_svc = None
        self._credential_svc = None
        # v0.4.0 (T033/T034): per-service audit emitter + tenant context (side
        # channel; tenant defaults to "default" for v0.3.0 parity).
        self._emitter = resolve_emitter(emitter, signer)
        self._tenant_id = tenant_id

    @property
    def identity_svc(self):
        """Lazy-load via shared cache to prevent circular imports."""
        if self._identity_svc is None:
            from attestix.services.cache import get_service
            from attestix.services.identity_service import IdentityService
            self._identity_svc = get_service(IdentityService)
        return self._identity_svc

    @property
    def credential_svc(self):
        """Lazy-load via shared cache to prevent circular imports."""
        if self._credential_svc is None:
            from attestix.services.cache import get_service
            from attestix.services.credential_service import CredentialService
            self._credential_svc = get_service(CredentialService)
        return self._credential_svc

    @storage_transactional
    def create_compliance_profile(
        self,
        agent_id: str,
        risk_category: str,
        provider_name: str,
        intended_purpose: str = "",
        transparency_obligations: str = "",
        human_oversight_measures: str = "",
        provider_address: str = "",
        authorised_representative: str = "",
        annex_iii_category: Optional[int] = None,
        annex_iii_exception: Optional[str] = None,
    ) -> dict:
        """Create an EU AI Act compliance profile for an agent.

        Args:
            annex_iii_category: For high-risk systems, the Annex III point
                (1 through 8) the system falls under. Point 1 covers biometrics
                and mandates third-party assessment; Points 2-8 permit
                self-assessment via internal control (Annex VI). Optional for
                non-high-risk systems; if omitted for a high-risk system the
                service defaults to requiring third-party assessment.
            annex_iii_exception: For high-risk systems in Points 2-8, a flag
                indicating the system falls into one of the documented
                carve-outs that still require third-party assessment. Valid
                values: 'biometric_identification_law_enforcement',
                'financial_fraud_detection', 'political_campaign_organization'.
        """
        try:
            if risk_category not in VALID_RISK_CATEGORIES:
                return {
                    "error": f"Invalid risk_category '{risk_category}'. "
                    f"Must be one of: {', '.join(sorted(VALID_RISK_CATEGORIES))}"
                }

            if risk_category == "unacceptable":
                return {
                    "error": "Unacceptable-risk AI systems are prohibited under the EU AI Act "
                    "(Article 5). Cannot create a compliance profile for prohibited systems."
                }

            # Validate Annex III category if provided
            if annex_iii_category is not None:
                if annex_iii_category not in VALID_ANNEX_III_CATEGORIES:
                    return {
                        "error": f"Invalid annex_iii_category '{annex_iii_category}'. "
                        f"Must be one of: {sorted(VALID_ANNEX_III_CATEGORIES)} "
                        f"(see EU AI Act Annex III)."
                    }

            # Validate Annex III exception flag if provided
            if annex_iii_exception is not None:
                if annex_iii_exception not in VALID_ANNEX_III_EXCEPTIONS:
                    return {
                        "error": f"Invalid annex_iii_exception '{annex_iii_exception}'. "
                        f"Must be one of: {sorted(VALID_ANNEX_III_EXCEPTIONS)}."
                    }

            # Verify agent exists
            agent = self.identity_svc.get_identity(agent_id)
            if not agent:
                return {"error": f"Agent {agent_id} not found"}

            # Check for existing profile
            data = load_compliance()
            for p in data["profiles"]:
                if p["agent_id"] == agent_id:
                    return {"error": f"Compliance profile already exists for {agent_id}. Use get_compliance_profile to view it."}

            profile_id = f"comp:{uuid.uuid4().hex[:12]}"
            now = datetime.now(timezone.utc).isoformat()

            # Determine required obligations based on risk category
            required_obligations = self._get_required_obligations(risk_category)

            profile = {
                "profile_id": profile_id,
                "agent_id": agent_id,
                "risk_category": risk_category,
                "annex_iii_category": annex_iii_category,
                "annex_iii_exception": annex_iii_exception,
                "provider": {
                    "name": provider_name,
                    "did": self._server_did,
                    "address": provider_address,
                    "authorised_representative": authorised_representative,
                },
                "ai_system": {
                    "intended_purpose": intended_purpose,
                    "display_name": agent.get("display_name", ""),
                },
                "transparency": {
                    "obligations": transparency_obligations,
                    "human_oversight_measures": human_oversight_measures,
                },
                "required_obligations": required_obligations,
                "conformity": {
                    "assessment_completed": False,
                    "assessment_id": None,
                    "declaration_id": None,
                    "ce_marking_eligible": False,
                },
                "created_at": now,
                "updated_at": now,
            }

            signable = {k: v for k, v in profile.items() if k != "signature"}
            profile["signature"] = self._signer.sign(signable)

            try:
                # add_unique: two concurrent creations cannot both make a profile.
                apply_ops("compliance", [["add_unique", "profiles", {"agent_id": agent_id}, profile]])
            except ConflictError:
                return {"error": f"Compliance profile already exists for {agent_id}. Use get_compliance_profile to view it."}

            # Link compliance profile to UAIT
            self.identity_svc.update_compliance_ref(agent_id, profile_id)

            safe_emit(
                self._emitter,
                action="compliance.create_profile",
                target_id=profile_id,
                target_collection="compliance",
                actor=self._server_did,
                tenant_id=self._tenant_id,
                after={"profile_id": profile_id, "agent_id": agent_id,
                       "risk_category": risk_category},
            )

            return profile
        except Exception as e:
            msg = log_and_format_error(
                "create_compliance_profile", e, ErrorCategory.COMPLIANCE,
                agent_id=agent_id,
            )
            return {"error": msg}

    @storage_transactional
    def update_compliance_profile(
        self,
        agent_id: str,
        intended_purpose: Optional[str] = None,
        transparency_obligations: Optional[str] = None,
        human_oversight_measures: Optional[str] = None,
        provider_name: Optional[str] = None,
    ) -> dict:
        """Update an existing compliance profile with new information."""
        try:
            data = load_compliance()
            for p in data["profiles"]:
                if p["agent_id"] == agent_id:
                    old_p = deepcopy(p)
                    if intended_purpose is not None:
                        p["ai_system"]["intended_purpose"] = intended_purpose
                    if transparency_obligations is not None:
                        p["transparency"]["obligations"] = transparency_obligations
                    if human_oversight_measures is not None:
                        p["transparency"]["human_oversight_measures"] = human_oversight_measures
                    if provider_name is not None:
                        p["provider"]["name"] = provider_name
                    p["updated_at"] = datetime.now(timezone.utc).isoformat()

                    # Re-sign
                    signable = {k: v for k, v in p.items() if k != "signature"}
                    p["signature"] = self._signer.sign(signable)

                    # Compare-and-swap: a concurrent change makes this fail, never vanish.
                    apply_ops("compliance", [["swap", "profiles", old_p, p]])
                    safe_emit(
                        self._emitter,
                        action="compliance.update_profile",
                        target_id=p["profile_id"],
                        target_collection="compliance",
                        actor=self._server_did,
                        tenant_id=self._tenant_id,
                        after={"profile_id": p["profile_id"], "agent_id": agent_id},
                    )
                    return p
            return {"error": f"No compliance profile found for {agent_id}"}
        except Exception as e:
            msg = log_and_format_error(
                "update_compliance_profile", e, ErrorCategory.COMPLIANCE,
                agent_id=agent_id,
            )
            return {"error": msg}

    def get_compliance_profile(self, agent_id: str) -> Optional[dict]:
        """Get the compliance profile for an agent."""
        data = load_compliance()
        for p in data["profiles"]:
            if p["agent_id"] == agent_id:
                return p
        return None

    @storage_transactional
    def record_conformity_assessment(
        self,
        agent_id: str,
        assessment_type: str,
        assessor_name: str,
        result: str,
        findings: str = "",
        ce_marking_eligible: bool = False,
    ) -> dict:
        """Record a conformity assessment (Article 43)."""
        try:
            if assessment_type not in VALID_ASSESSMENT_TYPES:
                return {
                    "error": f"Invalid assessment_type '{assessment_type}'. "
                    f"Must be one of: {', '.join(sorted(VALID_ASSESSMENT_TYPES))}"
                }
            if result not in VALID_ASSESSMENT_RESULTS:
                return {
                    "error": f"Invalid result '{result}'. "
                    f"Must be one of: {', '.join(sorted(VALID_ASSESSMENT_RESULTS))}"
                }

            # Verify compliance profile exists
            profile = self.get_compliance_profile(agent_id)
            if not profile:
                return {"error": f"No compliance profile found for {agent_id}. Create one first."}

            # Article 43 differentiation: third-party is only required for
            # specific Annex III categories/exceptions, not all high-risk.
            if profile["risk_category"] == "high" and assessment_type == "self":
                annex_cat = profile.get("annex_iii_category")
                annex_exc = profile.get("annex_iii_exception")
                required, reason = _requires_third_party_assessment(
                    annex_cat, annex_exc
                )
                if required:
                    return {
                        "error": (
                            f"Self-assessment not permitted: {reason} Use "
                            f"assessment_type='third_party' with a notified body."
                        )
                    }

            assessment_id = f"assess:{uuid.uuid4().hex[:12]}"
            now = datetime.now(timezone.utc).isoformat()

            assessment = {
                "assessment_id": assessment_id,
                "agent_id": agent_id,
                "assessment_type": assessment_type,
                "assessment_scope": "provider_recorded_assessment",
                "legal_conformity": "not_assessed",
                "assessor_authority_verified": False,
                "assessor_name": assessor_name,
                "result": result,
                "findings": findings,
                "ce_marking_eligible": ce_marking_eligible and result == "pass",
                "assessed_at": now,
                "assessed_by": self._server_did,
            }

            signable = {k: v for k, v in assessment.items() if k != "signature"}
            assessment["signature"] = self._signer.sign(signable)

            data = load_compliance()
            ops = [["append", "assessments", assessment]]

            # Update profile with assessment reference
            for p in data["profiles"]:
                if p["agent_id"] == agent_id:
                    old_p = deepcopy(p)
                    p["conformity"]["assessment_completed"] = result in ("pass", "conditional")
                    p["conformity"]["assessment_id"] = assessment_id
                    p["conformity"]["ce_marking_eligible"] = assessment["ce_marking_eligible"]
                    p["updated_at"] = now
                    ops.append(["swap", "profiles", old_p, p])
                    break

            apply_ops("compliance", ops)

            safe_emit(
                self._emitter,
                action="compliance.record_assessment",
                target_id=assessment_id,
                target_collection="compliance",
                actor=self._server_did,
                tenant_id=self._tenant_id,
                after={"assessment_id": assessment_id, "agent_id": agent_id,
                       "assessment_type": assessment_type, "result": result},
            )

            return assessment
        except Exception as e:
            msg = log_and_format_error(
                "record_conformity_assessment", e, ErrorCategory.COMPLIANCE,
                agent_id=agent_id,
            )
            return {"error": msg}

    @storage_transactional
    def generate_declaration_of_conformity(self, agent_id: str) -> dict:
        """Generate a draft Annex V document from recorded evidence.

        The provider must review and adopt the declaration. Generating or
        signing this draft does not establish legal conformity.

        Raises:
            InvalidComplianceProfileError: when the compliance profile is
                missing one or more fields required by Annex V (e.g.
                ``transparency_obligations``). The exception's
                ``missing_fields`` attribute lists the specific fields the
                caller must populate before retrying. This replaces the
                pre-rc.3 silent ``{"error": "..."}`` return that let
                callers move forward with ``declaration_id=None``.
        """
        try:
            profile = self.get_compliance_profile(agent_id)
            if not profile:
                # v0.4.0-rc.4 (P0 #4 finish): raise on the no-profile
                # prerequisite branch instead of returning an error dict, so
                # callers cannot move forward with declaration_id=None.
                raise MissingCompliancePrerequisiteError(
                    f"Cannot generate declaration: no compliance profile exists "
                    f"for agent {agent_id}; create one with "
                    f"create_compliance_profile() before generating a "
                    f"declaration."
                )

            # Check prerequisites
            if not profile["conformity"]["assessment_completed"]:
                # v0.4.0-rc.4 (P0 #4 finish): raise on the assessment-missing
                # prerequisite branch instead of returning an error dict.
                raise MissingCompliancePrerequisiteError(
                    f"Cannot generate declaration: no completed conformity "
                    f"assessment for agent {agent_id}; record one with "
                    f"record_conformity_assessment() (result 'pass' or "
                    f"'conditional') before generating a declaration."
                )

            # Validate required Annex V fields
            missing_fields = []
            if not profile["ai_system"].get("intended_purpose", "").strip():
                missing_fields.append("intended_purpose")
            if not profile["transparency"].get("obligations", "").strip():
                missing_fields.append("transparency_obligations")
            if profile["risk_category"] == "high":
                if not profile["transparency"].get("human_oversight_measures", "").strip():
                    missing_fields.append("human_oversight_measures")
                # Re-validate Article 43: third-party assessment requirement is
                # tied to specific Annex III categories / exceptions, not all
                # high-risk systems.
                data_check = load_compliance()
                assess_id = profile["conformity"]["assessment_id"]
                if assess_id:
                    assessment = next(
                        (a for a in data_check["assessments"] if a["assessment_id"] == assess_id),
                        None
                    )
                    if assessment and assessment.get("assessment_type") != "third_party":
                        required, reason = _requires_third_party_assessment(
                            profile.get("annex_iii_category"),
                            profile.get("annex_iii_exception"),
                        )
                        if required:
                            # v0.4.0-rc.4 (P0 #4 finish): raise on the
                            # wrong-assessment-type prerequisite branch too so
                            # no early-return error dict survives in this method.
                            raise MissingCompliancePrerequisiteError(
                                f"Cannot issue declaration: {reason} Current "
                                f"assessment for agent {agent_id} is a "
                                f"self-assessment; record a third_party "
                                f"conformity assessment with a notified body "
                                f"via record_conformity_assessment() before "
                                f"generating a declaration."
                            )
            if missing_fields:
                # v0.4.0-rc.3 (P0 #4): raise instead of returning an error dict
                # so callers cannot silently move forward with declaration_id=None.
                # For an EU AI Act compliance product, silent fall-through on a
                # missing Annex V field is the worst possible failure mode.
                msg = (
                    f"Cannot generate declaration: missing required fields: "
                    f"{', '.join(missing_fields)}. Update the compliance profile "
                    f"first via update_compliance_profile(...)."
                )
                raise InvalidComplianceProfileError(
                    msg, missing_fields=missing_fields
                )

            declaration_id = f"decl:{uuid.uuid4().hex[:12]}"
            now = datetime.now(timezone.utc).isoformat()

            # Retrieve assessment details for notified body info
            assess_record = None
            assess_id = profile["conformity"]["assessment_id"]
            if assess_id:
                data_check = load_compliance()
                assess_record = next(
                    (a for a in data_check["assessments"] if a["assessment_id"] == assess_id),
                    None
                )

            # Build EU AI Act Annex V declaration of conformity
            # Fields follow the structure prescribed in Annex V of Regulation (EU) 2024/1689
            declaration = {
                "declaration_id": declaration_id,
                "agent_id": agent_id,
                "regulation_reference": "Regulation (EU) 2024/1689 (EU AI Act) Annex V",
                "document_status": "draft_for_provider_review",
                "assessment_scope": "recorded_evidence_checklist",
                "legal_conformity": "not_assessed",
                "provider_assertion_verified": False,
                "ce_marking_eligibility_source": "provider_recorded_unverified",
                "reference_standards": [
                    "ISO/IEC 42001:2023 (AI Management System)",
                    "ISO/IEC 23894:2023 (AI Risk Management)",
                ],
                "annex_v_fields": {
                    # 1. Name, address of the provider
                    "1_provider_name": profile["provider"]["name"],
                    "1a_provider_address": profile["provider"].get("address", ""),
                    # 2. Authorised representative (if applicable)
                    "2_authorised_representative": profile["provider"].get(
                        "authorised_representative", ""
                    ),
                    # 3. AI system identification
                    "3_ai_system_name": profile["ai_system"]["display_name"],
                    "3a_ai_system_id": agent_id,
                    "3b_ai_system_version": "0.1.0",
                    # 4. Intended purpose
                    "4_intended_purpose": profile["ai_system"]["intended_purpose"],
                    # 5. Risk classification
                    "5_risk_category": profile["risk_category"],
                    "5a_annex_iii_category": profile.get("annex_iii_category"),
                    "5b_annex_iii_exception": profile.get("annex_iii_exception"),
                    # 6. Conformity assessment procedure
                    "6_conformity_assessment_id": profile["conformity"]["assessment_id"],
                    "6a_assessment_type": (
                        assess_record["assessment_type"] if assess_record else ""
                    ),
                    "6b_assessor_name": (
                        assess_record["assessor_name"] if assess_record else ""
                    ),
                    # 7. Harmonized standards or common specifications applied
                    # Reference standards are not evidence of standards applied.
                    "7_harmonized_standards": [],
                    # 8. Transparency obligations
                    "8_transparency_obligations": profile["transparency"]["obligations"],
                    # 9. Human oversight measures
                    "9_human_oversight": profile["transparency"]["human_oversight_measures"],
                    # 10. CE marking eligibility
                    "10_ce_marking_eligible": profile["conformity"]["ce_marking_eligible"],
                    # 11. Sole responsibility statement
                    "11_sole_responsibility": (
                        f"Draft for review by {profile['provider']['name']}: the provider "
                        f"would declare under "
                        f"sole responsibility that the AI system identified above is in "
                        f"conformity with the provisions of Regulation (EU) 2024/1689."
                    ),
                    # 12. Declaration date and signature
                    "12_declaration_date": now,
                    "12a_signatory_did": profile["provider"]["did"],
                },
                "issued_at": now,
                "issuer_did": self._server_did,
            }

            signable = {k: v for k, v in declaration.items() if k != "signature"}
            declaration["signature"] = self._signer.sign(signable)

            data = load_compliance()
            ops = [["append", "declarations", declaration]]

            # Update profile with declaration reference
            for p in data["profiles"]:
                if p["agent_id"] == agent_id:
                    old_p = deepcopy(p)
                    p["conformity"]["declaration_id"] = declaration_id
                    p["updated_at"] = now
                    ops.append(["swap", "profiles", old_p, p])
                    break

            apply_ops("compliance", ops)

            # Issue a Verifiable Credential for this declaration.
            # v0.4.0-rc.4: surface the issued VC's id on the declaration return
            # as ``credential_id`` so callers can bundle it into a Verifiable
            # Presentation directly (the grc-consultant quickstart's VP step
            # needs exactly this id). Previously the VC was issued but its id
            # was discarded, so the declaration dict had no credential id to
            # reference.
            issued_credential = self.credential_svc.issue_credential(
                subject_id=agent_id,
                credential_type="EUAIActComplianceCredential",
                issuer_name=profile["provider"]["name"],
                claims={
                    "declaration_id": declaration_id,
                    "risk_category": profile["risk_category"],
                    "conformity_assessment_id": profile["conformity"]["assessment_id"],
                    "ce_marking_eligible": profile["conformity"]["ce_marking_eligible"],
                    "compliance_claims_version": 2,
                    "declaration_generated": True,
                    "document_status": "draft_for_provider_review",
                    "workflow_complete": self.get_compliance_status(agent_id).get(
                        "workflow_complete", False
                    ),
                    "assessment_scope": "recorded_evidence_checklist",
                    "legal_conformity": "not_assessed",
                    "ce_marking_eligibility_source": "provider_recorded_unverified",
                    "eu_ai_act_compliant": None,
                    "deprecated_fields": {
                        "eu_ai_act_compliant": "Deprecated: legal conformity is not assessed; use legal_conformity"
                    },
                },
                expiry_days=365,
            )
            if isinstance(issued_credential, dict) and issued_credential.get("id"):
                declaration["credential_id"] = issued_credential["id"]

            safe_emit(
                self._emitter,
                action="compliance.generate_declaration",
                target_id=declaration_id,
                target_collection="compliance",
                actor=self._server_did,
                tenant_id=self._tenant_id,
                after={"declaration_id": declaration_id, "agent_id": agent_id},
            )

            return declaration
        except InvalidComplianceProfileError:
            # v0.4.0-rc.3 (P0 #4): propagate the validation error rather than
            # swallowing it into an {"error": "..."} dict. Callers MUST handle
            # missing-field validation explicitly.
            raise
        except Exception as e:
            msg = log_and_format_error(
                "generate_declaration_of_conformity", e, ErrorCategory.COMPLIANCE,
                agent_id=agent_id,
            )
            return {"error": msg}

    def get_compliance_status(self, agent_id: str) -> dict:
        """Check completeness of the recorded evidence workflow.

        Presence checks do not assess applicability, evidence quality, or legal
        conformity. The deprecated compliant field aliases workflow_complete.
        """
        try:
            profile = self.get_compliance_profile(agent_id)
            if not profile:
                return {"error": f"No compliance profile found for {agent_id}"}

            status = {
                "agent_id": agent_id,
                "risk_category": profile["risk_category"],
                "compliant": False,
                "workflow_complete": False,
                "assessment_scope": "recorded_evidence_checklist",
                "legal_conformity": "not_assessed",
                "deprecated_fields": {
                    "compliant": "Deprecated alias for workflow_complete; not a legal conformity determination"
                },
                "completed": [],
                "missing": [],
            }

            # 1. Profile exists (all risk levels)
            status["completed"].append("compliance_profile_created")

            # 2. Intended purpose documented (all risk levels)
            if profile["ai_system"].get("intended_purpose"):
                status["completed"].append("intended_purpose_documented")
            else:
                status["missing"].append("intended_purpose_documented")

            # 3. Transparency obligations (limited + high)
            if profile["risk_category"] in ("limited", "high"):
                if profile["transparency"].get("obligations"):
                    status["completed"].append("transparency_obligations_declared")
                else:
                    status["missing"].append("transparency_obligations_declared")

            # 4. Human oversight measures (high-risk only, Article 14)
            if profile["risk_category"] == "high":
                if profile["transparency"].get("human_oversight_measures"):
                    status["completed"].append("human_oversight_measures")
                else:
                    status["missing"].append("human_oversight_measures")

            # 5. Conformity assessment (all risk levels)
            if profile["conformity"]["assessment_completed"]:
                status["completed"].append("conformity_assessment_passed")
            else:
                status["missing"].append("conformity_assessment_passed")

            # 6. Declaration of conformity (all risk levels)
            if profile["conformity"]["declaration_id"]:
                status["completed"].append("declaration_of_conformity_issued")
            else:
                status["missing"].append("declaration_of_conformity_issued")

            # 7-8. Check provenance (training data + model lineage)
            from attestix.config import load_provenance
            prov_data = load_provenance()
            has_training = any(
                e["agent_id"] == agent_id and e["entry_type"] == "training_data"
                for e in prov_data["entries"]
            )
            has_lineage = any(
                e["agent_id"] == agent_id and e["entry_type"] == "model_lineage"
                for e in prov_data["entries"]
            )

            if has_training:
                status["completed"].append("training_data_provenance")
            else:
                status["missing"].append("training_data_provenance")

            if has_lineage:
                status["completed"].append("model_lineage_recorded")
            else:
                status["missing"].append("model_lineage_recorded")

            # 9-16. High-risk specific obligations (Articles 9-15)
            if profile["risk_category"] == "high":
                high_risk_obligations = self._check_high_risk_obligations(
                    agent_id, profile, prov_data
                )
                for obligation, met in high_risk_obligations.items():
                    if met:
                        status["completed"].append(obligation)
                    else:
                        status["missing"].append(obligation)

            # This is checklist completeness, not a legal determination.
            status["workflow_complete"] = len(status["missing"]) == 0
            status["compliant"] = status["workflow_complete"]
            total = len(status["completed"]) + len(status["missing"])
            status["completion_pct"] = round(
                len(status["completed"]) / total * 100, 1
            ) if total > 0 else 0.0

            return status
        except Exception as e:
            msg = log_and_format_error(
                "get_compliance_status", e, ErrorCategory.COMPLIANCE,
                agent_id=agent_id,
            )
            return {"error": msg}

    def _check_high_risk_obligations(
        self, agent_id: str, profile: dict, prov_data: dict
    ) -> Dict[str, bool]:
        """Check all 12 high-risk EU AI Act obligations (Articles 9-15).

        Returns a dict of obligation_name -> bool (met or not).
        """
        audit_entries = [
            e for e in prov_data["audit_log"] if e["agent_id"] == agent_id
        ]

        return {
            # Article 9: Risk management system
            "risk_management_system": bool(
                profile.get("risk_management", {}).get("documented")
            ),
            # Article 10: Data governance
            "data_governance": any(
                e["agent_id"] == agent_id
                and e["entry_type"] == "training_data"
                and e.get("data_governance_measures")
                for e in prov_data["entries"]
            ),
            # Article 11: Technical documentation
            "technical_documentation": bool(
                profile["ai_system"].get("intended_purpose")
                and any(
                    e["agent_id"] == agent_id and e["entry_type"] == "model_lineage"
                    for e in prov_data["entries"]
                )
            ),
            # Article 12: Record keeping / automatic logging
            "record_keeping": len(audit_entries) > 0,
            # Article 13: Transparency to users
            "transparency_to_users": bool(
                profile["transparency"].get("obligations")
            ),
            # Article 15: Accuracy, robustness, cybersecurity
            "accuracy_robustness_cybersecurity": any(
                e["agent_id"] == agent_id
                and e["entry_type"] == "model_lineage"
                and bool(e.get("evaluation_metrics"))
                for e in prov_data["entries"]
            ),
            # Post-market monitoring (Article 72)
            "post_market_monitoring": bool(
                profile.get("post_market_monitoring", {}).get("plan_documented")
            ),
            # Serious incident reporting (Article 73)
            "serious_incident_reporting": bool(
                profile.get("incident_reporting", {}).get("process_documented")
            ),
        }

    def list_compliance_profiles(
        self,
        risk_category: Optional[str] = None,
        compliant_only: bool = False,
        limit: int = 50,
    ) -> List[dict]:
        """List evidence profiles with optional filters.

        The legacy compliant_only filter checks recorded declaration presence,
        not legal conformity or full workflow completeness.
        """
        try:
            data = load_compliance()
            results = []

            for profile in data["profiles"]:
                if risk_category and profile["risk_category"] != risk_category:
                    continue
                if compliant_only:
                    if not profile["conformity"]["declaration_id"]:
                        continue

                results.append(profile)
                if len(results) >= limit:
                    break

            return results
        except Exception as e:
            msg = log_and_format_error(
                "list_compliance_profiles", e, ErrorCategory.COMPLIANCE,
            )
            return [{"error": msg}]

    def _get_required_obligations(self, risk_category: str) -> List[str]:
        """Return required obligations based on EU AI Act risk category."""
        base = ["registration_in_eu_database"]

        if risk_category == "minimal":
            return base + ["voluntary_code_of_conduct"]

        if risk_category == "limited":
            return base + [
                "transparency_disclosure",
                "inform_users_of_ai_interaction",
            ]

        if risk_category == "high":
            return base + [
                "conformity_assessment",
                "quality_management_system",
                "risk_management_system",
                "data_governance",
                "technical_documentation",
                "record_keeping",
                "transparency_to_users",
                "human_oversight",
                "accuracy_robustness_cybersecurity",
                "post_market_monitoring",
                "serious_incident_reporting",
            ]

        if risk_category == "unacceptable":
            return ["PROHIBITED_SYSTEM"]

        return base
