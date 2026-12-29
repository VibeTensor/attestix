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
from attestix.config import apply_ops, load_compliance, update_record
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

#: The EU AI Act rules (Annex III labels, Article 43 routes, obligation lists,
#: gap checks, Annex V items, Article 73 deadlines) live in the signed
#: regulation pack ``attestix/packs/data/eu-ai-act.json``, not in code.
EU_AI_ACT_PACK = "eu-ai-act"


def _eu_pack():
    from attestix.packs import load_pack
    return load_pack(EU_AI_ACT_PACK)


def annex_iii_description(point: int) -> str:
    return _eu_pack().table("annex_iii_points")[str(point)]


# Flags accepted on a profile. Only the law-enforcement flag concerns routing
# (it marks an Annex III point 1 use); the other two describe uses that Annex III
# itself excludes (points 5(b) and 8(b)), so they produce a warning instead.
VALID_ANNEX_III_EXCEPTIONS = {
    "biometric_identification_law_enforcement",
    "financial_fraud_detection",
    "political_campaign_organization",
}

# Profile fields an Annex V declaration cannot be drafted without.
ANNEX_V_REQUIRED = [
    "provider_name",
    "intended_purpose",
    "risk_category",
    "conformity_assessment",
]


def _requires_third_party_assessment(
    annex_iii_category: Optional[int],
    annex_iii_exception: Optional[str],
    harmonised_standards_applied_in_full: bool = False,
) -> tuple:
    """Whether Article 43 routes a high-risk system to a notified body.

    Returns ``(required, reason)``. Routes come from the EU AI Act pack:
    Annex III points 2 to 8 use internal control (Annex VI, Article 43(2)).
    Point 1 may use internal control only where the provider records that
    harmonised standards or common specifications are applied in full
    (Article 43(1)); otherwise Annex VII. An unknown or missing point fails
    safe to a notified body.
    """
    routes = _eu_pack().table("conformity_routes")
    outside = routes["outside_annex_iii"]
    if annex_iii_exception is not None and annex_iii_exception not in VALID_ANNEX_III_EXCEPTIONS:
        return (True, "Unknown Annex III exception flag; defaulting to third-party assessment (Article 43, fail-safe).")
    if annex_iii_exception in outside:
        # The flag describes a use Annex III excludes; route by the point alone and say so.
        required, reason = _requires_third_party_assessment(
            annex_iii_category, None, harmonised_standards_applied_in_full)
        return (required, f"{reason} Note: {outside[annex_iii_exception]}")
    if annex_iii_exception == "biometric_identification_law_enforcement":
        annex_iii_category = 1
    if annex_iii_category is None:
        return (True, "Annex III category not specified for high-risk system; defaulting to third-party "
                      "assessment per Article 43 (fail-safe).")
    if annex_iii_category == 1:
        reason = f"Annex III Point 1 ({annex_iii_description(1)}): {routes['point_1_reference']}."
        if annex_iii_exception:
            reason = (f"Annex III exception '{annex_iii_exception}' is an Annex III point 1 use. {reason} "
                      f"{routes['law_enforcement_note']}.")
        if harmonised_standards_applied_in_full:
            return (False, "Annex III point 1 with harmonised standards or common specifications applied in "
                           "full (provider-recorded): " + reason)
        return (True, reason)
    if annex_iii_category in routes["internal_control_points"]:
        return (False, f"Annex III point {annex_iii_category} ({annex_iii_description(annex_iii_category)}): "
                       f"{routes['internal_control_reference']}.")
    return (True, f"Invalid Annex III category {annex_iii_category}; defaulting to third-party assessment "
                  f"per Article 43 (fail-safe).")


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
        harmonised_standards_applied_in_full: bool = False,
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
                The last two describe uses Annex III excludes (points 5(b) and
                8(b)); the profile is kept with a warning.
            harmonised_standards_applied_in_full: Provider-recorded statement
                that harmonised standards or common specifications are applied
                in full; lets an Annex III point 1 system use internal control
                (Article 43(1)). Attestix does not check it.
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
                "harmonised_standards_applied_in_full": bool(harmonised_standards_applied_in_full),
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

            outside = _eu_pack().table("conformity_routes")["outside_annex_iii"]
            if annex_iii_exception in outside:
                return {**profile, "warnings": [outside[annex_iii_exception]]}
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
        system_version: Optional[str] = None,
        standards_applied: Optional[List[str]] = None,
        harmonised_standards_applied_in_full: Optional[bool] = None,
        data_protection_statement: Optional[str] = None,
        place_of_issue: Optional[str] = None,
        signatory_name: Optional[str] = None,
        signatory_function: Optional[str] = None,
    ) -> dict:
        """Update an existing compliance profile with new information.

        ``system_version``, ``standards_applied`` and the declaration inputs
        (Annex V items 5, 6 and 8) are provider statements copied into the
        draft declaration; Attestix does not check them.
        """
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
                    if system_version is not None:
                        p["system_version"] = system_version
                    if standards_applied is not None:
                        p["standards_applied"] = list(standards_applied)
                    if harmonised_standards_applied_in_full is not None:
                        p["harmonised_standards_applied_in_full"] = bool(harmonised_standards_applied_in_full)
                    for key, value in (("data_protection_statement", data_protection_statement),
                                       ("place_of_issue", place_of_issue),
                                       ("signatory_name", signatory_name),
                                       ("signatory_function", signatory_function)):
                        if value is not None:
                            p.setdefault("declaration_inputs", {})[key] = value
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
                    annex_cat, annex_exc,
                    profile.get("harmonised_standards_applied_in_full", False),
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
                            profile.get("harmonised_standards_applied_in_full", False),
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
                    # The provider's version (Annex IV 1(a)); was a fixed "0.1.0".
                    "3b_ai_system_version": profile.get("system_version", ""),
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
                "annex_v_items": self._annex_v_items(profile, assess_record, now),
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

            # The checks, their order and the risk classes they apply to come
            # from the EU AI Act pack (items with a legacy status key).
            from attestix.packs.gap import build_records, check_passes

            pack = _eu_pack()
            records = build_records(agent_id)
            met = {}
            for item in pack.items:
                key = item.get("legacy", {}).get("status")
                classes = item["applicability"].get("risk_classes")
                if key and (not classes or profile["risk_category"] in classes):
                    met[key] = all(check_passes(c, records) for c in item.get("checks", []))
            for key in pack.data["legacy"]["status_order"]:
                if key in met:
                    status["completed" if met[key] else "missing"].append(key)
            status["regulation_pack"] = {"id": pack.id, "version": pack.version, "digest": pack.digest}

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
        """Obligation names per risk class, from the EU AI Act pack.

        Registration in the EU database (Article 49) is listed for high-risk
        systems only; it was listed for every class before 0.7.0.
        """
        if risk_category == "unacceptable":
            return ["PROHIBITED_SYSTEM"]
        return list(_eu_pack().data["legacy"]["obligations"].get(risk_category, []))

    def _annex_v_items(self, profile: dict, assessment: Optional[dict], now: str) -> List[dict]:
        """The 8 Annex V items, drafted from records or left for the provider."""
        inputs = profile.get("declaration_inputs", {})
        provider = profile["provider"]
        assessment = assessment or {}
        third_party = assessment.get("assessment_type") == "third_party"
        values = {
            "1": f"{profile['ai_system'].get('display_name', '')} ({profile['agent_id']}), version "
                 f"{profile.get('system_version') or 'not recorded'}",
            "2": ", ".join(x for x in (provider.get("name"), provider.get("address"),
                                       provider.get("authorised_representative")) if x),
            "3": f"This declaration is issued under the sole responsibility of {provider.get('name')}.",
            "4": "",
            "5": inputs.get("data_protection_statement", ""),
            "6": "; ".join(profile.get("standards_applied", [])),
            "7": (f"{assessment.get('assessor_name')} (notified body; identification number and certificate "
                  f"to be added)") if third_party else "Not applicable: internal control (Annex VI)",
            "8": ", ".join(x for x in (inputs.get("place_of_issue"), now[:10], inputs.get("signatory_name"),
                                       inputs.get("signatory_function")) if x),
        }
        out = []
        for row in _eu_pack().table("annex_v_items"):
            value = values[row["item"]]
            complete = bool(value) and row["source"] == "drafted" or (
                row["item"] in ("5", "6") and bool(value)) or (
                row["item"] == "8" and all(inputs.get(k) for k in ("place_of_issue", "signatory_name", "signatory_function")))
            out.append({"item": row["item"], "content": row["content"], "value": value,
                        "status": "drafted_from_records" if complete else "provider_to_complete"})
        return out

    # -- Article 9, 72 and 73 evidence records (0.7.0) -------------------------
    #
    # Each record is signed and appended to the compliance document's
    # ``records`` list; nothing is overwritten, so earlier versions stay visible.
    # They record what the provider states. Attestix does not judge adequacy.

    def _append_record(self, agent_id: str, record_type: str, fields: dict) -> dict:
        if not self.get_compliance_profile(agent_id):
            return {"error": f"No compliance profile found for {agent_id}. Create one first."}
        record = {
            "record_id": f"rec:{uuid.uuid4().hex[:12]}",
            "record_type": record_type,
            "agent_id": agent_id,
            **fields,
            "legal_conformity": "not_assessed",
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "recorded_by": self._server_did,
        }
        record["signature"] = self._signer.sign(record)
        apply_ops("compliance", [["append", "records", record]])
        safe_emit(
            self._emitter, action=f"compliance.record_{record_type}", target_id=record["record_id"],
            target_collection="compliance", actor=self._server_did, tenant_id=self._tenant_id,
            after={"record_id": record["record_id"], "agent_id": agent_id, "record_type": record_type},
        )
        return record

    @staticmethod
    def _need(**values) -> Optional[dict]:
        empty = [k for k, v in values.items() if not v or (isinstance(v, str) and not v.strip())]
        return {"error": f"{', '.join(empty)} cannot be empty"} if empty else None

    @storage_transactional
    def record_risk_management(
        self,
        agent_id: str,
        known_risks: List[str],
        risk_measures: List[str],
        risk_estimation: str = "",
        residual_risks: str = "",
        testing_summary: str = "",
        vulnerable_groups_considered: str = "",
        next_review: str = "",
        document_ref: str = "",
    ) -> dict:
        """Record the provider's Article 9 risk-management outcome for an agent."""
        return self._need(known_risks=known_risks, risk_measures=risk_measures) or self._append_record(
            agent_id, "risk_management", {
                "known_risks": list(known_risks), "risk_measures": list(risk_measures),
                "risk_estimation": risk_estimation, "residual_risks": residual_risks,
                "testing_summary": testing_summary, "vulnerable_groups_considered": vulnerable_groups_considered,
                "next_review": next_review, "document_ref": document_ref,
            })

    @storage_transactional
    def record_post_market_monitoring_plan(
        self,
        agent_id: str,
        data_sources: List[str],
        metrics: List[str],
        review_frequency: str,
        deployer_feedback_channel: str = "",
        interaction_with_other_systems: str = "",
        plan_ref: str = "",
    ) -> dict:
        """Record the provider's Article 72 post-market monitoring plan."""
        return self._need(data_sources=data_sources, metrics=metrics, review_frequency=review_frequency) or \
            self._append_record(agent_id, "post_market_monitoring_plan", {
                "data_sources": list(data_sources), "metrics": list(metrics), "review_frequency": review_frequency,
                "deployer_feedback_channel": deployer_feedback_channel,
                "interaction_with_other_systems": interaction_with_other_systems, "plan_ref": plan_ref,
            })

    @storage_transactional
    def record_incident_procedure(
        self, agent_id: str, procedure: str, authorities: List[str], responsible_role: str = "",
    ) -> dict:
        """Record the Article 73 serious-incident reporting procedure."""
        return self._need(procedure=procedure, authorities=authorities) or self._append_record(
            agent_id, "incident_procedure",
            {"procedure": procedure, "authorities": list(authorities), "responsible_role": responsible_role})

    @storage_transactional
    def record_serious_incident(
        self,
        agent_id: str,
        description: str,
        category: str,
        aware_at: str = "",
        member_states: Optional[List[str]] = None,
        causal_link: str = "suspected",
        provider_informed_at: str = "",
    ) -> dict:
        """Record a serious incident (Article 3(49)) and its Article 73 report deadline.

        ``category`` sets the deadline from the pack: death 10 days, widespread
        infringement or critical infrastructure 2 days, other 15 days, counted
        from ``aware_at`` (when the provider or deployer became aware; default
        now). Whether an event is a serious incident is the provider's call.
        """
        from datetime import timedelta

        deadlines = _eu_pack().table("serious_incident_deadlines_days")
        if category not in deadlines:
            return {"error": f"Invalid category '{category}'. Must be one of: {', '.join(sorted(deadlines))}"}
        if causal_link not in ("suspected", "established"):
            return {"error": "causal_link must be 'suspected' or 'established'"}
        try:
            aware = datetime.fromisoformat(aware_at) if aware_at else datetime.now(timezone.utc)
        except ValueError:
            return {"error": f"aware_at must be an ISO 8601 timestamp, got {aware_at!r}"}
        if aware.tzinfo is None:
            return {"error": "aware_at must include a UTC offset"}
        return self._need(description=description) or self._append_record(agent_id, "serious_incident", {
            "description": description, "category": category, "aware_at": aware.isoformat(),
            "report_due_by": (aware + timedelta(days=deadlines[category])).isoformat(),
            "deadline_basis": f"Article 73: {deadlines[category]} days after awareness ({category})",
            "member_states": list(member_states or []), "causal_link": causal_link,
            "provider_informed_at": provider_informed_at,
            "initial_report_at": "", "complete_report_at": "", "corrective_action": "", "authority_reference": "",
        })

    @storage_transactional
    def update_serious_incident(
        self,
        incident_id: str,
        initial_report_at: Optional[str] = None,
        complete_report_at: Optional[str] = None,
        corrective_action: Optional[str] = None,
        authority_reference: Optional[str] = None,
    ) -> dict:
        """Record reporting dates and corrective action on an incident; re-signs it."""
        def mutate(rec):
            if rec.get("record_type") != "serious_incident":
                return None
            for key, value in (("initial_report_at", initial_report_at), ("complete_report_at", complete_report_at),
                               ("corrective_action", corrective_action), ("authority_reference", authority_reference)):
                if value is not None:
                    rec[key] = value
            rec["updated_at"] = datetime.now(timezone.utc).isoformat()
            rec["signature"] = self._signer.sign({k: v for k, v in rec.items() if k != "signature"})
            return rec

        # Compare-and-swap on the one record (storage contract): a concurrent
        # change re-reads and re-signs, so no update is lost.
        changed = update_record("compliance_records", incident_id, mutate, id_field="record_id")
        if changed is None or changed[1] is None:
            return {"error": f"No serious incident {incident_id}"}
        rec = changed[1]
        safe_emit(self._emitter, action="compliance.update_serious_incident", target_id=incident_id,
                  target_collection="compliance", actor=self._server_did, tenant_id=self._tenant_id,
                  after={"record_id": incident_id, "agent_id": rec["agent_id"]})
        return rec

    def list_records(self, agent_id: str, record_type: Optional[str] = None) -> List[dict]:
        """Article 9, 72 and 73 records for an agent, oldest first."""
        return [r for r in load_compliance().get("records", [])
                if r.get("agent_id") == agent_id and (record_type is None or r.get("record_type") == record_type)]
