"""Compliance MCP tools for Attestix (10 tools).

EU AI Act compliance profiles, conformity assessments, declarations, Article
9/72/73 evidence records, and regulation-pack gap reports.
"""

import json


def _validate_required(params: dict) -> str:
    for name, value in params.items():
        if not value or (isinstance(value, str) and not value.strip()):
            return json.dumps({"error": f"{name} cannot be empty"})
    return ""


def register(mcp):
    """Register compliance tools with the MCP server."""

    @mcp.tool()
    async def create_compliance_profile(
        agent_id: str,
        risk_category: str,
        provider_name: str,
        intended_purpose: str = "",
        transparency_obligations: str = "",
        human_oversight_measures: str = "",
        provider_address: str = "",
        authorised_representative: str = "",
        annex_iii_category: int = 0,
        annex_iii_exception: str = "",
    ) -> str:
        """Create an EU AI Act compliance profile for an agent.

        Categorizes the AI system by risk level and tracks all compliance obligations.

        Args:
            agent_id: The Attestix agent ID (e.g., attestix:abc123...).
            risk_category: EU AI Act risk level: minimal, limited, or high.
            provider_name: Name of the AI system provider/company.
            intended_purpose: What the AI system is designed to do.
            transparency_obligations: How transparency requirements are met.
            human_oversight_measures: Human oversight mechanisms in place (required for high-risk).
            provider_address: Registered address of the provider.
            authorised_representative: Name of the EU authorised representative (if provider is outside EU).
            annex_iii_category: For high-risk systems, the Annex III point 1-8.
                Point 1 (biometrics) requires third-party assessment; Points 2-8
                permit self-assessment via Annex VI internal control. Use 0 or
                omit to leave unspecified (defaults to requiring third-party).
            annex_iii_exception: For Points 2-8, one of the documented carve-outs
                that still require third-party assessment per Article 43:
                'biometric_identification_law_enforcement',
                'financial_fraud_detection', 'political_campaign_organization'.
                Leave empty if no exception applies.
        """
        err = _validate_required({"agent_id": agent_id, "risk_category": risk_category,
                                   "provider_name": provider_name})
        if err:
            return err

        from attestix.services.cache import get_service
        from attestix.services.compliance_service import ComplianceService

        svc = get_service(ComplianceService)
        result = svc.create_compliance_profile(
            agent_id=agent_id,
            risk_category=risk_category,
            provider_name=provider_name,
            intended_purpose=intended_purpose,
            transparency_obligations=transparency_obligations,
            human_oversight_measures=human_oversight_measures,
            provider_address=provider_address,
            authorised_representative=authorised_representative,
            annex_iii_category=annex_iii_category if annex_iii_category else None,
            annex_iii_exception=annex_iii_exception or None,
        )
        return json.dumps(result, indent=2, default=str)

    @mcp.tool()
    async def update_compliance_profile(
        agent_id: str,
        intended_purpose: str = "",
        transparency_obligations: str = "",
        human_oversight_measures: str = "",
        provider_name: str = "",
    ) -> str:
        """Update an existing EU AI Act compliance profile.

        Use this to iteratively fill in compliance information over time.
        Only non-empty fields will be updated.

        Args:
            agent_id: The Attestix agent ID.
            intended_purpose: Updated purpose description.
            transparency_obligations: Updated transparency info.
            human_oversight_measures: Updated human oversight info.
            provider_name: Updated provider name.
        """
        from attestix.services.cache import get_service
        from attestix.services.compliance_service import ComplianceService

        svc = get_service(ComplianceService)
        result = svc.update_compliance_profile(
            agent_id=agent_id,
            intended_purpose=intended_purpose or None,
            transparency_obligations=transparency_obligations or None,
            human_oversight_measures=human_oversight_measures or None,
            provider_name=provider_name or None,
        )
        return json.dumps(result, indent=2, default=str)

    @mcp.tool()
    async def get_compliance_profile(agent_id: str) -> str:
        """Get the EU AI Act compliance profile for an agent.

        Args:
            agent_id: The Attestix agent ID.
        """
        from attestix.services.cache import get_service
        from attestix.services.compliance_service import ComplianceService

        svc = get_service(ComplianceService)
        result = svc.get_compliance_profile(agent_id)
        if result is None:
            return json.dumps({"error": f"No compliance profile found for {agent_id}"})
        return json.dumps(result, indent=2, default=str)

    @mcp.tool()
    async def get_compliance_status(agent_id: str) -> str:
        """Check completeness of the recorded evidence workflow.

        Shows completed and missing evidence checks. Legal applicability,
        evidence quality, and conformity are not assessed by this tool.

        Args:
            agent_id: The Attestix agent ID.
        """
        from attestix.services.cache import get_service
        from attestix.services.compliance_service import ComplianceService

        svc = get_service(ComplianceService)
        result = svc.get_compliance_status(agent_id)
        return json.dumps(result, indent=2, default=str)

    @mcp.tool()
    async def record_conformity_assessment(
        agent_id: str,
        assessment_type: str,
        assessor_name: str,
        result: str,
        findings: str = "",
        ce_marking_eligible: bool = False,
    ) -> str:
        """Record a conformity assessment for EU AI Act Article 43.

        Stores the provider's assessment record; assessor authority and legal
        conformity are not verified by Attestix. Assessment procedure rules
        depend on the profile's recorded classification.

        Args:
            agent_id: The Attestix agent ID.
            assessment_type: self or third_party.
            assessor_name: Name of the assessor or notified body.
            result: Assessment result: pass, conditional, or fail.
            findings: Detailed findings or conditions.
            ce_marking_eligible: Provider-recorded eligibility claim, not a legal determination.
        """
        from attestix.services.cache import get_service
        from attestix.services.compliance_service import ComplianceService

        svc = get_service(ComplianceService)
        assessment = svc.record_conformity_assessment(
            agent_id=agent_id,
            assessment_type=assessment_type,
            assessor_name=assessor_name,
            result=result,
            findings=findings,
            ce_marking_eligible=ce_marking_eligible,
        )
        return json.dumps(assessment, indent=2, default=str)

    @mcp.tool()
    async def generate_declaration_of_conformity(agent_id: str) -> str:
        """Generate a draft Annex V document for provider review.

        Requires the configured assessment prerequisites. Also issues a W3C
        credential binding the recorded workflow evidence. Neither document
        generation nor a valid signature establishes legal conformity.

        Args:
            agent_id: The Attestix agent ID.
        """
        from attestix.services.cache import get_service
        from attestix.services.compliance_service import (
            ComplianceService,
            InvalidComplianceProfileError,
        )

        svc = get_service(ComplianceService)
        try:
            result = svc.generate_declaration_of_conformity(agent_id)
        except InvalidComplianceProfileError as exc:
            # v0.4.0-rc.3 (P0 #4): surface missing-fields as a structured
            # error in the MCP tool response (LLMs cannot raise exceptions
            # but they can read an explicit error.missing_fields list).
            result = {
                "error": str(exc),
                "missing_fields": exc.missing_fields,
                "error_type": "invalid_compliance_profile",
            }
        return json.dumps(result, indent=2, default=str)

    @mcp.tool()
    async def list_compliance_profiles(
        risk_category: str = "",
        compliant_only: bool = False,
        limit: int = 50,
    ) -> str:
        """List EU AI Act compliance profiles with optional filters.

        Args:
            risk_category: Filter by risk level (minimal, limited, high, unacceptable). Empty = all.
            compliant_only: Deprecated filter for recorded declaration presence, not legal conformity.
            limit: Maximum number of results.
        """
        from attestix.services.cache import get_service
        from attestix.services.compliance_service import ComplianceService

        svc = get_service(ComplianceService)
        results = svc.list_compliance_profiles(
            risk_category=risk_category or None,
            compliant_only=compliant_only,
            limit=limit,
        )
        return json.dumps(results, indent=2, default=str)

    @mcp.tool()
    async def export_evidence_document(agent_id: str, format: str = "oscal") -> str:
        """Export an agent's Attestix records as evidence in OSCAL 1.2 or CycloneDX 1.7 format.

        Returns the documents as JSON ({"format", "files": {file name: document}}).
        oscal gives a catalog of Attestix evidence objectives, profile, SSP,
        assessment plan, assessment results, a draft mapping to the NIST AI RMF
        1.0 and SP 800-53 Rev 5 OSCAL catalogs, and the records file the results
        hash. cyclonedx gives one ML-BOM with a CDXA declaration. Findings are
        evidence checks, not a conformity determination. Nothing is written to disk.

        Args:
            agent_id: The Attestix agent ID.
            format: oscal or cyclonedx.
        """
        err = _validate_required({"agent_id": agent_id, "format": format})
        if err:
            return err

        from attestix.services.evidence_export import ExportFormatError, build_documents

        try:
            docs = build_documents(agent_id, format.lower())
        except ExportFormatError as e:
            return json.dumps({"error": str(e)})
        return json.dumps(
            {"format": format.lower(), "files": {k: json.loads(v) for k, v in docs.items()}},
            indent=2,
        )

    @mcp.tool()
    async def regulation_packs(
        action: str = "list",
        pack_id: str = "",
        agent_id: str = "",
        roles: str = "",
        risk_class: str = "",
        conditions: str = "",
    ) -> str:
        """List, show, or report against Attestix regulation packs.

        Packs map regulations and standards (EU AI Act, NIST AI RMF, ISO/IEC
        42001 and 27001 titles, CBUAE AI guidance, DIFC Regulation 10, UAE PDPL,
        India DPDP) to the Attestix records that support evidence for each item,
        and say what Attestix cannot do. Every pack is signed and checked on load.
        A report lists recorded evidence only; it is not a legal assessment.

        Args:
            action: list, show, or report.
            pack_id: Pack id for show and report (e.g. eu-ai-act).
            agent_id: Agent for report.
            roles: Comma-separated roles under the pack (e.g. provider,deployer); empty means all.
            risk_class: Risk class for report; empty uses the agent's compliance profile.
            conditions: JSON object of pack conditions, e.g. {"processes-personal-data": true}.
        """
        from attestix.packs import PackError, builtin_ids, gap_report, load_pack

        try:
            if action == "list":
                return json.dumps([load_pack(i).summary() for i in builtin_ids()], indent=2)
            err = _validate_required({"pack_id": pack_id})
            if err:
                return err
            pack = load_pack(pack_id)
            if action == "show":
                return json.dumps(pack.data, indent=2)
            if action != "report":
                return json.dumps({"error": "action must be list, show or report"})
            err = _validate_required({"agent_id": agent_id})
            if err:
                return err
            cond = json.loads(conditions) if conditions.strip() else {}
            if not isinstance(cond, dict) or not all(isinstance(v, bool) for v in cond.values()):
                return json.dumps({"error": "conditions must be a JSON object of booleans"})
            report = gap_report(pack, agent_id=agent_id,
                                roles=[r.strip() for r in roles.split(",") if r.strip()] or None,
                                risk_class=risk_class or None, conditions=cond)
            return json.dumps(report, indent=2, default=str)
        except (PackError, ValueError) as e:
            return json.dumps({"error": str(e)})

    @mcp.tool()
    async def record_eu_ai_act_evidence(agent_id: str, record_type: str, details: str) -> str:
        """Record EU AI Act Article 9, 72 or 73 evidence for an agent (signed, append-only).

        Records what the provider states; Attestix does not judge adequacy.

        Args:
            agent_id: The Attestix agent ID (needs a compliance profile).
            record_type: risk_management (Art 9: known_risks, risk_measures, ...),
                post_market_monitoring_plan (Art 72: data_sources, metrics, review_frequency, ...),
                incident_procedure (Art 73: procedure, authorities, ...),
                serious_incident (Art 73: description, category, aware_at, ...; sets the report deadline),
                or serious_incident_update (incident_id plus initial_report_at, complete_report_at,
                corrective_action, authority_reference).
            details: JSON object with the fields for that record type.
        """
        err = _validate_required({"agent_id": agent_id, "record_type": record_type, "details": details})
        if err:
            return err
        from attestix.services.cache import get_service
        from attestix.services.compliance_service import ComplianceService

        try:
            fields = json.loads(details)
        except ValueError:
            return json.dumps({"error": "details must be a JSON object"})
        if not isinstance(fields, dict):
            return json.dumps({"error": "details must be a JSON object"})
        svc = get_service(ComplianceService)
        methods = {
            "risk_management": svc.record_risk_management,
            "post_market_monitoring_plan": svc.record_post_market_monitoring_plan,
            "incident_procedure": svc.record_incident_procedure,
            "serious_incident": svc.record_serious_incident,
        }
        try:
            if record_type == "serious_incident_update":
                result = svc.update_serious_incident(**fields)
            elif record_type in methods:
                result = methods[record_type](agent_id=agent_id, **fields)
            else:
                return json.dumps({"error": f"unknown record_type {record_type!r}"})
        except TypeError as e:
            return json.dumps({"error": f"bad fields for {record_type}: {e}"})
        return json.dumps(result, indent=2, default=str)
