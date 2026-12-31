"""Pre-action check and delegation v2 routes.

``POST /access/v1/evaluation`` is the OpenID AuthZEN 1.0 evaluation path.
"""

import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from attestix.services.cache import get_service
from attestix.services.policy_service import PolicyService, _request_problem

logger = logging.getLogger("attestix.api.policy")
router = APIRouter(tags=["policy"])


def get_policy_service() -> PolicyService:
    return get_service(PolicyService)


@router.post("/access/v1/evaluation")
async def evaluation(request: Request, svc: PolicyService = Depends(get_policy_service)):
    """AuthZEN evaluation: allow (decision true), deny, or ask (decision false with access_request)."""
    from attestix.auth.crypto import strict_json_loads
    try:
        body = strict_json_loads((await request.body()).decode("utf-8"))
    except ValueError:
        raise HTTPException(status_code=400, detail="body must be JSON without repeated keys")
    problem = _request_problem(body)
    if problem:
        raise HTTPException(status_code=400, detail=f"not an AuthZEN evaluation request: {problem}")
    return svc.evaluate(body)


class EffectRequest(BaseModel):
    evaluation_id: str
    effect_token: str = Field("", description="context.effect_token from the evaluation response")
    outcome: str = Field("committed", description="committed, not_run or unknown")
    result_digest: Optional[str] = None


@router.post("/v1/policy/effects", status_code=201)
def record_effect(body: EffectRequest, svc: PolicyService = Depends(get_policy_service)):
    try:
        return svc.after_action(body.evaluation_id, body.outcome, effect_token=body.effect_token,
                                result={"digest": body.result_digest} if body.result_digest else None)
    except ValueError as e:
        # The reason stays in the server log: the client learns only that it was refused.
        logger.warning("record_effect %s refused: %s", body.evaluation_id, e)
        raise HTTPException(status_code=409, detail="the effect could not be recorded for this evaluation")


@router.get("/v1/policy/metrics")
def policy_metrics():
    """Process counters, such as record_write_failed and unrecorded_calls_allowed."""
    from attestix.services.policy_service import metrics
    return metrics()


@router.get("/v1/policy/decisions/verify")
def verify_decisions(svc: PolicyService = Depends(get_policy_service)):
    """Counts only: pending decision ids are not listed to API clients."""
    from attestix.services.policy_service import public_log_summary
    return public_log_summary(svc.verify_log())


@router.post("/v1/policy/approvals", status_code=201)
async def submit_approval(request: Request, svc: PolicyService = Depends(get_policy_service)):
    """Hand over a signed approval for a call that was answered with ask."""
    from attestix.auth.crypto import strict_json_loads
    try:
        return svc.add_approval(strict_json_loads((await request.body()).decode("utf-8")))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


class ChainVerifyRequest(BaseModel):
    token: str
    root_principals: List[str]
    revocations: Optional[List[str]] = None
    expected_audience: Optional[str] = None


@router.post("/v1/delegation-chains/verify")
def verify_chain(body: ChainVerifyRequest):
    from attestix.services import chain_delegation as cd
    return cd.verify_chain(body.token, body.root_principals, revocations=body.revocations,
                           expected_audience=body.expected_audience)


class RevocationRequest(BaseModel):
    statement: str


@router.post("/v1/delegation-chains/revocations", status_code=201)
def add_revocation(body: RevocationRequest, svc: PolicyService = Depends(get_policy_service)):
    try:
        return svc.add_revocation(body.statement)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
