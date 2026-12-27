from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.access import ProjectId
from app.api.deps import CurrentUser
from app.api.scope import WebAssetScope
from app.core.database import get_session
from app.services.intel import IntelService
from shared.models.intel import (
    CloudSummary,
    DnsIntelSummary,
    IntelOverview,
    ThirdPartySummary,
    TlsSummary,
)

router = APIRouter(prefix="/intel", tags=["intel"])


def get_service(
    session: Annotated[AsyncSession, Depends(get_session)],
) -> IntelService:
    return IntelService(session)


Service = Annotated[IntelService, Depends(get_service)]


@router.get("/overview", response_model=IntelOverview)
async def overview(
    _current_user: CurrentUser,
    service: Service,
    scope: WebAssetScope,
    project_id: ProjectId,
):
    """Headline counts for DNS, TLS, cloud and third parties."""
    return await service.overview(project_id, scope)


@router.get("/dns", response_model=DnsIntelSummary)
async def dns(
    _current_user: CurrentUser,
    service: Service,
    scope: WebAssetScope,
    project_id: ProjectId,
):
    """Every name with its CNAME chain, reverse names and hosting tier."""
    return await service.dns(project_id, scope)


@router.get("/tls", response_model=TlsSummary)
async def tls(
    _current_user: CurrentUser,
    service: Service,
    scope: WebAssetScope,
    project_id: ProjectId,
):
    """Every HTTPS endpoint with its grade and the issues behind it."""
    return await service.tls(project_id, scope)


@router.get("/cloud", response_model=CloudSummary)
async def cloud(
    _current_user: CurrentUser,
    service: Service,
    scope: WebAssetScope,
    project_id: ProjectId,
):
    """Hosts by cloud provider, service and shield."""
    return await service.cloud(project_id, scope)


@router.get("/third-party", response_model=ThirdPartySummary)
async def third_party(
    _current_user: CurrentUser,
    service: Service,
    scope: WebAssetScope,
    project_id: ProjectId,
):
    """The vendors and SaaS tenants the scope depends on."""
    return await service.third_party(project_id, scope)
