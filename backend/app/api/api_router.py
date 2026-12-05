"""Main API router aggregating all versioned routes.

Authorization (Phase 10): every data router carries a baseline authentication
dependency (``require_viewer``), so a valid authenticated principal is required
for all reads when ``AUTH_ENABLED=true``. Mutating endpoints additionally
require ``operator`` or ``admin`` privilege via per-route dependencies
(configured in each router module). Health endpoints remain unauthenticated so
orchestrators can probe readiness.

When ``AUTH_ENABLED=false`` (local dev / existing tests) the baseline
dependency resolves to an anonymous Administrator principal, preserving all
Phase 1-9 behavior.
"""

from fastapi import APIRouter, Depends

from app.api.assets import router as assets_router
from app.api.campaigns import router as campaigns_router
from app.api.campaign_targets import router as targets_router
from app.api.scans import router as scans_router
from app.api.findings import router as findings_router
from app.api.nmap import router as nmap_router
from app.api.nuclei import router as nuclei_router
from app.api.zap import router as zap_router
from app.api.health import router as health_router
from app.api.intelligence import router as intelligence_router
from app.api.ai import router as ai_router
from app.api.mcp import router as mcp_router
from app.api.reports import router as reports_router
from app.api.auth import router as auth_router
from app.api.auth_deps import require_admin_write, require_viewer, require_write

api_router = APIRouter()

api_router.include_router(health_router, prefix="/health", tags=["health"])
api_router.include_router(auth_router)
api_router.include_router(assets_router, dependencies=[Depends(require_write)])
api_router.include_router(campaigns_router, dependencies=[Depends(require_write)])
api_router.include_router(targets_router, dependencies=[Depends(require_write)])
api_router.include_router(scans_router, dependencies=[Depends(require_write)])
api_router.include_router(nmap_router, dependencies=[Depends(require_write)])
api_router.include_router(nuclei_router, dependencies=[Depends(require_write)])
api_router.include_router(zap_router, dependencies=[Depends(require_write)])
api_router.include_router(findings_router, dependencies=[Depends(require_write)])
api_router.include_router(intelligence_router, dependencies=[Depends(require_write)])
api_router.include_router(ai_router, dependencies=[Depends(require_admin_write)])
api_router.include_router(mcp_router, dependencies=[Depends(require_admin_write)])
api_router.include_router(reports_router, dependencies=[Depends(require_viewer)])