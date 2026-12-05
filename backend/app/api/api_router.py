"""Main API router aggregating all versioned routes."""

from fastapi import APIRouter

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

api_router = APIRouter()

api_router.include_router(health_router, prefix="/health", tags=["health"])
api_router.include_router(assets_router)
api_router.include_router(campaigns_router)
api_router.include_router(targets_router)
api_router.include_router(scans_router)
api_router.include_router(nmap_router)
api_router.include_router(nuclei_router)
api_router.include_router(zap_router)
api_router.include_router(findings_router)
api_router.include_router(intelligence_router)
api_router.include_router(ai_router)
api_router.include_router(mcp_router)
api_router.include_router(reports_router)