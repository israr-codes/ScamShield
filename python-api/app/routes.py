import httpx
from fastapi import APIRouter, Depends, Request
from app.config import Settings, get_settings
from app.schemas import (
    DomainScanRequest,
    IPScanRequest,
    ScanResponse,
    URLAnalysisResponse,
    URLScanRequest,
)
from app.services.scanner import scan_indicator
from app.services.url_scan import scan_url as scan_url_realtime
from app.validation import normalize_domain, normalize_ip, normalize_url

router = APIRouter(prefix="/api")


def get_client(request: Request) -> httpx.AsyncClient:
    return request.app.state.http_client


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.post("/scan/url", response_model=ScanResponse)
async def scan_url(
    request: Request,
    body: URLScanRequest,
    client: httpx.AsyncClient = Depends(get_client),
    current_settings: Settings = Depends(get_settings),
) -> ScanResponse:
    indicator = normalize_url(body.url)
    return await scan_indicator(
        indicator,
        client,
        current_settings,
        include_virustotal=False,
    )


@router.post("/scan", response_model=URLAnalysisResponse)
async def scan_url_full(
    body: URLScanRequest,
    client: httpx.AsyncClient = Depends(get_client),
    current_settings: Settings = Depends(get_settings),
) -> URLAnalysisResponse:
    return await scan_url_realtime(body.url, client, current_settings)


@router.post("/scan/domain", response_model=ScanResponse)
async def scan_domain(
    request: Request,
    body: DomainScanRequest,
    client: httpx.AsyncClient = Depends(get_client),
    current_settings: Settings = Depends(get_settings),
) -> ScanResponse:
    indicator = normalize_domain(body.domain)
    return await scan_indicator(indicator, client, current_settings)


@router.post("/scan/ip", response_model=ScanResponse)
async def scan_ip(
    request: Request,
    body: IPScanRequest,
    client: httpx.AsyncClient = Depends(get_client),
    current_settings: Settings = Depends(get_settings),
) -> ScanResponse:
    indicator = normalize_ip(body.ip)
    return await scan_indicator(indicator, client, current_settings)
