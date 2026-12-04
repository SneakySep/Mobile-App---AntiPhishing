"""Shared pytest fixtures."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.base import Base
from app.db.session import get_session
from app.main import create_app


@pytest.fixture(autouse=True)
def offline_scanner(monkeypatch):
    """Keep the suite hermetic.

    The scan pipeline deliberately reaches out for redirects, WHOIS, TLS and
    threat intel. Tests must not depend on the public internet, so the network
    boundary is replaced with fixed, benign answers. Individual tests can still
    override any one of these.
    """
    from app.services import scanner
    from app.services.redirects import ExpansionResult, RedirectHop
    from app.services.safe_browsing import SafeBrowsingResult
    from app.services.tls_inspect import TLSResult
    from app.services.url_utils import normalize_url
    from app.services.virustotal import VirusTotalResult
    from app.services.whois_lookup import WhoisResult

    async def _expand(url: str) -> ExpansionResult:
        parsed = normalize_url(url)
        return ExpansionResult(
            start_url=url,
            final_url=parsed.normalized,
            final=parsed,
            hops=[RedirectHop(url=parsed.normalized, status_code=200)],
            hop_count=1,
            reached=True,
        )

    async def _whois(domain: str) -> WhoisResult:
        return WhoisResult(domain=domain, available=True, age_days=3650)

    async def _tls(host: str, *, port: int = 443) -> TLSResult:
        return TLSResult(
            host=host,
            checked=True,
            valid=True,
            hostname_matches=True,
            self_signed=False,
            age_days=365,
            days_until_expiry=365,
        )

    async def _safe_browsing(url: str) -> SafeBrowsingResult:
        return SafeBrowsingResult(checked=True, matched=False)

    async def _virustotal(url: str) -> VirusTotalResult:
        return VirusTotalResult(checked=True)

    monkeypatch.setattr(scanner, "expand_redirects", _expand)
    monkeypatch.setattr(scanner, "lookup_domain_age", _whois)
    monkeypatch.setattr(scanner, "inspect_tls", _tls)
    monkeypatch.setattr(scanner, "check_safe_browsing", _safe_browsing)
    monkeypatch.setattr(scanner, "check_virustotal", _virustotal)


@pytest.fixture(scope="session")
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest_asyncio.fixture
async def session() -> AsyncIterator[AsyncSession]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with factory() as sess:
        yield sess

    await engine.dispose()


@pytest_asyncio.fixture
async def client(session: AsyncSession) -> AsyncIterator[AsyncClient]:
    app = create_app()

    async def _override() -> AsyncIterator[AsyncSession]:
        yield session

    app.dependency_overrides[get_session] = _override

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
