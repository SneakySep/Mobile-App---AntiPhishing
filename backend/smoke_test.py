"""Smoke test: build the app and serve a real request over ASGI."""

from __future__ import annotations

import asyncio
import os

os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///./smoke.db")
os.environ.setdefault("ENVIRONMENT", "test")

from httpx import ASGITransport, AsyncClient

from app.db.base import Base
from app.db.session import engine
from app.main import create_app


async def main() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    app = create_app()
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://smoke") as client:
        cases = [
            "https://gcash.com/login",
            "https://gcash.com.verify-login.xyz/account",
            "https://gcash-account-verify.xyz/login",
            "https://bit.ly/3xYzAbC",
            "https://sss-loan-approve.click/claim",
            "https://www.bdo.com.ph/online-banking",
            "http://192.168.1.1/admin",
            "https://xn--gcsh-9qa.com/login",
        ]
        print(f"{'URL':<48} {'VERDICT':<12} {'SCORE':>5}  TOP REASON")
        print("-" * 118)
        for url in cases:
            r = await client.post("/api/v1/scan", json={"url": url})
            if r.status_code != 200:
                print(f"{url:<48} HTTP {r.status_code}: {r.text[:60]}")
                continue
            b = r.json()
            top = b["reasons"][0] if b["reasons"] else "-"
            print(f"{url:<48} {b['verdict']:<12} {b['risk_score']:>5}  {top[:60]}")

        h = await client.get("/api/v1/health")
        print("\nhealth:", h.status_code, h.json()["status"], "intel", h.json()["intel_version"])

    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
