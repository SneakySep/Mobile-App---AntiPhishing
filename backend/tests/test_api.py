"""API contract tests."""

from __future__ import annotations

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
class TestScanEndpoint:
    async def test_allowlisted_url_returns_safe_without_network(self, client: AsyncClient):
        response = await client.post("/api/v1/scan", json={"url": "https://gcash.com/login"})
        assert response.status_code == 200
        body = response.json()
        assert body["verdict"] == "SAFE"
        assert body["risk_score"] <= 15
        assert body["allowlisted_institution"] is not None
        assert body["deep_analysis"] is False

    async def test_obvious_phishing_is_flagged(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/scan",
            json={
                "url": "https://gcash-verify.xyz/login",
                "urgency_hits": ["na-suspend"],
                "platform": "android",
            },
        )
        assert response.status_code == 200
        body = response.json()
        assert body["verdict"] in ("SUSPICIOUS", "DANGEROUS")
        assert body["risk_score"] >= 40
        assert len(body["signals"]) > 0
        assert all({"code", "weight", "reason", "severity"} <= set(s) for s in body["signals"])

    async def test_rejects_message_body_field(self, client: AsyncClient):
        """extra='forbid' must reject any attempt to send message text."""
        response = await client.post(
            "/api/v1/scan",
            json={"url": "https://gcash.com/x", "message": "Your OTP is 123456"},
        )
        assert response.status_code == 422

    async def test_rejects_javascript_scheme(self, client: AsyncClient):
        response = await client.post("/api/v1/scan", json={"url": "javascript:alert(1)"})
        assert response.status_code == 422

    async def test_rejects_whitespace_in_url(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/scan", json={"url": "https://gcash.com/a b"}
        )
        assert response.status_code == 422

    async def test_urgency_hits_are_capped(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/scan",
            json={
                "url": "https://evil-verify.xyz/",
                "urgency_hits": [f"phrase {i}" for i in range(20)],
            },
        )
        assert response.status_code == 200  # trimmed, not rejected

    async def test_response_includes_ntc_guidance(self, client: AsyncClient):
        response = await client.post("/api/v1/scan", json={"url": "https://gcash.com/x"})
        body = response.json()
        assert body["ntc_hotline"] == "1555"
        assert "ntc.gov.ph" in body["ntc_report_url"]

    async def test_rejects_allowlist_borrowing_url(self, client: AsyncClient):
        """A phishing URL must never come back as a verified official domain.

        Regression: `https://evil.example\\@gcash.com/login` normalised to
        `https://gcash.com/login` and returned
        `allowlisted_institution="GCash"` with verdict SAFE, while a browser
        navigates to evil.example.
        """
        response = await client.post(
            "/api/v1/scan",
            json={"url": "https://evil.example\\@gcash.com/login"},
        )
        assert response.status_code == 422
        assert "allowlisted_institution" not in response.json()


@pytest.mark.asyncio
class TestReportEndpoint:
    async def test_report_url(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/report",
            json={
                "url": "https://scam-site.xyz/login",
                "brand_targeted": "GCash",
                "category": "smishing",
            },
        )
        assert response.status_code == 201
        body = response.json()
        assert body["status"] == "pending"
        assert body["report_id"]

    async def test_report_sender_only(self, client: AsyncClient):
        response = await client.post(
            "/api/v1/report",
            json={"sender_id": "+639171234567", "category": "smishing"},
        )
        assert response.status_code == 201

    async def test_report_requires_a_target(self, client: AsyncClient):
        response = await client.post("/api/v1/report", json={"category": "smishing"})
        assert response.status_code == 422

    async def test_duplicate_report_is_idempotent(self, client: AsyncClient):
        payload = {"url": "https://dup-test.xyz/login", "category": "phishing"}
        first = await client.post("/api/v1/report", json=payload)
        second = await client.post("/api/v1/report", json=payload)
        assert first.status_code == 201
        assert second.status_code in (200, 201)
        assert first.json()["report_id"] == second.json()["report_id"]


@pytest.mark.asyncio
class TestAllowlistEndpoint:
    async def test_returns_entries(self, client: AsyncClient):
        response = await client.get("/api/v1/allowlist")
        assert response.status_code == 200
        body = response.json()
        assert body["count"] > 20
        domains = {e["domain"] for e in body["entries"]}
        assert "gcash.com" in domains
        assert "bdo.com.ph" in domains
        assert "sss.gov.ph" in domains


@pytest.mark.asyncio
class TestHealthEndpoint:
    async def test_health_shape(self, client: AsyncClient):
        response = await client.get("/api/v1/health")
        assert response.status_code == 200
        body = response.json()
        assert "status" in body
        assert "database" in body
        assert "intel_version" in body
