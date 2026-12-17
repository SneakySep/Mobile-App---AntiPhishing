"""SSRF guard tests. These are the ones that matter most."""

from __future__ import annotations

import ipaddress

import pytest

from app.core.errors import BlockedTargetError
from app.services.ssrf import BlockedTargetError as SsrfBlockedTargetError
from app.services.ssrf import is_blocked_ip, validate_hostname


class TestBlockedIPs:
    @pytest.mark.parametrize("ip", [
        "127.0.0.1",        # loopback
        "127.1.2.3",
        "10.0.0.1",         # private
        "10.255.255.255",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "169.254.169.254",  # AWS/GCP metadata
        "100.64.0.1",       # CGNAT
        "0.0.0.0",  # noqa: S104 - asserting it is blocked, not binding to it
        "224.0.0.1",        # multicast
        "255.255.255.255",
        "::1",              # IPv6 loopback
        "fe80::1",          # IPv6 link-local
        "fc00::1",          # IPv6 unique local
        "::ffff:127.0.0.1", # IPv4-mapped loopback
    ])
    def test_blocked(self, ip):
        assert is_blocked_ip(ipaddress.ip_address(ip)) is True

    @pytest.mark.parametrize("ip", [
        "8.8.8.8",
        "1.1.1.1",
        "203.177.42.10",    # a real PH public range
        "2606:4700:4700::1111",
    ])
    def test_allowed(self, ip):
        assert is_blocked_ip(ipaddress.ip_address(ip)) is False


class TestHostnameValidation:
    @pytest.mark.parametrize("host", [
        "localhost",
        "LOCALHOST",
        "localhost.localdomain",
        "metadata.google.internal",
        "kubernetes.default",
        "foo.local",
        "bar.internal",
        "x.lan",
        "abc.onion",
        "127.0.0.1",
        "169.254.169.254",
        "[::1]",
    ])
    def test_rejects_internal(self, host):
        with pytest.raises(BlockedTargetError):
            validate_hostname(host)

    @pytest.mark.parametrize("host", [
        "gcash.com",
        "www.bdo.com.ph",
        "8.8.8.8",
        "bit.ly",
    ])
    def test_accepts_public(self, host):
        validate_hostname(host)  # must not raise


class TestSSRFErrorType:
    def test_exported_error_is_the_core_one(self):
        # The scanner catches app.core.errors.BlockedTargetError; make sure the
        # ssrf module raises that same class, not a lookalike.
        assert SsrfBlockedTargetError is BlockedTargetError


class TestPinnedNetworkBackend:
    """The socket-pinning backend that closes the DNS-rebinding window."""

    @staticmethod
    def _recorder(seen: dict):
        class _Recorder:
            async def connect_tcp(
                self, host, port, timeout=None, local_address=None, socket_options=None
            ):
                seen["host"] = host
                seen["port"] = port
                return object()

            async def connect_unix_socket(self, path, timeout=None, socket_options=None):
                return object()

            async def sleep(self, seconds):
                return None

        return _Recorder()

    @pytest.mark.asyncio
    async def test_pinned_host_connects_to_validated_ip(self):
        from app.services.ssrf import PinnedNetworkBackend

        seen: dict = {}
        backend = PinnedNetworkBackend()
        backend._inner = self._recorder(seen)
        backend.pin("Evil.XYZ", "203.0.113.9")  # case-insensitive

        await backend.connect_tcp("evil.xyz", 443)

        assert seen["host"] == "203.0.113.9"
        assert seen["port"] == 443

    @pytest.mark.asyncio
    async def test_unpinned_host_passes_through(self):
        from app.services.ssrf import PinnedNetworkBackend

        seen: dict = {}
        backend = PinnedNetworkBackend()
        backend._inner = self._recorder(seen)

        await backend.connect_tcp("example.com", 443)

        assert seen["host"] == "example.com"


class TestRedirectClientIsPinned:
    @pytest.mark.asyncio
    async def test_redirect_transport_uses_pinned_backend(self):
        from app.services.redirects import _client
        from app.services.ssrf import PinnedNetworkBackend

        backend = PinnedNetworkBackend()
        client = _client(backend)
        try:
            pool = client._transport._pool  # type: ignore[attr-defined]
            assert pool._network_backend is backend
        finally:
            await client.aclose()


class TestRedirectReadsHeadersOnly:
    """Expansion must never buffer a landing-page body.

    Regression: `client.get()` reads the whole response, so a hostile site
    returning gigabytes made one scan allocate that much.
    """

    @staticmethod
    def _install(monkeypatch, app):
        """Route redirect expansion through an in-memory ASGI app."""
        import httpx

        from app.services import redirects

        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)

        def _client(backend):
            return httpx.AsyncClient(
                transport=transport,
                follow_redirects=False,
                timeout=httpx.Timeout(5.0),
            )

        async def _resolve(host: str, *, timeout: float = 3.0) -> str:
            return "203.0.113.10"

        monkeypatch.setattr(redirects, "_client", _client)
        monkeypatch.setattr(redirects, "resolve_and_validate", _resolve)
        monkeypatch.setattr(redirects, "validate_hostname", lambda host: None)

    @pytest.mark.asyncio
    async def test_body_stream_is_never_read(self, monkeypatch):
        """The request must stream and consume headers only.

        `client.get()` buffers the whole response; `client.stream()` without a
        `read()` is what keeps a hostile multi-gigabyte page from costing the
        worker that much memory. Asserted at the client API because the ASGI
        harness itself drains the body.
        """
        import httpx

        from app.services import redirects

        calls: list[str] = []

        class _RecordingClient(httpx.AsyncClient):
            async def get(self, *args, **kwargs):
                calls.append("get")
                return await super().get(*args, **kwargs)

            def stream(self, *args, **kwargs):
                calls.append("stream")
                return super().stream(*args, **kwargs)

        async def _app(scope, receive, send):
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [],
            })
            await send({"type": "http.response.body", "body": b"x" * 4096})

        transport = httpx.ASGITransport(app=_app, raise_app_exceptions=False)

        def _client(backend):
            return _RecordingClient(
                transport=transport,
                follow_redirects=False,
                timeout=httpx.Timeout(5.0),
            )

        async def _resolve(host: str, *, timeout: float = 3.0) -> str:
            return "203.0.113.10"

        monkeypatch.setattr(redirects, "_client", _client)
        monkeypatch.setattr(redirects, "resolve_and_validate", _resolve)
        monkeypatch.setattr(redirects, "validate_hostname", lambda host: None)

        result = await redirects.expand_redirects("https://example.com/")
        assert calls == ["stream"]
        assert result.hops[0].status_code == 200

    @pytest.mark.asyncio
    async def test_redirect_location_is_followed(self, monkeypatch):
        from app.services import redirects

        seen_paths: list[str] = []

        async def _app(scope, receive, send):
            seen_paths.append(scope["path"])
            if scope["path"] == "/start":
                await send({
                    "type": "http.response.start",
                    "status": 302,
                    "headers": [(b"location", b"/landing")],
                })
            else:
                await send({
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [],
                })
            await send({"type": "http.response.body", "body": b""})

        self._install(monkeypatch, _app)

        result = await redirects.expand_redirects("https://example.com/start")
        assert seen_paths == ["/start", "/landing"]
        assert result.final_url.endswith("/landing")
        assert result.reached is True
