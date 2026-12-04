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
