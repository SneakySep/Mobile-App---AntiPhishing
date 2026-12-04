"""URL normalization and structural feature tests."""

from __future__ import annotations

import pytest

from app.core.errors import InvalidURLError
from app.services.url_utils import extract_urls, normalize_url, safe_unquote


class TestNormalization:
    def test_lowercases_host_and_scheme(self):
        parsed = normalize_url("HTTPS://GCash.COM/Login")
        assert parsed.scheme == "https"
        assert parsed.host == "gcash.com"
        assert parsed.registrable_domain == "gcash.com"

    def test_bare_domain_gets_https(self):
        parsed = normalize_url("gcash.com/login")
        assert parsed.normalized.startswith("https://gcash.com")

    def test_strips_trailing_dot(self):
        parsed = normalize_url("https://gcash.com./login")
        assert parsed.host == "gcash.com"

    def test_drops_fragment(self):
        parsed = normalize_url("https://gcash.com/login#section")
        assert "#" not in parsed.normalized

    def test_drops_tracking_params(self):
        parsed = normalize_url("https://shopee.ph/item?utm_source=fb&id=99&fbclid=abc")
        assert "utm_source" not in parsed.normalized
        assert "fbclid" not in parsed.normalized
        assert "id=99" in parsed.normalized

    def test_removes_default_port(self):
        assert ":443" not in normalize_url("https://gcash.com:443/a").normalized
        assert ":80" not in normalize_url("http://gcash.com:80/a").normalized

    def test_keeps_nonstandard_port(self):
        parsed = normalize_url("https://gcash.com:8443/a")
        assert parsed.port == 8443
        assert ":8443" in parsed.normalized

    @pytest.mark.parametrize("bad", [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "ftp://example.com/x",
        "data:text/html,<script>",
        "",
        "   ",
    ])
    def test_rejects_bad_schemes(self, bad):
        with pytest.raises(InvalidURLError):
            normalize_url(bad)

    def test_rejects_oversized_url(self):
        with pytest.raises(InvalidURLError):
            normalize_url("https://gcash.com/" + "a" * 3000)

    def test_rejects_invalid_port(self):
        with pytest.raises(InvalidURLError):
            normalize_url("https://gcash.com:99999/x")


class TestRegistrableDomain:
    """The single most security-critical property in the system."""

    def test_simple_domain(self):
        assert normalize_url("https://gcash.com/x").registrable_domain == "gcash.com"

    def test_ph_second_level_suffix(self):
        # com.ph is a public suffix: bdo.com.ph must stay intact.
        assert normalize_url("https://www.bdo.com.ph/x").registrable_domain == "bdo.com.ph"

    def test_gov_ph_suffix(self):
        assert normalize_url("https://sss.gov.ph/x").registrable_domain == "sss.gov.ph"

    def test_brand_in_subdomain_does_not_change_registrable(self):
        parsed = normalize_url("https://gcash.com.verify-login.xyz/account")
        assert parsed.registrable_domain == "verify-login.xyz"
        assert parsed.subdomain == "gcash.com"

    def test_deep_subdomain_depth(self):
        parsed = normalize_url("https://a.b.c.gcash.com/x")
        assert parsed.subdomain_depth == 3
        assert parsed.registrable_domain == "gcash.com"


class TestStructuralFeatures:
    def test_ip_host_detected(self):
        assert normalize_url("http://192.168.1.1/login").is_ip_host is True

    def test_ipv6_host_detected(self):
        assert normalize_url("http://[::1]/login").is_ip_host is True

    def test_punycode_detected(self):
        assert normalize_url("https://xn--gcsh-9qa.com/login").is_punycode is True

    def test_at_symbol_authority(self):
        parsed = normalize_url("https://gcash.com@evil.xyz/login")
        assert parsed.has_at_in_authority is True
        assert parsed.registrable_domain == "evil.xyz"

    def test_shortener_detected(self):
        assert normalize_url("https://bit.ly/3xYzAbC").is_shortener is True
        assert normalize_url("https://tinyurl.com/abc").is_shortener is True
        assert normalize_url("https://gcash.com/x").is_shortener is False

    def test_url_hash_is_stable(self):
        a = normalize_url("https://gcash.com/login")
        b = normalize_url("HTTPS://GCASH.COM/login")
        assert a.url_hash == b.url_hash

    def test_entropy_high_for_random_label(self):
        parsed = normalize_url("https://xk3j9f2m8q1z7.com/login")
        assert parsed.domain_entropy > 3.0


class TestExtraction:
    def test_extracts_multiple_urls(self):
        text = (
            "Your GCash account is suspended. Verify at https://gcash-verify.xyz/login "
            "or call 1555. Also see www.bdo.com.ph"
        )
        urls = extract_urls(text)
        assert "https://gcash-verify.xyz/login" in urls
        assert "www.bdo.com.ph" in urls

    def test_strips_trailing_punctuation(self):
        urls = extract_urls("Click here: https://evil.xyz/login.")
        assert urls == ["https://evil.xyz/login"]

    def test_ignores_plain_words(self):
        assert extract_urls("Hello po, kamusta na?") == []


class TestSafeUnquote:
    def test_single_decode(self):
        assert safe_unquote("a%20b") == "a b"

    def test_double_decode(self):
        assert safe_unquote("a%2520b") == "a b"

    def test_plain_passthrough(self):
        assert safe_unquote("plain") == "plain"
