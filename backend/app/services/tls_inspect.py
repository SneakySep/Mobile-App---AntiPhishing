"""TLS certificate inspection.

A phishing host often has a valid certificate (Let's Encrypt is free), so a
valid cert proves nothing on its own. What *is* useful:

  * a certificate issued in the last few days, matching a freshly registered
    domain, is the classic throwaway-phishing pattern;
  * a hostname mismatch means the cert was lifted from another site;
  * a self-signed or expired cert is a low-effort scam kit.

We connect to the *validated* IP from the SSRF guard, with SNI set to the
hostname, so this cannot be used to reach internal services.
"""

from __future__ import annotations

import asyncio
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime

from app.core.config import settings
from app.core.logging import get_logger
from app.services.ssrf import resolve_and_validate

log = get_logger(__name__)

_TLS_TIMEOUT_SECONDS = 5.0


@dataclass(slots=True)
class TLSResult:
    host: str
    checked: bool
    valid: bool | None = None
    issuer: str | None = None
    subject: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    age_days: int | None = None
    days_until_expiry: int | None = None
    hostname_matches: bool | None = None
    self_signed: bool | None = None
    error: str | None = None

    @property
    def is_new_certificate(self) -> bool:
        return self.age_days is not None and self.age_days <= 7

    @property
    def is_expired(self) -> bool:
        if self.not_after is None:
            return False
        return self.not_after < datetime.now(UTC)


def _parse_cert_time(value: str) -> datetime | None:
    # cryptography-style "2026-01-01T00:00:00+00:00" or OpenSSL "Jan  1 00:00:00 2026 GMT"
    try:
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except ValueError:
        pass
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT", "%Y%m%d%H%M%SZ"):
        try:
            parsed = datetime.strptime(value, fmt)
            return parsed.replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def _flatten_name(name: tuple) -> str | None:
    parts: list[str] = []
    for rdn in name:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else None


async def inspect_tls(host: str, *, port: int = 443) -> TLSResult:
    """Fetch and evaluate the peer certificate. Never raises."""
    try:
        ip = await resolve_and_validate(host, timeout=3.0)
    except Exception as exc:  # noqa: BLE001
        return TLSResult(host=host, checked=False, error=f"resolve:{type(exc).__name__}")

    context = ssl.create_default_context()
    # We want to *see* bad certs in order to score them, so verification is off
    # for the handshake; the verdict is computed from the cert itself below.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    writer = None
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host=ip,
                port=port,
                ssl=context,
                server_hostname=host,
                ssl_handshake_timeout=_TLS_TIMEOUT_SECONDS,
            ),
            timeout=_TLS_TIMEOUT_SECONDS,
        )
        ssl_object = writer.get_extra_info("ssl_object")
        if ssl_object is None:
            return TLSResult(host=host, checked=False, error="no_ssl_object")

        der = ssl_object.getpeercert(binary_form=True)
        if not der:
            return TLSResult(host=host, checked=False, error="no_peer_certificate")

        # Parse with cryptography when available for full detail; fall back to
        # the stdlib dict form otherwise.
        try:
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend

            cert = x509.load_der_x509_certificate(der, default_backend())
            not_before = cert.not_valid_before_utc
            not_after = cert.not_valid_after_utc
            issuer = cert.issuer.rfc4514_string()
            subject = cert.subject.rfc4514_string()
            self_signed = cert.issuer == cert.subject
            try:
                san = cert.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                ).value
                names = list(san.get_values_for_type(x509.DNSName))
                hostname_matches = any(
                    host == n or (n.startswith("*.") and host.endswith(n[1:]))
                    for n in names
                )
            except Exception:  # noqa: BLE001
                hostname_matches = None
        except ImportError:
            info = ssl_object.getpeercert() or {}
            not_before = _parse_cert_time(info.get("notBefore", ""))
            not_after = _parse_cert_time(info.get("notAfter", ""))
            issuer = _flatten_name(info.get("issuer", ()))
            subject = _flatten_name(info.get("subject", ()))
            self_signed = issuer == subject if issuer else None
            hostname_matches = None

        now = datetime.now(UTC)
        age_days = (now - not_before).days if not_before else None
        days_until_expiry = (not_after - now).days if not_after else None
        valid = bool(
            not_after and not_after > now and not_before and not_before <= now
            and not self_signed
        )

        return TLSResult(
            host=host,
            checked=True,
            valid=valid,
            issuer=issuer,
            subject=subject,
            not_before=not_before,
            not_after=not_after,
            age_days=age_days,
            days_until_expiry=days_until_expiry,
            hostname_matches=hostname_matches,
            self_signed=self_signed,
        )
    except TimeoutError:
        return TLSResult(host=host, checked=False, error="timeout")
    except (ssl.SSLError, OSError) as exc:
        return TLSResult(host=host, checked=False, error=type(exc).__name__)
    except Exception as exc:  # noqa: BLE001
        log.warning("tls_inspection_failed", host=host, error=str(exc))
        return TLSResult(host=host, checked=False, error=type(exc).__name__)
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception as exc:  # noqa: BLE001 - teardown must not mask a result
                log.debug("tls_teardown_failed", host=host, error=str(exc))


__all__ = ["TLSResult", "inspect_tls", "settings"]
