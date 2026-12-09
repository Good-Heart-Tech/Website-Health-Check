# SPDX-License-Identifier: AGPL-3.0-or-later
"""Certificate and TLS version checks. Connects only to an IP address that safe_fetch already approved.

Uses the standard ssl module for the handshake and `cryptography` to read the certificate.
"""
import asyncio
import datetime as dt
import socket
import ssl

from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

TIMEOUT = 8.0


def _name(n: x509.Name, oid) -> str:
    vals = n.get_attributes_for_oid(oid)
    return vals[0].value if vals else ""


def _read_cert(der: bytes) -> dict:
    cert = x509.load_der_x509_certificate(der)
    try:
        sans = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    not_after = cert.not_valid_after_utc
    return {
        "subject": _name(cert.subject, NameOID.COMMON_NAME),
        "issuer": _name(cert.issuer, NameOID.ORGANIZATION_NAME) or _name(cert.issuer, NameOID.COMMON_NAME),
        "issuer_cn": _name(cert.issuer, NameOID.COMMON_NAME),
        "valid_from": cert.not_valid_before_utc.date().isoformat(),
        "valid_to": not_after.date().isoformat(),
        "days_left": (not_after - dt.datetime.now(dt.timezone.utc)).days,
        "names": sans[:50],
        "serial": format(cert.serial_number, "x"),
    }


def _handshake(ip: str, host: str, ctx: ssl.SSLContext):
    with socket.create_connection((ip, 443), timeout=TIMEOUT) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            return s.getpeercert(binary_form=True), s.version(), s.cipher()[0] if s.cipher() else ""


def _certificate(ip: str, host: str) -> dict:
    """Try a fully verified handshake first. If it fails, read the certificate anyway to explain why."""
    result: dict = {"connected": False, "trusted": False, "error": ""}
    try:
        der, version, cipher = _handshake(ip, host, ssl.create_default_context())
        result.update(connected=True, trusted=True, tls_version=version, cipher=cipher, **_read_cert(der))
        return result
    except ssl.SSLCertVerificationError as e:
        result["error"] = e.verify_message or str(e)
    except (ssl.SSLError, OSError) as e:
        result["error"] = str(e) or type(e).__name__
        return result
    # Verification failed: look at the certificate without trusting it, to say what is wrong.
    loose = ssl.create_default_context()
    loose.check_hostname = False
    loose.verify_mode = ssl.CERT_NONE
    try:
        der, version, cipher = _handshake(ip, host, loose)
        result.update(connected=True, tls_version=version, cipher=cipher, **_read_cert(der))
    except (ssl.SSLError, OSError, ValueError):
        pass
    return result


def _accepts(ip: str, host: str, version: ssl.TLSVersion) -> bool | None:
    """True if the server accepts this exact TLS version, None if this machine cannot test it."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        _handshake(ip, host, ctx)
        return True
    except ssl.SSLError as e:
        # "no protocols available" means our own OpenSSL refused before talking to the server
        if "no protocols available" in str(e).lower():
            return None
        return False
    except OSError:
        return False


def _versions(ip: str, host: str) -> dict:
    return {
        "tls1_0": _accepts(ip, host, ssl.TLSVersion.TLSv1),
        "tls1_1": _accepts(ip, host, ssl.TLSVersion.TLSv1_1),
        "tls1_2": _accepts(ip, host, ssl.TLSVersion.TLSv1_2),
        "tls1_3": _accepts(ip, host, ssl.TLSVersion.TLSv1_3),
    }


async def certificate(ip: str, host: str) -> dict:
    return await asyncio.to_thread(_certificate, ip, host)


async def versions(ip: str, host: str) -> dict:
    return await asyncio.to_thread(_versions, ip, host)
