"""Outbound-target validation and secret redaction."""

from __future__ import annotations

import ipaddress
import socket
from typing import Iterable
from urllib.parse import urlparse

BLOCKED_HOSTNAMES = {
    "metadata.google.internal",
    "metadata",
    "instance-data",
    "metadata.azure.com",
}
ALWAYS_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),  # link-local / cloud metadata
)


class TargetValidationError(ValueError):
    """Raised when an outbound URL is not safe to call from the server."""


def _addresses_for(hostname: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TargetValidationError(f"Could not resolve host '{hostname}': {exc}") from exc
    addresses = []
    for info in infos:
        raw = info[4][0]
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            continue
        # Normalise IPv4-mapped IPv6 (e.g. ::ffff:169.254.169.254) so link-local and
        # metadata checks cannot be bypassed by the textual form of the address.
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        addresses.append(address)
    return addresses


def validate_outbound_url(url: str, *, allow_private: bool, purpose: str = "target") -> str:
    """Validate a URL that the server is about to request.

    Rejects non-http(s) schemes, credentials in the URL, and (unless explicitly enabled)
    loopback/private/link-local destinations. Link-local and known metadata hosts are
    rejected even when private targets are allowed.
    """
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise TargetValidationError(f"{purpose} must use http or https.")
    if not parsed.hostname:
        raise TargetValidationError(f"{purpose} is missing a hostname.")
    if parsed.username or parsed.password:
        raise TargetValidationError(f"{purpose} must not contain credentials.")

    hostname = parsed.hostname.strip().lower()
    if hostname in BLOCKED_HOSTNAMES:
        raise TargetValidationError(f"{purpose} host '{hostname}' is not permitted.")
    if hostname == "localhost":
        if not allow_private:
            raise TargetValidationError(
                f"{purpose} resolves to a local address. Set CVE2WAF_ALLOW_PRIVATE_TARGETS=1 "
                "to test local environments."
            )
        return url

    addresses = _addresses_for(hostname)
    if not addresses:
        raise TargetValidationError(f"{purpose} host '{hostname}' did not resolve to an address.")

    for address in addresses:
        for network in ALWAYS_BLOCKED_NETWORKS:
            if address in network:
                raise TargetValidationError(
                    f"{purpose} resolves to a link-local/metadata address, which is never allowed."
                )
        if allow_private:
            continue
        if (
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_reserved
            or address.is_unspecified
        ):
            raise TargetValidationError(
                f"{purpose} resolves to a private/local address ({address}). "
                "Set CVE2WAF_ALLOW_PRIVATE_TARGETS=1 to test local environments."
            )
    return url


def redact_secrets(text: str, secrets: Iterable[str]) -> str:
    """Remove known secret values from a string before it reaches logs or API responses."""
    if not text:
        return text
    redacted = str(text)
    for secret in secrets:
        if secret and len(secret) >= 4:
            redacted = redacted.replace(secret, "***REDACTED***")
    return redacted
