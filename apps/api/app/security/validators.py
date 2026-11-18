"""Strict validation of every LLM-supplied tool argument BEFORE any network or DB call (PRD 5.2).

Nothing here shells out; values are only ever used as HTTP query/body values or bound SQL params.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$"
)
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")
_CONTROL_OR_SPACE = re.compile(r"[\s\x00-\x1f\x7f]")
_RESERVED_SUFFIXES = (".local", ".localhost", ".internal", ".localdomain", ".lan", ".home.arpa")
MAX_URL_LENGTH = 2048

IndicatorType = Literal["sha256", "url", "domain"]


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    value = value.strip()
    if not value or "%" in value or _CONTROL_OR_SPACE.search(value):
        raise ValueError("not a valid IP address")
    try:
        return ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError("not a valid IP address") from exc


def validate_public_ip(value: str) -> str:
    """Accept only globally routable addresses (rejects RFC1918, loopback, link-local such as the
    169.254.169.254 metadata IP, CGNAT, multicast, reserved, and IPv4-mapped forms of those)."""
    ip = parse_ip(value)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if not is_public_unicast(ip):
        raise ValueError("IP address is not publicly routable (private/loopback/link-local/reserved)")
    return str(ip)


def is_public_unicast(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """`is_global` alone is not enough: Python reports global-scope multicast as global."""
    return ip.is_global and not (ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def validate_domain(value: str) -> str:
    domain = value.strip().lower().rstrip(".")
    if _CONTROL_OR_SPACE.search(domain) or not DOMAIN_RE.fullmatch(domain):
        raise ValueError("not a valid domain name")
    if domain == "localhost" or domain.endswith(_RESERVED_SUFFIXES):
        raise ValueError("reserved/internal domain names are not allowed")
    return domain


def validate_url(value: str) -> str:
    url = value.strip()
    if not url or len(url) > MAX_URL_LENGTH or _CONTROL_OR_SPACE.search(url):
        raise ValueError("not a valid URL")
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError as exc:
        raise ValueError("not a valid URL") from exc
    if parts.scheme not in ("http", "https"):
        raise ValueError("only http/https URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URLs with embedded credentials are not allowed")
    host = parts.hostname
    if not host:
        raise ValueError("URL has no host")
    try:
        validate_public_ip(host)
    except ValueError:
        # Not a public IP: it must then be a syntactically valid, non-internal domain.
        try:
            ipaddress.ip_address(host)
        except ValueError:
            validate_domain(host)
        else:
            raise ValueError("URL host is a non-public IP address") from None
    return url


def validate_sha256(value: str) -> str:
    candidate = value.strip()
    if not SHA256_RE.fullmatch(candidate):
        raise ValueError("not a valid SHA-256 hash")
    return candidate.lower()


def validate_cve_id(value: str) -> str:
    candidate = value.strip().upper()
    if not CVE_RE.fullmatch(candidate):
        raise ValueError("not a valid CVE ID")
    return candidate


class _ToolInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class EnrichIPInput(_ToolInput):
    ip: str

    @field_validator("ip")
    @classmethod
    def _public_ip(cls, v: str) -> str:
        return validate_public_ip(v)


class InspectIndicatorInput(_ToolInput):
    indicator: str
    type: IndicatorType

    @model_validator(mode="after")
    def _validate_by_type(self) -> InspectIndicatorInput:
        if self.type == "sha256":
            self.indicator = validate_sha256(self.indicator)
        elif self.type == "url":
            self.indicator = validate_url(self.indicator)
        else:
            self.indicator = validate_domain(self.indicator)
        return self


class LookupCVEInput(_ToolInput):
    cve_id: str

    @field_validator("cve_id")
    @classmethod
    def _cve(cls, v: str) -> str:
        return validate_cve_id(v)


class MitreSearchInput(_ToolInput):
    query: str = Field(min_length=3, max_length=500)

    @field_validator("query")
    @classmethod
    def _no_control_chars(cls, v: str) -> str:
        return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", v)


class RelatedLogsInput(_ToolInput):
    ip_or_host: str
    lookback_minutes: int = Field(default=60, ge=1, le=10_080)

    @field_validator("ip_or_host")
    @classmethod
    def _ip_or_hostname(cls, v: str) -> str:
        # Used only as a bound SQL parameter; private IPs/hosts are legitimate here.
        try:
            return str(parse_ip(v))
        except ValueError:
            pass
        if not HOSTNAME_RE.fullmatch(v):
            raise ValueError("must be an IP address or a plain hostname")
        return v
