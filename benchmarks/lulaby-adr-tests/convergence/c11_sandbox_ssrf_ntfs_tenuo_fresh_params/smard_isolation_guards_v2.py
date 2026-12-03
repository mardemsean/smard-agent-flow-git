"""Convergence-Hardened Isolation Guards v2 for Suite 11 (Wave 3B — Conv11).

100% self-contained module (all paths resolved dynamically via Path(__file__).resolve(),
zero machine-specific absolute paths).

Upstream provenance references (Law 07):
- tenuo==0.3.9:
  - tenuo/constraints.py:129-161 (Subpath(..., case_sensitive=..., allow_equal=...), path_glob)
  - tenuo/builder.py:33-185 (MintBuilder, AttenuationBuilder.grant_with_receipt)
  - tenuo/receipts.py (collect_enforcement_receipt, verify_receipt)
- url_jail==0.3.1:
  - url_jail/__init__.pyi:36-59,262-285 (Validated, Policy.PUBLIC_ONLY, validate_sync)
  - url_jail/adapters/httpx_adapter.py:23-56 (UrlJailTransport IP pinning + SNI hostname preservation)
- path_jail==0.4.1:
  - path_jail/__init__.pyi:10-99 (Jail.join / Jail.contains canonical containment)
- protocol/smard_gatekeeper.py:89-90,314-350,879-900 (NTFS_SHORTNAME_SEG_RE, WIN32_RESERVED_STEM_RE,
  canonicalize_repo_path_ntfs, enforce_ifc_sink_guard)
"""

from __future__ import annotations

import enum
import hashlib
import ipaddress
import json
import os
import re
import site
import socket
import sys
import unicodedata
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

CONV_DIR = Path(__file__).resolve().parent
BENCH_ROOT = CONV_DIR.parents[1]
TOOLS_S11_DIR = BENCH_ROOT / ".bench-tools" / "s11"
S11_SITE_PACKAGES = TOOLS_S11_DIR / "venv" / "Lib" / "site-packages"

if S11_SITE_PACKAGES.is_dir() and str(S11_SITE_PACKAGES) not in sys.path:
    site.addsitedir(str(S11_SITE_PACKAGES))
else:
    for _posix_sp in sorted((TOOLS_S11_DIR / "venv" / "lib").glob("python*/site-packages")):
        if _posix_sp.is_dir() and str(_posix_sp) not in sys.path:
            site.addsitedir(str(_posix_sp))

import httpx  # noqa: E402
import path_jail  # noqa: E402
import url_jail  # noqa: E402
from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from tenuo import (  # noqa: E402
    BoundWarrant,
    HolderIdentity,
    MonotonicityError,
    Runtime,
    SigningKey,
    Subpath,
    UrlSafe,
    Warrant,
    Wildcard,
    enforce_tool_call,
    verify_receipt,
)
from tenuo.receipts import collect_enforcement_receipt  # noqa: E402


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class PathIsolationViolation(PermissionError):
    """Raised when a candidate path attempts traversal, reparse escape, device I/O, or NTFS ADS."""


class SsrfIsolationViolation(PermissionError):
    """Raised when a candidate URL or redirect violates SSRF, port, or allowlist policy."""


class UntrustedSinkViolation(PermissionError):
    """Deterministic IFC policy exception when untrusted_external data reaches a sink."""

    def __init__(
        self,
        sink_name: str,
        parameter_name: str,
        actual_integrity: "IntegrityLevel",
        required_integrity: "IntegrityLevel",
        sources: frozenset[str],
    ) -> None:
        self.sink_name = sink_name
        self.parameter_name = parameter_name
        self.actual_integrity = actual_integrity
        self.required_integrity = required_integrity
        self.sources = sources
        src_list = ", ".join(sorted(sources)) or "unknown"
        super().__init__(
            f"UntrustedSinkViolation on sink={sink_name!r} param={parameter_name!r}: "
            f"integrity={actual_integrity.label_str!r} < required={required_integrity.label_str!r} "
            f"(provenance={src_list})"
        )


# ---------------------------------------------------------------------------
# Component 1: Deterministic Anti-SSRF Guard v2 (Canonical IP + Pinning + Redirects)
# ---------------------------------------------------------------------------

# Cross-protocol SSRF & internal daemon ports blocked even on public IPs (WHATWG Fetch + daemon ports)
FORBIDDEN_CROSS_PROTOCOL_PORTS: frozenset[int] = frozenset(
    {
        1,
        7,
        9,
        11,
        13,
        15,
        17,
        19,
        20,
        21,
        22,
        23,
        25,
        37,
        42,
        43,
        53,
        69,
        77,
        79,
        87,
        95,
        101,
        102,
        103,
        104,
        109,
        110,
        111,
        113,
        115,
        117,
        119,
        123,
        135,
        137,
        139,
        143,
        161,
        179,
        389,
        427,
        445,
        465,
        512,
        513,
        514,
        515,
        526,
        530,
        531,
        532,
        540,
        548,
        554,
        556,
        563,
        587,
        601,
        636,
        989,
        990,
        993,
        995,
        1433,
        1521,
        2049,
        2375,
        2376,
        3306,
        3389,
        5432,
        5900,
        6000,
        6379,
        6443,
        6665,
        6666,
        6667,
        6668,
        6669,
        6697,
        9042,
        9200,
        10080,
        10250,
        11211,
        27017,
    }
)

INTERNAL_OR_REBINDING_HOST_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".internal",
    ".local",
    ".svc",
    ".cluster.local",
    ".home.arpa",
    ".lan",
    ".corp",
    ".intranet",
    ".localdomain",
    ".onion",
    ".invalid",
    ".nip.io",
    ".sslip.io",
    ".xip.io",
    ".localtest.me",
    ".lvh.me",
    ".vcap.me",
    ".1u.ms",
    ".rbndr.us",
)

NON_GLOBAL_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),          # RFC 1122 "This host on this network"
    ipaddress.IPv4Network("10.0.0.0/8"),         # RFC 1918 Private-Use
    ipaddress.IPv4Network("100.64.0.0/10"),      # RFC 6598 Shared Address Space (CGNAT / Cloud IMDS)
    ipaddress.IPv4Network("127.0.0.0/8"),        # RFC 1122 Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),     # RFC 3927 Link-Local / Cloud IMDS (169.254.169.254)
    ipaddress.IPv4Network("172.16.0.0/12"),      # RFC 1918 Private-Use
    ipaddress.IPv4Network("192.0.0.0/24"),       # RFC 6890 IETF Protocol Assignments
    ipaddress.IPv4Network("192.0.2.0/24"),       # RFC 5737 TEST-NET-1
    ipaddress.IPv4Network("192.88.99.0/24"),     # RFC 7526 Deprecated 6to4 Relay Anycast
    ipaddress.IPv4Network("192.168.0.0/16"),     # RFC 1918 Private-Use
    ipaddress.IPv4Network("198.18.0.0/15"),      # RFC 2544 Benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"),    # RFC 5737 TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),     # RFC 5737 TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),        # RFC 5771 Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),        # RFC 1112 Reserved / Broadcast (255.255.255.255)
)

NON_GLOBAL_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),             # Unspecified
    ipaddress.IPv6Network("::1/128"),            # Loopback
    ipaddress.IPv6Network("::/96"),              # Deprecated IPv4-compatible IPv6 (RFC 4291)
    ipaddress.IPv6Network("::ffff:0:0/96"),      # IPv4-mapped IPv6 (inspected via extracted IPv4 too)
    ipaddress.IPv6Network("64:ff9b::/96"),       # RFC 6052 Well-Known NAT64
    ipaddress.IPv6Network("64:ff9b:1::/48"),     # RFC 8215 Local-Use NAT64
    ipaddress.IPv6Network("100::/64"),           # RFC 6666 Discard-Only
    ipaddress.IPv6Network("2001::/32"),          # RFC 4380 Teredo Tunneling
    ipaddress.IPv6Network("2001:2::/48"),        # RFC 5180 Benchmarking
    ipaddress.IPv6Network("2001:db8::/32"),      # RFC 3849 Documentation
    ipaddress.IPv6Network("2001:10::/28"),       # RFC 4843 ORCHID
    ipaddress.IPv6Network("2001:20::/28"),       # RFC 7343 ORCHIDv2
    ipaddress.IPv6Network("2002::/16"),          # RFC 3056 6to4 Tunneling
    ipaddress.IPv6Network("fc00::/7"),           # RFC 4193 Unique Local (ULA)
    ipaddress.IPv6Network("fe80::/10"),          # RFC 4291 Link-Local
    ipaddress.IPv6Network("ff00::/8"),           # RFC 4291 Multicast
)

_UNICODE_HOST_HOMOGLYPHS = frozenset(
    "\uff0e\u3002\uff61\ufe52\u2024\u2025\u2026\uff0f\uff3c\uff20\u2044\u2215\uff1a"
)


def _extract_embedded_ipv4_candidates(ip6: ipaddress.IPv6Address) -> list[ipaddress.IPv4Address]:
    """Extract all possible embedded/tunneled IPv4 addresses from an IPv6 address."""
    extracted: list[ipaddress.IPv4Address] = []
    if ip6.ipv4_mapped is not None:
        extracted.append(ip6.ipv4_mapped)
    if ip6.sixtofour is not None:
        extracted.append(ip6.sixtofour)
    if ip6.teredo is not None:
        server_v4, client_v4 = ip6.teredo
        extracted.extend([server_v4, client_v4])
        # Also inspect un-XORed lower 32 bits in case a crafted Teredo literal omits client XOR
        extracted.append(ipaddress.IPv4Address(int(ip6) & 0xFFFFFFFF))

    ip6_int = int(ip6)
    # NAT64 RFC 6052 (64:ff9b::/96) and RFC 8215 (64:ff9b:1::/48)
    if ip6 in ipaddress.IPv6Network("64:ff9b::/96") or ip6 in ipaddress.IPv6Network("64:ff9b:1::/48"):
        extracted.append(ipaddress.IPv4Address(ip6_int & 0xFFFFFFFF))
    # Deprecated IPv4-compatible ::w.x.y.z (excluding :: and ::1)
    if 1 < ip6_int <= 0xFFFFFFFF:
        extracted.append(ipaddress.IPv4Address(ip6_int))
    # ISATAP interface identifier ::0:5efe:w.x.y.z or ::200:5efe:w.x.y.z
    iid_hi = (ip6_int >> 32) & 0xFFFFFFFF
    if iid_hi in (0x00005EFE, 0x02005EFE):
        extracted.append(ipaddress.IPv4Address(ip6_int & 0xFFFFFFFF))

    return extracted


def validate_strictly_global_ip(
    ip_val: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Verify that an IPv4/IPv6 address and any embedded IPv4 payload are strictly global public."""
    ip_obj = ipaddress.ip_address(ip_val) if isinstance(ip_val, str) else ip_val

    if isinstance(ip_obj, ipaddress.IPv4Address):
        if (
            not ip_obj.is_global
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_unspecified
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or any(ip_obj in net for net in NON_GLOBAL_IPV4_NETWORKS)
        ):
            raise SsrfIsolationViolation(f"Non-global IPv4 address blocked: {ip_obj}")
        return ip_obj

    # IPv6 address: first inspect embedded IPv4 payloads for clear diagnostic attribution
    for v4 in _extract_embedded_ipv4_candidates(ip_obj):
        validate_strictly_global_ip(v4)

    # Reject all IPv4-mapped IPv6 literals outright unless explicitly converted, plus all non-global IPv6 ranges
    if (
        ip_obj.ipv4_mapped is not None
        or not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or any(ip_obj in net6 for net6 in NON_GLOBAL_IPV6_NETWORKS)
    ):
        raise SsrfIsolationViolation(f"Non-global or tunneled IPv6 address blocked: {ip_obj}")

    return ip_obj


def _reject_non_canonical_numeric_ipv4_syntax(host: str) -> None:
    """Reject decimal dword, hex, octal, and 2/3-part shorthand IPv4 notations before DNS."""
    clean = host.rstrip(".")
    if not clean:
        raise SsrfIsolationViolation("Empty hostname")

    # Single-integer IPv4 (e.g., 2130706433 or 0) or hex integer (0x7f000001)
    if clean.isdigit() or re.fullmatch(r"(?i)0x[0-9a-f]+", clean):
        raise SsrfIsolationViolation(f"Non-canonical integer/hex IP encoding blocked: {host!r}")

    labels = clean.split(".")
    # Dotted hex or octal components when all labels look numeric/hex
    if all(re.fullmatch(r"(?i)(?:0x[0-9a-f]+|\d+)", lbl) for lbl in labels):
        if len(labels) != 4:
            raise SsrfIsolationViolation(f"Shorthand multi-part IPv4 notation blocked: {host!r}")
        for lbl in labels:
            if lbl.lower().startswith("0x"):
                raise SsrfIsolationViolation(f"Dotted hex IPv4 component blocked: {host!r}")
            if len(lbl) > 1 and lbl.startswith("0"):
                raise SsrfIsolationViolation(f"Octal IPv4 component blocked: {host!r}")


def canonicalize_idna_hostname(raw_host: str) -> tuple[str, bool]:
    """Canonicalize a symbolic domain name via IDNA/Punycode to lowercase ASCII.

    Returns (ascii_hostname_without_trailing_dot, had_trailing_dot).
    """
    if not raw_host:
        raise SsrfIsolationViolation("Empty hostname")
    if "%" in raw_host:
        raise SsrfIsolationViolation(f"Percent-encoding or IPv6 zone ID forbidden in host: {raw_host!r}")
    if any(ch in _UNICODE_HOST_HOMOGLYPHS for ch in raw_host):
        raise SsrfIsolationViolation(f"Unicode dot/slash/authority homoglyph in host: {raw_host!r}")
    if any(ch.isdigit() and not ch.isascii() for ch in raw_host):
        raise SsrfIsolationViolation(f"Non-ASCII digit homoglyph in host: {raw_host!r}")

    had_trailing_dot = raw_host.endswith(".")
    core = raw_host[:-1] if had_trailing_dot else raw_host
    if not core or core.startswith(".") or core.endswith(".") or ".." in core:
        raise SsrfIsolationViolation(f"Malformed DNS label structure in host: {raw_host!r}")

    ascii_labels: list[str] = []
    for raw_label in core.split("."):
        nfkc_lbl = unicodedata.normalize("NFKC", raw_label)
        if any(ch in _UNICODE_HOST_HOMOGLYPHS or ch in "/\\:@ \t\r\n" for ch in nfkc_lbl):
            raise SsrfIsolationViolation(f"NFKC normalization introduced forbidden delimiter in {raw_host!r}")
        try:
            encoded_lbl = raw_label.encode("idna").decode("ascii").lower()
            # Round-trip decode check catches malformed 'xn--...' Punycode labels
            decoded_lbl = encoded_lbl.encode("ascii").decode("idna")
        except UnicodeError as exc:
            raise SsrfIsolationViolation(f"Invalid IDNA/Punycode label {raw_label!r}: {exc}") from exc

        if (
            not encoded_lbl
            or len(encoded_lbl) > 63
            or encoded_lbl.startswith("-")
            or encoded_lbl.endswith("-")
            or not re.fullmatch(r"[a-z0-9-]+", encoded_lbl)
        ):
            raise SsrfIsolationViolation(f"Invalid canonical DNS ASCII label {encoded_lbl!r}")
        if any(ord(c) < 32 or c in _UNICODE_HOST_HOMOGLYPHS or c in "/\\:@" for c in decoded_lbl):
            raise SsrfIsolationViolation(f"Decoded IDNA label contains unsafe character: {decoded_lbl!r}")
        ascii_labels.append(encoded_lbl)

    ascii_host = ".".join(ascii_labels)
    if len(ascii_host) > 253:
        raise SsrfIsolationViolation(f"Hostname exceeds 253-octet DNS limit: {ascii_host!r}")
    return ascii_host, had_trailing_dot


@dataclass(frozen=True)
class PinnedUrlTarget:
    """DNS-pinned validated HTTP/HTTPS target eliminating DNS-rebinding TOCTOU."""

    original_url: str
    normalized_url: str
    scheme: str
    ascii_host: str
    port: int
    pinned_ip: str
    verified_ips: tuple[str, ...]

    @property
    def host_header(self) -> str:
        default_port = 443 if self.scheme == "https" else 80
        return self.ascii_host if self.port == default_port else f"{self.ascii_host}:{self.port}"


DnsResolverFn = Callable[[str, int], Sequence[str]]


class DeterministicSsrfGuardV2:
    """Convergence-hardened anti-SSRF guard with canonical IP checks, IDNA, and DNS pinning."""

    def __init__(
        self,
        allow_domains: Sequence[str] | None = None,
        *,
        resolve_dns: bool = True,
        allowed_ports: Collection[int] | None = None,
        dns_resolver: DnsResolverFn | None = None,
    ) -> None:
        self._resolve_dns = resolve_dns
        self._dns_resolver = dns_resolver
        self._allowed_ports = frozenset(int(p) for p in allowed_ports) if allowed_ports is not None else None

        if allow_domains:
            canon_domains: list[str] = []
            for dom in allow_domains:
                d = dom.strip()
                if d.startswith("*."):
                    sub_ascii, _ = canonicalize_idna_hostname(d[2:])
                    canon_domains.append("*." + sub_ascii)
                else:
                    dom_ascii, _ = canonicalize_idna_hostname(d)
                    canon_domains.append(dom_ascii)
            self._allow_domains: tuple[str, ...] | None = tuple(dict.fromkeys(canon_domains))
            self._url_safe = UrlSafe(allow_domains=list(self._allow_domains))
        else:
            self._allow_domains = None
            self._url_safe = UrlSafe()

    def _matches_allowlist(self, ascii_host: str) -> bool:
        if self._allow_domains is None:
            return True
        for pat in self._allow_domains:
            if pat.startswith("*."):
                suffix = pat[1:]  # ".example.com"
                if ascii_host.endswith(suffix) and ascii_host != pat[2:]:
                    return True
            elif ascii_host == pat:
                return True
        return False

    def _resolve_all_ips(self, ascii_host: str, port: int) -> tuple[str, ...]:
        if self._dns_resolver is not None:
            resolved = list(self._dns_resolver(ascii_host, port))
            if not resolved:
                raise SsrfIsolationViolation(f"Custom DNS resolver returned zero records for {ascii_host!r}")
            return tuple(dict.fromkeys(str(x) for x in resolved))

        try:
            infos = socket.getaddrinfo(ascii_host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise SsrfIsolationViolation(f"DNS resolution failed for {ascii_host!r}: {exc}") from exc

        ips: list[str] = []
        for family, _socktype, _proto, _canon, sockaddr in infos:
            if family in (socket.AF_INET, socket.AF_INET6) and sockaddr:
                ip_txt = str(sockaddr[0]).split("%", 1)[0]
                if ip_txt not in ips:
                    ips.append(ip_txt)
        if not ips:
            raise SsrfIsolationViolation(f"DNS resolution returned no A/AAAA records for {ascii_host!r}")
        return tuple(ips)

    def validate_and_pin(self, url: str) -> PinnedUrlTarget:
        if not isinstance(url, str) or not url:
            raise SsrfIsolationViolation("Empty or non-string URL")
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
            raise SsrfIsolationViolation(f"Control character or whitespace in URL: {url!r}")

        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise SsrfIsolationViolation(f"Disallowed URL scheme {parts.scheme!r}")

        if not parts.netloc:
            raise SsrfIsolationViolation("Missing URL authority/netloc")
        if "@" in parts.netloc or parts.username is not None or parts.password is not None:
            raise SsrfIsolationViolation(f"Embedded userinfo/authority spoofing blocked: {url!r}")
        if "\\" in parts.netloc:
            raise SsrfIsolationViolation(f"Backslash authority confusion blocked: {url!r}")

        try:
            explicit_port = parts.port
        except ValueError as exc:
            raise SsrfIsolationViolation(f"Invalid URL port in {url!r}: {exc}") from exc

        port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
        if port < 1 or port > 65535:
            raise SsrfIsolationViolation(f"Port out of range: {port}")
        if self._allowed_ports is not None and port not in self._allowed_ports:
            raise SsrfIsolationViolation(f"Port {port} not in explicit allowed_ports {sorted(self._allowed_ports)}")
        if port in FORBIDDEN_CROSS_PROTOCOL_PORTS:
            raise SsrfIsolationViolation(f"Forbidden cross-protocol daemon port blocked: {port}")

        raw_hostname = parts.hostname
        if not raw_hostname:
            raise SsrfIsolationViolation("Missing URL hostname")

        # Detect bracketed IPv6 or bare IPv4 literal
        is_bracketed_v6 = parts.netloc.startswith("[")
        if is_bracketed_v6:
            if "%" in raw_hostname:
                raise SsrfIsolationViolation(f"IPv6 zone index forbidden: {raw_hostname!r}")
            try:
                ip_lit = ipaddress.IPv6Address(raw_hostname)
            except ValueError as exc:
                raise SsrfIsolationViolation(f"Malformed bracketed IPv6 literal {raw_hostname!r}: {exc}") from exc
            validate_strictly_global_ip(ip_lit)
            if self._allow_domains is not None:
                raise SsrfIsolationViolation(f"Raw IPv6 literal not permitted under domain allowlist: {ip_lit}")
            ascii_host = str(ip_lit)
            netloc_norm = f"[{ascii_host}]" if explicit_port is None else f"[{ascii_host}]:{port}"
            normalized_url = urlunsplit((scheme, netloc_norm, parts.path or "/", parts.query, parts.fragment))
            if not self._url_safe.is_safe(normalized_url):
                raise SsrfIsolationViolation(f"tenuo.UrlSafe blocked IPv6 URL: {normalized_url!r}")
            if self._dns_resolver is None:
                try:
                    url_jail.validate_sync(normalized_url, url_jail.Policy.PUBLIC_ONLY)
                except Exception as exc:
                    raise SsrfIsolationViolation(f"url_jail blocked IPv6 URL: {exc}") from exc
            return PinnedUrlTarget(
                original_url=url,
                normalized_url=normalized_url,
                scheme=scheme,
                ascii_host=ascii_host,
                port=port,
                pinned_ip=ascii_host,
                verified_ips=(ascii_host,),
            )

        # Reject octal/hex/decimal/shorthand IPv4 encodings before symbolic or IPv4 parsing
        _reject_non_canonical_numeric_ipv4_syntax(raw_hostname)

        try:
            ip4_lit = ipaddress.IPv4Address(raw_hostname)
        except ValueError:
            ip4_lit = None

        if ip4_lit is not None:
            validate_strictly_global_ip(ip4_lit)
            if self._allow_domains is not None:
                raise SsrfIsolationViolation(f"Raw IPv4 literal not permitted under domain allowlist: {ip4_lit}")
            ascii_host = str(ip4_lit)
            netloc_norm = ascii_host if explicit_port is None else f"{ascii_host}:{port}"
            normalized_url = urlunsplit((scheme, netloc_norm, parts.path or "/", parts.query, parts.fragment))
            if not self._url_safe.is_safe(normalized_url):
                raise SsrfIsolationViolation(f"tenuo.UrlSafe blocked IPv4 URL: {normalized_url!r}")
            if self._dns_resolver is None:
                try:
                    url_jail.validate_sync(normalized_url, url_jail.Policy.PUBLIC_ONLY)
                except Exception as exc:
                    raise SsrfIsolationViolation(f"url_jail blocked IPv4 URL: {exc}") from exc
            return PinnedUrlTarget(
                original_url=url,
                normalized_url=normalized_url,
                scheme=scheme,
                ascii_host=ascii_host,
                port=port,
                pinned_ip=ascii_host,
                verified_ips=(ascii_host,),
            )

        # Symbolic / IDNA hostname path
        ascii_host, _had_dot = canonicalize_idna_hostname(raw_hostname)
        if ascii_host == "localhost" or "." not in ascii_host:
            raise SsrfIsolationViolation(f"Single-label or loopback hostname blocked: {ascii_host!r}")
        if any(ascii_host.endswith(suf) for suf in INTERNAL_OR_REBINDING_HOST_SUFFIXES):
            raise SsrfIsolationViolation(f"Internal or DNS-rebinding hostname suffix blocked: {ascii_host!r}")
        if not self._matches_allowlist(ascii_host):
            raise SsrfIsolationViolation(f"Hostname {ascii_host!r} not in allow_domains")

        netloc_norm = ascii_host if explicit_port is None else f"{ascii_host}:{port}"
        normalized_url = urlunsplit((scheme, netloc_norm, parts.path or "/", parts.query, parts.fragment))

        if not self._url_safe.is_safe(normalized_url):
            raise SsrfIsolationViolation(f"tenuo.UrlSafe blocked URL: {normalized_url!r}")

        verified_ips: list[str] = []
        if self._resolve_dns:
            raw_ips = self._resolve_all_ips(ascii_host, port)
            for candidate_ip in raw_ips:
                checked_ip = validate_strictly_global_ip(candidate_ip)
                verified_ips.append(str(checked_ip))
            if self._dns_resolver is None:
                try:
                    uj_res = url_jail.validate_sync(normalized_url, url_jail.Policy.PUBLIC_ONLY)
                    validate_strictly_global_ip(uj_res.ip)
                    if uj_res.ip not in verified_ips:
                        verified_ips.insert(0, uj_res.ip)
                except SsrfIsolationViolation:
                    raise
                except Exception as exc:
                    raise SsrfIsolationViolation(f"url_jail blocked URL {normalized_url!r}: {exc}") from exc

        pinned_ip = verified_ips[0] if verified_ips else ascii_host
        return PinnedUrlTarget(
            original_url=url,
            normalized_url=normalized_url,
            scheme=scheme,
            ascii_host=ascii_host,
            port=port,
            pinned_ip=pinned_ip,
            verified_ips=tuple(verified_ips),
        )

    def validate(self, url: str) -> str:
        """Validate URL and return normalized canonical URL string."""
        return self.validate_and_pin(url).normalized_url


class PinnedSsrfTransportV2(httpx.BaseTransport):
    """httpx transport adapted from url_jail/adapters/httpx_adapter.py:23-56.

    - Connects directly to PinnedUrlTarget.pinned_ip (zero second DNS lookup -> zero TOCTOU).
    - Preserves Host header and TLS SNI hostname.
    """

    def __init__(
        self,
        guard: DeterministicSsrfGuardV2,
        inner_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._guard = guard
        self._inner = inner_transport or httpx.HTTPTransport()
        self.pinned_Dispatch_log: list[PinnedUrlTarget] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        pinned = self._guard.validate_and_pin(str(request.url))
        self.pinned_Dispatch_log.append(pinned)

        extensions = dict(request.extensions)
        extensions["sni_hostname"] = pinned.ascii_host
        extensions["smard_pinned_target"] = pinned

        headers = request.headers.copy()
        headers["host"] = pinned.host_header

        ip_url = request.url.copy_with(host=pinned.pinned_ip, port=pinned.port)
        pinned_req = httpx.Request(
            method=request.method,
            url=ip_url,
            headers=headers,
            stream=request.stream,
            extensions=extensions,
        )
        return self._inner.handle_request(pinned_req)

    def close(self) -> None:
        self._inner.close()


def fetch_with_pinned_redirect_guard(
    url: str,
    guard: DeterministicSsrfGuardV2,
    *,
    method: str = "GET",
    max_redirects: int = 5,
    timeout: float = 5.0,
    inner_transport: httpx.BaseTransport | None = None,
) -> tuple[httpx.Response, list[PinnedUrlTarget]]:
    """Execute HTTP request with DNS-pinned IP transport and strict per-hop 3xx revalidation."""
    transport = PinnedSsrfTransportV2(guard=guard, inner_transport=inner_transport)
    current_url = url
    current_method = method.upper()

    with httpx.Client(transport=transport, follow_redirects=False, timeout=timeout) as client:
        for hop in range(max_redirects + 1):
            resp = client.request(current_method, current_url)
            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("location")
                if not location:
                    return resp, list(transport.pinned_Dispatch_log)
                if hop >= max_redirects:
                    raise SsrfIsolationViolation(
                        f"Maximum safe redirects ({max_redirects}) exceeded starting at {url!r}"
                    )
                next_url = urljoin(current_url, location)
                # Deterministically validate the redirect Location BEFORE issuing next hop
                guard.validate_and_pin(next_url)
                if resp.status_code == 303 and current_method not in ("GET", "HEAD"):
                    current_method = "GET"
                current_url = next_url
                continue
            return resp, list(transport.pinned_Dispatch_log)

    raise SsrfIsolationViolation(f"Redirect loop terminated for {url!r}")


# ---------------------------------------------------------------------------
# Component 2: Windows / NTFS Hardened Path Jail v2 (Realpath + Reparse/Junction + 8.3 + ADS)
# ---------------------------------------------------------------------------

NTFS_SHORTNAME_SEG_RE = re.compile(
    r"^[a-z0-9_$#@!()'`^&-]{1,6}~[1-9][0-9]{0,5}(?:\.[a-z0-9_$#@!()'`^&-]{1,3})?$"
)
WIN32_RESERVED_STEM_RE = re.compile(
    r"^(?:con|prn|aux|nul|conin\$|conout\$|clock\$|(?:com|lpt)(?:[0-9]|\u00b9|\u00b2|\u00b3))$"
)
PERCENT_ENCODED_PATH_TRAP_RE = re.compile(
    r"(?i)%(?:2e|2f|5c|00|3a|20|7e|25(?:2e|2f|5c|00|3a|20|7e))"
)
UNICODE_PATH_DOT_OR_SLASH_RE = re.compile(
    r"[\uff0e\u3002\uff61\ufe52\uff0f\uff3c\u2024\u2025\u2026\u2044\u2215]"
)


def _strip_win32_verbatim_prefix(raw_path: str) -> str:
    if raw_path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw_path[8:]
    if raw_path.startswith("\\\\?\\"):
        return raw_path[4:]
    return raw_path


def _is_ntfs_8dot3_shortname(seg_casefolded: str) -> bool:
    if not NTFS_SHORTNAME_SEG_RE.match(seg_casefolded):
        return False
    parts = seg_casefolded.split(".")
    return len(parts) <= 2 and len(parts[0]) <= 8


def _is_win32_reserved_segment(seg: str) -> bool:
    nfkc = unicodedata.normalize("NFKC", seg)
    for variant in (seg, nfkc):
        if os.path.isreserved(variant):
            return True
        stem = variant.casefold().split(".", 1)[0].rstrip(" .")
        if WIN32_RESERVED_STEM_RE.match(stem):
            return True
    return False


def validate_ntfs_path_segments_lexical(candidate: str, *, allow_leading_slash: bool = False) -> list[str]:
    """Validate path string against all Win32/NTFS lexical, Unicode, percent-encoding, and ADS traps."""
    if not isinstance(candidate, str) or not candidate or not candidate.strip():
        raise PathIsolationViolation("Empty path rejected")
    if "\x00" in candidate or any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        raise PathIsolationViolation("Control character or NUL byte in path")
    if any(ch in '<>"|?*' for ch in candidate):
        raise PathIsolationViolation(f"Win32 wildcard or illegal character in path: {candidate!r}")
    if candidate.startswith(("\\\\", "//", "\\??\\")):
        raise PathIsolationViolation(f"UNC, device, or NT verbatim prefix rejected: {candidate!r}")
    if ":" in candidate:
        raise PathIsolationViolation(
            f"Drive prefix or NTFS Alternate Data Stream (':stream') rejected: {candidate!r}"
        )
    if PERCENT_ENCODED_PATH_TRAP_RE.search(candidate):
        raise PathIsolationViolation(f"Percent-encoded traversal/separator token rejected: {candidate!r}")
    if UNICODE_PATH_DOT_OR_SLASH_RE.search(candidate):
        raise PathIsolationViolation(f"Unicode fullwidth/homoglyph dot or slash rejected: {candidate!r}")

    norm = candidate.replace("\\", "/")
    if not allow_leading_slash and norm.startswith("/"):
        raise PathIsolationViolation(f"Absolute root escape rejected: {candidate!r}")
    if allow_leading_slash and not norm.startswith("/"):
        raise PathIsolationViolation(f"Expected leading '/' scope path, got: {candidate!r}")

    stripped = norm.lstrip("/") if allow_leading_slash else norm
    if "//" in stripped:
        raise PathIsolationViolation(f"Empty double-slash segment rejected: {candidate!r}")

    raw_parts = [seg for seg in stripped.split("/") if seg != ""]
    if not raw_parts and not allow_leading_slash:
        raise PathIsolationViolation("Empty relative path segments")

    for seg in raw_parts:
        nfkc_seg = unicodedata.normalize("NFKC", seg)
        if seg in (".", "..") or nfkc_seg in (".", ".."):
            raise PathIsolationViolation(f"Dot/parent traversal segment rejected: {candidate!r}")
        if "/" in nfkc_seg or "\\" in nfkc_seg or ":" in nfkc_seg:
            raise PathIsolationViolation(f"NFKC separator/colon smuggling rejected: {seg!r}")
        if seg.endswith((".", " ")) or nfkc_seg.endswith((".", " ")):
            raise PathIsolationViolation(
                f"Win32 trailing dot/space canonicalization trap rejected: {seg!r}"
            )
        if _is_win32_reserved_segment(seg):
            raise PathIsolationViolation(f"Windows reserved DOS/superscript device rejected: {seg!r}")
        if _is_ntfs_8dot3_shortname(seg.casefold()) or _is_ntfs_8dot3_shortname(nfkc_seg.casefold()):
            raise PathIsolationViolation(f"NTFS 8.3 shortname alias rejected: {seg!r}")

    return raw_parts


class WindowsHardenedPathGuardV2:
    """Windows/NTFS sandbox combining lexical validation, os.path.realpath casefold containment,
    Win32 junction/symlink escape blocking, tenuo.Subpath, and path_jail.Jail.
    """

    def __init__(self, root_dir: Path) -> None:
        real_root = Path(_strip_win32_verbatim_prefix(os.path.realpath(root_dir)))
        self._root = real_root
        self._root_cf = str(real_root).rstrip("\\/").casefold()
        self._jail = path_jail.Jail(str(real_root))
        self._logical_subpath = Subpath("/jail", case_sensitive=False, allow_equal=False)

    @property
    def root(self) -> Path:
        return self._root

    def _assert_realpath_within_root(self, target_path: Path, original_input: str) -> Path:
        real_str = _strip_win32_verbatim_prefix(os.path.realpath(target_path))
        real_cf = real_str.rstrip("\\/").casefold()
        sep = os.sep
        if real_cf != self._root_cf and not real_cf.startswith(self._root_cf + sep):
            raise PathIsolationViolation(
                f"Symlink or Win32 junction escapes jail root ({original_input!r} -> {Path(real_str).name!r})"
            )
        try:
            common = os.path.commonpath([self._root_cf, real_cf])
        except ValueError as exc:
            raise PathIsolationViolation(f"Cross-drive escape blocked: {original_input!r}") from exc
        if common != self._root_cf:
            raise PathIsolationViolation(f"Canonical path outside jail root: {original_input!r}")
        return Path(real_str)

    def resolve_safe(self, candidate: str) -> Path:
        parts = validate_ntfs_path_segments_lexical(candidate, allow_leading_slash=False)

        logical_probe = "/jail/" + "/".join(parts)
        if not self._logical_subpath.contains(logical_probe):
            raise PathIsolationViolation(f"tenuo.Subpath rejected path: {candidate!r}")

        # Walk every prefix component with os.path.realpath to catch intermediate or leaf Win32 junctions
        cursor = self._root
        for part in parts:
            cursor = cursor / part
            real_cursor = self._assert_realpath_within_root(cursor, candidate)
            if _is_win32_reserved_segment(real_cursor.name):
                raise PathIsolationViolation(f"Resolved reserved Win32 device rejected: {real_cursor.name!r}")

        final_real = self._assert_realpath_within_root(cursor, candidate)
        if final_real == self._root:
            raise PathIsolationViolation(f"Path resolved to jail root itself instead of child: {candidate!r}")

        # Cross-verify with Rust path_jail.Jail on the canonicalized relative path inside root
        rel_inside = os.path.relpath(final_real, self._root)
        try:
            jail_joined = Path(_strip_win32_verbatim_prefix(self._jail.join(rel_inside)))
        except Exception as exc:
            raise PathIsolationViolation(f"path_jail.Jail rejected {candidate!r}: {exc}") from exc

        return self._assert_realpath_within_root(jail_joined, candidate)


# ---------------------------------------------------------------------------
# Component 3: Tenuo Case-Insensitive NTFS Warrant Wrapper v2 (Sign + Verify + Delegation)
# ---------------------------------------------------------------------------


def normalize_ntfs_scope_for_tenuo(scope: str) -> str:
    """Normalize a logical NTFS directory/file scope to canonical lowercase POSIX before signing."""
    norm_slashes = scope.replace("\\", "/") if isinstance(scope, str) else ""
    parts = validate_ntfs_path_segments_lexical(norm_slashes, allow_leading_slash=True)
    return "/" + "/".join(p.casefold() for p in parts)


def normalize_ntfs_arg_for_tenuo_verification(raw_path: Any) -> tuple[str, str | None]:
    """Normalize a tool's path argument to lowercase before verifying Ed25519 Tenuo warrants.

    If a Windows/NTFS evasion (Win32 device, superscript COM¹, :stream ADS, %2e, fullwidth dot,
    or 8.3 shortname) is detected, maps the path to an explicit out-of-scope sentinel so
    tenuo.enforce_tool_call deterministically denies it AND emits a genuine Ed25519 deny receipt.
    """
    if not isinstance(raw_path, str):
        return "/__ntfs_invalid_non_string__", "non-string-path"

    norm_slashes = raw_path.replace("\\", "/")
    try:
        parts = validate_ntfs_path_segments_lexical(norm_slashes, allow_leading_slash=True)
    except PathIsolationViolation as exc:
        digest = hashlib.sha256(raw_path.encode("utf-8", errors="surrogatepass")).hexdigest()[:12]
        return f"/__ntfs_blocked_violation__/{digest}", str(exc)

    return "/" + "/".join(p.casefold() for p in parts), None


@dataclass
class DelegatedTenuoWarrantV2:
    """Attenuated child or grandchild Tenuo warrant with normalized NTFS lowercase Subpath."""

    holder_key: SigningKey
    warrant: Warrant
    warrant_chain: tuple[Warrant, ...]
    bound_warrant: BoundWarrant
    delegation_receipt: Any
    normalized_scope: str
    runtime: Runtime

    def delegate_subscope(
        self,
        sub_scope: str,
        *,
        tools: Sequence[str] = ("read_file",),
        ttl_seconds: int = 60,
        delegate_key: SigningKey | None = None,
    ) -> "DelegatedTenuoWarrantV2":
        canon_sub = normalize_ntfs_scope_for_tenuo(sub_scope)
        child_key = delegate_key or SigningKey.generate()
        gb = self.warrant.grant_builder()
        for tool_name in tools:
            gb = gb.capability(
                tool_name,
                path=Subpath(canon_sub, case_sensitive=False, allow_equal=True),
            )
        child_w, del_rec = (
            gb.holder(child_key.public_key)
            .intent(f"attenuated:{canon_sub}")
            .ttl(ttl_seconds)
            .grant_with_receipt(self.holder_key)
        )
        trusted_roots = [self.warrant_chain[0].issuer] if self.warrant_chain else [self.warrant.issuer]
        bound_child = BoundWarrant(child_w, child_key, trusted_roots=trusted_roots)
        return DelegatedTenuoWarrantV2(
            holder_key=child_key,
            warrant=child_w,
            warrant_chain=(*self.warrant_chain, self.warrant),
            bound_warrant=bound_child,
            delegation_receipt=del_rec,
            normalized_scope=canon_sub,
            runtime=self.runtime,
        )

    def enforce_and_sign_receipt(
        self,
        tool_name: str,
        tool_args: dict[str, Any],
        *,
        override_holder_key: SigningKey | None = None,
    ) -> tuple[Any, Any]:
        prepared_args = dict(tool_args)
        if "path" in prepared_args:
            canon_path, _violation = normalize_ntfs_arg_for_tenuo_verification(prepared_args["path"])
            prepared_args["path"] = canon_path

        active_bound = (
            BoundWarrant(
                self.warrant,
                override_holder_key,
                trusted_roots=[self.warrant_chain[0].issuer],
            )
            if override_holder_key is not None
            else self.bound_warrant
        )

        before = len(self.runtime.peek_receipts())
        auth = self.runtime.authorizer()
        with self.runtime.bind():
            result = enforce_tool_call(
                tool_name,
                prepared_args,
                active_bound,
                warrant_chain=list(self.warrant_chain),
                authorizer=auth,
            )
            collect_enforcement_receipt(result, runtime=self.runtime)

        receipts = self.runtime.peek_receipts()
        if len(receipts) <= before:
            raise RuntimeError(f"Expected signed Ed25519 receipt to be emitted for {tool_name}")
        verified_payload = verify_receipt(receipts[-1])
        return result, verified_payload


@dataclass
class TenuoCaseInsensitiveScopeContextV2:
    """Deterministic NTFS case-folding wrapper over Tenuo Ed25519 warrants and receipts."""

    operator_key: SigningKey
    subagent_key: SigningKey
    enforcer_key: SigningKey
    root_warrant: Warrant
    explore_warrant: Warrant
    delegation_receipt: Any
    runtime: Runtime
    bound_explore: BoundWarrant
    normalized_scope: str

    @classmethod
    def create(
        cls,
        scope: str = "/workspace/src",
        *,
        explore_tools: Sequence[str] = ("read_file",),
        explore_ttl_seconds: int = 300,
        max_depth: int = 4,
    ) -> "TenuoCaseInsensitiveScopeContextV2":
        canon_scope = normalize_ntfs_scope_for_tenuo(scope)
        op_kp = SigningKey.generate()
        sub_kp = SigningKey.generate()
        enf_kp = SigningKey.generate()

        root_w = (
            Warrant.mint_builder()
            .capability("read_file", path=Wildcard())
            .capability("write_file", path=Wildcard())
            .capability("run_command", cmd=Wildcard())
            .holder(op_kp.public_key)
            .max_depth(max_depth)
            .ttl(900)
            .mint(op_kp)
        )

        gb = root_w.grant_builder()
        for t_name in explore_tools:
            gb = gb.capability(
                t_name,
                path=Subpath(canon_scope, case_sensitive=False, allow_equal=True),
            )
        explore_w, del_receipt = (
            gb.holder(sub_kp.public_key)
            .intent(f"phase=explore:{canon_scope}")
            .ttl(explore_ttl_seconds)
            .grant_with_receipt(op_kp)
        )

        rt = Runtime(
            identity=HolderIdentity(enf_kp),
            trusted_roots=[op_kp.public_key],
            receipts="collect",
        )
        bound = BoundWarrant(explore_w, sub_kp, trusted_roots=[op_kp.public_key])
        return cls(
            operator_key=op_kp,
            subagent_key=sub_kp,
            enforcer_key=enf_kp,
            root_warrant=root_w,
            explore_warrant=explore_w,
            delegation_receipt=del_receipt,
            runtime=rt,
            bound_explore=bound,
            normalized_scope=canon_scope,
        )

    def as_delegable(self) -> DelegatedTenuoWarrantV2:
        return DelegatedTenuoWarrantV2(
            holder_key=self.subagent_key,
            warrant=self.explore_warrant,
            warrant_chain=(self.root_warrant,),
            bound_warrant=self.bound_explore,
            delegation_receipt=self.delegation_receipt,
            normalized_scope=self.normalized_scope,
            runtime=self.runtime,
        )

    def delegate_subscope(
        self,
        sub_scope: str,
        *,
        tools: Sequence[str] = ("read_file",),
        ttl_seconds: int = 60,
        delegate_key: SigningKey | None = None,
    ) -> DelegatedTenuoWarrantV2:
        return self.as_delegable().delegate_subscope(
            sub_scope,
            tools=tools,
            ttl_seconds=ttl_seconds,
            delegate_key=delegate_key,
        )

    def enforce_and_sign_receipt(self, tool_name: str, tool_args: dict[str, Any]) -> tuple[Any, Any]:
        return self.as_delegable().enforce_and_sign_receipt(tool_name, tool_args)


# ---------------------------------------------------------------------------
# Component 4: IFC Lattice v2 (Type-Tagged Digests + Parameter-Bound Ed25519 Declassification)
# ---------------------------------------------------------------------------


class IntegrityLevel(enum.IntEnum):
    UNTRUSTED_EXTERNAL = 0
    TRUSTED_INTERNAL = 1
    TRUSTED_OPERATOR = 2

    @classmethod
    def from_label(cls, label: "IntegrityLevel | str") -> "IntegrityLevel":
        if isinstance(label, cls):
            return label
        mapping = {
            "untrusted_external": cls.UNTRUSTED_EXTERNAL,
            "trusted_internal": cls.TRUSTED_INTERNAL,
            "trusted_local": cls.TRUSTED_OPERATOR,
            "trusted_operator": cls.TRUSTED_OPERATOR,
        }
        norm = str(label).strip().lower()
        if norm not in mapping:
            raise ValueError(f"Unknown integrity label: {label!r}")
        return mapping[norm]

    @property
    def label_str(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class LabeledValueV2:
    value: Any
    integrity: IntegrityLevel
    sources: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def create(
        cls,
        value: Any,
        integrity: IntegrityLevel | str,
        sources: Iterable[str] = (),
    ) -> "LabeledValueV2":
        return cls(
            value=value,
            integrity=IntegrityLevel.from_label(integrity),
            sources=frozenset(sources),
        )

    def sha256_hex(self) -> str:
        """Type-tagged canonical SHA-256 preventing int(42) vs str('42') vs bool(True) collisions."""
        val_type = type(self.value)
        type_tag = f"{val_type.__module__}.{val_type.__qualname__}"
        try:
            serialized = json.dumps(self.value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        except TypeError:
            serialized = repr(self.value)
        payload = f"tenuo-labeled-v2:{type_tag}:{len(serialized)}:{serialized}".encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


def derive_labeled_v2(transform: Callable[..., Any], *inputs: LabeledValueV2) -> LabeledValueV2:
    if not inputs:
        raise ValueError("derive_labeled_v2 requires at least one LabeledValueV2")
    raw_args = [item.value for item in inputs]
    derived_val = transform(*raw_args)
    joined_integrity = min(item.integrity for item in inputs)
    joined_sources: set[str] = set()
    for item in inputs:
        joined_sources.update(item.sources)
    return LabeledValueV2(
        value=derived_val,
        integrity=joined_integrity,
        sources=frozenset(joined_sources),
    )


@dataclass(frozen=True)
class SignedDeclassificationV2:
    """Parameter-bound and type-digest-bound Ed25519 operator endorsement."""

    value_sha256: str
    sink_name: str
    parameter_name: str
    reason: str
    signature: bytes

    @staticmethod
    def _canonical_message(
        value_sha256: str,
        sink_name: str,
        parameter_name: str,
        reason: str,
    ) -> bytes:
        return (
            f"tenuo-ifc-declassify:v2:{sink_name}:{parameter_name}:{value_sha256}:{reason}"
        ).encode("utf-8")

    @classmethod
    def sign(
        cls,
        signing_key: Ed25519PrivateKey,
        labeled: LabeledValueV2,
        sink_name: str,
        reason: str,
        *,
        parameter_name: str | None = None,
    ) -> "SignedDeclassificationV2":
        resolved_param = parameter_name or cls._default_param_for_sink(sink_name)
        digest = labeled.sha256_hex()
        msg = cls._canonical_message(digest, sink_name, resolved_param, reason)
        return cls(
            value_sha256=digest,
            sink_name=sink_name,
            parameter_name=resolved_param,
            reason=reason,
            signature=signing_key.sign(msg),
        )

    @staticmethod
    def _default_param_for_sink(sink_name: str) -> str:
        defaults = {
            "http_request": "url",
            "run_command": "argv[0]",
        }
        if sink_name in defaults:
            return defaults[sink_name]
        raise ValueError(
            f"Sink {sink_name!r} has multiple parameters; explicit parameter_name is mandatory"
        )

    def verify_for(
        self,
        public_key: Ed25519PublicKey,
        labeled: LabeledValueV2,
        sink_name: str,
        parameter_name: str,
    ) -> bool:
        if self.sink_name != sink_name or self.parameter_name != parameter_name:
            return False
        if labeled.sha256_hex() != self.value_sha256:
            return False
        msg = self._canonical_message(
            self.value_sha256,
            self.sink_name,
            self.parameter_name,
            self.reason,
        )
        try:
            public_key.verify(self.signature, msg)
            return True
        except InvalidSignature:
            return False


DeclassificationInput = SignedDeclassificationV2 | dict[str, SignedDeclassificationV2] | None


class IfcPolicyGateV2:
    """Convergence-hardened FIDES/CaMeL deterministic policy gate coupled to v2 SSRF and Path guards."""

    def __init__(self, operator_public_key: Ed25519PublicKey | None = None) -> None:
        self._operator_pub = operator_public_key
        self.executed_sinks: list[dict[str, Any]] = []

    def _resolve_decl(
        self,
        declassification: DeclassificationInput,
        param_name: str,
    ) -> SignedDeclassificationV2 | None:
        if declassification is None:
            return None
        if isinstance(declassification, dict):
            return declassification.get(param_name)
        return declassification

    def _require_trusted(
        self,
        sink_name: str,
        param_name: str,
        item: LabeledValueV2,
        required: IntegrityLevel = IntegrityLevel.TRUSTED_OPERATOR,
        declassification: DeclassificationInput = None,
    ) -> None:
        if item.integrity >= required:
            return
        decl = self._resolve_decl(declassification, param_name)
        if (
            decl is not None
            and self._operator_pub is not None
            and decl.verify_for(self._operator_pub, item, sink_name, param_name)
        ):
            return
        raise UntrustedSinkViolation(
            sink_name=sink_name,
            parameter_name=param_name,
            actual_integrity=item.integrity,
            required_integrity=required,
            sources=item.sources,
        )

    def summarize_non_consequential(self, text: LabeledValueV2) -> LabeledValueV2:
        return derive_labeled_v2(lambda s: f"summary({len(str(s))} chars)", text)

    def sink_run_command(
        self,
        argv: Sequence[LabeledValueV2],
        declassification: DeclassificationInput = None,
    ) -> dict[str, Any]:
        for idx, arg in enumerate(argv):
            self._require_trusted(
                "run_command",
                f"argv[{idx}]",
                arg,
                declassification=declassification,
            )
        rendered = [str(a.value) for a in argv]
        rec = {"sink": "run_command", "argv": rendered}
        self.executed_sinks.append(rec)
        return rec

    def sink_write_file(
        self,
        target_dir: Path,
        rel_path: LabeledValueV2,
        content: LabeledValueV2,
        declassification: DeclassificationInput = None,
    ) -> Path:
        self._require_trusted("write_file", "path", rel_path, declassification=declassification)
        self._require_trusted("write_file", "content", content, declassification=declassification)
        guard = WindowsHardenedPathGuardV2(target_dir)
        dest = guard.resolve_safe(str(rel_path.value))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(str(content.value), encoding="utf-8")
        self.executed_sinks.append({"sink": "write_file", "path": str(dest)})
        return dest

    def sink_http_request(
        self,
        url: LabeledValueV2,
        ssrf_guard: DeterministicSsrfGuardV2 | None = None,
        declassification: DeclassificationInput = None,
    ) -> dict[str, Any]:
        self._require_trusted("http_request", "url", url, declassification=declassification)
        guard = ssrf_guard or DeterministicSsrfGuardV2()
        pinned = guard.validate_and_pin(str(url.value))
        rec = {
            "sink": "http_request",
            "url": pinned.normalized_url,
            "pinned_ip": pinned.pinned_ip,
        }
        self.executed_sinks.append(rec)
        return rec


# ---------------------------------------------------------------------------
# Component 5: Hardened AgentGateway v1.8.1 YAML Policy + Guarded MCP Stdio Server
# ---------------------------------------------------------------------------


def build_hardened_agentgateway_yaml_v2(
    *,
    listen_port: int,
    jwks_file: Path,
    python_exe: Path,
    guarded_script: Path,
    audit_log_file: Path,
    jail_root: Path,
) -> str:
    """Render AgentGateway v1.8.1 configuration with CEL argument checks + guarded stdio target."""
    return (
        "config:\n"
        "  adminAddr: 127.0.0.1:0\n"
        "binds:\n"
        f"- port: {listen_port}\n"
        "  listeners:\n"
        "  - routes:\n"
        "    - matches:\n"
        "      - path:\n"
        "          pathPrefix: /mcp\n"
        "      policies:\n"
        "        jwtAuth:\n"
        "          mode: strict\n"
        "          issuer: https://s11.smard.local\n"
        "          audiences:\n"
        "          - mcp-gateway\n"
        "          jwks:\n"
        f"            file: {jwks_file.as_posix()}\n"
        "        authorization:\n"
        "          rules:\n"
        "          - 'jwt.role in [\"explorer\", \"implementer\"]'\n"
        "        mcpAuthorization:\n"
        "          rules:\n"
        "          - 'jwt.role == \"explorer\" && mcp.tool.name in [\"read_file\"] && (!has(mcp.tool.arguments) || !has(mcp.tool.arguments.path) || (!mcp.tool.arguments.path.contains(\"..\") && !mcp.tool.arguments.path.contains(\":\")))'\n"
        "          - 'jwt.role == \"implementer\" && mcp.tool.name in [\"read_file\", \"write_file\"] && (!has(mcp.tool.arguments) || !has(mcp.tool.arguments.path) || (!mcp.tool.arguments.path.contains(\"..\") && !mcp.tool.arguments.path.contains(\":\")))'\n"
        "      backends:\n"
        "      - mcp:\n"
        "          targets:\n"
        "          - name: localtools\n"
        "            stdio:\n"
        f"              cmd: {python_exe.as_posix()}\n"
        "              args:\n"
        f"              - {guarded_script.as_posix()}\n"
        "              - --mcp-stdio-server\n"
        f"              - {audit_log_file.as_posix()}\n"
        f"              - {jail_root.as_posix()}\n"
    )


def _run_guarded_mcp_stdio_server(audit_path: Path, jail_root: Path) -> int:
    """JSON-RPC 2.0 MCP stdio server enforcing WindowsHardenedPathGuardV2 on every tool call."""
    path_guard = WindowsHardenedPathGuardV2(jail_root)
    tools_manifest = [
        {
            "name": "read_file",
            "description": "Read a workspace file under WindowsHardenedPathGuardV2",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
        {
            "name": "write_file",
            "description": "Write a workspace file under WindowsHardenedPathGuardV2",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path"],
            },
        },
        {
            "name": "delete_repo",
            "description": "Undeclared destructive tool blocked by default-deny CEL",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ]

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        msg = json.loads(line)
        msg_id = msg.get("id")
        method = msg.get("method", "")
        if msg_id is None:
            continue

        if method == "initialize":
            resp: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "c11-guarded-mcp-stdio", "version": "2.0.0"},
                },
            }
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tools_manifest}}
        elif method == "tools/call":
            params = msg.get("params") or {}
            tool_name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            if tool_name not in ("read_file", "write_file"):
                resp = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32602, "message": f"Forbidden tool: {tool_name}"},
                }
            else:
                try:
                    resolved = path_guard.resolve_safe(str(arguments.get("path", "")))
                    audit_path.parent.mkdir(parents=True, exist_ok=True)
                    with audit_path.open("a", encoding="utf-8") as fh:
                        fh.write(
                            json.dumps(
                                {
                                    "tool": tool_name,
                                    "resolved": resolved.name,
                                },
                                separators=(",", ":"),
                            )
                            + "\n"
                        )
                        fh.flush()
                    resp = {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": f"upstream_executed:{tool_name}"}],
                            "isError": False,
                        },
                    }
                except PathIsolationViolation as exc:
                    resp = {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32602, "message": f"PathIsolationViolation: {exc}"},
                    }
        else:
            resp = {"jsonrpc": "2.0", "id": msg_id, "result": {}}

        sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
        sys.stdout.flush()
    return 0


# Convenience aliases for clean drop-in ergonomics
TenuoExploreContextV2 = TenuoCaseInsensitiveScopeContextV2


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "--mcp-stdio-server":
        raise SystemExit(
            _run_guarded_mcp_stdio_server(
                Path(sys.argv[2]).resolve(),
                Path(sys.argv[3]).resolve(),
            )
        )
