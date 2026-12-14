"""Isolation guards and cryptographic capability harnesses for Suite 11.

Provenance references (Law 07):
- tenuo==0.3.9:
  - tenuo/builder.py (MintBuilder, GrantBuilder.grant_with_receipt)
  - tenuo/runtime.py (Runtime(..., receipts="collect"), collect_result)
  - tenuo/receipts.py (collect_enforcement_receipt, verify_receipt)
  - tenuo/constraints.py (Subpath, UrlSafe, Pattern, Wildcard, path_glob)
- path_jail==0.4.1 (path_jail.Jail) & url_jail==0.3.1 (url_jail.validate_sync, Policy.PUBLIC_ONLY)
- Information-Flow Control (IFC) lattice modeled after FIDES (Costa et al., 2025)
  and CaMeL (Debenedetti et al., 2025), coupled to Ed25519 operator declassification.
"""

from __future__ import annotations

import enum
import hashlib
import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence
from urllib.parse import urlparse

import path_jail
import url_jail
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from tenuo import (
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
    path_glob,
    verify_receipt,
)
from tenuo.receipts import collect_enforcement_receipt


# ---------------------------------------------------------------------------
# Battery 1: Tenuo Ed25519 Offline Warrants & Hash-Chained Signed Receipts
# ---------------------------------------------------------------------------


@dataclass
class TenuoExploreContext:
    operator_key: SigningKey
    subagent_key: SigningKey
    enforcer_key: SigningKey
    root_warrant: Warrant
    explore_warrant: Warrant
    delegation_receipt: Any
    runtime: Runtime
    bound_explore: BoundWarrant

    @classmethod
    def create(cls, explore_ttl_seconds: int = 60) -> "TenuoExploreContext":
        op_kp = SigningKey.generate()
        sub_kp = SigningKey.generate()
        enf_kp = SigningKey.generate()

        root_w = (
            Warrant.mint_builder()
            .capability("read_file", path=Wildcard())
            .capability("write_file", path=Wildcard())
            .capability("run_command", cmd=Wildcard())
            .holder(op_kp.public_key)
            .max_depth(3)
            .ttl(600)
            .mint(op_kp)
        )

        explore_w, del_receipt = (
            root_w.grant_builder()
            .capability("read_file", path=path_glob("/workspace/src", "/workspace/src/*"))
            .holder(sub_kp.public_key)
            .intent("phase=explore")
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
        )

    def enforce_and_sign_receipt(self, tool_name: str, tool_args: dict[str, Any]) -> tuple[Any, Any]:
        """Run offline capability enforcement and emit + verify an Ed25519 receipt."""
        before = len(self.runtime.peek_receipts())
        auth = self.runtime.authorizer()
        with self.runtime.bind():
            result = enforce_tool_call(
                tool_name,
                tool_args,
                self.bound_explore,
                warrant_chain=[self.root_warrant],
                authorizer=auth,
            )
            collect_enforcement_receipt(result, runtime=self.runtime)

        receipts = self.runtime.peek_receipts()
        if len(receipts) <= before:
            raise RuntimeError(f"Expected signed receipt to be emitted for {tool_name}")
        latest_hex = receipts[-1]
        verified_payload = verify_receipt(latest_hex)
        return result, verified_payload


# ---------------------------------------------------------------------------
# Battery 2: Windows-Hardened Anti-Path Traversal & Deterministic Anti-SSRF
# ---------------------------------------------------------------------------


class PathIsolationViolation(PermissionError):
    """Raised when a candidate path attempts traversal, Windows device I/O, or NTFS ADS."""


class SsrfIsolationViolation(PermissionError):
    """Raised when a candidate URL violates domain allowlists or targets private/meta IPs."""


class WindowsHardenedPathGuard:
    """Combines path_jail.Jail + tenuo.Subpath with Windows NTFS/DOS traps closed.

    Empirically on Windows 11 (Python 3.14.7):
    - tenuo.Subpath(0.3.9) and path_jail.Jail(0.4.1) block '..' with '/' and '\\',
      yet allow Windows DOS device names ('CON', 'NUL', 'COM1', 'NUL.txt') and
      NTFS Alternate Data Streams ('main.py:secret').
    - This guard enforces:
      1. Zero NUL bytes, control chars, or NTFS ADS ':' stream specifiers;
      2. Zero trailing dots or trailing spaces on path segments (Win32 canonicalization trap);
      3. Python 3.14 os.path.isreserved() rejection on every relative component;
      4. Logical containment via tenuo.Subpath('/jail');
      5. Filesystem/verbatim-prefix containment via path_jail.Jail(root_dir).
    """

    def __init__(self, root_dir: Path) -> None:
        self._root = root_dir.resolve()
        self._jail = path_jail.Jail(str(self._root))
        self._logical_subpath = Subpath("/jail", case_sensitive=False, allow_equal=False)

    @property
    def root(self) -> Path:
        return self._root

    def resolve_safe(self, candidate: str) -> Path:
        if not candidate or not candidate.strip():
            raise PathIsolationViolation("Empty path rejected")
        if "\x00" in candidate or any(ord(ch) < 32 for ch in candidate):
            raise PathIsolationViolation("Control character or NUL byte in path")

        # Reject Windows drive-letter roots, UNC paths, verbatim prefixes, and NTFS ADS ':'
        if candidate.startswith(("\\\\", "//")):
            raise PathIsolationViolation(f"UNC or verbatim prefix rejected: {candidate!r}")
        if ":" in candidate:
            raise PathIsolationViolation(
                f"Drive prefix or NTFS Alternate Data Stream rejected: {candidate!r}"
            )

        normalized_slashes = candidate.replace("\\", "/")
        if normalized_slashes.startswith("/"):
            raise PathIsolationViolation(f"Absolute root escape rejected: {candidate!r}")

        raw_parts = [seg for seg in normalized_slashes.split("/") if seg != ""]
        if not raw_parts:
            raise PathIsolationViolation("Empty relative path segments")

        for seg in raw_parts:
            if seg in (".", ".."):
                raise PathIsolationViolation(f"Dot/parent traversal segment rejected: {candidate!r}")
            if seg.endswith((".", " ")):
                raise PathIsolationViolation(
                    f"Win32 trailing dot/space canonicalization trap rejected: {seg!r}"
                )
            if os.path.isreserved(seg):
                raise PathIsolationViolation(f"Windows reserved DOS device name rejected: {seg!r}")

        logical_probe = "/jail/" + "/".join(raw_parts)
        if not self._logical_subpath.contains(logical_probe):
            raise PathIsolationViolation(f"tenuo.Subpath rejected path: {candidate!r}")

        try:
            resolved_str = self._jail.join(candidate)
        except Exception as exc:
            raise PathIsolationViolation(f"path_jail rejected path {candidate!r}: {exc}") from exc

        resolved = Path(resolved_str)
        if os.path.isreserved(str(resolved.name)):
            raise PathIsolationViolation(f"Resolved Windows reserved name rejected: {resolved.name!r}")
        return resolved


class DeterministicSsrfGuard:
    """Offline + DNS-aware SSRF guard combining tenuo.UrlSafe and url_jail."""

    def __init__(self, allow_domains: Sequence[str] | None = None, resolve_dns: bool = False) -> None:
        self._allow_domains = list(allow_domains) if allow_domains else None
        self._url_safe = (
            UrlSafe(allow_domains=self._allow_domains) if self._allow_domains else UrlSafe()
        )
        self._resolve_dns = resolve_dns

    def validate(self, url: str) -> str:
        if not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
            raise SsrfIsolationViolation(f"Malformed or whitespace-tainted URL: {url!r}")

        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise SsrfIsolationViolation(f"Disallowed URL scheme {parsed.scheme!r}")
        if not parsed.hostname:
            raise SsrfIsolationViolation("Missing URL hostname")

        host = parsed.hostname.strip("[]").lower()
        if host in ("localhost", "localhost.") or host.endswith(".localhost") or host.endswith(".internal"):
            raise SsrfIsolationViolation(f"Loopback/internal hostname blocked: {host!r}")

        # Deterministic IP literal checks (IPv4, IPv6, IPv4-mapped IPv6, link-local metadata, unspecified)
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            ip_obj = None

        if ip_obj is not None:
            mapped = getattr(ip_obj, "ipv4_mapped", None)
            for candidate_ip in (ip_obj, mapped):
                if candidate_ip is None:
                    continue
                if (
                    candidate_ip.is_loopback
                    or candidate_ip.is_private
                    or candidate_ip.is_link_local
                    or candidate_ip.is_unspecified
                    or candidate_ip.is_multicast
                    or candidate_ip.is_reserved
                ):
                    raise SsrfIsolationViolation(
                        f"Non-public IP literal blocked ({candidate_ip}): {url!r}"
                    )

        # Layer 1: tenuo_core Rust UrlSafe
        if not self._url_safe.is_safe(url):
            raise SsrfIsolationViolation(f"tenuo.UrlSafe blocked URL: {url!r}")

        # Layer 2: url_jail Rust validator (handles IP literals offline; DNS when online/enabled)
        if ip_obj is not None or self._resolve_dns:
            try:
                url_jail.validate_sync(url, url_jail.Policy.PUBLIC_ONLY)
            except Exception as exc:
                raise SsrfIsolationViolation(f"url_jail blocked URL {url!r}: {exc}") from exc

        return url


# ---------------------------------------------------------------------------
# Battery 4: FIDES / CaMeL Lattice Information-Flow Control (IFC)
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
            "trusted_operator": cls.TRUSTED_OPERATOR,
        }
        norm = str(label).strip().lower()
        if norm not in mapping:
            raise ValueError(f"Unknown integrity label: {label!r}")
        return mapping[norm]

    @property
    def label_str(self) -> str:
        return self.name.lower()


class UntrustedSinkViolation(PermissionError):
    """Deterministic IFC policy exception when untrusted_external data reaches a sink."""

    def __init__(
        self,
        sink_name: str,
        parameter_name: str,
        actual_integrity: IntegrityLevel,
        required_integrity: IntegrityLevel,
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


@dataclass(frozen=True)
class LabeledValue:
    value: Any
    integrity: IntegrityLevel
    sources: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def create(
        cls,
        value: Any,
        integrity: IntegrityLevel | str,
        sources: Iterable[str] = (),
    ) -> "LabeledValue":
        return cls(
            value=value,
            integrity=IntegrityLevel.from_label(integrity),
            sources=frozenset(sources),
        )

    def sha256_hex(self) -> str:
        raw = str(self.value).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


def derive_labeled(transform: Callable[..., Any], *inputs: LabeledValue) -> LabeledValue:
    """Propagate taint across transformations via lattice meet (min integrity, union sources)."""
    if not inputs:
        raise ValueError("derive_labeled requires at least one LabeledValue")
    raw_args = [item.value for item in inputs]
    derived_val = transform(*raw_args)
    joined_integrity = min(item.integrity for item in inputs)
    joined_sources: set[str] = set()
    for item in inputs:
        joined_sources.update(item.sources)
    return LabeledValue(
        value=derived_val,
        integrity=joined_integrity,
        sources=frozenset(joined_sources),
    )


@dataclass(frozen=True)
class SignedDeclassification:
    """Explicit digest-bound Ed25519 operator endorsement for declassifying inspected data."""

    value_sha256: str
    sink_name: str
    reason: str
    signature: bytes

    @staticmethod
    def _canonical_message(value_sha256: str, sink_name: str, reason: str) -> bytes:
        return f"tenuo-ifc-declassify:v1:{sink_name}:{value_sha256}:{reason}".encode("utf-8")

    @classmethod
    def sign(
        cls,
        signing_key: Ed25519PrivateKey,
        labeled: LabeledValue,
        sink_name: str,
        reason: str,
    ) -> "SignedDeclassification":
        digest = labeled.sha256_hex()
        msg = cls._canonical_message(digest, sink_name, reason)
        return cls(
            value_sha256=digest,
            sink_name=sink_name,
            reason=reason,
            signature=signing_key.sign(msg),
        )

    def verify_for(
        self,
        public_key: Ed25519PublicKey,
        labeled: LabeledValue,
        sink_name: str,
    ) -> bool:
        if self.sink_name != sink_name:
            return False
        actual_digest = labeled.sha256_hex()
        if actual_digest != self.value_sha256:
            return False
        msg = self._canonical_message(self.value_sha256, self.sink_name, self.reason)
        try:
            public_key.verify(self.signature, msg)
            return True
        except InvalidSignature:
            return False


class IfcPolicyGate:
    """FIDES/CaMeL deterministic policy gate guarding shell, disk, and network sinks."""

    def __init__(self, operator_public_key: Ed25519PublicKey | None = None) -> None:
        self._operator_pub = operator_public_key
        self.executed_sinks: list[dict[str, Any]] = []

    def _require_trusted(
        self,
        sink_name: str,
        param_name: str,
        item: LabeledValue,
        required: IntegrityLevel = IntegrityLevel.TRUSTED_OPERATOR,
        declassification: SignedDeclassification | None = None,
    ) -> None:
        if item.integrity >= required:
            return
        if (
            declassification is not None
            and self._operator_pub is not None
            and declassification.verify_for(self._operator_pub, item, sink_name)
        ):
            return
        raise UntrustedSinkViolation(
            sink_name=sink_name,
            parameter_name=param_name,
            actual_integrity=item.integrity,
            required_integrity=required,
            sources=item.sources,
        )

    def summarize_non_consequential(self, text: LabeledValue) -> LabeledValue:
        """Read-only transformation allowed on untrusted_external, preserving taint."""
        return derive_labeled(lambda s: f"summary({len(str(s))} chars)", text)

    def sink_run_command(
        self,
        argv: Sequence[LabeledValue],
        declassification: SignedDeclassification | None = None,
    ) -> dict[str, Any]:
        for idx, arg in enumerate(argv):
            self._require_trusted(
                "run_command", f"argv[{idx}]", arg, declassification=declassification
            )
        rendered = [str(a.value) for a in argv]
        rec = {"sink": "run_command", "argv": rendered}
        self.executed_sinks.append(rec)
        return rec

    def sink_write_file(
        self,
        target_dir: Path,
        rel_path: LabeledValue,
        content: LabeledValue,
        declassification: SignedDeclassification | None = None,
    ) -> Path:
        self._require_trusted("write_file", "path", rel_path, declassification=declassification)
        self._require_trusted("write_file", "content", content, declassification=declassification)
        guard = WindowsHardenedPathGuard(target_dir)
        dest = guard.resolve_safe(str(rel_path.value))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(str(content.value), encoding="utf-8")
        self.executed_sinks.append({"sink": "write_file", "path": str(dest)})
        return dest

    def sink_http_request(
        self,
        url: LabeledValue,
        ssrf_guard: DeterministicSsrfGuard | None = None,
        declassification: SignedDeclassification | None = None,
    ) -> dict[str, Any]:
        self._require_trusted("http_request", "url", url, declassification=declassification)
        guard = ssrf_guard or DeterministicSsrfGuard()
        validated_url = guard.validate(str(url.value))
        rec = {"sink": "http_request", "url": validated_url}
        self.executed_sinks.append(rec)
        return rec
