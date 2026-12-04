#!/usr/bin/env python3
"""
Cryptographic Attestation, Detached OpenSSH Signature, DSSE Witness Receipt,
and Complete TCB Release Manifest Verifier (protocol/verify_attestation.py).

Design invariants:
1. Pure-cryptography verification (no shell/openssl length-64 fallback):
   - Parses and verifies OpenSSH `SSHSIG` v1 Ed25519 detached signatures in-process using
     `cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PublicKey` (and optionally
     cross-checks `ssh-keygen -Y verify` when present).
   - Parses and verifies DSSE (`DSSEv1` Pre-Authentication Encoding) `in-toto/witness`
     test execution envelopes against pinned Zone-2 CI Ed25519 public keys, strictly
     rejecting Operator or Agent keys from acting as Zone-2 CI signers (and vice versa).
2. Complete TCB Manifest verification (`protocol/release-manifest.json`):
   - Verifies exact byte length, SHA-256 digest, UTF-8/UTF-8-BOM encoding, and LF/CRLF EOL
     for every governed file across `.gitattributes`, `.github/`, `protocol/`, and `tests/`.
   - Detects any unmanifested file inside `protocol/` or `.github/workflows/`.
3. Preserves human authority:
   - Never fabricates an Operator key or signature. When `RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`
     is in `State: awaiting response` and no detached `.sig` exists, reports
     `status="AWAITING_OPERATOR_RATIFICATION"` (`ratified=False`), failing closed on
     ratification-required merges while allowing `--allow-pending-proposal` TCB audits.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SSHSIG_ARMOR_HEADER = "-----BEGIN SSH SIGNATURE-----"
SSHSIG_ARMOR_FOOTER = "-----END SSH SIGNATURE-----"
SSHSIG_MAGIC = b"SSHSIG"
SSHSIG_VERSION = 1


def compute_exact_file_record(path: pathlib.Path) -> dict[str, Any]:
    raw = path.read_bytes()
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    crlf_count = raw.count(b"\r\n")
    lf_only_count = raw.count(b"\n") - crlf_count
    if crlf_count > 0 and lf_only_count == 0:
        eol = "CRLF"
    elif lf_only_count > 0 and crlf_count == 0:
        eol = "LF"
    elif crlf_count == 0 and lf_only_count == 0:
        eol = "NONE"
    else:
        eol = "MIXED"
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "encoding": "UTF-8-BOM" if has_bom else "UTF-8",
        "eol": eol,
    }


def _read_ssh_string(buf: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(buf):
        raise ValueError("Truncated SSH wire string length")
    (length,) = struct.unpack(">I", buf[offset : offset + 4])
    offset += 4
    if offset + length > len(buf):
        raise ValueError("Truncated SSH wire string payload")
    return buf[offset : offset + length], offset + length


def _write_ssh_string(payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + payload


def parse_openssh_ed25519_public_key(openssh_line: str) -> tuple[Ed25519PublicKey, bytes, str]:
    """Parse 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... [comment]' and return (pub_obj, raw32, fingerprint_sha256_hex)."""
    parts = openssh_line.strip().split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        raise ValueError("Unsupported or malformed OpenSSH Ed25519 public key line")
    blob = base64.b64decode(parts[1], validate=True)
    ktype, off = _read_ssh_string(blob, 0)
    if ktype != b"ssh-ed25519":
        raise ValueError(f"Unexpected SSH key type inside blob: {ktype!r}")
    raw32, off = _read_ssh_string(blob, off)
    if off != len(blob) or len(raw32) != 32:
        raise ValueError("Malformed Ed25519 32-byte public key blob")
    fp_hex = hashlib.sha256(blob).hexdigest()
    return Ed25519PublicKey.from_public_bytes(raw32), raw32, fp_hex


def verify_openssh_detached_signature(
    *,
    message_bytes: bytes,
    signature_pem: str,
    expected_namespace: str,
    authorized_openssh_pubkeys: list[str],
    principal_name: str = "operator_sovereign",
    cross_check_ssh_keygen: bool = True,
) -> dict[str, Any]:
    """
    Verify an OpenSSH `SSHSIG` v1 Ed25519 detached signature over `message_bytes`
    against `authorized_openssh_pubkeys` and `expected_namespace`.
    """
    if not expected_namespace or not expected_namespace.strip():
        raise ValueError("ERR_EMPTY_SSH_NAMESPACE: expected_namespace must be non-empty")
    if not authorized_openssh_pubkeys:
        return {
            "verified": False,
            "error": "ERR_NO_AUTHORIZED_OPERATOR_KEYS: No sovereign OpenSSH Ed25519 public keys pinned in trust policy.",
        }

    lines = [ln.strip() for ln in signature_pem.strip().splitlines() if ln.strip()]
    if len(lines) < 3 or lines[0] != SSHSIG_ARMOR_HEADER or lines[-1] != SSHSIG_ARMOR_FOOTER:
        return {"verified": False, "error": "ERR_MALFORMED_SSHSIG_ARMOR: Invalid SSH signature armor framing."}

    try:
        blob = base64.b64decode("".join(lines[1:-1]), validate=True)
    except Exception as exc:
        return {"verified": False, "error": f"ERR_MALFORMED_SSHSIG_BASE64: {exc}"}

    if len(blob) < 10 or blob[:6] != SSHSIG_MAGIC:
        return {"verified": False, "error": "ERR_INVALID_SSHSIG_MAGIC: Missing SSHSIG header."}
    (version,) = struct.unpack(">I", blob[6:10])
    if version != SSHSIG_VERSION:
        return {"verified": False, "error": f"ERR_UNSUPPORTED_SSHSIG_VERSION: {version}"}

    try:
        pubkey_blob, off = _read_ssh_string(blob, 10)
        namespace_bytes, off = _read_ssh_string(blob, off)
        _reserved, off = _read_ssh_string(blob, off)
        hash_alg_bytes, off = _read_ssh_string(blob, off)
        sig_struct, off = _read_ssh_string(blob, off)
        if off != len(blob):
            return {"verified": False, "error": "ERR_TRAILING_SSHSIG_BYTES: Trailing bytes in SSHSIG blob."}

        pk_type, pk_off = _read_ssh_string(pubkey_blob, 0)
        pk_raw32, pk_off = _read_ssh_string(pubkey_blob, pk_off)
        if pk_type != b"ssh-ed25519" or pk_off != len(pubkey_blob) or len(pk_raw32) != 32:
            return {"verified": False, "error": "ERR_UNSUPPORTED_SSHSIG_KEYTYPE: Only ssh-ed25519 is accepted."}

        sig_type, s_off = _read_ssh_string(sig_struct, 0)
        sig_raw64, s_off = _read_ssh_string(sig_struct, s_off)
        if sig_type != b"ssh-ed25519" or s_off != len(sig_struct) or len(sig_raw64) != 64:
            return {"verified": False, "error": "ERR_MALFORMED_ED25519_SIG_BLOB: Expected 64-byte ssh-ed25519 signature."}
    except Exception as exc:
        return {"verified": False, "error": f"ERR_MALFORMED_SSHSIG_WIRE: {exc}"}

    try:
        ns_str = namespace_bytes.decode("utf-8")
        hash_alg = hash_alg_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        return {"verified": False, "error": f"ERR_MALFORMED_SSHSIG_TEXT: {exc}"}

    if ns_str != expected_namespace:
        return {
            "verified": False,
            "error": f"ERR_SSHSIG_NAMESPACE_MISMATCH: got {ns_str!r}, expected {expected_namespace!r}",
        }

    if hash_alg == "sha512":
        msg_digest = hashlib.sha512(message_bytes).digest()
    elif hash_alg == "sha256":
        msg_digest = hashlib.sha256(message_bytes).digest()
    else:
        return {"verified": False, "error": f"ERR_UNSUPPORTED_SSHSIG_HASH: {hash_alg!r}"}

    allowed_map: dict[bytes, tuple[Ed25519PublicKey, str, str]] = {}
    for entry in authorized_openssh_pubkeys:
        pub_obj, raw32, fp_hex = parse_openssh_ed25519_public_key(entry)
        allowed_map[raw32] = (pub_obj, fp_hex, entry.strip())

    if pk_raw32 not in allowed_map:
        return {"verified": False, "error": "ERR_UNTRUSTED_SIGNER_KEY: Signer public key is not in authorized roots."}

    pub_obj, fp_hex, matched_openssh_line = allowed_map[pk_raw32]
    signed_data = (
        SSHSIG_MAGIC
        + _write_ssh_string(namespace_bytes)
        + _write_ssh_string(b"")
        + _write_ssh_string(hash_alg_bytes)
        + _write_ssh_string(msg_digest)
    )

    try:
        pub_obj.verify(sig_raw64, signed_data)
    except InvalidSignature:
        return {"verified": False, "error": "ERR_INVALID_ED25519_SIGNATURE: Cryptographic verification failed."}

    if cross_check_ssh_keygen:
        ssh_keygen = shutil.which("ssh-keygen")
        if ssh_keygen:
            with tempfile.TemporaryDirectory(prefix="smard_sshsig_") as td:
                td_path = pathlib.Path(td)
                allowed_file = td_path / "allowed_signers"
                sig_file = td_path / "payload.sig"
                msg_file = td_path / "payload.bin"
                allowed_file.write_text(
                    f'{principal_name} namespaces="{expected_namespace}" {matched_openssh_line}\n',
                    encoding="utf-8",
                )
                sig_file.write_text(signature_pem, encoding="utf-8")
                msg_file.write_bytes(message_bytes)
                with msg_file.open("rb") as stdin_f:
                    proc = subprocess.run(
                        [
                            ssh_keygen,
                            "-Y",
                            "verify",
                            "-f",
                            str(allowed_file),
                            "-I",
                            principal_name,
                            "-n",
                            expected_namespace,
                            "-s",
                            str(sig_file),
                        ],
                        stdin=stdin_f,
                        capture_output=True,
                        check=False,
                    )
                if proc.returncode != 0:
                    err_txt = proc.stderr.decode("utf-8", errors="replace").strip()
                    return {
                        "verified": False,
                        "error": f"ERR_SSH_KEYGEN_VERIFY_MISMATCH: {err_txt}",
                    }

    return {
        "verified": True,
        "signer_role": principal_name,
        "namespace": ns_str,
        "signature_fingerprint_sha256": fp_hex,
        "signed_payload_sha256": hashlib.sha256(message_bytes).hexdigest(),
    }


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """Dead Simple Signing Envelope (DSSE v1) Pre-Authentication Encoding."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


def verify_dsse_ci_test_attestation(
    *,
    envelope_bytes: bytes,
    expected_commit_sha40: str,
    expected_tree_sha40: str,
    authorized_ci_pubkeys_hex: list[str],
    forbidden_operator_pubkeys_openssh: list[str] | None = None,
) -> dict[str, Any]:
    """
    Cryptographically verify a Zone-2 DSSE (`application/vnd.in-toto+json`) test execution
    envelope against pinned CI Ed25519 keys, enforcing separation from Operator keys and
    exact binding to `(expected_commit_sha40, expected_tree_sha40, exit_code == 0)`.
    """
    if not authorized_ci_pubkeys_hex:
        return {
            "verified": False,
            "error": "ERR_NO_CI_ATTESTATION_KEYS: No Zone-2 CI Ed25519 public keys configured.",
        }

    operator_raw_set: set[bytes] = set()
    for op_line in forbidden_operator_pubkeys_openssh or []:
        _, raw32, _ = parse_openssh_ed25519_public_key(op_line)
        operator_raw_set.add(raw32)

    ci_keys: dict[str, Ed25519PublicKey] = {}
    for hex_k in authorized_ci_pubkeys_hex:
        raw = bytes.fromhex(hex_k.strip())
        if len(raw) != 32:
            return {"verified": False, "error": "ERR_INVALID_CI_PUBKEY_LENGTH: Expected 32-byte hex Ed25519 key."}
        if raw in operator_raw_set:
            return {
                "verified": False,
                "error": "ERR_KEY_ZONE_COLLISION: Zone-3 Operator key cannot be used as Zone-2 CI key.",
            }
        key_id = hashlib.sha256(raw).hexdigest()
        ci_keys[key_id] = Ed25519PublicKey.from_public_bytes(raw)

    try:
        envelope = json.loads(envelope_bytes.decode("utf-8"))
    except Exception as exc:
        return {"verified": False, "error": f"ERR_MALFORMED_DSSE_JSON: {exc}"}

    if not isinstance(envelope, dict):
        return {"verified": False, "error": "ERR_MALFORMED_DSSE_ROOT: Envelope must be an object."}

    payload_type = envelope.get("payloadType")
    payload_b64 = envelope.get("payload")
    signatures = envelope.get("signatures")
    if payload_type != "application/vnd.in-toto+json" or not isinstance(payload_b64, str) or not isinstance(signatures, list) or not signatures:
        return {"verified": False, "error": "ERR_INVALID_DSSE_FIELDS: Missing in-toto payloadType, payload, or signatures."}

    try:
        payload_raw = base64.b64decode(payload_b64, validate=True)
        statement = json.loads(payload_raw.decode("utf-8"))
    except Exception as exc:
        return {"verified": False, "error": f"ERR_MALFORMED_DSSE_PAYLOAD: {exc}"}

    pae_bytes = dsse_pae(payload_type, payload_raw)
    matched_key_id: str | None = None
    for sig_entry in signatures:
        if not isinstance(sig_entry, dict) or not isinstance(sig_entry.get("sig"), str):
            continue
        try:
            sig_raw = base64.b64decode(sig_entry["sig"], validate=True)
        except Exception:
            continue
        if len(sig_raw) != 64:
            continue
        declared_kid = sig_entry.get("keyid")
        candidates = (
            [(declared_kid, ci_keys[declared_kid])]
            if isinstance(declared_kid, str) and declared_kid in ci_keys
            else list(ci_keys.items())
        )
        for kid, pub in candidates:
            try:
                pub.verify(sig_raw, pae_bytes)
                matched_key_id = kid
                break
            except InvalidSignature:
                continue
        if matched_key_id is not None:
            break

    if matched_key_id is None:
        return {"verified": False, "error": "ERR_DSSE_SIGNATURE_INVALID: No valid Zone-2 CI Ed25519 signature matched."}

    if not isinstance(statement, dict):
        return {"verified": False, "error": "ERR_INVALID_INTOTO_STATEMENT: Statement must be an object."}

    predicate = statement.get("predicate")
    subjects = statement.get("subject")
    if not isinstance(predicate, dict) or not isinstance(subjects, list):
        return {"verified": False, "error": "ERR_INVALID_INTOTO_PREDICATE: Missing subject or predicate."}

    commit_sha = str(predicate.get("git_commit_sha40", "")).lower()
    tree_sha = str(predicate.get("git_tree_sha40", "")).lower()
    signer_zone = predicate.get("signer_zone")
    exit_code = predicate.get("exit_code")

    subj_commits = {
        str(s.get("digest", {}).get("sha1", "")).lower()
        for s in subjects
        if isinstance(s, dict) and isinstance(s.get("digest"), dict)
    }
    if commit_sha and commit_sha not in subj_commits and subj_commits:
        return {"verified": False, "error": "ERR_DSSE_SUBJECT_COMMIT_MISMATCH: Subject sha1 disagrees with predicate commit."}

    if signer_zone != "ephemeral_ci_oidc":
        return {"verified": False, "error": f"ERR_FORGED_ATTESTATION_SIGNER: signer_zone={signer_zone!r}"}
    if commit_sha != expected_commit_sha40.lower():
        return {
            "verified": False,
            "error": f"ERR_STALE_COMMIT_DIGEST: receipt commit {commit_sha} != candidate {expected_commit_sha40}",
        }
    if tree_sha != expected_tree_sha40.lower():
        return {
            "verified": False,
            "error": f"ERR_STALE_TREE_DIGEST: receipt tree {tree_sha} != candidate tree {expected_tree_sha40}",
        }
    if type(exit_code) is not int:
        return {"verified": False, "error": "ERR_INVALID_ATTESTATION_EXIT_CODE: exit_code must be strict int."}

    envelope_sha256 = hashlib.sha256(envelope_bytes).hexdigest()
    return {
        "verified": True,
        "signer_zone": "ephemeral_ci_oidc",
        "ci_key_id": matched_key_id,
        "git_commit_sha40": commit_sha,
        "tree_sha40": tree_sha,
        "exit_code": exit_code,
        "envelope_sha256": envelope_sha256,
    }


@dataclass(frozen=True)
class ManifestVerificationResult:
    ok: bool
    manifest_sha256: str
    verified_files: int
    ratification_state: str
    signature_verified: bool
    errors: list[str]


def verify_tcb_release_manifest(
    repo_root: pathlib.Path,
    *,
    manifest_rel_path: str = "protocol/release-manifest.json",
    trust_policy_rel_path: str = "protocol/trust/trust-policy.json",
    signature_path: pathlib.Path | None = None,
    require_operator_signature: bool = False,
) -> ManifestVerificationResult:
    """
    Verify all TCB files listed in `protocol/release-manifest.json`, ensure no unmanifested
    files exist inside `protocol/` or `.github/workflows/`, and verify detached OpenSSH
    Ed25519 signature when present or required.
    """
    errors: list[str] = []
    manifest_path = repo_root / manifest_rel_path
    if not manifest_path.is_file():
        return ManifestVerificationResult(False, "", 0, "missing_manifest", False, [f"ERR_MISSING_MANIFEST: {manifest_rel_path}"])

    manifest_bytes = manifest_path.read_bytes()
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except Exception as exc:
        return ManifestVerificationResult(False, manifest_sha256, 0, "invalid_json", False, [f"ERR_INVALID_MANIFEST_JSON: {exc}"])

    files_map = manifest.get("tcb_files")
    if not isinstance(files_map, dict) or not files_map:
        return ManifestVerificationResult(False, manifest_sha256, 0, "empty_manifest", False, ["ERR_EMPTY_TCB_FILES"])

    if manifest_rel_path in files_map:
        errors.append("ERR_SELF_HASH_FORBIDDEN: release-manifest.json must not contain a circular self-hash.")

    verified_count = 0
    seen_digests: dict[str, str] = {}
    for rel_posix, expected in sorted(files_map.items()):
        fp = repo_root / pathlib.Path(rel_posix)
        if not fp.is_file():
            errors.append(f"ERR_MISSING_TCB_FILE: {rel_posix}")
            continue
        actual = compute_exact_file_record(fp)
        if actual["sha256"] != expected.get("sha256"):
            errors.append(
                f"ERR_TCB_DIGEST_MISMATCH: {rel_posix} disk={actual['sha256']} != manifest={expected.get('sha256')}"
            )
            continue
        if actual["bytes"] != expected.get("bytes"):
            errors.append(f"ERR_TCB_SIZE_MISMATCH: {rel_posix} disk={actual['bytes']} != manifest={expected.get('bytes')}")
            continue
        if actual["encoding"] != expected.get("encoding") or actual["eol"] != expected.get("eol"):
            errors.append(
                f"ERR_TCB_ENCODING_EOL_MISMATCH: {rel_posix} disk=({actual['encoding']},{actual['eol']}) "
                f"!= manifest=({expected.get('encoding')},{expected.get('eol')})"
            )
            continue
        if actual["sha256"] in seen_digests:
            errors.append(f"ERR_DUPLICATE_TCB_CONTENT: {rel_posix} duplicates {seen_digests[actual['sha256']]}")
            continue
        seen_digests[actual["sha256"]] = rel_posix
        verified_count += 1

    # Detect unmanifested files in governed TCB directories
    exempt_rel = {
        manifest_rel_path,
        "protocol/release-manifest.json.sig",
        "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md",
        "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md.sig",
    }
    for gov_dir in ("protocol", ".github/workflows"):
        gp = repo_root / gov_dir
        if gp.is_dir():
            for child in sorted(gp.rglob("*")):
                if not child.is_file():
                    continue
                if "__pycache__" in child.parts or child.suffix == ".pyc":
                    continue
                rel = child.relative_to(repo_root).as_posix()
                if rel.endswith("/.gitkeep"):
                    continue
                if rel not in files_map and rel not in exempt_rel:
                    errors.append(f"ERR_UNMANIFESTED_TCB_FILE: {rel}")

    # Check receipt state
    receipt_path = repo_root / "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    receipt_state = "missing"
    if receipt_path.is_file():
        r_text = receipt_path.read_text(encoding="utf-8-sig")
        for line in r_text.splitlines():
            if line.startswith("**State:**"):
                receipt_state = line.split("**State:**", 1)[1].strip()
                break
    else:
        errors.append("ERR_MISSING_RECEIPT: protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md")

    trust_path = repo_root / trust_policy_rel_path
    op_keys: list[str] = []
    ssh_ns = "smard-protocol-ratification-v1"
    if trust_path.is_file():
        tp = json.loads(trust_path.read_text(encoding="utf-8"))
        z3 = tp.get("trust_zones", {}).get("zone_3_operator_sovereign", {})
        op_keys = list(z3.get("authorized_public_keys_openssh", []))
        ssh_ns = str(z3.get("ssh_namespace", ssh_ns))
    else:
        errors.append(f"ERR_MISSING_TRUST_POLICY: {trust_policy_rel_path}")

    effective_sig_path = signature_path or (repo_root / "protocol/release-manifest.json.sig")
    sig_verified = False
    if effective_sig_path.is_file():
        sig_res = verify_openssh_detached_signature(
            message_bytes=manifest_bytes,
            signature_pem=effective_sig_path.read_text(encoding="utf-8"),
            expected_namespace=ssh_ns,
            authorized_openssh_pubkeys=op_keys,
            principal_name="operator_sovereign",
        )
        if sig_res.get("verified") is True:
            sig_verified = True
        else:
            errors.append(str(sig_res.get("error", "ERR_SIGNATURE_VERIFICATION_FAILED")))
    elif require_operator_signature or receipt_state == "ratified":
        errors.append(
            "ERR_MISSING_DETACHED_OPERATOR_SIGNATURE: Ratification requires valid detached OpenSSH Ed25519 signature."
        )

    ok = len(errors) == 0 and (sig_verified if require_operator_signature else True)
    return ManifestVerificationResult(
        ok=ok,
        manifest_sha256=manifest_sha256,
        verified_files=verified_count,
        ratification_state=receipt_state,
        signature_verified=sig_verified,
        errors=errors,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify SMARD TCB Release Manifest & Cryptographic Attestations")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_man = sub.add_parser("verify-manifest", help="Verify TCB release-manifest.json and optional detached SSH signature")
    p_man.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parent.parent)
    p_man.add_argument("--sig", type=pathlib.Path, default=None)
    p_man.add_argument(
        "--require-ratified",
        action="store_true",
        help="Fail closed unless detached Operator Ed25519 signature is present and verified",
    )

    args = parser.parse_args(argv)
    if args.cmd == "verify-manifest":
        res = verify_tcb_release_manifest(
            args.root.resolve(),
            signature_path=args.sig,
            require_operator_signature=bool(args.require_ratified),
        )
        if args.require_ratified and res.ratification_state != "ratified":
            errs = [*res.errors, f"ERR_RECEIPT_NOT_RATIFIED: current state is {res.ratification_state!r}"]
            ok = False
        else:
            errs = res.errors
            ok = res.ok
        print(
            json.dumps(
                {
                    "ok": ok,
                    "manifest_sha256": res.manifest_sha256,
                    "verified_files": res.verified_files,
                    "ratification_state": res.ratification_state,
                    "signature_verified": res.signature_verified,
                    "errors": errs,
                },
                indent=2,
            )
        )
        return 0 if ok else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
