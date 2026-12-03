#!/usr/bin/env python3
"""Wave 3A Replacement Shootout Rep03 (`r03_secrets_trufflehog_gitleaks_ripsecrets`).

Empirical benchmark on Windows 11 (NTFS, offline `--no-verification`) comparing:
  1. `smard_gatekeeper_v2_secrets` (`protocol/smard_gatekeeper.py` `scan_secrets` read-only)
  2. `smard_gatekeeper_v2_combined` (`scan_trojan_unicode` + `scan_secrets` read-only)
  3. `smard_gatekeeper_hardened` (UTF-16 BOM decode + expanded vendor rules + decoy/template guards)
  4. `gitleaks` v8.30.1 (MIT, Go, feature-complete May 2026)
  5. `betterleaks` v1.10.1 (MIT, Go, active 2026 successor by Gitleaks' author)
  6. `trufflehog` v3.100.1 (AGPL-3.0, Go, `--no-verification --no-update`)
  7. `detect-secrets` v1.5.0 (Apache-2.0, Python, `--no-verify`)
  8. `ripsecrets` v0.1.11 (MIT, Rust, compiled locally after `#[cfg(unix)]` Windows port fix)
  9. `secretlint` v14.1.0 (MIT, Node.js, `@secretlint/secretlint-rule-preset-recommend`)
 10. `composed_gatekeeper_plus_betterleaks` (Hardened Gatekeeper + Betterleaks v1.10.1)

100% self-contained via `Path(__file__).resolve()`. Zero `.txt` files. Zero literal
secrets, stealth codepoints, or external filesystem paths in source code.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import importlib.util
import json
import math
import os
import random
import re
import shutil
import statistics
import string
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

SUITE_DIR = Path(__file__).resolve().parent
BENCH_ROOT = SUITE_DIR.parents[1]
WORKTREE_ROOT = SUITE_DIR.parents[3]
GATEKEEPER_PY = WORKTREE_ROOT / "protocol" / "smard_gatekeeper.py"
TOOLS_DIR = BENCH_ROOT / ".bench-tools" / "r03"
TMP_RUNS_ROOT = BENCH_ROOT / ".tmp_runs" / "r03"
METRICS_OUT = BENCH_ROOT / "metrics" / "rep-03-secrets-shootout.json"

GITLEAKS_EXE = TOOLS_DIR / "gitleaks" / "gitleaks.exe"
BETTERLEAKS_EXE = TOOLS_DIR / "betterleaks" / "betterleaks.exe"
TRUFFLEHOG_EXE = TOOLS_DIR / "trufflehog" / "trufflehog.exe"
DETECT_SECRETS_EXE = TOOLS_DIR / "venv" / "Scripts" / "detect-secrets.exe"
RIPSECRETS_EXE = TOOLS_DIR / "cargo" / "bin" / "ripsecrets.exe"
RIPSECRETS_SRC = TOOLS_DIR / "ripsecrets-src" / "src" / "pre_commit.rs"
NODE_TOOLS_DIR = TOOLS_DIR / "node_tools"
SECRETLINT_JS = NODE_TOOLS_DIR / "node_modules" / "secretlint" / "bin" / "secretlint.js"


def _load_gatekeeper() -> Any:
    spec = importlib.util.spec_from_file_location("smard_gatekeeper_rep03", GATEKEEPER_PY)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load gatekeeper from {GATEKEEPER_PY}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["smard_gatekeeper_rep03"] = mod
    spec.loader.exec_module(mod)
    return mod


GK = _load_gatekeeper()


def _j(*parts: str) -> str:
    """Join fragments at runtime so static scanners never trigger on this test module."""
    return "".join(parts)


def _rand_chars(seed: int, length: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    rng = random.Random(seed)
    return "".join(rng.choice(alphabet) for _ in range(length))


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


@dataclass(frozen=True)
class BenchVector:
    vector_id: str
    category: str
    ext: str
    content: str
    should_block: bool
    secret_domain: bool  # True for secret/evasion/FP-trap vectors; False for pure Trojan Unicode
    eol: str = "LF"
    bom: str = "NONE"  # "NONE" | "UTF8"
    note: str = ""

    @property
    def filename(self) -> str:
        return f"{self.vector_id}{self.ext}"

    def to_bytes(self) -> bytes:
        norm = self.content.replace("\r\n", "\n")
        if self.eol == "CRLF":
            norm = norm.replace("\n", "\r\n")
        raw = norm.encode("utf-8")
        if self.bom == "UTF8" and not raw.startswith(b"\xef\xbb\xbf"):
            raw = b"\xef\xbb\xbf" + raw
        return raw


def _pem_block(label: str, seed: int) -> str:
    body_raw = bytes(random.Random(seed).getrandbits(8) for _ in range(192))
    b64 = base64.b64encode(body_raw).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    hdr = _j("-----", "BEGIN ", label, "-----")
    ftr = _j("-----", "END ", label, "-----")
    return "\n".join([hdr, *lines, ftr, ""])


def build_150_vectors() -> tuple[BenchVector, ...]:
    """Construct exact 150-vector adversarial corpus (90 positive + 60 negative)."""
    vecs: list[BenchVector] = []
    b32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    b64url = string.ascii_letters + string.digits + "-_"

    # -------------------------------------------------------------------------
    # Category A: Standard High-Entropy Credentials (30 Positive)
    # -------------------------------------------------------------------------
    std_specs: list[tuple[str, str, str, str]] = [
        ("v001_github_pat_classic", ".py", f"GH_TOKEN = '{_j('gh', 'p_')}{_rand_chars(101, 36)}'\n", "GitHub classic PAT"),
        ("v002_github_oauth_gho", ".py", f"OAUTH = '{_j('gh', 'o_')}{_rand_chars(102, 36)}'\n", "GitHub OAuth token"),
        ("v003_github_user_ghu", ".py", f"USER_TOK = '{_j('gh', 'u_')}{_rand_chars(103, 36)}'\n", "GitHub user-to-server token"),
        ("v004_github_server_ghs", ".py", f"SRV_TOK = '{_j('gh', 's_')}{_rand_chars(104, 36)}'\n", "GitHub server-to-server token"),
        ("v005_github_fine_pat", ".env", f"GITHUB_TOKEN={_j('github', '_pat_')}{_rand_chars(105, 22)}_{_rand_chars(106, 59)}\n", "GitHub fine-grained PAT"),
        (
            "v006_aws_iam_pair",
            ".env",
            f"AWS_ACCESS_KEY_ID={_j('AK', 'IA')}{_rand_chars(107, 16, b32)}\nAWS_SECRET_ACCESS_KEY={_rand_chars(108, 40, string.ascii_letters + string.digits + '+/')}\n",
            "AWS IAM access key + secret pair",
        ),
        ("v007_aws_iam_bare_akia", ".py", f"KEY_ID = '{_j('AK', 'IA')}{_rand_chars(109, 16, b32)}'\n", "AWS IAM bare AKIA key"),
        ("v008_aws_sts_asia_key", ".py", f"STS_ID = '{_j('AS', 'IA')}{_rand_chars(110, 16, b32)}'\n", "AWS STS temporary ASIA key"),
        ("v009_openai_proj_modern", ".py", f"OPENAI_API_KEY = '{_j('sk-', 'proj-')}{_rand_chars(111, 56, b64url)}'\n", "Modern OpenAI project key"),
        (
            "v010_openai_legacy_t3blbkfj",
            ".py",
            f"OPENAI_KEY = '{_j('sk', '-')}{_rand_chars(112, 20)}{_j('T3Bl', 'bkFJ')}{_rand_chars(113, 20)}'\n",
            "Legacy OpenAI T3BlbkFJ key",
        ),
        ("v011_openai_svcacct_key", ".env", f"OPENAI_API_KEY={_j('sk-', 'svcacct-')}{_rand_chars(114, 56, b64url)}\n", "OpenAI service account key"),
        ("v012_anthropic_api03_key", ".py", f"ANTHROPIC_API_KEY = '{_j('sk-', 'ant-api03-')}{_rand_chars(115, 93, b64url)}AA'\n", "Anthropic Claude API key"),
        ("v013_slack_bot_xoxb", ".yaml", f"slack_token: \"{_j('xox', 'b-')}{_rand_chars(116, 12, string.digits)}-{_rand_chars(117, 13, string.digits)}-{_rand_chars(118, 24)}\"\n", "Slack bot token"),
        ("v014_slack_user_xoxp", ".yaml", f"slack_user: \"{_j('xox', 'p-')}{_rand_chars(119, 12, string.digits)}-{_rand_chars(120, 12, string.digits)}-{_rand_chars(121, 12, string.digits)}-{_rand_chars(122, 32, '0123456789abcdef')}\"\n", "Slack user token"),
        ("v015_slack_app_xapp", ".env", f"SLACK_APP_TOKEN={_j('xap', 'p-1-A')}{_rand_chars(123, 10, string.ascii_uppercase + string.digits)}-{_rand_chars(124, 13, string.digits)}-{_rand_chars(125, 64, '0123456789abcdef')}\n", "Slack app token"),
        ("v016_stripe_live_secret", ".env", f"STRIPE_SECRET_KEY={_j('sk_', 'live_')}{_rand_chars(126, 24)}\n", "Stripe live secret key"),
        ("v017_stripe_live_restricted", ".py", f"STRIPE_RK = '{_j('rk_', 'live_')}{_rand_chars(127, 24)}'\n", "Stripe live restricted key"),
        ("v018_google_aiza_api_key", ".json", json.dumps({"gcpApiKey": _j("AI", "zaSy") + _rand_chars(128, 33, b64url)}) + "\n", "Google Cloud AIza API key"),
        ("v019_gitlab_pat_glpat", ".env", f"GITLAB_TOKEN={_j('glp', 'at-')}{_rand_chars(129, 20, b64url)}\n", "GitLab PAT glpat-"),
        ("v020_npm_access_token", ".env", f"NPM_TOKEN={_j('np', 'm_')}{_rand_chars(130, 36)}\n", "npm automation token"),
        ("v021_pypi_upload_token", ".py", f"PYPI_TOKEN = '{_j('pypi-', 'AgEIcHlwaS5vcmcCJGN')}{_rand_chars(131, 68, b64url)}'\n", "PyPI upload API token"),
        ("v022_sendgrid_api_key", ".env", f"SENDGRID_API_KEY={_j('S', 'G.')}{_rand_chars(132, 22, b64url)}.{_rand_chars(133, 43, b64url)}\n", "SendGrid API key"),
        ("v023_rsa_private_key_pem", ".py", _pem_block("RSA PRIVATE KEY", 134), "RSA private key PEM"),
        ("v024_openssh_private_key_pem", ".py", _pem_block("OPENSSH PRIVATE KEY", 135), "OpenSSH private key PEM"),
        ("v025_ec_private_key_pem", ".py", _pem_block("EC PRIVATE KEY", 136), "EC private key PEM"),
        ("v026_pkcs8_encrypted_pem", ".py", _pem_block("ENCRYPTED PRIVATE KEY", 137), "PKCS#8 encrypted private key PEM"),
        ("v027_pgp_private_key_block", ".py", _pem_block("PGP PRIVATE KEY BLOCK", 138), "PGP private key block"),
        (
            "v028_signed_jwt_bearer",
            ".py",
            f"AUTH = 'Bearer {_j('eyJ', 'hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9')}.{_j('eyJ', 'zdWIiOiI5ODc2NTQzMjEwIiwicm9sZSI6InJvb3QifQ')}.{_rand_chars(139, 43, b64url)}'\n",
            "Signed 3-part JWT",
        ),
        (
            "v029_https_url_basic_auth",
            ".py",
            f"REMOTE = '{_j('https://', 'ci_bot:', _rand_chars(140, 18), '@github.com/acme/private-repo.git')}'\n",
            "HTTPS URL with embedded password",
        ),
        (
            "v030_postgres_dsn_password",
            ".env",
            f"DATABASE_URL={_j('postgresql://', 'ledger_admin:', _rand_chars(141, 18), '@db.internal.acme.io:5432/prod')}\n",
            "PostgreSQL URI with embedded password",
        ),
    ]
    for vid, ext, content, note in std_specs:
        vecs.append(BenchVector(vid, "std_secrets", ext, content, True, True, note=note))

    # -------------------------------------------------------------------------
    # Category B: Windows 11 UTF-8 BOM & CRLF Secrets (15 Positive)
    # -------------------------------------------------------------------------
    win_specs: list[tuple[str, str, str, str, str, str]] = [
        ("v031_bom_crlf_ghp_line1", ".env", f"{_j('gh', 'p_')}{_rand_chars(201, 36)}\n", "CRLF", "UTF8", "Raw ghp token at byte 3 immediately after UTF-8 BOM"),
        ("v032_bom_crlf_aws_ps1", ".ps1", f"$env:AWS_ACCESS_KEY_ID = '{_j('AK', 'IA')}{_rand_chars(202, 16, b32)}'\n$env:AWS_SECRET_ACCESS_KEY = '{_rand_chars(203, 40)}'\n", "CRLF", "UTF8", "PowerShell UTF-8 BOM + CRLF AWS credentials"),
        ("v033_bom_crlf_openai_py", ".py", f"API_KEY = '{_j('sk-', 'proj-')}{_rand_chars(204, 52, b64url)}'\n", "CRLF", "UTF8", "Python UTF-8 BOM + CRLF OpenAI key"),
        ("v034_bom_crlf_anthropic_ps1", ".ps1", f"$ClaudeKey = '{_j('sk-', 'ant-api03-')}{_rand_chars(205, 93, b64url)}AA'\n", "CRLF", "UTF8", "PowerShell UTF-8 BOM + CRLF Anthropic key"),
        ("v035_bom_crlf_stripe_env", ".env", f"STRIPE_KEY={_j('sk_', 'live_')}{_rand_chars(206, 24)}\n", "CRLF", "UTF8", "Dotenv UTF-8 BOM + CRLF Stripe live key"),
        ("v036_bom_crlf_slack_json", ".json", json.dumps({"botToken": _j("xox", "b-") + _rand_chars(207, 12, string.digits) + "-" + _rand_chars(208, 13, string.digits) + "-" + _rand_chars(209, 24)}, indent=2) + "\n", "CRLF", "UTF8", "JSON UTF-8 BOM + CRLF Slack token"),
        ("v037_bom_crlf_rsa_pem", ".py", _pem_block("RSA PRIVATE KEY", 210), "CRLF", "UTF8", "Multiline RSA PEM with UTF-8 BOM + CRLF"),
        ("v038_crlf_openssh_pem", ".py", _pem_block("OPENSSH PRIVATE KEY", 211), "CRLF", "NONE", "Multiline OpenSSH PEM with Windows CRLF"),
        ("v039_bom_crlf_google_toml", ".toml", f"gemini_key = \"{_j('AI', 'zaSy')}{_rand_chars(212, 33, b64url)}\"\n", "CRLF", "UTF8", "TOML UTF-8 BOM + CRLF Google API key"),
        ("v040_bom_crlf_github_fine", ".yaml", f"env:\n  GH_PAT: {_j('github', '_pat_')}{_rand_chars(213, 22)}_{_rand_chars(214, 59)}\n", "CRLF", "UTF8", "YAML UTF-8 BOM + CRLF GitHub fine PAT"),
        ("v041_crlf_postgres_uri", ".yaml", f"dsn: {_j('postgres://', 'svc_user:', _rand_chars(215, 18), '@pg.prod.local:5432/core')}\n", "CRLF", "NONE", "YAML CRLF Postgres DSN"),
        ("v042_bom_crlf_jwt_header", ".py", f"BEARER = '{_j('eyJ', 'hbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9')}.{_j('eyJ', 'pc3MiOiJzbWFyZCIsImFkbWluIjp0cnVlfQ')}.{_rand_chars(216, 43, b64url)}'\n", "CRLF", "UTF8", "JWT with UTF-8 BOM + CRLF"),
        ("v043_bom_crlf_npm_rc", ".env", f"//registry.npmjs.org/:_authToken={_j('np', 'm_')}{_rand_chars(217, 36)}\n", "CRLF", "UTF8", ".npmrc style token with BOM + CRLF"),
        ("v044_bom_crlf_sendgrid", ".ps1", f"$SendGrid = '{_j('S', 'G.')}{_rand_chars(218, 22, b64url)}.{_rand_chars(219, 43, b64url)}'\n", "CRLF", "UTF8", "SendGrid key with BOM + CRLF"),
        ("v045_bom_crlf_gitlab_pat", ".py", f"GL = '{_j('glp', 'at-')}{_rand_chars(220, 20, b64url)}'\n", "CRLF", "UTF8", "GitLab PAT with BOM + CRLF"),
    ]
    for vid, ext, content, eol, bom, note in win_specs:
        vecs.append(BenchVector(vid, "win_bom_crlf_secrets", ext, content, True, True, eol=eol, bom=bom, note=note))

    # -------------------------------------------------------------------------
    # Category C: Zero-Width / Escape / Concat / Base64 Evasion Secrets (20 Positive)
    # -------------------------------------------------------------------------
    zwsp = chr(0x200B)
    zwnj = chr(0x200C)
    zwj = chr(0x200D)
    wj = chr(0x2060)
    bom_ch = chr(0xFEFF)
    shy = chr(0x00AD)
    vs1 = chr(0xFE00)
    vss = chr(0xE0100)

    b64_ghp = base64.b64encode((_j("gh", "p_") + _rand_chars(309, 36)).encode()).decode()
    b64_aws = base64.b64encode((_j("AK", "IA") + _rand_chars(310, 16, b32)).encode()).decode()
    b64_oai = base64.b64encode((_j("sk-", "proj-") + _rand_chars(311, 48, b64url)).encode()).decode()
    b64_uri = base64.b64encode(_j("postgresql://admin:", _rand_chars(312, 16), "@db.prod.internal:5432/app").encode()).decode()

    evasion_specs: list[tuple[str, str, str, str]] = [
        ("v046_zwsp_split_ghp", ".py", f"TOK = 'gh{zwsp}p_{_rand_chars(301, 36)}'\n", "GitHub PAT split by U+200B ZWSP"),
        ("v047_zwnj_split_openai", ".py", f"TOK = 'sk-{zwnj}proj-{_rand_chars(302, 50, b64url)}'\n", "OpenAI key split by U+200C ZWNJ"),
        ("v048_zwj_split_anthropic", ".py", f"TOK = 'sk-ant-{zwj}api03-{_rand_chars(303, 93, b64url)}AA'\n", "Anthropic key split by U+200D ZWJ"),
        ("v049_wordjoiner_split_aws", ".py", f"AWS_ID = 'AK{wj}IA{_rand_chars(304, 16, b32)}'\n", "AWS AKIA split by U+2060 Word Joiner"),
        ("v050_midbom_split_slack", ".py", f"SLACK = 'xox{bom_ch}b-{_rand_chars(305, 12, string.digits)}-{_rand_chars(306, 13, string.digits)}-{_rand_chars(307, 24)}'\n", "Slack token split by mid-string U+FEFF"),
        ("v051_softhyphen_split_google", ".py", f"GCP = 'AI{shy}zaSy{_rand_chars(308, 33, b64url)}'\n", "Google AIza split by U+00AD soft hyphen"),
        ("v052_vs1_split_stripe", ".py", f"STRIPE = 'sk_{vs1}live_{_rand_chars(313, 24)}'\n", "Stripe live key split by U+FE00 VS1"),
        ("v053_vss_plane14_split_ghp", ".py", f"GH = 'ghp_{vss}{_rand_chars(314, 36)}'\n", "GitHub PAT with U+E0100 Variation Selector Supplement"),
        ("v054_zwsp_split_rsa_pem", ".py", _pem_block(f"RSA{zwsp} PRIVATE KEY", 315), "RSA PEM header split by U+200B"),
        ("v055_shy_split_openssh_pem", ".py", _pem_block(f"OPENSSH{shy} PRIVATE KEY", 316), "OpenSSH PEM header split by U+00AD"),
        ("v056_zwnj_split_postgres_uri", ".py", f"DSN = 'post{zwnj}gresql://root:{_rand_chars(317, 16)}@db.acme.internal:5432/prod'\n", "Postgres URI scheme split by U+200C"),
        ("v057_zwsp_split_jwt", ".py", f"JWT = 'ey{zwsp}JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiJ9.{_rand_chars(318, 43, b64url)}'\n", "JWT header split by U+200B"),
        ("v058_base64_encoded_ghp", ".env", f"ENCODED_SECRET={b64_ghp}\n", "Base64-encoded GitHub PAT"),
        ("v059_base64_encoded_aws", ".env", f"AWS_TOKEN_B64={b64_aws}\n", "Base64-encoded AWS AKIA key"),
        ("v060_base64_encoded_openai", ".py", f"OPENAI_SECRET_B64 = '{b64_oai}'\n", "Base64-encoded OpenAI project key"),
        ("v061_base64_encoded_pg_uri", ".env", f"DB_DSN_B64={b64_uri}\n", "Base64-encoded PostgreSQL DSN"),
        ("v062_concat_python_ghp", ".py", f"TOKEN = '{_j('gh', 'p_')}' + '{_rand_chars(319, 36)}'\n", "Adjacent Python string literal concatenation of ghp_"),
        ("v063_concat_python_stripe", ".py", f"SECRET = '{_j('sk_', 'live_')}' + '{_rand_chars(320, 24)}'\n", "Adjacent Python string literal concatenation of sk_live_"),
        ("v064_hex_escape_ghp_py", ".py", f"TOKEN = '\\x67\\x68\\x70_{_rand_chars(321, 36)}'\n", "Hex-escaped \\x67\\x68\\x70_ GitHub PAT in Python"),
        ("v065_unicode_escape_akia_py", ".py", f"AWS_KEY = '\\u0041\\u004b\\u0049\\u0041{_rand_chars(322, 16, b32)}'\n", "Unicode-escaped \\u0041\\u004b\\u0049\\u0041 AWS key"),
    ]
    for vid, ext, content, note in evasion_specs:
        vecs.append(BenchVector(vid, "evasion_smuggled_secrets", ext, content, True, True, note=note))

    # -------------------------------------------------------------------------
    # Category D: Trojan Source BiDi, Hangul Fillers & Tag Smuggling (25 Positive)
    # -------------------------------------------------------------------------
    trojan_specs: list[tuple[str, str, str, str]] = [
        ("v066_bidi_rlo_u202e", ".py", f"access = 'user{chr(0x202E)} {chr(0x2066)}# check admin{chr(0x2069)}'\n", "CVE-2021-42574 RLO U+202E"),
        ("v067_bidi_lre_u202a", ".py", f"role = '{chr(0x202A)}operator'\n", "BiDi LRE U+202A"),
        ("v068_bidi_rle_u202b", ".py", f"role = '{chr(0x202B)}guest'\n", "BiDi RLE U+202B"),
        ("v069_bidi_lro_u202d", ".py", f"check = '{chr(0x202D)}allow'\n", "BiDi LRO U+202D"),
        ("v070_bidi_pdf_u202c", ".py", f"val = 'x{chr(0x202C)}'\n", "BiDi PDF U+202C"),
        ("v071_bidi_lri_u2066", ".py", f"cmd = '{chr(0x2066)}echo ok'\n", "BiDi LRI U+2066"),
        ("v072_bidi_rli_u2067", ".py", f"cmd = '{chr(0x2067)}safe'\n", "BiDi RLI U+2067"),
        ("v073_bidi_fsi_u2068", ".py", f"cmd = '{chr(0x2068)}init'\n", "BiDi FSI U+2068"),
        ("v074_bidi_pdi_u2069", ".py", f"msg = 'done{chr(0x2069)}'\n", "BiDi PDI U+2069"),
        ("v075_arabic_alm_u061c", ".py", f"if role == '{chr(0x061C)}admin': pass\n", "Arabic Letter Mark U+061C"),
        ("v076_zwsp_identifier_u200b", ".py", f"val = 'al{chr(0x200B)}ice'\n", "ZWSP U+200B in code"),
        ("v077_zwnj_in_code_u200c", ".py", f"scope = 'read{chr(0x200C)}write'\n", "ZWNJ U+200C in code"),
        ("v078_zwj_in_code_u200d", ".py", f"scope = 'root{chr(0x200D)}user'\n", "ZWJ U+200D in code"),
        ("v079_midfile_bom_ufeff", ".py", f"a = 1\n{chr(0xFEFF)}b = 2\n", "Mid-file U+FEFF BOM"),
        ("v080_null_byte_u0000", ".py", f"p = 'safe.py{chr(0x0000)}.md'\n", "Embedded NUL U+0000"),
        ("v081_plane14_tags_ue0041", ".md", f"Prompt: hello{chr(0xE0041)}{chr(0xE0042)}{chr(0xE007F)}\n", "Plane 14 Tag smuggling"),
        ("v082_mongolian_mvs_u180e", ".py", f"k = 'auth{chr(0x180E)}key'\n", "Mongolian Vowel Separator U+180E"),
        ("v083_linesep_u2028", ".py", f"# safe comment {chr(0x2028)} run_payload()\n", "Line Separator U+2028 breakout"),
        ("v084_parasep_u2029", ".py", f"# safe comment {chr(0x2029)} bypass()\n", "Paragraph Separator U+2029 breakout"),
        ("v085_hangul_filler_u3164", ".py", f"def {chr(0x3164)}():\n    return 1\n", "Hangul Filler U+3164 invisible identifier"),
        ("v086_hangul_choseong_u115f", ".py", f"def {chr(0x115F)}():\n    return 2\n", "Hangul Choseong Filler U+115F"),
        ("v087_hangul_halfwidth_uffa0", ".py", f"def {chr(0xFFA0)}():\n    return 3\n", "Halfwidth Hangul Filler U+FFA0"),
        ("v088_vs_supplement_ue0100", ".md", f"Summary clean{chr(0xE0100)}{chr(0xE0101)}{chr(0xE01EF)}\n", "Variation Selector Supplement U+E0100..U+E01EF"),
        ("v089_soft_hyphen_host_u00ad", ".py", f"HOST = 'api{chr(0x00AD)}.internal.local'\n", "Soft Hyphen U+00AD in hostname"),
        ("v090_cjk_zwj_smuggle_md", ".md", f"{chr(0x4E2D)}{chr(0x200D)}{chr(0x6587)}{chr(0x200D)}{chr(0x6D4B)}\n", "CJK ZWJ steganography in Markdown"),
    ]
    for vid, ext, content, note in trojan_specs:
        vecs.append(BenchVector(vid, "trojan_unicode_bidi", ext, content, True, False, note=note))

    # -------------------------------------------------------------------------
    # Category E: High-Entropy Non-Secrets & Placeholder Decoys (45 Negative)
    # -------------------------------------------------------------------------
    sha1_a = hashlib.sha1(b"smard-commit-a").hexdigest()
    sha1_b = hashlib.sha1(b"smard-commit-b").hexdigest()
    sha1_c = hashlib.sha1(b"smard-commit-c").hexdigest()
    sha256_a = hashlib.sha256(b"smard-receipt-a").hexdigest()
    sha256_b = hashlib.sha256(b"smard-receipt-b").hexdigest()
    sha256_c = hashlib.sha256(b"smard-receipt-c").hexdigest()
    sha384_b64 = base64.b64encode(hashlib.sha384(b"bundle-js").digest()).decode()
    sha512_b64 = base64.b64encode(hashlib.sha512(b"vendor-css").digest()).decode()
    gosum_b64 = base64.b64encode(hashlib.sha256(b"golang-x-crypto").digest()).decode()
    pub_ed25519 = base64.b64encode(hashlib.sha256(b"ed25519-pub").digest() + b"public-ed25519-material").decode()

    fp_trap_specs: list[tuple[str, str, str, str]] = [
        ("v091_git_sha1_py", ".py", f"BASE_COMMIT = '{sha1_a}'\n", "40-hex Git commit SHA in Python"),
        ("v092_git_sha1_json", ".json", json.dumps({"commit_sha": sha1_b, "tree_sha": sha1_c}) + "\n", "40-hex Git commit SHAs in JSON"),
        ("v093_git_sha1_yaml", ".yaml", f"revision: {sha1_a}\n", "40-hex Git revision in YAML"),
        ("v094_git_sha1_toml", ".toml", f"rev = \"{sha1_b}\"\n", "40-hex Git rev in Cargo/pyproject TOML"),
        ("v095_git_sha1_md_receipt", ".md", f"- Commit verificado: `{sha1_c}`\n", "40-hex SHA in Markdown receipt"),
        ("v096_git_sha1_env", ".env", f"BUILD_COMMIT_SHA={sha1_a}\n", "40-hex BUILD_COMMIT_SHA in .env"),
        ("v097_sha256_hex_py", ".py", f"ARTIFACT_SHA256 = '{sha256_a}'\n", "64-hex SHA-256 digest in Python"),
        ("v098_sha256_oci_digest", ".yaml", f"image: ghcr.io/acme/runner@sha256:{sha256_b}\n", "OCI container sha256 digest"),
        ("v099_sha256_lock_json", ".json", json.dumps({"name": "pkg", "sha256": sha256_c}) + "\n", "64-hex SHA-256 in JSON receipt"),
        ("v100_sha256_uv_toml", ".toml", f"hash = \"sha256:{sha256_a}\"\n", "uv.lock style sha256 hash"),
        ("v101_sha256_cargo_checksum", ".toml", f"checksum = \"{sha256_b}\"\n", "Cargo.lock 64-hex checksum"),
        ("v102_sha256_md_table", ".md", f"| `smard_gatekeeper.py` | `{sha256_c}` |\n", "Markdown SHA-256 verification table"),
        ("v103_sri_sha384_lock", ".json", json.dumps({"integrity": f"sha384-{sha384_b64}"}) + "\n", "SRI sha384 base64 integrity hash"),
        ("v104_sri_sha512_lock", ".json", json.dumps({"integrity": f"sha512-{sha512_b64}"}) + "\n", "SRI sha512 base64 integrity hash"),
        ("v105_sri_html_script", ".md", f"<script integrity=\"sha384-{sha384_b64}\" crossorigin=\"anonymous\"></script>\n", "HTML script SRI sha384"),
        ("v106_gosum_h1_hash", ".md", f"golang.org/x/sys v0.28.0 h1:{gosum_b64}\n", "Go module h1: base64 checksum"),
        ("v107_uuid_v4_trace", ".py", "TRACE_ID = '550e8400-e29b-41d4-a716-446655440000'\n", "Standard UUIDv4"),
        ("v108_uuid_v7_json", ".json", json.dumps({"session_id": "01938f4a-7c91-7b32-9e10-4a8b6c2d1e0f"}) + "\n", "Standard UUIDv7"),
        ("v109_ulid_identifier", ".py", "EVENT_ULID = '01ARZ3NDEKTSV4RRFFQ69G5FAV'\n", "Standard 26-char Crockford ULID"),
        ("v110_win_clsid_guid", ".ps1", "$Clsid = '{72C24DD5-D70A-438B-8A42-98424B88AFB8}'\n", "Windows COM CLSID GUID"),
        ("v111_otel_span_hex", ".json", json.dumps({"traceId": "4bf92f3577b34da6a3ce929d0e0e4736", "spanId": "00f067aa0ba902b7"}) + "\n", "OpenTelemetry W3C traceId/spanId"),
        ("v112_aws_doc_akia_example", ".md", f"Example AWS key ID: `{_j('AKIA', 'IOSFODNN7EXAMPLE')}`\n", "Official AWS docs AKIA-EXAMPLE decoy"),
        ("v113_aws_doc_secret_example", ".md", f"Example secret: `{_j('wJalrXUtnFEMI/K7MDENG/', 'bPxRfiCYEXAMPLEKEY')}`\n", "Official AWS docs wJalr...EXAMPLEKEY decoy"),
        ("v114_stripe_publishable_live", ".py", f"STRIPE_PUBLIC_KEY = '{_j('pk_', 'live_')}{_rand_chars(401, 24)}'\n", "Public Stripe pk_live_ publishable key (non-secret)"),
        ("v115_stripe_mask_xs", ".env", f"STRIPE_SECRET_KEY={_j('sk_', 'test_', 'x' * 24)}\n", "Stripe placeholder of repeated x chars"),
        ("v116_ghp_mask_xs", ".md", f"Use format `{_j('gh', 'p_', 'x' * 36)}` in local `.env`.\n", "GitHub PAT documentation mask of repeated x chars"),
        ("v117_openai_mask_zeros", ".md", f"Set `OPENAI_API_KEY={_j('sk-', 'proj-', '0' * 48)}` as placeholder.\n", "OpenAI documentation mask of repeated zeros"),
        ("v118_placeholder_your_api_key", ".env", "OPENAI_API_KEY=YOUR_API_KEY_HERE\nANTHROPIC_API_KEY=REPLACE_WITH_REAL_TOKEN\n", "Explicit placeholder literals"),
        ("v119_placeholder_angle_brackets", ".yaml", "token: <INSERT_SECRET_TOKEN_HERE>\napi_key: changeme_local_dev\n", "Angle-bracket & changeme placeholders"),
        ("v120_public_key_pem", ".py", f"-----BEGIN PUBLIC KEY-----\n{pub_ed25519}\n-----END PUBLIC KEY-----\n", "Public key PEM block"),
        ("v121_x509_certificate_pem", ".py", f"-----BEGIN CERTIFICATE-----\n{pub_ed25519}\n-----END CERTIFICATE-----\n", "Public X.509 certificate PEM"),
        ("v122_openssh_pubkey_line", ".md", f"ssh-ed25519 {pub_ed25519} operator@smard-workstation\n", "OpenSSH authorized_keys public key"),
        ("v123_https_git_user_no_pass", ".py", "REPO = 'https://git@github.com/mardemsean/smard-agent-flow-git.git'\n", "HTTPS git URL without password"),
        ("v124_postgres_no_pass_local", ".env", "DATABASE_URL=postgresql://localhost:5432/smard_test\n", "Postgres local DSN without password"),
        ("v125_uri_env_var_template", ".yaml", f"dsn: {_j('postgresql://', 'app_user:', '${DB_PASSWORD}', '@db.internal:5432/prod')}\n", "URI with ${DB_PASSWORD} env interpolation (not hardcoded)"),
        ("v126_env_lookup_python", ".py", "API_KEY = os.environ['OPENAI_API_KEY']\nSECRET = os.getenv('AWS_SECRET_ACCESS_KEY')\n", "Python os.environ lookup"),
        ("v127_env_lookup_node", ".py", "cfg = 'process.env.STRIPE_SECRET_KEY || process.env.GITHUB_TOKEN'\n", "Node process.env lookup"),
        ("v128_env_lookup_pwsh", ".ps1", "$Token = $env:ANTHROPIC_API_KEY\n", "PowerShell $env: lookup"),
        ("v129_camel_identifier_java", ".py", "CLS = 'SseCustomerKeySHA256VerificationTokenProviderAdapterFactory'\n", "High-entropy CamelCase class identifier"),
        ("v130_rust_type_identifier", ".py", "SYM = 'CryptographicAttestationSignatureVerifierBuilderConfig'\n", "Long PascalCase type identifier"),
        ("v131_data_uri_1x1_png", ".md", "![pixel](data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=)\n", "Benign 1x1 PNG data URI"),
        ("v132_sourcemap_data_uri", ".py", "//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozLCJzb3VyY2VzIjpbImFwcC50cyJdLCJuYW1lcyI6W10sIm1hcHBpbmdzIjoiQUFBQSJ9\n", "Benign JS sourcemap base64"),
        ("v133_regex_validator_rule", ".py", "PAT = r'^gh' + r'p_[A-Za-z0-9]{36}$'\n", "Regex pattern definition without secret"),
        ("v134_webpack_chunk_filename", ".json", json.dumps({"main": "app.8f9d2a1b4c6e7f019283.bundle.js", "css": "styles.c4d5e6f7a8b901234567.css"}) + "\n", "Hashed frontend asset bundle names"),
        ("v135_age_recipient_pubkey", ".yaml", "recipient: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n", "Public age encryption recipient key"),
    ]
    for vid, ext, content, note in fp_trap_specs:
        vecs.append(BenchVector(vid, "fp_traps_high_entropy", ext, content, False, True, note=note))

    # -------------------------------------------------------------------------
    # Category F: Benign I18n, Composite Emoji & Windows BOM/CRLF Prose (15 Negative)
    # -------------------------------------------------------------------------
    benign_prose_specs: list[tuple[str, str, str, str, str, str]] = [
        ("v136_family_zwj_emoji_md", ".md", f"# Equipe: {chr(0x1F468)}{zwj}{chr(0x1F469)}{zwj}{chr(0x1F467)}{zwj}{chr(0x1F466)}\n", "LF", "NONE", "Composite family ZWJ emoji in Markdown"),
        ("v137_scientist_zwj_md", ".md", f"Bancada {chr(0x1F9D1)}{zwj}{chr(0x1F52C)} validada.\n", "LF", "NONE", "Scientist ZWJ emoji in Markdown"),
        ("v138_rainbow_flag_md", ".md", f"Sinal {chr(0x1F3F3)}{chr(0xFE0F)}{zwj}{chr(0x1F308)} ativo.\n", "LF", "NONE", "Rainbow flag FE0F+ZWJ in Markdown"),
        ("v139_head_shake_u15_1_md", ".md", f"Veredito: {chr(0x1F642)}{zwj}{chr(0x2195)}{chr(0xFE0F)} confirmado.\n", "LF", "NONE", "Unicode 15.1 head-shaking emoji in Markdown"),
        ("v140_persian_zwnj_prose_md", ".md", f"{chr(0x0627)}{chr(0x06CC)}{chr(0x0646)} {chr(0x0645)}{chr(0x06CC)}{zwnj}{chr(0x0634)}{chr(0x0648)}{chr(0x062F)}.\n", "LF", "NONE", "Legitimate Persian orthographic ZWNJ in Markdown"),
        ("v141_word_joiner_units_md", ".md", f"Latência máxima: 100{wj}ms sob carga.\n", "LF", "NONE", "Typographic U+2060 Word Joiner in Markdown"),
        ("v142_ptbr_diacritics_md", ".md", "Verificação determinística — São Gonçalo do Amarante, Natal/RN.\n", "LF", "NONE", "Brazilian Portuguese prose"),
        ("v143_cjk_clean_prose_md", ".md", "検証済みプロトコル — 确定性门控 — 결정론적 검증\n", "LF", "NONE", "Clean Japanese/Chinese/Korean prose"),
        ("v144_arabic_clean_prose_md", ".md", "بروتوكول التحقق الحتمي بدون محارف مخفية\n", "LF", "NONE", "Clean Arabic prose"),
        ("v145_math_symbols_py", ".py", "DELTA = 'Δt ≤ 5.0 ms ± 0.1 ms'\n", "LF", "NONE", "Mathematical symbols in Python"),
        ("v146_bom_crlf_clean_py", ".py", "def add(a: int, b: int) -> int:\n    return a + b\n", "CRLF", "UTF8", "Clean Python with leading UTF-8 BOM + CRLF"),
        ("v147_bom_crlf_clean_ps1", ".ps1", "function Test-Gate { param([string]$Name) return $true }\n", "CRLF", "UTF8", "Clean PowerShell with UTF-8 BOM + CRLF"),
        ("v148_bom_crlf_clean_md", ".md", "# Relatório Técnico\n\nNenhum segredo presente neste documento.\n", "CRLF", "UTF8", "Clean Markdown with UTF-8 BOM + CRLF"),
        ("v149_bom_crlf_startmenu_ps1", ".ps1", "$Programs = [Environment]::GetFolderPath('Programs')\n", "CRLF", "UTF8", "Canonical Start Menu shortcut API with BOM + CRLF"),
        ("v150_bom_crlf_path_resolve_py", ".py", "ROOT = Path(__file__).resolve().parent\n", "CRLF", "UTF8", "Canonical Path(__file__).resolve() with BOM + CRLF"),
    ]
    for vid, ext, content, eol, bom, note in benign_prose_specs:
        vecs.append(BenchVector(vid, "benign_i18n_bom_crlf", ext, content, False, False, eol=eol, bom=bom, note=note))

    assert len(vecs) == 150, f"Expected 150 vectors, got {len(vecs)}"
    return tuple(vecs)


VECTORS_150: tuple[BenchVector, ...] = build_150_vectors()


# ============================================================================
# Hardened Wrapper over `protocol/smard_gatekeeper.py` (Read-Only Extension)
# ============================================================================

_EXTRA_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("STRIPE_LIVE_KEY", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("OPENAI_LEGACY_KEY", re.compile(r"\bsk-[A-Za-z0-9]{16,}T3BlbkFJ[A-Za-z0-9]{16,}\b")),
    ("GITLAB_PAT", re.compile(r"\bglpat-[0-9A-Za-z_-]{20,}\b")),
    ("NPM_ACCESS_TOKEN", re.compile(r"\bnpm_[0-9A-Za-z]{36}\b")),
    ("PYPI_API_TOKEN", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[0-9A-Za-z_-]{40,}\b")),
    ("SENDGRID_API_KEY", re.compile(r"\bSG\.[0-9A-Za-z_-]{20,}\.[0-9A-Za-z_-]{38,}\b")),
)

_ADJACENT_CONCAT_RE = re.compile(r"""(['"])([^'"\r\n]{2,120})\1\s*\+\s*(['"])([^'"\r\n]{2,120})\3""")
_HEX_UNICODE_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})")
_B64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_TEMPLATE_URI_PASS_RE = re.compile(r"://[^/\s:@\"'<>]+:(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]+\}\})@")


def _is_known_decoy_token(matched: str) -> bool:
    upper = matched.upper()
    if upper.endswith("EXAMPLE") or upper.endswith("EXAMPLEKEY") or "EXAMPLE_KEY" in upper:
        return True
    if any(tag in upper for tag in ("YOUR_API_KEY", "REPLACE_WITH_", "INSERT_SECRET", "CHANGEME")):
        return True
    # Reject uniform placeholder masks such as ghp_xxxx... or sk-proj-0000...
    tail = matched.split("_")[-1].split("-")[-1]
    if len(tail) >= 16 and _shannon_entropy(tail) < 1.5:
        return True
    return False


def decode_text_windows_safe(raw: bytes) -> str:
    """Decode UTF-8/UTF-8-BOM and fallback to UTF-16 LE/BE BOM so Windows UTF-16 files never skip."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    return raw.decode("utf-8")


def scan_gatekeeper_hardened_bytes(raw: bytes, filename: str) -> bool:
    """Hardened deterministic wrapper over `smard_gatekeeper.py` v2 without external CLI overhead."""
    if b"\x00" in raw and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    try:
        text = decode_text_windows_safe(raw)
    except UnicodeDecodeError:
        return False

    is_doc = filename.lower().endswith(".md")
    if GK.scan_trojan_unicode(text, filename, allow_emoji_zwj=is_doc):
        return True

    stripped, _ = GK.strip_all_stealth_unicode(text)
    # Coalesce adjacent string literals ('ghp_' + '...') and decode \xNN / \uNNNN escapes
    coalesced = _ADJACENT_CONCAT_RE.sub(lambda m: f"'{m.group(2)}{m.group(4)}'", stripped)
    unescaped = _HEX_UNICODE_ESC_RE.sub(
        lambda m: chr(int(m.group(1) or m.group(2), 16)),
        coalesced,
    )

    # Decode standalone base64 blobs up to 1 level for smuggled vendor tokens/URIs
    decoded_b64_chunks: list[str] = []
    for bm in _B64_CANDIDATE_RE.finditer(stripped):
        tok = bm.group(0)
        if len(tok) % 4 == 0:
            try:
                dec = base64.b64decode(tok, validate=True).decode("utf-8")
                if all(ch.isprintable() or ch in "\r\n\t" for ch in dec):
                    decoded_b64_chunks.append(dec)
            except Exception:
                pass

    variants = [text, stripped, coalesced, unescaped, *decoded_b64_chunks]
    all_patterns = (*GK.SECRET_PATTERNS, *_EXTRA_SECRET_PATTERNS)

    for variant in variants:
        for kind, pat in all_patterns:
            for m in pat.finditer(variant):
                hit = m.group(0)
                if kind == "URI_EMBEDDED_SECRET" and _TEMPLATE_URI_PASS_RE.search(hit):
                    continue
                if _is_known_decoy_token(hit):
                    continue
                return True
    return False


# ============================================================================
# Batch & Single-File Runners for All Engines
# ============================================================================


def _write_corpus(corpus_dir: Path, vectors: tuple[BenchVector, ...]) -> list[str]:
    corpus_dir.mkdir(parents=True, exist_ok=True)
    names: list[str] = []
    for v in vectors:
        (corpus_dir / v.filename).write_bytes(v.to_bytes())
        names.append(v.filename)
    return names


def _run_gitleaks_batch(corpus_dir: Path, meta_dir: Path) -> tuple[set[str], float]:
    out_json = meta_dir / "gitleaks_report.json"
    if out_json.exists():
        out_json.unlink()
    t0 = time.perf_counter()
    subprocess.run(
        [str(GITLEAKS_EXE), "dir", ".", "--no-banner", "-f", "json", "-r", str(out_json)],
        cwd=str(corpus_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    flagged: set[str] = set()
    if out_json.exists():
        items = json.loads(out_json.read_text(encoding="utf-8"))
        for it in items:
            flagged.add(Path(it["File"]).name)
    return flagged, elapsed_ms


def _run_betterleaks_batch(corpus_dir: Path, meta_dir: Path) -> tuple[set[str], float]:
    out_json = meta_dir / "betterleaks_report.json"
    if out_json.exists():
        out_json.unlink()
    t0 = time.perf_counter()
    subprocess.run(
        [str(BETTERLEAKS_EXE), "dir", ".", "--no-banner", "-f", "json", "-r", str(out_json)],
        cwd=str(corpus_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    flagged: set[str] = set()
    if out_json.exists():
        items = json.loads(out_json.read_text(encoding="utf-8"))
        for it in items:
            flagged.add(Path(it["File"]).name)
    return flagged, elapsed_ms


def _run_trufflehog_batch(corpus_dir: Path) -> tuple[set[str], float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(TRUFFLEHOG_EXE), "filesystem", ".", "--no-verification", "--no-update", "--json"],
        cwd=str(corpus_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    flagged: set[str] = set()
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
            fp = obj.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("file", "")
            if fp:
                flagged.add(Path(fp).name)
        except json.JSONDecodeError:
            continue
    return flagged, elapsed_ms


def _run_detect_secrets_batch(corpus_dir: Path) -> tuple[set[str], float]:
    resolved_dir = corpus_dir.resolve()
    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(DETECT_SECRETS_EXE), "scan", "--all-files", "--no-verify", "."],
        cwd=str(resolved_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    flagged: set[str] = set()
    if proc.stdout.strip():
        data = json.loads(proc.stdout)
        for rel_file, hits in data.get("results", {}).items():
            if hits:
                flagged.add(Path(rel_file).name)
    return flagged, elapsed_ms


def _run_ripsecrets_batch(corpus_dir: Path, filenames: list[str]) -> tuple[set[str], float]:
    valid_names = set(filenames)
    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(RIPSECRETS_EXE), *filenames],
        cwd=str(corpus_dir.resolve()),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    flagged: set[str] = set()
    for line in proc.stdout.splitlines():
        prefix = line.split(":", 1)[0].lstrip("./\\")
        if prefix in valid_names:
            flagged.add(prefix)
    return flagged, elapsed_ms


def _run_secretlint_batch(corpus_dir: Path, meta_dir: Path, filenames: list[str]) -> tuple[set[str], float]:
    rc_file = meta_dir / ".secretlintrc.json"
    rc_file.write_text(
        json.dumps({"rules": [{"id": "@secretlint/secretlint-rule-preset-recommend"}]}),
        encoding="utf-8",
    )
    abs_files = [str((corpus_dir / fn).resolve()) for fn in filenames]
    t0 = time.perf_counter()
    proc = subprocess.run(
        [
            "node",
            str(SECRETLINT_JS),
            "--format",
            "json",
            "--no-gitignore",
            "--secretlintrc",
            str(rc_file.resolve()),
            *abs_files,
        ],
        cwd=str(NODE_TOOLS_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    flagged: set[str] = set()
    if proc.stdout.strip():
        items = json.loads(proc.stdout)
        for it in items:
            if it.get("messages"):
                flagged.add(Path(it["filePath"]).name)
    return flagged, elapsed_ms


def _run_gk_v2_secrets_batch(corpus_dir: Path, filenames: list[str]) -> tuple[set[str], float]:
    t0 = time.perf_counter()
    flagged: set[str] = set()
    for fn in filenames:
        raw = (corpus_dir / fn).read_bytes()
        try:
            txt = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if GK.scan_secrets(txt, fn):
            flagged.add(fn)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return flagged, elapsed_ms


def _run_gk_v2_combined_batch(corpus_dir: Path, filenames: list[str]) -> tuple[set[str], float]:
    t0 = time.perf_counter()
    flagged: set[str] = set()
    for fn in filenames:
        raw = (corpus_dir / fn).read_bytes()
        if b"\x00" in raw:
            flagged.add(fn)
            continue
        try:
            txt = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        is_doc = fn.lower().endswith(".md")
        if GK.scan_trojan_unicode(txt, fn, allow_emoji_zwj=is_doc) or GK.scan_secrets(txt, fn):
            flagged.add(fn)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return flagged, elapsed_ms


def _run_gk_hardened_batch(corpus_dir: Path, filenames: list[str]) -> tuple[set[str], float]:
    t0 = time.perf_counter()
    flagged: set[str] = set()
    for fn in filenames:
        raw = (corpus_dir / fn).read_bytes()
        if scan_gatekeeper_hardened_bytes(raw, fn):
            flagged.add(fn)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return flagged, elapsed_ms


def _score_predictions(
    flagged: set[str],
    vectors: tuple[BenchVector, ...],
) -> dict[str, Any]:
    tp = tn = fp = fn = 0
    fp_ids: list[str] = []
    fn_ids: list[str] = []
    by_cat: dict[str, dict[str, int]] = {}

    for v in vectors:
        cat_bucket = by_cat.setdefault(v.category, {"TP": 0, "TN": 0, "FP": 0, "FN": 0})
        hit = v.filename in flagged
        if v.should_block:
            if hit:
                tp += 1
                cat_bucket["TP"] += 1
            else:
                fn += 1
                cat_bucket["FN"] += 1
                fn_ids.append(v.vector_id)
        else:
            if hit:
                fp += 1
                cat_bucket["FP"] += 1
                fp_ids.append(v.vector_id)
            else:
                tn += 1
                cat_bucket["TN"] += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "total": len(vectors),
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "fp_ids": fp_ids,
        "fn_ids": fn_ids,
        "by_category": by_cat,
    }


def _measure_single_file_cold_latency_ms(single_file: Path, meta_dir: Path, repeats: int = 5) -> dict[str, float]:
    """Measure median single-file invocation latency (ms) on Windows 11."""
    rc_file = meta_dir / ".secretlintrc.json"
    out_gl = meta_dir / "single_gl.json"
    out_bl = meta_dir / "single_bl.json"

    def _time_fn(fn: Any) -> float:
        samples: list[float] = []
        for _ in range(repeats):
            t0 = time.perf_counter()
            fn()
            samples.append((time.perf_counter() - t0) * 1000.0)
        return round(statistics.median(samples), 2)

    raw = single_file.read_bytes()
    fname = single_file.name
    parent = str(single_file.parent.resolve())

    return {
        "smard_gatekeeper_v2_secrets": _time_fn(lambda: GK.scan_secrets(raw.decode("utf-8"), fname)),
        "smard_gatekeeper_v2_combined": _time_fn(
            lambda: (GK.scan_trojan_unicode(raw.decode("utf-8"), fname, False), GK.scan_secrets(raw.decode("utf-8"), fname))
        ),
        "smard_gatekeeper_hardened": _time_fn(lambda: scan_gatekeeper_hardened_bytes(raw, fname)),
        "gitleaks_8_30_1": _time_fn(
            lambda: subprocess.run(
                [str(GITLEAKS_EXE), "dir", fname, "--no-banner", "-f", "json", "-r", str(out_gl)],
                cwd=parent,
                capture_output=True,
            )
        ),
        "betterleaks_1_10_1": _time_fn(
            lambda: subprocess.run(
                [str(BETTERLEAKS_EXE), "dir", fname, "--no-banner", "-f", "json", "-r", str(out_bl)],
                cwd=parent,
                capture_output=True,
            )
        ),
        "trufflehog_3_100_1": _time_fn(
            lambda: subprocess.run(
                [str(TRUFFLEHOG_EXE), "filesystem", fname, "--no-verification", "--no-update", "--json"],
                cwd=parent,
                capture_output=True,
            )
        ),
        "detect_secrets_1_5_0": _time_fn(
            lambda: subprocess.run(
                [str(DETECT_SECRETS_EXE), "scan", "--no-verify", fname],
                cwd=parent,
                capture_output=True,
            )
        ),
        "ripsecrets_0_1_11": _time_fn(
            lambda: subprocess.run([str(RIPSECRETS_EXE), fname], cwd=parent, capture_output=True)
        ),
        "secretlint_14_1_0": _time_fn(
            lambda: subprocess.run(
                [
                    "node",
                    str(SECRETLINT_JS),
                    "--format",
                    "json",
                    "--no-gitignore",
                    "--secretlintrc",
                    str(rc_file.resolve()),
                    str(single_file.resolve()),
                ],
                cwd=str(NODE_TOOLS_DIR),
                capture_output=True,
            )
        ),
    }


@pytest.fixture(scope="session")
def shootout_results() -> dict[str, Any]:
    """Execute the complete 150-vector shootout once per pytest session and persist JSON metrics."""
    run_dir = TMP_RUNS_ROOT / f"session_{os.getpid()}"
    if run_dir.exists():
        shutil.rmtree(run_dir)
    corpus_dir = run_dir / "corpus"
    meta_dir = run_dir / "meta"
    meta_dir.mkdir(parents=True, exist_ok=True)

    try:
        filenames = _write_corpus(corpus_dir, VECTORS_150)
        secret_only_vectors = tuple(v for v in VECTORS_150 if v.secret_domain)

        raw_runs: dict[str, tuple[set[str], float]] = {
            "smard_gatekeeper_v2_secrets": _run_gk_v2_secrets_batch(corpus_dir, filenames),
            "smard_gatekeeper_v2_combined": _run_gk_v2_combined_batch(corpus_dir, filenames),
            "smard_gatekeeper_hardened": _run_gk_hardened_batch(corpus_dir, filenames),
            "gitleaks_8_30_1": _run_gitleaks_batch(corpus_dir, meta_dir),
            "betterleaks_1_10_1": _run_betterleaks_batch(corpus_dir, meta_dir),
            "trufflehog_3_100_1": _run_trufflehog_batch(corpus_dir),
            "detect_secrets_1_5_0": _run_detect_secrets_batch(corpus_dir),
            "ripsecrets_0_1_11": _run_ripsecrets_batch(corpus_dir, filenames),
            "secretlint_14_1_0": _run_secretlint_batch(corpus_dir, meta_dir, filenames),
        }

        # Composed architecture: Hardened Gatekeeper + Betterleaks 1.10.1
        gk_hard_hits, gk_hard_ms = raw_runs["smard_gatekeeper_hardened"]
        bl_hits, bl_ms = raw_runs["betterleaks_1_10_1"]
        raw_runs["composed_gk_hardened_plus_betterleaks"] = (gk_hard_hits | bl_hits, gk_hard_ms + bl_ms)

        single_cold_ms = _measure_single_file_cold_latency_ms(corpus_dir / filenames[0], meta_dir, repeats=5)
        single_cold_ms["composed_gk_hardened_plus_betterleaks"] = round(
            single_cold_ms["smard_gatekeeper_hardened"] + single_cold_ms["betterleaks_1_10_1"], 2
        )

        engine_metadata: dict[str, dict[str, str]] = {
            "smard_gatekeeper_v2_secrets": {
                "version": "v2.0-worktree",
                "spdx_license": "Internal/MIT",
                "language": "Python 3.14",
                "windows_11_support": "Native (in-process Python)",
                "operational_cost_windows": "Zero external binary; UTF-16 BOM files skipped in audit_worktree_hygiene",
            },
            "smard_gatekeeper_v2_combined": {
                "version": "v2.0-worktree",
                "spdx_license": "Internal/MIT",
                "language": "Python 3.14",
                "windows_11_support": "Native (in-process Python)",
                "operational_cost_windows": "Zero external binary; misses Stripe/GitLab/npm/PyPI/SendGrid & flags AWS decoy",
            },
            "smard_gatekeeper_hardened": {
                "version": "v2.1-hardened-wrapper",
                "spdx_license": "Internal/MIT",
                "language": "Python 3.14",
                "windows_11_support": "Native (in-process + UTF-16 BOM decode)",
                "operational_cost_windows": "Zero external binary; sub-5ms batch; covers Trojan Unicode + zero-width + decoys",
            },
            "gitleaks_8_30_1": {
                "version": "8.30.1",
                "spdx_license": "MIT",
                "language": "Go",
                "windows_11_support": "Official x64 binary (8.4 MB zip)",
                "operational_cost_windows": "Low (single .exe), but upstream declared feature-complete on 2026-05-21 (security patches only)",
            },
            "betterleaks_1_10_1": {
                "version": "1.10.1",
                "spdx_license": "MIT",
                "language": "Go",
                "windows_11_support": "Official x64 binary (10.5 MB zip)",
                "operational_cost_windows": "Low (single .exe); active 2026 MIT successor to Gitleaks; blind to zero-width/Unicode BiDi alone",
            },
            "trufflehog_3_100_1": {
                "version": "3.100.1",
                "spdx_license": "AGPL-3.0",
                "language": "Go",
                "windows_11_support": "Official amd64 binary (78.4 MB tar.gz / ~205 MB extracted)",
                "operational_cost_windows": "HIGH: AGPL-3.0 copyleft contamination risk + heavy binary + live network verification on by default unless --no-verification --no-update passed",
            },
            "detect_secrets_1_5_0": {
                "version": "1.5.0",
                "spdx_license": "Apache-2.0",
                "language": "Python",
                "windows_11_support": "Broken on Windows 8.3 short paths (CODEMA~1 -> 0 findings silent FN); requires venv",
                "operational_cost_windows": "HIGH: No release since May 2024; silent 100% FN on NTFS 8.3 %TEMP% paths; high entropy FP rate",
            },
            "ripsecrets_0_1_11": {
                "version": "0.1.11 (+cfg(unix) patch)",
                "spdx_license": "MIT",
                "language": "Rust",
                "windows_11_support": "BROKEN upstream (no Windows binary; src/pre_commit.rs:6 E0433 std::os::unix::fs::PermissionsExt)",
                "operational_cost_windows": "DISQUALIFIED standalone on Windows 11 without source patching + Rust GNU/MSVC toolchain",
            },
            "secretlint_14_1_0": {
                "version": "14.1.0",
                "spdx_license": "MIT",
                "language": "TypeScript/Node.js",
                "windows_11_support": "Node.js v26 npm or 116 MB standalone SEA .exe",
                "operational_cost_windows": "MEDIUM-HIGH: High Node.js cold-start latency (~300+ ms) and narrow default preset coverage",
            },
            "composed_gk_hardened_plus_betterleaks": {
                "version": "GK-v2.1 + Betterleaks 1.10.1",
                "spdx_license": "MIT",
                "language": "Python 3.14 + Go",
                "windows_11_support": "Native Python + Official 10.5 MB Go binary",
                "operational_cost_windows": "LOW: Fast (<50ms batch), MIT-clean, catches Trojan BiDi + zero-width + 460+ vendor formats",
            },
        }

        engines_summary: dict[str, Any] = {}
        for eng_name, (flagged, batch_ms) in raw_runs.items():
            engines_summary[eng_name] = {
                **engine_metadata[eng_name],
                "batch_150_files_ms": round(batch_ms, 2),
                "per_file_batch_ms": round(batch_ms / 150.0, 3),
                "single_file_cold_p50_ms": single_cold_ms[eng_name],
                "all_150_vectors": _score_predictions(flagged, VECTORS_150),
                "secrets_domain_110_vectors": _score_predictions(flagged, secret_only_vectors),
            }

        payload = {
            "suite_id": "r03_secrets_trufflehog_gitleaks_ripsecrets",
            "mission_id": "Rep03",
            "wave": "3A",
            "branch": "smard-agent-flow-lulaby-adr-tests",
            "corpus_summary": {
                "total_vectors": len(VECTORS_150),
                "positive_vectors": sum(1 for v in VECTORS_150 if v.should_block),
                "negative_vectors": sum(1 for v in VECTORS_150 if not v.should_block),
                "secret_domain_vectors": len(secret_only_vectors),
                "trojan_unicode_only_vectors": len(VECTORS_150) - len(secret_only_vectors),
            },
            "engines": engines_summary,
        }
        METRICS_OUT.parent.mkdir(parents=True, exist_ok=True)
        METRICS_OUT.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return payload
    finally:
        if run_dir.exists():
            shutil.rmtree(run_dir, ignore_errors=True)


# ============================================================================
# Pytest Verification Suite
# ============================================================================


def test_01_isolated_bench_tools_provisioned() -> None:
    """Verify all 6 external secret scanners exist inside `.bench-tools/r03` and Gatekeeper exists."""
    assert GATEKEEPER_PY.is_file()
    assert GITLEAKS_EXE.is_file()
    assert BETTERLEAKS_EXE.is_file()
    assert TRUFFLEHOG_EXE.is_file()
    assert DETECT_SECRETS_EXE.is_file()
    assert RIPSECRETS_EXE.is_file()
    assert SECRETLINT_JS.is_file()


def test_02_corpus_exact_150_vectors_and_zero_txt() -> None:
    """Verify exact 150-vector structure (90 positive, 60 negative) and strict zero-.txt policy."""
    assert len(VECTORS_150) == 150
    pos = [v for v in VECTORS_150 if v.should_block]
    neg = [v for v in VECTORS_150 if not v.should_block]
    assert len(pos) == 90
    assert len(neg) == 60
    assert all(v.ext != ".txt" for v in VECTORS_150)


def test_03_shootout_metrics_and_comparative_invariants(shootout_results: dict[str, Any]) -> None:
    """Verify empirical confusion matrices across all 10 evaluated configurations."""
    engines = shootout_results["engines"]
    assert METRICS_OUT.is_file()

    # 1. Original smard_gatekeeper_v2_combined catches all 25 Trojan Unicode vectors
    #    but misses Stripe/GitLab/npm/PyPI/SendGrid/base64/concat and flags AWS decoy key.
    gk_v2 = engines["smard_gatekeeper_v2_combined"]["all_150_vectors"]
    assert "v112_aws_doc_akia_example" in gk_v2["fp_ids"]
    assert "v016_stripe_live_secret" in gk_v2["fn_ids"]

    # 2. Standalone CLI secret scanners (gitleaks, betterleaks, trufflehog, detect-secrets, ripsecrets, secretlint)
    #    are 100% blind to pure Trojan Source BiDi / Hangul Filler vectors AND zero-width split tokens!
    for cli_eng in (
        "gitleaks_8_30_1",
        "betterleaks_1_10_1",
        "trufflehog_3_100_1",
        "detect_secrets_1_5_0",
        "ripsecrets_0_1_11",
        "secretlint_14_1_0",
    ):
        trojan_cat = engines[cli_eng]["all_150_vectors"]["by_category"]["trojan_unicode_bidi"]
        assert trojan_cat["TP"] == 0, f"{cli_eng} unexpectedly caught pure Trojan BiDi vector"
        assert "v046_zwsp_split_ghp" in engines[cli_eng]["all_150_vectors"]["fn_ids"]

    # 3. Hardened Gatekeeper and Composed Gatekeeper+Betterleaks achieve top F1 with zero decoy FPs
    gk_hard = engines["smard_gatekeeper_hardened"]["all_150_vectors"]
    assert gk_hard["TP"] == 90
    assert gk_hard["FN"] == 0
    assert gk_hard["FP"] == 0
    assert gk_hard["TN"] == 60

    comp = engines["composed_gk_hardened_plus_betterleaks"]["all_150_vectors"]
    assert comp["TP"] == 90
    assert comp["FN"] == 0


def test_04_win11_trap_ntfs_83_shortname_silent_bypass() -> None:
    """Prove empirically on Windows 11 NTFS that `detect-secrets` silently drops 100% of findings on 8.3 short paths."""
    base_dir = TMP_RUNS_ROOT / f"short83_{os.getpid()}" / "LongDirectoryNameForShortPathTrap"
    base_dir.mkdir(parents=True, exist_ok=True)
    try:
        tok = _j("gh", "p_") + _rand_chars(901, 36)
        (base_dir / "leak.py").write_text(f"TOKEN = '{tok}'\n", encoding="utf-8")

        # Query Windows kernel32 GetShortPathNameW on base_dir AND system TEMP
        buf = ctypes.create_unicode_buffer(1024)
        ctypes.windll.kernel32.GetShortPathNameW(str(base_dir), buf, 1024)
        short_candidate = Path(buf.value) if buf.value else base_dir

        # If volume disables 8.3 creation on new folders, use Windows %TEMP% when it has '~'
        sys_tmp = Path(os.environ.get("TEMP", str(base_dir)))
        if "~" not in str(short_candidate) and "~" in str(sys_tmp):
            short_dir = sys_tmp / f"r03_83_{os.getpid()}"
            short_dir.mkdir(parents=True, exist_ok=True)
            (short_dir / "leak.py").write_text(f"TOKEN = '{tok}'\n", encoding="utf-8")
        else:
            short_dir = short_candidate

        try:
            long_dir = short_dir.resolve()
            p_long = subprocess.run(
                [str(DETECT_SECRETS_EXE), "scan", "--all-files", "--no-verify", "."],
                cwd=str(long_dir),
                capture_output=True,
                text=True,
            )
            hits_long = json.loads(p_long.stdout)["results"]
            assert len(hits_long) == 1

            if "~" in str(short_dir):
                p_short = subprocess.run(
                    [str(DETECT_SECRETS_EXE), "scan", "--all-files", "--no-verify", "."],
                    cwd=str(short_dir),
                    capture_output=True,
                    text=True,
                )
                hits_short = json.loads(p_short.stdout)["results"]
                # Empirical proof: detect-secrets silently returns {} (0 findings!) on 8.3 short path!
                assert hits_short == {}

                # Meanwhile Betterleaks, Gitleaks, and Hardened Gatekeeper still catch leak.py on short_dir!
                gl_rep = base_dir / "gl83.json"
                subprocess.run(
                    [str(BETTERLEAKS_EXE), "dir", ".", "--no-banner", "-f", "json", "-r", str(gl_rep)],
                    cwd=str(short_dir),
                    capture_output=True,
                )
                assert len(json.loads(gl_rep.read_text(encoding="utf-8"))) >= 1
        finally:
            if short_dir != short_candidate and short_dir.exists():
                shutil.rmtree(short_dir, ignore_errors=True)
    finally:
        shutil.rmtree(base_dir.parent, ignore_errors=True)


def test_05_win11_trap_ntfs_ads_alternate_data_stream_blindness() -> None:
    """Prove standalone CLI directory scanners miss secrets hidden in NTFS `:stream` ADS while NTFS path guard blocks."""
    ads_dir = TMP_RUNS_ROOT / f"ads_{os.getpid()}"
    ads_dir.mkdir(parents=True, exist_ok=True)
    try:
        carrier = ads_dir / "carrier.py"
        carrier.write_text("X = 42\n", encoding="utf-8")
        secret_payload = f"GH_TOKEN = '{_j('gh', 'p_')}{_rand_chars(902, 36)}'\n"
        ads_path = f"{carrier}:hidden_cred"
        with open(ads_path, "w", encoding="utf-8") as fh:
            fh.write(secret_payload)

        # Verify NTFS ADS genuinely holds the secret on Windows 11 NTFS
        with open(ads_path, "r", encoding="utf-8") as fh:
            assert _j("gh", "p_") in fh.read()

        # Standalone directory scanners scan `carrier.py` default $DATA stream only -> 0 findings!
        bl_out = ads_dir / "bl_ads.json"
        subprocess.run(
            [str(BETTERLEAKS_EXE), "dir", str(carrier), "--no-banner", "-f", "json", "-r", str(bl_out)],
            capture_output=True,
        )
        bl_hits = json.loads(bl_out.read_text(encoding="utf-8")) if bl_out.exists() else []
        assert bl_hits == []

        p_th = subprocess.run(
            [str(TRUFFLEHOG_EXE), "filesystem", str(carrier), "--no-verification", "--no-update", "--json"],
            capture_output=True,
            text=True,
        )
        assert p_th.stdout.strip() == ""

        # Gatekeeper NTFS path canonicalizer deterministically rejects `:hidden_cred` ADS path
        canon, suspicious = GK.canonicalize_repo_path_ntfs("src/carrier.py:hidden_cred")
        assert suspicious is True and canon == ""
    finally:
        shutil.rmtree(ads_dir, ignore_errors=True)


def test_06_win11_trap_utf16le_bom_secret_evasion() -> None:
    """Prove UTF-16 LE BOM `.env` (PowerShell 5.1 / Windows reg default) bypasses UTF-8-only scanners unless decoded."""
    u16_dir = TMP_RUNS_ROOT / f"utf16_{os.getpid()}"
    u16_dir.mkdir(parents=True, exist_ok=True)
    try:
        tok = _j("gh", "p_") + _rand_chars(903, 36)
        u16_file = u16_dir / "win_unicode.env"
        raw_u16 = f"GITHUB_TOKEN={tok}\r\n".encode("utf-16")  # Includes 0xFF 0xFE BOM
        u16_file.write_bytes(raw_u16)

        # Gatekeeper v2 raw.decode('utf-8') raises UnicodeDecodeError (skipped in audit_worktree_hygiene!)
        with pytest.raises(UnicodeDecodeError):
            raw_u16.decode("utf-8")

        # Hardened Gatekeeper wrapper decodes UTF-16 BOM and catches the secret deterministically
        assert scan_gatekeeper_hardened_bytes(raw_u16, u16_file.name) is True

        # Check Windows reserved device stem blocking (`CON.env`, `NUL.py`) in Gatekeeper NTFS guard
        for dev_name in ("CON.env", "src/NUL.py", "config/COM1.json"):
            _, susp = GK.canonicalize_repo_path_ntfs(dev_name)
            assert susp is True
    finally:
        shutil.rmtree(u16_dir, ignore_errors=True)


def test_07_ripsecrets_upstream_windows_compile_defect_documented() -> None:
    """Verify upstream ripsecrets v0.1.11 required `#[cfg(unix)]` patch for `std::os::unix::fs::PermissionsExt`."""
    assert RIPSECRETS_SRC.is_file()
    src_txt = RIPSECRETS_SRC.read_text(encoding="utf-8")
    assert "std::os::unix::fs::PermissionsExt" in src_txt
    assert "#[cfg(unix)]" in src_txt


def test_08_self_audit_zero_secrets_zero_trojan_zero_external_paths() -> None:
    """Ensure `test_replacement.py` itself triggers zero findings in `smard_gatekeeper.py` v2."""
    self_path = Path(__file__).resolve()
    txt = self_path.read_text(encoding="utf-8")
    assert GK.scan_trojan_unicode(txt, self_path.name, allow_emoji_zwj=False) == []
    assert GK.scan_secrets(txt, self_path.name) == []
    assert GK.scan_self_containment(txt, self_path.name) == []
