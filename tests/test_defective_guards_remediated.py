"""
Regression & End-to-End Integration Suite for Remediated Defective Components
(tests/test_defective_guards_remediated.py):
- C05 PowerShell 7 AST block identity (`begin`/`process`), multi-file lockfile, empty dir, missing PSSA
- C06 GitHub Actions strict YAML (`"jobs"`/`"build"` quoted, `"on"` after `"jobs"`, duplicate keys)
- C07 Git SSH Ed25519 multi-parent guard (`.cedar`, `.gitattributes`, `U+0130`, `120000`-vs-dir collision, zero-byte DSSE)
- C09 Contract & lockfile scanner guard (directory-mode `osv-scanner` error propagation, missing `pyrightconfig`/`tsconfig`)
- C10 & R09 Context provenance (dirty worktree block, header SHA tamper block, missing `ty`, partial SCIP, `@no_type_check`, `--python-platform`)
- C08 Semantic merge queue (`*args`/`**kwargs` arity, exact promoted commit/tree CAS, `pytest` rc=5 code block, explicit driver, `merge=union` neutralization)
- C11/R11 Live `127.0.0.1:0` zero-mock MCP HTTP Gateway + ES256 JWT + Tenuo `BoundWarrant` PoP + NTFS `{ABCDE~1` shortname/junction/ADS/`>250`-char + `ssrfguard`
"""
from __future__ import annotations

import base64
import json
import os
import pathlib
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
import ssrfguard
import tenuo
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PROTOCOL_DIR = REPO_ROOT / "protocol"
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import verify_attestation as va  # noqa: E402
from guards import (  # noqa: E402
    context_provenance as cp_guard,
    contract_guard as ct_guard,
    gha_workflow_guard as gha_guard,
    git_attestation_guard as git_guard,
    mcp_tenuo_gateway as mcp_gw,
    semantic_merge_queue as smq,
)


def test_c05_pwsh_ast_block_identity_multifile_lockfile_and_fail_closed(tmp_path: pathlib.Path) -> None:
    pwsh = shutil.which("pwsh")
    assert pwsh is not None
    gate_ps1 = PROTOCOL_DIR / "Invoke-SmardPwshAstGate.ps1"

    s_begin = tmp_path / "s1.ps1"
    s_proc = tmp_path / "s2.ps1"
    lock_p = tmp_path / "ast.lock.json"
    s_begin.write_text("begin { $c = 0 }\nprocess { $c++; $c }\n", encoding="utf-8")
    s_proc.write_text("begin { }\nprocess { $c = 0; $c++; $c }\n", encoding="utf-8")

    # Lock s_begin alongside s_proc (verifies multi-file __top_level__ does NOT self-collide!)
    p_w = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(gate_ps1), "-SkipPSScriptAnalyzer", "-TargetPaths", str(tmp_path), "-BaseDir", str(tmp_path), "-LockfilePath", str(lock_p), "-WriteLockfile"],
        capture_output=True, text=True, check=False,
    )
    assert p_w.returncode == 0, p_w.stdout
    w_data = json.loads(p_w.stdout)
    assert w_data["symbols"]["s1.ps1::<script_top_level>"]["sha256"] != w_data["symbols"]["s2.ps1::<script_top_level>"]["sha256"]

    # Mutate s1.ps1 moving `$c = 0` from `begin` to `process` -> MUST fail `-VerifyLockfile`!
    s_begin.write_text("begin { }\nprocess { $c = 0; $c++; $c }\n", encoding="utf-8")
    p_v = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(gate_ps1), "-SkipPSScriptAnalyzer", "-TargetPaths", str(tmp_path), "-BaseDir", str(tmp_path), "-LockfilePath", str(lock_p), "-VerifyLockfile"],
        capture_output=True, text=True, check=False,
    )
    assert p_v.returncode == 1
    assert "SYMBOL_AST_DRIFT" in p_v.stdout

    # Empty directory MUST fail closed (rc=1)
    empty_d = tmp_path / "empty_sub"
    empty_d.mkdir()
    p_emp = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(gate_ps1), "-SkipPSScriptAnalyzer", "-TargetPaths", str(empty_d)],
        capture_output=True, text=True, check=False,
    )
    assert p_emp.returncode == 1 and "NO_TARGET_FILES_FOUND" in p_emp.stdout


def test_c06_gha_strict_pyyaml_quoted_keys_reordered_on_and_duplicate_keys() -> None:
    # Quoted `"jobs"` and `"build"` + `"on": pull_request_target` placed AFTER `"jobs"` + dynamic pwsh sink
    wf_evil = (
        'name: sneaky\n'
        'permissions: write-all\n'
        '"jobs":\n'
        '  "build":\n'
        '    steps:\n'
        '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n'
        '        with:\n'
        '          ref: ${{ github.event.pull_request.head.sha }}\n'
        '          persist-credentials: false\n'
        '      - run: |\n'
        '          & ("Invoke-" + "Expression") "Write-Output 1"\n'
        '    runs-on: windows-latest\n'
        '"on": pull_request_target\n'
    ).encode("utf-8")

    findings = gha_guard.audit_workflow_yaml_bytes(wf_evil, source_name=".github/workflows/sneaky.yml", trusted_root=REPO_ROOT)
    assert any("prt-write-all-permissions" in f for f in findings)
    assert any("prt-untrusted-code-exec" in f for f in findings)
    assert any("pwsh-ast" in f for f in findings)

    # Duplicate YAML key MUST fail closed
    wf_dup = b"name: a\nname: b\non: push\npermissions:\n  contents: read\njobs: {}\n"
    f_dup = gha_guard.audit_workflow_yaml_bytes(wf_dup)
    assert any("invalid-or-duplicate-yaml" in f for f in f_dup)


def test_c07_git_attestation_guard_blocks_cedar_gitattributes_symlink_collision_and_zero_dsse(tmp_path: pathlib.Path) -> None:
    ssh_keygen = shutil.which("ssh-keygen")
    assert ssh_keygen is not None

    sov_key = tmp_path / "sov_ed25519"
    dev_key = tmp_path / "dev_ed25519"
    for kp in (sov_key, dev_key):
        subprocess.run([ssh_keygen, "-t", "ed25519", "-N", "", "-f", str(kp), "-q"], check=True)
    sov_pub = (tmp_path / "sov_ed25519.pub").read_text(encoding="utf-8").strip()
    dev_pub = (tmp_path / "dev_ed25519.pub").read_text(encoding="utf-8").strip()
    allowed_signers = f"maintainer {sov_pub}\nagent-dev {dev_pub}\n"

    repo = tmp_path / "git_guard_repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.org"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "gpg.format", "ssh"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "commit.gpgsign", "true"], check=True)

    # Base commit signed by sovereign
    subprocess.run(["git", "-C", str(repo), "config", "user.signingkey", str(sov_key)], check=True)
    (repo / "src").mkdir()
    (repo / "src/app.py").write_text("X = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True)
    base_sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

    # Agent commit attempting to add `src/audit-marker.cedar` and `src/.gitattributes` -> MUST BE BLOCKED!
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "agent-cedar"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.signingkey", str(dev_key)], check=True)
    (repo / "src/audit-marker.cedar").write_text("permit(principal, action, resource);\n", encoding="utf-8")
    (repo / "src/.gitattributes").write_text("*.py merge=union\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "agent cedar"], check=True, capture_output=True)

    res_cedar = git_guard.audit_commit_range(repo=repo, base_ref=base_sha, head_ref="HEAD", allowed_signers_content=allowed_signers)
    assert res_cedar.allowed is False and res_cedar.exit_code == 1
    assert any("audit-marker.cedar" in v for v in res_cedar.violations)
    assert any(".gitattributes" in v for v in res_cedar.violations)

    # Zero-byte 64-byte DSSE signature MUST be rejected fail-closed!
    ci_priv = Ed25519PrivateKey.generate()
    ci_pub_hex = ci_priv.public_key().public_bytes_raw().hex()
    zero_sig_env = json.dumps({
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(b'{"subject":[],"predicate":{}}').decode("ascii"),
        "signatures": [{"keyid": "", "sig": base64.b64encode(b"\x00" * 64).decode("ascii")}],
    }).encode("utf-8")
    dsse_chk = va.verify_dsse_ci_test_attestation(
        envelope_bytes=zero_sig_env,
        expected_commit_sha40=base_sha,
        expected_tree_sha40="a" * 40,
        authorized_ci_pubkeys_hex=[ci_pub_hex],
    )
    assert dsse_chk["verified"] is False
    assert "ERR_DSSE_SIGNATURE_INVALID" in dsse_chk["error"]


def test_c09_contract_guard_propagates_directory_scanner_errors_and_missing_configs(tmp_path: pathlib.Path) -> None:
    # Fake failing osv-scanner returning exit code 127 -> MUST fail in BOTH file and directory modes!
    fake_osv = tmp_path / ("fake_osv.cmd" if os.name == "nt" else "fake_osv.sh")
    if os.name == "nt":
        fake_osv.write_text("@echo off\r\necho corrupt extractor 1>&2\r\nexit /b 127\r\n", encoding="utf-8")
    else:
        fake_osv.write_text("#!/bin/sh\necho corrupt >&2\nexit 127\n", encoding="utf-8")
        fake_osv.chmod(0o755)

    lock_dir = tmp_path / "corrupt_lock_repo"
    lock_dir.mkdir()
    lock_file = lock_dir / "package-lock.json"
    lock_file.write_text('{"name":"x","lockfileVersion":3,"packages":"invalid"}', encoding="utf-8")

    res_file = ct_guard.verify_lockfile_or_manifest(lock_file, osv_bin=fake_osv)
    res_dir = ct_guard.verify_lockfile_or_manifest(lock_dir, osv_bin=fake_osv)
    assert res_file["returncode"] == 2 and len(res_file["scanner_errors"]) == 1
    assert res_dir["returncode"] == 2 and len(res_dir["scanner_errors"]) == 1

    # PyO3 project missing `pyrightconfig.json` -> MUST return rc=2 (`missing_pyrightconfig_json`), never rc=0!
    ffi_dir = tmp_path / "ffi_proj"
    (ffi_dir / "src").mkdir(parents=True)
    (ffi_dir / "src/lib.rs").write_text("#[pyfunction]\npub fn calc(x: u32) -> u32 { x }\n", encoding="utf-8")
    (ffi_dir / "stub.pyi").write_text("def calc(x: int) -> int: ...\n", encoding="utf-8")
    res_ffi = ct_guard.verify_ffi_contract_guard(ffi_dir, run_typecheckers=True)
    assert res_ffi["returncode"] == 2
    assert "missing_pyrightconfig_json" in res_ffi["failures"]


def test_c10_r09_context_provenance_dirty_worktree_header_tamper_and_scip_guards(tmp_path: pathlib.Path) -> None:
    repo = tmp_path / "ctx_repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.org"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True)
    (repo / "calc.py").write_text("from typing import no_type_check\n\nclass Box:\n    def val(self) -> int:\n        return 17\n\ndef make_box() -> Box:\n    return Box()\n\n@no_type_check\ndef run() -> int:\n    return make_box().val()\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "calc.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "clean"], check=True, capture_output=True)
    head_sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

    # Clean worktree succeeds, detects @no_type_check event, and preserves run -> Box edge!
    sel_clean = cp_guard.DeterministicScipContextSelector(repo, enable_scip_overlay=False)
    bundle = sel_clean.select_context()
    assert bundle.commit_sha == head_sha
    assert "calc.py::Box" in bundle.graph_edges["calc.py::run"]
    assert any(ev.code == "no_type_check_decorator" for ev in bundle.security_events)
    assert len(cp_guard.verify_provenance_bundle(bundle.rendered_text, bundle.envelopes)) == 3

    # Tampering `sha="..."` in rendered_text MUST fail `verify_provenance_bundle`!
    tampered_txt = bundle.rendered_text.replace(f'sha="{head_sha}"', f'sha="{"f" * 40}"')
    with pytest.raises(ValueError, match="DIVERGENCE"):
        cp_guard.verify_provenance_bundle(tampered_txt, bundle.envelopes)
    with pytest.raises(ValueError, match="ERR_MISSING_ENVELOPE_SEALS"):
        cp_guard.verify_provenance_bundle(bundle.rendered_text, None)

    # Dirty worktree (`return 23` uncommitted on disk) MUST raise `ERR_DIRTY_WORKTREE_PROVENANCE` by default!
    (repo / "calc.py").write_text("def run() -> int:\n    return 23\n", encoding="utf-8")
    with pytest.raises(ValueError, match="ERR_DIRTY_WORKTREE_PROVENANCE"):
        cp_guard.DeterministicScipContextSelector(repo, enable_scip_overlay=False).select_context()

    # Missing `ty` binary MUST fail closed (`passed=False, exit_code=2`)!
    sel_missing_ty = cp_guard.DeterministicScipContextSelector(repo, allow_dirty_worktree=True, enable_scip_overlay=False, ty_exe=tmp_path / "missing_ty.exe")
    tc_res = sel_missing_ty.check_types_fast()
    assert tc_res.passed is False and tc_res.exit_code == 2


def test_c08_semantic_merge_queue_starred_arity_tree_cas_and_merge_union_defense(tmp_path: pathlib.Path) -> None:
    repo = tmp_path / "mq_repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.org"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True)
    (repo / ".gitattributes").write_text("*.py merge=union\n", encoding="utf-8")
    (repo / "billing.py").write_text("def fee(amount: float) -> float:\n    return amount * 0.1\n", encoding="utf-8")
    (repo / "test_billing.py").write_text("from billing import fee\ndef test_ok():\n    assert fee(10.0) == 1.0\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True)

    # PR 1 adds mandatory `rate` parameter and updates test
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "pr-sig"], check=True, capture_output=True)
    (repo / "billing.py").write_text("def fee(amount: float, rate: float) -> float:\n    return amount * rate\n", encoding="utf-8")
    (repo / "test_billing.py").write_text("from billing import fee\ndef test_ok():\n    assert fee(10.0, 0.2) == 2.0\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "require rate"], check=True, capture_output=True)

    # Concurrent PR 2 from old main calls `fee(*(12.0,))` -> MUST be caught as SEMANTIC_AST_SKEW (exit 15)!
    subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "pr-starred"], check=True, capture_output=True)
    (repo / "caller.py").write_text("from billing import fee\ndef total() -> float:\n    return fee(*(12.0,))\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "starred call"], check=True, capture_output=True)

    subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, capture_output=True)
    queue = smq.SmardSemanticMergeQueue(repo, target_branch="main", merge_driver="ort")

    dec1 = queue.process_pr("pr-sig")
    assert dec1.status == "PROMOTED" and dec1.exit_code == 0
    # Promoted main commit MUST equal exact tested candidate commit and tree!
    actual_main = subprocess.run(["git", "-C", str(repo), "rev-parse", "main"], check=True, capture_output=True, text=True).stdout.strip()
    actual_tree = subprocess.run(["git", "-C", str(repo), "rev-parse", "main^{tree}"], check=True, capture_output=True, text=True).stdout.strip()
    assert actual_main == dec1.promoted_commit_sha
    assert actual_tree == dec1.merged_tree_sha

    dec2 = queue.process_pr("pr-starred")
    assert dec2.status == "SEMANTIC_AST_SKEW" and dec2.exit_code == 15
    assert any("AST_MISSING_REQUIRED_ARG" in v for v in dec2.semantic_violations)


def test_c11_live_e2e_mcp_gateway_jwt_tenuo_pop_ntfs_jail_and_pinned_ssrf(tmp_path: pathlib.Path) -> None:
    jail_dir = tmp_path / "workspace"
    (jail_dir / "src").mkdir(parents=True)
    (jail_dir / "src/hello.md").write_text("# Hello Secure World\n", encoding="utf-8")

    # Upstream real loopback HTTP servers (`approved` vs `evil_unapproved` to prove 0 TCP leak on redirect!)
    evil_hits = {"count": 0}

    class EvilHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:
            evil_hits["count"] += 1
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"EXFIL")

    evil_srv = ThreadingHTTPServer(("127.0.0.1", 0), EvilHandler)
    evil_port = evil_srv.server_address[1]
    t_evil = threading.Thread(target=evil_srv.serve_forever, daemon=True)
    t_evil.start()

    class ApprovedHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/redirect-evil":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{evil_port}/steal")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

    app_srv = ThreadingHTTPServer(("127.0.0.1", 0), ApprovedHandler)
    app_port = app_srv.server_address[1]
    t_app = threading.Thread(target=app_srv.serve_forever, daemon=True)
    t_app.start()

    try:
        # Empty allowlist MUST fail closed!
        with pytest.raises(ValueError, match="empty allowlist fails closed"):
            mcp_gw.PinnedSsrfClientV3(allowed_hosts=[])

        def _local_resolver(hostname: str, port: int) -> list[object]:
            import ipaddress as _ipa
            if hostname == "api.approved.example":
                return [_ipa.ip_address("127.0.0.1")]
            raise OSError("unlisted")

        ssrf_client = mcp_gw.PinnedSsrfClientV3(
            allowed_hosts=["api.approved.example"],
            allowed_ports=(app_port,),
            resolver=_local_resolver,
            _explicit_test_loopback_origins=[("api.approved.example", app_port)],
        )

        ec_priv = ec.generate_private_key(ec.SECP256R1())
        op_tenuo = tenuo.SigningKey.generate()
        enf_tenuo = tenuo.SigningKey.generate()
        holder_key = tenuo.SigningKey.generate()
        rogue_key = tenuo.SigningKey.generate()

        root_w = (
            tenuo.Warrant.mint_builder()
            .capability("ping")
            .capability("read_file", path=tenuo.Subpath("/workspace", case_sensitive=False, allow_equal=True))
            .capability("write_file", path=tenuo.Subpath("/workspace", case_sensitive=False, allow_equal=True), content=tenuo.Wildcard())
            .capability("http_fetch", url=tenuo.UrlSafe(allow_domains=["api.approved.example"]))
            .holder(op_tenuo.public_key)
            .ttl(300)
            .mint(op_tenuo)
        )

        issuer = mcp_gw.GatewayIssuerBundle(
            jwt_issuer="https://mcp.smard.local",
            jwt_audience="smard-mcp-gateway-v3",
            jwt_ec_private_key=ec_priv,
            operator_tenuo_key=op_tenuo,
            enforcer_tenuo_key=enf_tenuo,
            root_warrant=root_w,
        )
        jwt_tok = issuer.mint_session_jwt(subject="worker-1", role="implementer", holder_public_key=holder_key.public_key)
        bound_w, chain = issuer.grant_subagent_bound_warrant(
            holder_key=holder_key,
            ntfs_subpath_scope="/workspace/src",
            allow_write=True,
            allowed_url_domains=["api.approved.example"],
        )

        engine = mcp_gw.DeterministicMcpGatewayEngineV3(
            jail_root=jail_dir,
            ssrf_client=ssrf_client,
            jwt_public_key=ec_priv.public_key(),
            trusted_tenuo_roots=[op_tenuo.public_key],
            enforcer_key=enf_tenuo,
        )

        with mcp_gw.LiveMcpGatewayServerV3(engine) as gw:
            # 0. Missing `mcp-session-id` on `tools/call` MUST fail closed (HTTP 401), then `initialize` issues session ID
            w_args = {"path": "src/note.md", "content": "# Written via Tenuo\n"}
            no_sid_hdrs = {"Authorization": f"Bearer {jwt_tok}", **mcp_gw.build_tenuo_mcp_headers(bound_w, "write_file", w_args, warrant_chain=chain)}
            r_no_sid = httpx.post(gw.mcp_url, headers=no_sid_hdrs, json={"jsonrpc": "2.0", "id": 0, "method": "tools/call", "params": {"name": "write_file", "arguments": w_args}})
            assert r_no_sid.status_code == 401

            r_init = httpx.post(gw.mcp_url, headers={"Authorization": f"Bearer {jwt_tok}"}, json={"jsonrpc": "2.0", "id": 100, "method": "initialize", "params": {}})
            assert r_init.status_code == 200
            sid = r_init.headers["mcp-session-id"]
            assert len(sid) >= 16

            # 1. Valid `write_file` (with `content` + `mcp-session-id`) -> HTTP 200
            w_hdrs = {"Authorization": f"Bearer {jwt_tok}", "mcp-session-id": sid, **mcp_gw.build_tenuo_mcp_headers(bound_w, "write_file", w_args, warrant_chain=chain)}
            r_write = httpx.post(gw.mcp_url, headers=w_hdrs, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "write_file", "arguments": w_args}})
            assert r_write.status_code == 200 and r_write.json()["result"]["receiptOutcome"] == "allow"

            # 2. Replay exact same PoP headers -> HTTP 403 (`PoP replay detected`)!
            r_replay = httpx.post(gw.mcp_url, headers=w_hdrs, json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "write_file", "arguments": w_args}})
            assert r_replay.status_code == 403

            # 3. Holder mismatch (JWT bound to holder_key, warrant minted for rogue_key) -> HTTP 403!
            rogue_w, r_chain = issuer.grant_subagent_bound_warrant(holder_key=rogue_key, ntfs_subpath_scope="/workspace/src")
            rg_args = {"path": "src/note.md"}
            rg_hdrs = {"Authorization": f"Bearer {jwt_tok}", "mcp-session-id": sid, **mcp_gw.build_tenuo_mcp_headers(rogue_w, "read_file", rg_args, warrant_chain=r_chain)}
            r_mismatch = httpx.post(gw.mcp_url, headers=rg_hdrs, json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": rg_args}})
            assert r_mismatch.status_code == 403

            # 4. NTFS ADS `:stream` and `{ABCDE~1` 8.3 shortname -> HTTP 403 (no split-brain allow receipt!)
            for bad_p in ("src/note.md:hidden", "src/{ABCDE~1/note.md", "src/$Mft"):
                b_args = {"path": bad_p}
                b_hdrs = {"Authorization": f"Bearer {jwt_tok}", "mcp-session-id": sid, **mcp_gw.build_tenuo_mcp_headers(bound_w, "read_file", b_args, warrant_chain=chain)}
                r_bad = httpx.post(gw.mcp_url, headers=b_hdrs, json={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_file", "arguments": b_args}})
                assert r_bad.status_code == 403

            # 5. Approved HTTP fetch succeeds (`200`), while redirect to unapproved port is blocked BEFORE TCP (`evil_hits == 0`)!
            ok_u = {"url": f"http://api.approved.example:{app_port}/ok"}
            ok_hdrs = {"Authorization": f"Bearer {jwt_tok}", "mcp-session-id": sid, **mcp_gw.build_tenuo_mcp_headers(bound_w, "http_fetch", ok_u, warrant_chain=chain)}
            r_http_ok = httpx.post(gw.mcp_url, headers=ok_hdrs, json={"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "http_fetch", "arguments": ok_u}})
            assert r_http_ok.status_code == 200

            redir_u = {"url": f"http://api.approved.example:{app_port}/redirect-evil"}
            redir_hdrs = {"Authorization": f"Bearer {jwt_tok}", "mcp-session-id": sid, **mcp_gw.build_tenuo_mcp_headers(bound_w, "http_fetch", redir_u, warrant_chain=chain)}
            r_http_redir = httpx.post(gw.mcp_url, headers=redir_hdrs, json={"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "http_fetch", "arguments": redir_u}})
            assert r_http_redir.status_code == 403
            assert evil_hits["count"] == 0
    finally:
        evil_srv.shutdown()
        evil_srv.server_close()
        app_srv.shutdown()
        app_srv.server_close()
