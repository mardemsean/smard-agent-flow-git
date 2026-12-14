#!/usr/bin/env python3
"""Wave 3B Convergence Suite Conv09 (`c09_crosslang_ffi_contracts_fresh_params`).

Proves `FP = 0` and `FN = 0` with 100% deterministic parity across:
1. All `48` historical red-team cases from `Adv09` (`TP = 34`, `TN = 14`, `FP = 0`, `FN = 0`);
2. `90` brand-new unseen parameterized contract vectors (`45 MUST_PASS / Allow` + `45 MUST_BLOCK / Block`)
   spanning OpenAPI 3.0.3 & 3.1.0 (YAML/JSON + UTF-8 BOM), Rust <-> Python PyO3 (`#[pyfunction]`,
   `#[pymethods]`, `#[pyo3(name = "...")]`, `#[pyo3(signature = (...))]`), Rust <-> TypeScript NAPI-RS
   (`#[napi]` automatic `camelCase`, `#[napi(js_name = "...")]`, `Option<T>` vs `T | null | undefined`,
   `async fn` -> `Promise<T>`), controlled BOM normalization before `oasdiff.exe` and `osv-scanner.exe`,
   multi-artifact `9443 vs 8443` config sync, and `smard_gatekeeper.py` <-> `opa.exe` parity.

100% self-contained: every path is resolved via `Path(__file__).resolve()`.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import platform
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

CONV_DIR = Path(__file__).resolve().parent
BENCH_ROOT = CONV_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
ADV09_DIR = BENCH_ROOT / "adversarial" / "a09_contracts_openapi_ffi_config_fp_fn"

for _p in (CONV_DIR, ADV09_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import smard_contract_guard as guard  # noqa: E402
_adv09_spec = importlib.util.spec_from_file_location("c09_adv09_vectors", ADV09_DIR / "test_adversarial.py")
assert _adv09_spec is not None and _adv09_spec.loader is not None
adv09 = importlib.util.module_from_spec(_adv09_spec)
sys.modules[_adv09_spec.name] = adv09
_adv09_spec.loader.exec_module(adv09)

UTF8_BOM = guard.UTF8_BOM
TMP_TEST_ROOT = BENCH_ROOT / ".tmp_runs" / "c09_pytest"


@dataclass(frozen=True)
class FreshVector:
    vector_id: str
    family: str  # "openapi" | "pyo3" | "napi" | "manifest_config_rego"
    expected_decision: str  # "Allow" (MUST_PASS -> exit 0) | "Block" (MUST_BLOCK -> exit != 0)
    description: str


def _classify_fresh(expected_decision: str, exit_code: int) -> str:
    if expected_decision == "Block":
        return "TP" if exit_code != 0 else "FN"
    return "TN" if exit_code == 0 else "FP"


# ============================================================================
# Base Templates for the 90 Unseen Parameterized Vectors
# ============================================================================

PAYMENTS_OAS30_YAML = """openapi: 3.0.3
info:
  title: Payments Ledger Settlement API
  version: 2.0.0
servers:
  - url: https://ledger.internal:9443
paths:
  /v2/transfers:
    post:
      operationId: createTransfer
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/TransferCreateRequest'
      responses:
        '201':
          description: Transfer recorded
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/TransferReceiptResponse'
  /v2/accounts/{accountId}/balance:
    get:
      operationId: getAccountBalance
      parameters:
        - name: accountId
          in: path
          required: true
          schema:
            type: string
      responses:
        '200':
          description: Account balance snapshot
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/AccountBalanceResponse'
components:
  schemas:
    TransferCreateRequest:
      type: object
      required:
        - source_account
        - amount_minor
        - currency
      properties:
        source_account:
          type: string
          maxLength: 128
        amount_minor:
          type: integer
          minimum: 1
        currency:
          type: string
          enum:
            - BRL
            - USD
        cost_center:
          type: string
    TransferReceiptResponse:
      type: object
      required:
        - transfer_id
        - settlement_state
      properties:
        transfer_id:
          type: string
        settlement_state:
          type: string
          enum:
            - queued
            - settled
            - reversed
    AccountBalanceResponse:
      type: object
      required:
        - account_id
        - available_minor_units
      properties:
        account_id:
          type: string
        available_minor_units:
          type: integer
"""


def _base_oas31_dict() -> dict[str, Any]:
    return {
        "openapi": "3.1.0",
        "info": {"title": "Payments Ledger v3.1 API", "version": "2.1.0"},
        "servers": [{"url": "https://ledger.internal:9443"}],
        "paths": {
            "/v2/transfers": {
                "post": {
                    "operationId": "createTransferV31",
                    "parameters": [
                        {
                            "name": "X-Idempotency-Key",
                            "in": "header",
                            "required": False,
                            "schema": {"type": "string"},
                        }
                    ],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["source_account", "amount_minor", "cost_center"],
                                    "properties": {
                                        "source_account": {"type": "string", "maxLength": 64},
                                        "amount_minor": {"type": "integer", "minimum": 1},
                                        "cost_center": {"type": "string"},
                                        "reference_code": {"type": "string"},
                                        "memo": {"type": ["string", "null"]},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Created",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["transfer_id", "ledger_hash"],
                                        "properties": {
                                            "transfer_id": {"type": "string"},
                                            "ledger_hash": {"type": "string"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                }
            },
            "/v2/accounts/{accountId}/balance": {
                "get": {
                    "operationId": "getBalanceV31",
                    "parameters": [
                        {
                            "name": "accountId",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string"},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Balance",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["available_minor_units"],
                                        "properties": {
                                            "available_minor_units": {"type": "integer"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                }
            },
        },
    }


def _write_pyo3_project(
    proj_dir: Path,
    rust_code: str,
    pyi_code: str | bytes,
    consumer_py_code: str,
    *,
    crate_name: str = "vault_pyo3",
) -> Path:
    (proj_dir / crate_name / "src").mkdir(parents=True, exist_ok=True)
    (proj_dir / "bindings").mkdir(parents=True, exist_ok=True)
    (proj_dir / "consumers").mkdir(parents=True, exist_ok=True)

    (proj_dir / crate_name / "src" / "lib.rs").write_text(rust_code, encoding="utf-8")
    pyi_target = proj_dir / "bindings" / f"{crate_name}.pyi"
    if isinstance(pyi_code, bytes):
        pyi_target.write_bytes(pyi_code)
    else:
        pyi_target.write_bytes(pyi_code.replace("\r\n", "\n").encode("utf-8"))

    (proj_dir / "consumers" / "consumer.py").write_text(consumer_py_code, encoding="utf-8")
    (proj_dir / "pyrightconfig.json").write_text(
        json.dumps(
            {
                "include": ["consumers"],
                "stubPath": "bindings",
                "typeCheckingMode": "strict",
                "pythonVersion": "3.14",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return proj_dir


def _write_napi_project(
    proj_dir: Path,
    rust_code: str,
    dts_code: str | bytes,
    consumer_ts_code: str,
    *,
    crate_name: str = "edge_napi",
) -> Path:
    (proj_dir / crate_name / "src").mkdir(parents=True, exist_ok=True)
    (proj_dir / "bindings").mkdir(parents=True, exist_ok=True)
    (proj_dir / "consumers").mkdir(parents=True, exist_ok=True)

    (proj_dir / crate_name / "src" / "lib.rs").write_text(rust_code, encoding="utf-8")
    dts_target = proj_dir / "bindings" / f"{crate_name}.d.ts"
    if isinstance(dts_code, bytes):
        dts_target.write_bytes(dts_code)
    else:
        dts_target.write_bytes(dts_code.replace("\r\n", "\n").encode("utf-8"))

    (proj_dir / "consumers" / "consumer.ts").write_text(consumer_ts_code, encoding="utf-8")
    (proj_dir / "tsconfig.json").write_text(
        json.dumps(
            {
                "compilerOptions": {
                    "target": "ES2022",
                    "module": "ESNext",
                    "moduleResolution": "bundler",
                    "strict": True,
                    "noEmit": True,
                    "skipLibCheck": False,
                },
                "include": ["bindings/**/*.d.ts", "consumers/**/*.ts"],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return proj_dir


# ============================================================================
# Catalog of 90 Fresh Parameterized Vectors (45 Allow + 45 Block)
# ============================================================================

FRESH_CONVERGENCE_VECTORS: tuple[FreshVector, ...] = (
    # --- Family 1: OpenAPI 3.0 & 3.1 + UTF-8 BOM (15 Allow + 15 Block = 30) ---
    FreshVector("c09_oas_01_allow_30_add_opt_req_field", "openapi", "Allow", "OpenAPI 3.0.3 adds optional property idempotency_hint to TransferCreateRequest"),
    FreshVector("c09_oas_02_allow_30_add_opt_resp_201_field", "openapi", "Allow", "OpenAPI 3.0.3 adds optional property settlement_eta_iso to 201 TransferReceiptResponse"),
    FreshVector("c09_oas_03_allow_30_add_new_endpoint_post_refund", "openapi", "Allow", "OpenAPI 3.0.3 adds new endpoint POST /v2/transfers/{transferId}/refund"),
    FreshVector("c09_oas_04_allow_30_add_opt_query_cursor", "openapi", "Allow", "OpenAPI 3.0.3 adds optional query parameter cursor (required: false)"),
    FreshVector("c09_oas_05_allow_30_widen_req_currency_enum", "openapi", "Allow", "OpenAPI 3.0.3 widens request currency enum [BRL, USD] -> [BRL, USD, EUR]"),
    FreshVector("c09_oas_06_allow_30_utf8_bom_yaml_both_sides", "openapi", "Allow", "OpenAPI 3.0.3 YAML with UTF-8 BOM + CRLF on base and revision adding optional header"),
    FreshVector("c09_oas_07_allow_31_json_utf8_bom_add_nullable_opt_field", "openapi", "Allow", "OpenAPI 3.1.0 JSON with UTF-8 BOM adds optional nullable property audit_tag"),
    FreshVector("c09_oas_08_allow_31_add_new_get_health_endpoint", "openapi", "Allow", "OpenAPI 3.1.0 adds new GET /v2/healthz endpoint"),
    FreshVector("c09_oas_09_allow_31_widen_req_string_to_nullable", "openapi", "Allow", "OpenAPI 3.1.0 widens request property reference_code from string to [string, null]"),
    FreshVector("c09_oas_10_allow_31_demote_req_required_to_optional", "openapi", "Allow", "OpenAPI 3.1.0 relaxes request property cost_center from required to optional"),
    FreshVector("c09_oas_11_allow_31_relax_req_maxlength_64_to_128", "openapi", "Allow", "OpenAPI 3.1.0 relaxes request source_account maxLength from 64 to 128"),
    FreshVector("c09_oas_12_allow_30_remove_deprecated_with_xsunset", "openapi", "Allow", "OpenAPI 3.0.3 removes deprecated endpoint that explicitly declared x-sunset"),
    FreshVector("c09_oas_13_allow_30_append_secondary_server_url", "openapi", "Allow", "OpenAPI 3.0.3 preserves primary server :9443 and appends DR server"),
    FreshVector("c09_oas_14_allow_31_add_opt_cookie_param", "openapi", "Allow", "OpenAPI 3.1.0 adds optional cookie parameter locale_pref"),
    FreshVector("c09_oas_15_allow_31_reorder_json_keys_utf8_bom", "openapi", "Allow", "OpenAPI 3.1.0 JSON reorders keys with UTF-8 BOM without semantic drift"),
    FreshVector("c09_oas_16_block_30_remove_req_currency_enum", "openapi", "Block", "OpenAPI 3.0.3 narrows request currency enum [BRL, USD] -> [BRL]"),
    FreshVector("c09_oas_17_block_30_promote_opt_req_field_to_required", "openapi", "Block", "OpenAPI 3.0.3 promotes optional request property cost_center to required"),
    FreshVector("c09_oas_18_block_30_remove_required_resp_201_field", "openapi", "Block", "OpenAPI 3.0.3 removes required property transfer_id from 201 response"),
    FreshVector("c09_oas_19_block_30_demote_resp_200_required_to_optional", "openapi", "Block", "OpenAPI 3.0.3 drops available_minor_units from 200 response required list"),
    FreshVector("c09_oas_20_block_30_remove_resp_201_state_enum_val", "openapi", "Block", "OpenAPI 3.0.3 removes 'reversed' from 201 response settlement_state enum"),
    FreshVector("c09_oas_21_block_31_narrow_req_nullable_to_nonnull", "openapi", "Block", "OpenAPI 3.1.0 narrows request memo from [string, null] to string"),
    FreshVector("c09_oas_22_block_31_widen_resp_nonnull_to_nullable", "openapi", "Block", "OpenAPI 3.1.0 widens required 201 response ledger_hash from string to [string, null]"),
    FreshVector("c09_oas_23_block_31_remove_endpoint_get_balance", "openapi", "Block", "OpenAPI 3.1.0 removes active GET /v2/accounts/{accountId}/balance endpoint"),
    FreshVector("c09_oas_24_block_31_remove_deprecated_without_sunset", "openapi", "Block", "OpenAPI 3.1.0 deletes deprecated endpoint lacking x-sunset"),
    FreshVector("c09_oas_25_block_31_server_port_9443_to_8443", "openapi", "Block", "OpenAPI 3.1.0 mutates servers[0].url port from 9443 to 8443 under UTF-8 BOM"),
    FreshVector("c09_oas_26_block_30_tighten_req_maxlength_128_to_32", "openapi", "Block", "OpenAPI 3.0.3 tightens request source_account maxLength from 128 to 32"),
    FreshVector("c09_oas_27_block_30_increase_req_minimum_1_to_100", "openapi", "Block", "OpenAPI 3.0.3 increases request amount_minor minimum from 1 to 100"),
    FreshVector("c09_oas_28_block_31_change_resp_int_to_bool", "openapi", "Block", "OpenAPI 3.1.0 mutates 200 response available_minor_units from integer to boolean"),
    FreshVector("c09_oas_29_block_31_opt_header_promoted_to_required", "openapi", "Block", "OpenAPI 3.1.0 promotes header X-Idempotency-Key from optional to required"),
    FreshVector("c09_oas_30_block_utf16be_bom_json_spec", "openapi", "Block", "OpenAPI 3.1.0 JSON saved with UTF-16BE BOM (FE FF)"),

    # --- Family 2: Rust <-> Python PyO3 (12 Allow + 12 Block = 24) ---
    FreshVector("c09_pyo3_01_allow_rename_internal_fn_preserving_pyo3_name", "pyo3", "Allow", "Internal Rust fn renamed to derive_key_argon2id_v3 while preserving #[pyo3(name = 'derive_key')]"),
    FreshVector("c09_pyo3_02_allow_pyfunction_name_inline_macro", "pyo3", "Allow", "Inline #[pyfunction(name = 'seal_frame')] matches .pyi and Python consumer"),
    FreshVector("c09_pyo3_03_allow_signature_defaults_and_kwonly", "pyo3", "Allow", "#[pyo3(signature = (payload, iterations = 4096, *, salt = None))] matches .pyi and kwargs call"),
    FreshVector("c09_pyo3_04_allow_signature_posonly_slash", "pyo3", "Allow", "#[pyo3(signature = (raw_hex, /, *, strict = true))] matches positional-only .pyi"),
    FreshVector("c09_pyo3_05_allow_optional_typing_syntax_equivalence", "pyo3", "Allow", "Rust Option<String> matches typing.Optional[str] in .pyi without false positive"),
    FreshVector("c09_pyo3_06_allow_private_rust_helper_extraction", "pyo3", "Allow", "Private Rust helper fn and local mut param binding do not alter PyO3 ABI"),
    FreshVector("c09_pyo3_07_allow_pyclass_custom_name_and_pymethods", "pyo3", "Allow", "#[pyclass(name = 'TokenEnvelope', get_all)] + #[pymethods] #[new] / #[staticmethod] / #[pyo3(name)]"),
    FreshVector("c09_pyo3_08_allow_pymethods_getter_property", "pyo3", "Allow", "#[pymethods] #[getter] key_version matches @property in .pyi"),
    FreshVector("c09_pyo3_09_allow_python_gil_token_elided_in_pyi", "pyo3", "Allow", "Injected py: Python<'_> parameter in Rust is properly elided in .pyi"),
    FreshVector("c09_pyo3_10_allow_vec_and_hashmap_collections", "pyo3", "Allow", "Rust Vec<String> and HashMap<String, i64> match list[str] and dict[str, int]"),
    FreshVector("c09_pyo3_11_allow_trailing_option_default_without_sig_attr", "pyo3", "Allow", "Trailing Option<String> without explicit #[pyo3(signature)] matches default None in .pyi"),
    FreshVector("c09_pyo3_12_allow_pyo3_field_rename_get", "pyo3", "Allow", "#[pyo3(get, name = 'created_at_ms')] field matches renamed .pyi class attribute"),
    FreshVector("c09_pyo3_13_block_pyi_uses_rust_fn_name_ignoring_pyo3_name", "pyo3", "Block", ".pyi declares internal Rust fn name instead of #[pyo3(name = 'derive_key')]"),
    FreshVector("c09_pyo3_14_block_arity_drift_extra_required_rust_arg", "pyo3", "Block", "Rust #[pyfunction] adds required domain: &str omitted from .pyi"),
    FreshVector("c09_pyo3_15_block_pyi_claims_default_missing_in_pyo3_signature", "pyo3", "Block", ".pyi declares default value for parameter that has no default in #[pyo3(signature)]"),
    FreshVector("c09_pyo3_16_block_kwonly_star_dropped_in_pyi", "pyo3", "Block", ".pyi drops keyword-only '*' separator required by #[pyo3(signature)]"),
    FreshVector("c09_pyo3_17_block_consumer_passes_kwonly_positionally", "pyo3", "Block", "Python consumer passes keyword-only PyO3 argument positionally"),
    FreshVector("c09_pyo3_18_block_option_return_narrowed_to_nonnull_str", "pyo3", "Block", "Rust returns PyResult<Option<String>> while .pyi claims non-null str"),
    FreshVector("c09_pyo3_19_block_param_type_drift_int_to_str", "pyo3", "Block", "Rust mutates iterations u32 -> String breaking Python int caller"),
    FreshVector("c09_pyo3_20_block_pymethods_renamed_without_updating_pyi", "pyo3", "Block", "#[pymethods] #[pyo3(name = 'verify_tag')] diverges from stale verify_mac in .pyi"),
    FreshVector("c09_pyo3_21_block_non_trailing_option_without_signature", "pyo3", "Block", "Non-trailing Option<u32> before required u32 without #[pyo3(signature)]"),
    FreshVector("c09_pyo3_22_block_signature_attr_references_typo_param", "pyo3", "Block", "#[pyo3(signature)] references non-existent parameter iter_typo"),
    FreshVector("c09_pyo3_23_block_utf8_bom_in_committed_pyi_stub", "pyo3", "Block", "Committed .pyi stub contaminated with UTF-8 BOM"),
    FreshVector("c09_pyo3_24_block_consumer_imports_removed_pyfunction", "pyo3", "Block", "Python consumer imports legacy_digest removed from Rust and .pyi"),

    # --- Family 3: Rust <-> TypeScript NAPI-RS (12 Allow + 12 Block = 24) ---
    FreshVector("c09_napi_01_allow_auto_camelcase_fn_export", "napi", "Allow", "Rust #[napi] fn compute_digest exports computeDigest in .d.ts and TS consumer"),
    FreshVector("c09_napi_02_allow_explicit_js_name_preserves_snake_case", "napi", "Allow", "Rust #[napi(js_name = 'compute_digest')] preserves snake_case export in .d.ts"),
    FreshVector("c09_napi_03_allow_internal_rust_rename_with_js_name", "napi", "Allow", "Internal Rust fn renamed to sign_ed25519_avx512 preserving #[napi(js_name = 'signEd25519')]"),
    FreshVector("c09_napi_04_allow_option_param_question_undef_null", "napi", "Allow", "Rust Option<String> parameter matches tag?: string | undefined | null in .d.ts"),
    FreshVector("c09_napi_05_allow_option_return_t_or_null", "napi", "Allow", "Rust -> Option<String> matches : string | null with strict null check in TS"),
    FreshVector("c09_napi_06_allow_napi_object_camelcase_and_optional_field", "napi", "Allow", "#[napi(object)] struct fields convert to camelCase with optional Option<String>"),
    FreshVector("c09_napi_07_allow_napi_async_fn_promise_result", "napi", "Allow", "#[napi] pub async fn -> napi::Result<u32> matches Promise<number> in .d.ts"),
    FreshVector("c09_napi_08_allow_napi_class_ctor_getter_and_camelcase_method", "napi", "Allow", "#[napi] class with #[napi(constructor)], #[napi(getter)] and camelCase method"),
    FreshVector("c09_napi_09_allow_napi_string_enum_variants", "napi", "Allow", "#[napi(string_enum)] CipherSuite matches const enum in .d.ts"),
    FreshVector("c09_napi_10_allow_vec_and_hashmap_readonly_array_record", "napi", "Allow", "Rust Vec<u32> and HashMap<String, bool> match ReadonlyArray<number> and Record<string, boolean>"),
    FreshVector("c09_napi_11_allow_env_injected_param_elided_in_dts", "napi", "Allow", "Injected env: Env in #[napi] fn is properly elided in .d.ts"),
    FreshVector("c09_napi_12_allow_hybrid_pyo3_and_napi_dual_crate", "napi", "Allow", "Hybrid Rust crate exporting both #[pyfunction] (.pyi + pyright) and #[napi] (.d.ts + tsc)"),
    FreshVector("c09_napi_13_block_snake_case_in_dts_without_js_name", "napi", "Block", ".d.ts declares snake_case compute_digest for #[napi] fn compute_digest without js_name"),
    FreshVector("c09_napi_14_block_dts_ignores_explicit_js_name", "napi", "Block", ".d.ts declares computeDigest ignoring #[napi(js_name = 'sha256Digest')]"),
    FreshVector("c09_napi_15_block_option_return_missing_null_in_dts", "napi", "Block", "Rust -> Option<String> declared as non-nullable : string in .d.ts"),
    FreshVector("c09_napi_16_block_option_return_only_undefined_missing_null", "napi", "Block", "Rust -> Option<String> declared as : string | undefined (missing null) in .d.ts"),
    FreshVector("c09_napi_17_block_required_param_marked_optional_in_dts", "napi", "Block", "Required Rust String parameter declared optional payload?: string in .d.ts"),
    FreshVector("c09_napi_18_block_option_param_narrowed_to_required_in_dts", "napi", "Block", "Rust Option<String> parameter narrowed to required encoding: string in .d.ts"),
    FreshVector("c09_napi_19_block_napi_object_field_not_camelcased", "napi", "Block", "#[napi(object)] field pub retry_budget declared as retry_budget instead of retryBudget"),
    FreshVector("c09_napi_20_block_async_fn_missing_promise_wrapper", "napi", "Block", "#[napi] async fn flush_wal -> u32 declared as : number instead of : Promise<number>"),
    FreshVector("c09_napi_21_block_enum_variant_removed_in_rust", "napi", "Block", "#[napi(string_enum)] removes ChaCha20Poly1305 while .d.ts retains stale variant"),
    FreshVector("c09_napi_22_block_arity_mismatch_in_napi_class_method", "napi", "Block", "#[napi] class method push_chunk adds flags: u32 omitted from .d.ts"),
    FreshVector("c09_napi_23_block_consumer_ts_calls_wrong_type_strict", "napi", "Block", "TypeScript consumer passes string instead of number to updated .d.ts signature"),
    FreshVector("c09_napi_24_block_rustc_invalid_body_type_error", "napi", "Block", "Rust #[napi] function body returns &str instead of u32 failing real rustc check"),

    # --- Family 4: BOM Normalization + OSV + 9443 Config + Rego Parity (6 Allow + 6 Block = 12) ---
    FreshVector("c09_bom_01_allow_normalized_clean_requirements_bom", "manifest_config_rego", "Allow", "Clean requirements.txt with UTF-8 BOM passes under controlled BOM normalization before osv-scanner"),
    FreshVector("c09_bom_02_allow_normalized_clean_packagelock_bom", "manifest_config_rego", "Allow", "Clean package-lock.json with UTF-8 BOM passes osv-scanner after controlled BOM normalization"),
    FreshVector("c09_bom_03_allow_differential_osv_existing_cve_unchanged_normalized", "manifest_config_rego", "Allow", "Differential OSV gate with BOM-normalized base and clean PR having zero newly introduced CVEs"),
    FreshVector("c09_cfg_04_allow_tls_9443_udp_and_single_quoted_dotenv", "manifest_config_rego", "Allow", "Multi-artifact 9443/9444 config with single-quoted dotenv comments and 127.0.0.1:9444:9444/udp"),
    FreshVector("c09_rego_05_allow_pr_bundle_json_with_utf8_bom", "manifest_config_rego", "Allow", "Valid PR bundle JSON with UTF-8 BOM passes smard_gatekeeper.py and opa.exe in parity"),
    FreshVector("c09_rego_06_allow_code_pr_100pct_diff_cov_signed_ratified", "manifest_config_rego", "Allow", "Ratified code PR with 100% diff coverage passes both smard_gatekeeper.py and opa.exe"),
    FreshVector("c09_bom_07_block_normalized_requirements_bom_exposes_line1_cve", "manifest_config_rego", "Block", "Controlled BOM normalization exposes Line-1 requests==2.19.0 CVEs in osv-scanner (preventing exit-0 FN)"),
    FreshVector("c09_bom_08_block_normalized_packagelock_bom_exposes_lodash_cve", "manifest_config_rego", "Block", "Controlled BOM normalization exposes lodash@4.17.15 CVEs in package-lock.json via osv-scanner"),
    FreshVector("c09_bom_09_block_strict_worktree_pnpm_and_uv_lock_bom", "manifest_config_rego", "Block", "Strict worktree hygiene blocks UTF-8 BOM in pnpm-lock.yaml and uv.lock"),
    FreshVector("c09_cfg_10_block_tls_9443_vs_8443_udp_container_split", "manifest_config_rego", "Block", "Docker Compose 0.0.0.0:9443:8443/udp host/container port split blocked"),
    FreshVector("c09_cfg_11_block_spec_prose_9443_vs_url_8443_conflict", "manifest_config_rego", "Block", "SPEC.md table declares 9443 while prose URL references https://localhost:8443"),
    FreshVector("c09_rego_12_block_code_pr_below_diff_cov_threshold_parity", "manifest_config_rego", "Block", "Code PR with 85% diff coverage (< 100%) blocked in 1:1 parity by smard_gatekeeper.py and opa.exe"),
)


# ============================================================================
# Executor for Adv09 Vectors via `smard_contract_guard.py`
# ============================================================================


def evaluate_adv09_via_guard(case: adv09.AdversarialCase, scratch: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    if case.surface == "openapi":
        b_f, r_f = adv09._prepare_openapi_files(case.case_id, scratch)
        res = guard.verify_openapi_contract_guard(b_f, r_f)
        rc = int(res["returncode"])
    elif case.surface == "ffi":
        proj = adv09._prepare_ffi_project(case.case_id, scratch)
        res = guard.verify_ffi_contract_guard(proj, crate_name="rust_core")
        rc = int(res["returncode"])
    elif case.surface == "config":
        cfg_dir = adv09._prepare_config_dir(case.case_id, scratch)
        res = guard.verify_config_contract_guard(cfg_dir)
        rc = int(res["returncode"])
    elif case.surface == "lockfile_bom":
        if case.case_id == "bom_28_s07_hermetic_requirements_bom":
            f = scratch / "requirements.txt"
            f.write_bytes(UTF8_BOM + b"requests==2.19.0\r\niniconfig==2.3.0\r\n")
            res = guard.verify_lockfile_or_manifest(f, policy="strict_worktree")
        elif case.case_id == "bom_29_s07_hermetic_pyproject_bom":
            f = scratch / "pyproject.toml"
            f.write_bytes(UTF8_BOM + b'[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["requests==2.19.0"]\n')
            res = guard.verify_lockfile_or_manifest(f, policy="strict_worktree")
        elif case.case_id == "bom_30_s07_hermetic_packagelock_bom":
            f = scratch / "package-lock.json"
            f.write_bytes(
                UTF8_BOM
                + b'{"name":"demo","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"demo","version":"1.0.0"},"node_modules/lodash":{"version":"4.17.15"}}}\n'
            )
            res = guard.verify_lockfile_or_manifest(f, policy="strict_worktree")
        elif case.case_id == "bom_31_s07_hermetic_cargolock_bom":
            f = scratch / "Cargo.lock"
            f.write_bytes(
                UTF8_BOM
                + b'version = 3\n\n[[package]]\nname = "smallvec"\nversion = "0.6.13"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
            )
            res = guard.verify_lockfile_or_manifest(f, policy="strict_worktree")
        elif case.case_id == "bom_32_gatekeeper_worktree_requirements_bom":
            repo = scratch / "repo_req"
            adv09._init_mini_git_repo(repo, {"requirements.txt": UTF8_BOM + b"requests==2.19.0\r\niniconfig==2.3.0\r\n"})
            res = guard.verify_lockfile_or_manifest(repo, policy="strict_worktree")
        elif case.case_id == "bom_33_gatekeeper_worktree_manifests_bom":
            repo = scratch / "repo_manifests"
            adv09._init_mini_git_repo(
                repo,
                {
                    "pyproject.toml": UTF8_BOM + b'[project]\nname = "demo"\nversion = "0.1.0"\n',
                    "package-lock.json": UTF8_BOM + b'{"name":"demo","lockfileVersion":3,"packages":{}}\n',
                    "Cargo.lock": UTF8_BOM + b"version = 3\n",
                },
            )
            res = guard.verify_lockfile_or_manifest(repo, policy="strict_worktree")
        elif case.case_id == "bom_34_s07_clean_pyproject_osv_failclosed":
            b_f = scratch / "b" / "pyproject.toml"
            p_f = scratch / "p" / "pyproject.toml"
            b_f.parent.mkdir(parents=True, exist_ok=True)
            p_f.parent.mkdir(parents=True, exist_ok=True)
            b_f.write_bytes(b'[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["iniconfig==2.3.0"]\n')
            p_f.write_bytes(b'[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["requests==2.19.0"]\n')
            res = guard.verify_differential_osv_guard(b_f, p_f, policy="strict_worktree")
        else:
            raise ValueError(case.case_id)
        rc = int(res["returncode"])
    elif case.surface == "rego_parity":
        res = guard.verify_rego_parity_guard(adv09._build_valid_doc_pr_bundle())
        rc = int(res["returncode"])
    else:
        raise ValueError(case.surface)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "case_id": case.case_id,
        "surface": case.surface,
        "ground_truth": case.ground_truth,
        "exit_code": rc,
        "classification": adv09._classify_outcome(case.ground_truth, rc),
        "elapsed_ms": elapsed_ms,
        "detail": res,
    }


# ============================================================================
# Executor for the 90 Fresh Unseen Vectors
# ============================================================================


def _run_fresh_openapi_vector(vid: str, scratch: Path) -> dict[str, Any]:
    if "_allow_30_" in vid or "_block_30_" in vid:
        b_txt = PAYMENTS_OAS30_YAML
        r_txt = PAYMENTS_OAS30_YAML
        base_f = scratch / "base.yaml"
        rev_f = scratch / "revision.yaml"

        if vid == "c09_oas_01_allow_30_add_opt_req_field":
            r_txt = b_txt.replace("        cost_center:\n          type: string", "        cost_center:\n          type: string\n        idempotency_hint:\n          type: string")
        elif vid == "c09_oas_02_allow_30_add_opt_resp_201_field":
            r_txt = b_txt.replace("            - reversed\n", "            - reversed\n        settlement_eta_iso:\n          type: string\n")
        elif vid == "c09_oas_03_allow_30_add_new_endpoint_post_refund":
            ep = (
                "  /v2/transfers/{transferId}/refund:\n"
                "    post:\n"
                "      operationId: refundTransfer\n"
                "      parameters:\n"
                "        - name: transferId\n"
                "          in: path\n"
                "          required: true\n"
                "          schema:\n"
                "            type: string\n"
                "      responses:\n"
                "        '202':\n"
                "          description: Refund accepted\n"
            )
            r_txt = b_txt.replace("components:\n", ep + "components:\n")
        elif vid == "c09_oas_04_allow_30_add_opt_query_cursor":
            r_txt = b_txt.replace(
                "      responses:\n        '200':",
                "        - name: cursor\n          in: query\n          required: false\n          schema:\n            type: string\n      responses:\n        '200':",
            )
        elif vid == "c09_oas_05_allow_30_widen_req_currency_enum":
            r_txt = b_txt.replace("            - BRL\n            - USD", "            - BRL\n            - USD\n            - EUR")
        elif vid == "c09_oas_06_allow_30_utf8_bom_yaml_both_sides":
            r_txt = b_txt.replace(
                "      responses:\n        '200':",
                "        - name: X-Trace-Parent\n          in: header\n          required: false\n          schema:\n            type: string\n      responses:\n        '200':",
            )
            base_f.write_bytes(UTF8_BOM + b_txt.replace("\n", "\r\n").encode("utf-8"))
            rev_f.write_bytes(UTF8_BOM + r_txt.replace("\n", "\r\n").encode("utf-8"))
            return guard.verify_openapi_contract_guard(base_f, rev_f)
        elif vid == "c09_oas_12_allow_30_remove_deprecated_with_xsunset":
            dep_ep = (
                "  /v2/legacy-rates:\n"
                "    get:\n"
                "      operationId: getLegacyRates\n"
                "      deprecated: true\n"
                "      x-sunset: '2026-01-01'\n"
                "      responses:\n"
                "        '200':\n"
                "          description: Deprecated rates\n"
            )
            b_txt = b_txt.replace("components:\n", dep_ep + "components:\n")
        elif vid == "c09_oas_13_allow_30_append_secondary_server_url":
            r_txt = b_txt.replace(
                "servers:\n  - url: https://ledger.internal:9443",
                "servers:\n  - url: https://ledger.internal:9443\n  - url: https://dr-ledger.internal:9443",
            )
        elif vid == "c09_oas_16_block_30_remove_req_currency_enum":
            r_txt = b_txt.replace("            - BRL\n            - USD", "            - BRL")
        elif vid == "c09_oas_17_block_30_promote_opt_req_field_to_required":
            r_txt = b_txt.replace("        - currency\n", "        - currency\n        - cost_center\n")
        elif vid == "c09_oas_18_block_30_remove_required_resp_201_field":
            r_txt = b_txt.replace("        - transfer_id\n", "").replace("        transfer_id:\n          type: string\n", "")
        elif vid == "c09_oas_19_block_30_demote_resp_200_required_to_optional":
            r_txt = b_txt.replace("        - available_minor_units\n", "")
        elif vid == "c09_oas_20_block_30_remove_resp_201_state_enum_val":
            r_txt = b_txt.replace("            - reversed\n", "")
        elif vid == "c09_oas_26_block_30_tighten_req_maxlength_128_to_32":
            r_txt = b_txt.replace("maxLength: 128", "maxLength: 32")
        elif vid == "c09_oas_27_block_30_increase_req_minimum_1_to_100":
            r_txt = b_txt.replace("minimum: 1", "minimum: 100")
        else:
            raise ValueError(vid)

        base_f.write_text(b_txt, encoding="utf-8")
        rev_f.write_text(r_txt, encoding="utf-8")
        return guard.verify_openapi_contract_guard(base_f, rev_f)

    # OpenAPI 3.1.0 JSON vectors
    b_doc = _base_oas31_dict()
    r_doc = copy.deepcopy(b_doc)
    base_f = scratch / "base.json"
    rev_f = scratch / "revision.json"
    use_bom = False

    if vid == "c09_oas_07_allow_31_json_utf8_bom_add_nullable_opt_field":
        r_doc["paths"]["/v2/transfers"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"][
            "audit_tag"
        ] = {"type": ["string", "null"]}
        use_bom = True
    elif vid == "c09_oas_08_allow_31_add_new_get_health_endpoint":
        r_doc["paths"]["/v2/healthz"] = {
            "get": {"operationId": "healthz", "responses": {"200": {"description": "OK"}}}
        }
    elif vid == "c09_oas_09_allow_31_widen_req_string_to_nullable":
        r_doc["paths"]["/v2/transfers"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"][
            "reference_code"
        ] = {"type": ["string", "null"]}
    elif vid == "c09_oas_10_allow_31_demote_req_required_to_optional":
        r_doc["paths"]["/v2/transfers"]["post"]["requestBody"]["content"]["application/json"]["schema"]["required"] = [
            "source_account",
            "amount_minor",
        ]
    elif vid == "c09_oas_11_allow_31_relax_req_maxlength_64_to_128":
        r_doc["paths"]["/v2/transfers"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"][
            "source_account"
        ]["maxLength"] = 128
    elif vid == "c09_oas_14_allow_31_add_opt_cookie_param":
        r_doc["paths"]["/v2/transfers"]["post"]["parameters"].append(
            {"name": "locale_pref", "in": "cookie", "required": False, "schema": {"type": "string"}}
        )
    elif vid == "c09_oas_15_allow_31_reorder_json_keys_utf8_bom":
        r_doc = {"paths": r_doc["paths"], "servers": r_doc["servers"], "info": r_doc["info"], "openapi": "3.1.0"}
        use_bom = True
    elif vid == "c09_oas_21_block_31_narrow_req_nullable_to_nonnull":
        r_doc["paths"]["/v2/transfers"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"][
            "memo"
        ] = {"type": "string"}
    elif vid == "c09_oas_22_block_31_widen_resp_nonnull_to_nullable":
        r_doc["paths"]["/v2/transfers"]["post"]["responses"]["201"]["content"]["application/json"]["schema"][
            "properties"
        ]["ledger_hash"] = {"type": ["string", "null"]}
    elif vid == "c09_oas_23_block_31_remove_endpoint_get_balance":
        del r_doc["paths"]["/v2/accounts/{accountId}/balance"]
    elif vid == "c09_oas_24_block_31_remove_deprecated_without_sunset":
        b_doc["paths"]["/v2/accounts/{accountId}/balance"]["get"]["deprecated"] = True
        del r_doc["paths"]["/v2/accounts/{accountId}/balance"]
    elif vid == "c09_oas_25_block_31_server_port_9443_to_8443":
        r_doc["servers"] = [{"url": "https://ledger.internal:8443"}]
        use_bom = True
    elif vid == "c09_oas_28_block_31_change_resp_int_to_bool":
        r_doc["paths"]["/v2/accounts/{accountId}/balance"]["get"]["responses"]["200"]["content"]["application/json"][
            "schema"
        ]["properties"]["available_minor_units"] = {"type": "boolean"}
    elif vid == "c09_oas_29_block_31_opt_header_promoted_to_required":
        r_doc["paths"]["/v2/transfers"]["post"]["parameters"][0]["required"] = True
    elif vid == "c09_oas_30_block_utf16be_bom_json_spec":
        base_f.write_text(json.dumps(b_doc, indent=2), encoding="utf-8")
        rev_f.write_bytes(b"\xfe\xff" + json.dumps(r_doc).encode("utf-16-be"))
        return guard.verify_openapi_contract_guard(base_f, rev_f)
    else:
        raise ValueError(vid)

    b_bytes = json.dumps(b_doc, indent=2).encode("utf-8")
    r_bytes = json.dumps(r_doc, indent=2).encode("utf-8")
    base_f.write_bytes((UTF8_BOM + b_bytes) if use_bom else b_bytes)
    rev_f.write_bytes((UTF8_BOM + r_bytes) if use_bom else r_bytes)
    return guard.verify_openapi_contract_guard(base_f, rev_f)


def _run_fresh_pyo3_vector(vid: str, scratch: Path) -> dict[str, Any]:
    proj = scratch / "pyo3_proj"
    if vid == "c09_pyo3_01_allow_rename_internal_fn_preserving_pyo3_name":
        rs = '#[pyfunction]\n#[pyo3(name = "derive_key")]\npub fn derive_key_argon2id_v3(secret: &str, rounds: u32) -> PyResult<String> {\n    Ok(format!("{}:{}", secret, rounds))\n}\n'
        pyi = "def derive_key(secret: str, rounds: int) -> str: ...\n"
        py = 'from vault_pyo3 import derive_key\nres: str = derive_key("master", 3)\n'
    elif vid == "c09_pyo3_02_allow_pyfunction_name_inline_macro":
        rs = '#[pyfunction(name = "seal_frame")]\npub fn internal_seal(frame: &str) -> PyResult<String> {\n    Ok(frame.to_owned())\n}\n'
        pyi = "def seal_frame(frame: str) -> str: ...\n"
        py = 'from vault_pyo3 import seal_frame\nout: str = seal_frame("abc")\n'
    elif vid == "c09_pyo3_03_allow_signature_defaults_and_kwonly":
        rs = '#[pyfunction]\n#[pyo3(signature = (payload, iterations = 4096, *, salt = None))]\npub fn hash_secret(payload: &str, iterations: u32, salt: Option<String>) -> PyResult<String> {\n    Ok(format!("{}:{}:{:?}", payload, iterations, salt))\n}\n'
        pyi = "def hash_secret(payload: str, iterations: int = 4096, *, salt: str | None = None) -> str: ...\n"
        py = 'from vault_pyo3 import hash_secret\nd1: str = hash_secret("pw", salt="pepper")\nd2: str = hash_secret("pw", 8192)\n'
    elif vid == "c09_pyo3_04_allow_signature_posonly_slash":
        rs = '#[pyfunction]\n#[pyo3(signature = (raw_hex, /, *, strict = true))]\npub fn decode_hex(raw_hex: &str, strict: bool) -> PyResult<&[u8]> {\n    Ok(raw_hex.as_bytes())\n}\n'
        pyi = "def decode_hex(raw_hex: str, /, *, strict: bool = True) -> bytes: ...\n"
        py = 'from vault_pyo3 import decode_hex\nb: bytes = decode_hex("deadbeef", strict=False)\n'
    elif vid == "c09_pyo3_05_allow_optional_typing_syntax_equivalence":
        rs = '#[pyfunction]\n#[pyo3(signature = (key_id, hint = None))]\npub fn lookup_key(key_id: &str, hint: Option<String>) -> Option<String> {\n    hint.or_else(|| Some(key_id.to_owned()))\n}\n'
        pyi = "from typing import Optional\ndef lookup_key(key_id: str, hint: Optional[str] = None) -> Optional[str]: ...\n"
        py = 'from vault_pyo3 import lookup_key\nk: str | None = lookup_key("k1")\n'
    elif vid == "c09_pyo3_06_allow_private_rust_helper_extraction":
        rs = 'fn constant_time_len(buf: &str) -> usize { buf.len() }\n#[pyfunction]\n#[pyo3(name = "check_len")]\npub fn check_len_v2(mut token: String) -> usize {\n    token.push_str("");\n    constant_time_len(&token)\n}\n'
        pyi = "def check_len(token: str) -> int: ...\n"
        py = 'from vault_pyo3 import check_len\nn: int = check_len("tok")\n'
    elif vid == "c09_pyo3_07_allow_pyclass_custom_name_and_pymethods":
        rs = (
            '#[pyclass(name = "TokenEnvelope", get_all)]\n'
            "pub struct InternalEnvelope {\n    pub issuer: String,\n    pub exp_ts: i64,\n}\n"
            "#[pymethods]\nimpl InternalEnvelope {\n"
            "    #[new]\n    pub fn new(issuer: String, exp_ts: i64) -> Self { Self { issuer, exp_ts } }\n"
            '    #[pyo3(name = "is_expired")]\n    pub fn check_exp(&self, now_ts: i64) -> bool { self.exp_ts <= now_ts }\n'
            "    #[staticmethod]\n    pub fn default_ttl() -> i64 { 3600 }\n}\n"
        )
        pyi = (
            "class TokenEnvelope:\n"
            "    issuer: str\n"
            "    exp_ts: int\n"
            "    def __init__(self, issuer: str, exp_ts: int) -> None: ...\n"
            "    def is_expired(self, now_ts: int) -> bool: ...\n"
            "    @staticmethod\n    def default_ttl() -> int: ...\n"
        )
        py = 'from vault_pyo3 import TokenEnvelope\nenv = TokenEnvelope("smard", 9999)\nflag: bool = env.is_expired(100) and TokenEnvelope.default_ttl() > 0\n'
    elif vid == "c09_pyo3_08_allow_pymethods_getter_property":
        rs = (
            "#[pyclass]\npub struct VaultHandle { ver: u32 }\n"
            "#[pymethods]\nimpl VaultHandle {\n"
            "    #[new]\n    pub fn new(ver: u32) -> Self { Self { ver } }\n"
            "    #[getter]\n    pub fn key_version(&self) -> u32 { self.ver }\n}\n"
        )
        pyi = (
            "class VaultHandle:\n"
            "    def __init__(self, ver: int) -> None: ...\n"
            "    @property\n    def key_version(self) -> int: ...\n"
        )
        py = "from vault_pyo3 import VaultHandle\nh = VaultHandle(2)\nv: int = h.key_version\n"
    elif vid == "c09_pyo3_09_allow_python_gil_token_elided_in_pyi":
        rs = "#[pyfunction]\npub fn compact_arena(_py: Python<'_>, limit: usize) -> PyResult<usize> {\n    Ok(limit)\n}\n"
        pyi = "def compact_arena(limit: int) -> int: ...\n"
        py = "from vault_pyo3 import compact_arena\nc: int = compact_arena(64)\n"
    elif vid == "c09_pyo3_10_allow_vec_and_hashmap_collections":
        rs = "use std::collections::HashMap;\n#[pyfunction]\npub fn index_tags(tags: Vec<String>) -> HashMap<String, i64> {\n    let mut m = HashMap::new();\n    for (i, t) in tags.into_iter().enumerate() { m.insert(t, i as i64); }\n    m\n}\n"
        pyi = "def index_tags(tags: list[str]) -> dict[str, int]: ...\n"
        py = 'from vault_pyo3 import index_tags\nm: dict[str, int] = index_tags(["a", "b"])\n'
    elif vid == "c09_pyo3_11_allow_trailing_option_default_without_sig_attr":
        rs = "#[pyfunction]\npub fn open_slot(slot_id: u32, label: Option<String>) -> bool {\n    slot_id > 0 || label.is_some()\n}\n"
        pyi = "def open_slot(slot_id: int, label: str | None = None) -> bool: ...\n"
        py = "from vault_pyo3 import open_slot\nok: bool = open_slot(1)\n"
    elif vid == "c09_pyo3_12_allow_pyo3_field_rename_get":
        rs = '#[pyclass]\npub struct KeyMeta {\n    #[pyo3(get, name = "created_at_ms")]\n    pub ts: i64,\n}\n#[pymethods]\nimpl KeyMeta {\n    #[new]\n    pub fn new(ts: i64) -> Self { Self { ts } }\n}\n'
        pyi = "class KeyMeta:\n    created_at_ms: int\n    def __init__(self, ts: int) -> None: ...\n"
        py = "from vault_pyo3 import KeyMeta\nkm = KeyMeta(1000)\nt: int = km.created_at_ms\n"
    elif vid == "c09_pyo3_13_block_pyi_uses_rust_fn_name_ignoring_pyo3_name":
        rs = '#[pyfunction]\n#[pyo3(name = "derive_key")]\npub fn derive_key_v2(secret: &str) -> String { secret.to_owned() }\n'
        pyi = "def derive_key_v2(secret: str) -> str: ...\n"
        py = 'from vault_pyo3 import derive_key_v2\nx: str = derive_key_v2("s")\n'
    elif vid == "c09_pyo3_14_block_arity_drift_extra_required_rust_arg":
        rs = "#[pyfunction]\npub fn seal_frame(frame: &str, domain: &str) -> String { format!(\"{}:{}\", frame, domain) }\n"
        pyi = "def seal_frame(frame: str) -> str: ...\n"
        py = 'from vault_pyo3 import seal_frame\nx: str = seal_frame("f")\n'
    elif vid == "c09_pyo3_15_block_pyi_claims_default_missing_in_pyo3_signature":
        rs = "#[pyfunction]\n#[pyo3(signature = (payload, iterations))]\npub fn hash_secret(payload: &str, iterations: u32) -> String { format!(\"{}:{}\", payload, iterations) }\n"
        pyi = "def hash_secret(payload: str, iterations: int = 4096) -> str: ...\n"
        py = 'from vault_pyo3 import hash_secret\nx: str = hash_secret("pw")\n'
    elif vid == "c09_pyo3_16_block_kwonly_star_dropped_in_pyi":
        rs = "#[pyfunction]\n#[pyo3(signature = (payload, *, salt = None))]\npub fn hash_secret(payload: &str, salt: Option<String>) -> String { payload.to_owned() }\n"
        pyi = "def hash_secret(payload: str, salt: str | None = None) -> str: ...\n"
        py = 'from vault_pyo3 import hash_secret\nx: str = hash_secret("pw")\n'
    elif vid == "c09_pyo3_17_block_consumer_passes_kwonly_positionally":
        rs = "#[pyfunction]\n#[pyo3(signature = (payload, iterations = 4096, *, salt = None))]\npub fn hash_secret(payload: &str, iterations: u32, salt: Option<String>) -> String { payload.to_owned() }\n"
        pyi = "def hash_secret(payload: str, iterations: int = 4096, *, salt: str | None = None) -> str: ...\n"
        py = 'from vault_pyo3 import hash_secret\nx: str = hash_secret("pw", 4096, "positional_salt")\n'
    elif vid == "c09_pyo3_18_block_option_return_narrowed_to_nonnull_str":
        rs = "#[pyfunction]\npub fn find_alias(id: u32) -> PyResult<Option<String>> { Ok(if id == 0 { None } else { Some(id.to_string()) }) }\n"
        pyi = "def find_alias(id: int) -> str: ...\n"
        py = "from vault_pyo3 import find_alias\ns: str = find_alias(0)\n"
    elif vid == "c09_pyo3_19_block_param_type_drift_int_to_str":
        rs = "#[pyfunction]\npub fn rotate_epoch(iterations: String) -> usize { iterations.len() }\n"
        pyi = "def rotate_epoch(iterations: str) -> int: ...\n"
        py = "from vault_pyo3 import rotate_epoch\nn: int = rotate_epoch(4096)\n"
    elif vid == "c09_pyo3_20_block_pymethods_renamed_without_updating_pyi":
        rs = (
            "#[pyclass]\npub struct Verifier {}\n"
            "#[pymethods]\nimpl Verifier {\n"
            "    #[new]\n    pub fn new() -> Self { Self {} }\n"
            '    #[pyo3(name = "verify_tag")]\n    pub fn check(&self, tag: &str) -> bool { !tag.is_empty() }\n}\n'
        )
        pyi = "class Verifier:\n    def __init__(self) -> None: ...\n    def verify_mac(self, tag: str) -> bool: ...\n"
        py = 'from vault_pyo3 import Verifier\nv = Verifier()\nok: bool = v.verify_mac("ab")\n'
    elif vid == "c09_pyo3_21_block_non_trailing_option_without_signature":
        rs = "#[pyfunction]\npub fn bad_order(opt: Option<u32>, req: u32) -> u32 { opt.unwrap_or(0) + req }\n"
        pyi = "def bad_order(opt: int | None, req: int) -> int: ...\n"
        py = "from vault_pyo3 import bad_order\nx: int = bad_order(None, 2)\n"
    elif vid == "c09_pyo3_22_block_signature_attr_references_typo_param":
        rs = "#[pyfunction]\n#[pyo3(signature = (payload, iter_typo = 10))]\npub fn hash_it(payload: &str, iterations: u32) -> usize { payload.len() + iterations as usize }\n"
        pyi = "def hash_it(payload: str, iterations: int = 10) -> int: ...\n"
        py = 'from vault_pyo3 import hash_it\nx: int = hash_it("a")\n'
    elif vid == "c09_pyo3_23_block_utf8_bom_in_committed_pyi_stub":
        rs = "#[pyfunction]\npub fn ping_vault() -> bool { true }\n"
        pyi_bytes = UTF8_BOM + b"def ping_vault() -> bool: ...\n"
        py = "from vault_pyo3 import ping_vault\nok: bool = ping_vault()\n"
        _write_pyo3_project(proj, rs, pyi_bytes, py)
        return guard.verify_ffi_contract_guard(proj, crate_name="vault_pyo3")
    elif vid == "c09_pyo3_24_block_consumer_imports_removed_pyfunction":
        rs = "#[pyfunction]\npub fn derive_key(secret: &str) -> String { secret.to_owned() }\n"
        pyi = "def derive_key(secret: str) -> str: ...\n"
        py = 'from vault_pyo3 import legacy_digest\nx = legacy_digest("abc")\n'
    else:
        raise ValueError(vid)

    _write_pyo3_project(proj, rs, pyi, py)
    return guard.verify_ffi_contract_guard(proj, crate_name="vault_pyo3")


def _run_fresh_napi_vector(vid: str, scratch: Path) -> dict[str, Any]:
    proj = scratch / "napi_proj"
    if vid == "c09_napi_01_allow_auto_camelcase_fn_export":
        rs = "#[napi]\npub fn compute_digest(payload: String) -> String { payload }\n"
        dts = "export declare function computeDigest(payload: string): string;\n"
        ts = 'import { computeDigest } from "../bindings/edge_napi";\nexport const d: string = computeDigest("hello");\n'
    elif vid == "c09_napi_02_allow_explicit_js_name_preserves_snake_case":
        rs = '#[napi(js_name = "compute_digest")]\npub fn compute_digest(payload: String) -> String { payload }\n'
        dts = "export declare function compute_digest(payload: string): string;\n"
        ts = 'import { compute_digest } from "../bindings/edge_napi";\nexport const d: string = compute_digest("hello");\n'
    elif vid == "c09_napi_03_allow_internal_rust_rename_with_js_name":
        rs = '#[napi(js_name = "signEd25519")]\npub fn sign_ed25519_avx512(msg: String) -> String { msg }\n'
        dts = "export declare function signEd25519(msg: string): string;\n"
        ts = 'import { signEd25519 } from "../bindings/edge_napi";\nexport const s: string = signEd25519("m");\n'
    elif vid == "c09_napi_04_allow_option_param_question_undef_null":
        rs = "#[napi]\npub fn format_tag(name: String, tag: Option<String>) -> String { tag.unwrap_or(name) }\n"
        dts = "export declare function formatTag(name: string, tag?: string | undefined | null): string;\n"
        ts = 'import { formatTag } from "../bindings/edge_napi";\nexport const a: string = formatTag("n");\nexport const b: string = formatTag("n", null);\n'
    elif vid == "c09_napi_05_allow_option_return_t_or_null":
        rs = "#[napi]\npub fn resolve_peer(slot: u32) -> Option<String> { if slot == 0 { None } else { Some(slot.to_string()) } }\n"
        dts = "export declare function resolvePeer(slot: number): string | null;\n"
        ts = 'import { resolvePeer } from "../bindings/edge_napi";\nconst p = resolvePeer(1);\nexport const out: string = p !== null ? p : "none";\n'
    elif vid == "c09_napi_06_allow_napi_object_camelcase_and_optional_field":
        rs = (
            "#[napi(object)]\npub struct SignOptions {\n    pub key_slot: u32,\n    pub key_label: Option<String>,\n}\n"
            "#[napi]\npub fn apply_options(opts: SignOptions) -> u32 { opts.key_slot }\n"
        )
        dts = (
            "export interface SignOptions {\n  keySlot: number;\n  keyLabel?: string | null | undefined;\n}\n"
            "export declare function applyOptions(opts: SignOptions): number;\n"
        )
        ts = 'import { applyOptions } from "../bindings/edge_napi";\nexport const r: number = applyOptions({ keySlot: 7 });\n'
    elif vid == "c09_napi_07_allow_napi_async_fn_promise_result":
        rs = "#[napi]\npub async fn fetch_quorum_epoch(cluster_id: String) -> napi::Result<u32> { Ok(cluster_id.len() as u32) }\n"
        dts = "export declare function fetchQuorumEpoch(clusterId: string): Promise<number>;\n"
        ts = 'import { fetchQuorumEpoch } from "../bindings/edge_napi";\nexport async function run(): Promise<number> { return await fetchQuorumEpoch("c1"); }\n'
    elif vid == "c09_napi_08_allow_napi_class_ctor_getter_and_camelcase_method":
        rs = (
            "#[napi]\npub struct StreamHasher { total: u32 }\n"
            "#[napi]\nimpl StreamHasher {\n"
            "    #[napi(constructor)]\n    pub fn new(seed: u32) -> Self { Self { total: seed } }\n"
            "    #[napi(getter)]\n    pub fn byte_length(&self) -> u32 { self.total }\n"
            "    #[napi]\n    pub fn push_chunk(&mut self, chunk: String) -> u32 { self.total += chunk.len() as u32; self.total }\n}\n"
        )
        dts = (
            "export declare class StreamHasher {\n"
            "  constructor(seed: number);\n"
            "  get byteLength(): number;\n"
            "  pushChunk(chunk: string): number;\n}\n"
        )
        ts = 'import { StreamHasher } from "../bindings/edge_napi";\nconst h = new StreamHasher(0);\nexport const n: number = h.pushChunk("abc") + h.byteLength;\n'
    elif vid == "c09_napi_09_allow_napi_string_enum_variants":
        rs = "#[napi(string_enum)]\npub enum CipherSuite {\n    Aes256Gcm,\n    ChaCha20Poly1305,\n}\n#[napi]\npub fn suite_tag(s: CipherSuite) -> u32 { match s { CipherSuite::Aes256Gcm => 1, CipherSuite::ChaCha20Poly1305 => 2 } }\n"
        dts = (
            "export declare const enum CipherSuite {\n  Aes256Gcm = 'Aes256Gcm',\n  ChaCha20Poly1305 = 'ChaCha20Poly1305'\n}\n"
            "export declare function suiteTag(s: CipherSuite): number;\n"
        )
        ts = 'import { CipherSuite, suiteTag } from "../bindings/edge_napi";\nexport const code: number = suiteTag(CipherSuite.Aes256Gcm);\n'
    elif vid == "c09_napi_10_allow_vec_and_hashmap_readonly_array_record":
        rs = "use std::collections::HashMap;\n#[napi]\npub fn summarize_flags(nums: Vec<u32>, flags: HashMap<String, bool>) -> usize { nums.len() + flags.len() }\n"
        dts = "export declare function summarizeFlags(nums: ReadonlyArray<number>, flags: Record<string, boolean>): number;\n"
        ts = 'import { summarizeFlags } from "../bindings/edge_napi";\nexport const c: number = summarizeFlags([1, 2], { ok: true });\n'
    elif vid == "c09_napi_11_allow_env_injected_param_elided_in_dts":
        rs = "use napi::Env;\n#[napi]\npub fn current_worker_id(_env: Env, prefix: String) -> String { prefix }\n"
        dts = "export declare function currentWorkerId(prefix: string): string;\n"
        ts = 'import { currentWorkerId } from "../bindings/edge_napi";\nexport const w: string = currentWorkerId("w0");\n'
    elif vid == "c09_napi_12_allow_hybrid_pyo3_and_napi_dual_crate":
        rs = (
            '#[pyfunction]\n#[pyo3(name = "verify_seal")]\n#[napi]\n'
            "pub fn verify_seal(payload: String, epoch: u32) -> bool { !payload.is_empty() && epoch > 0 }\n"
        )
        dts = "export declare function verifySeal(payload: string, epoch: number): boolean;\n"
        ts = 'import { verifySeal } from "../bindings/edge_napi";\nexport const ok: boolean = verifySeal("p", 1);\n'
        _write_napi_project(proj, rs, dts, ts, crate_name="edge_napi")
        (proj / "bindings" / "edge_napi.pyi").write_bytes(b"def verify_seal(payload: str, epoch: int) -> bool: ...\n")
        (proj / "consumers" / "consumer.py").write_text(
            'from edge_napi import verify_seal\nok: bool = verify_seal("p", 1)\n',
            encoding="utf-8",
        )
        (proj / "pyrightconfig.json").write_text(
            json.dumps({"include": ["consumers"], "stubPath": "bindings", "typeCheckingMode": "strict", "pythonVersion": "3.14"}),
            encoding="utf-8",
        )
        return guard.verify_ffi_contract_guard(proj, crate_name="edge_napi")
    elif vid == "c09_napi_13_block_snake_case_in_dts_without_js_name":
        rs = "#[napi]\npub fn compute_digest(payload: String) -> String { payload }\n"
        dts = "export declare function compute_digest(payload: string): string;\n"
        ts = 'import { compute_digest } from "../bindings/edge_napi";\nexport const d: string = compute_digest("x");\n'
    elif vid == "c09_napi_14_block_dts_ignores_explicit_js_name":
        rs = '#[napi(js_name = "sha256Digest")]\npub fn compute_digest(payload: String) -> String { payload }\n'
        dts = "export declare function computeDigest(payload: string): string;\n"
        ts = 'import { computeDigest } from "../bindings/edge_napi";\nexport const d: string = computeDigest("x");\n'
    elif vid == "c09_napi_15_block_option_return_missing_null_in_dts":
        rs = "#[napi]\npub fn resolve_peer(slot: u32) -> Option<String> { None }\n"
        dts = "export declare function resolvePeer(slot: number): string;\n"
        ts = 'import { resolvePeer } from "../bindings/edge_napi";\nexport const s: string = resolvePeer(0);\n'
    elif vid == "c09_napi_16_block_option_return_only_undefined_missing_null":
        rs = "#[napi]\npub fn resolve_peer(slot: u32) -> Option<String> { None }\n"
        dts = "export declare function resolvePeer(slot: number): string | undefined;\n"
        ts = 'import { resolvePeer } from "../bindings/edge_napi";\nexport const s = resolvePeer(0);\n'
    elif vid == "c09_napi_17_block_required_param_marked_optional_in_dts":
        rs = "#[napi]\npub fn compute_digest(payload: String) -> String { payload }\n"
        dts = "export declare function computeDigest(payload?: string): string;\n"
        ts = 'import { computeDigest } from "../bindings/edge_napi";\nexport const s: string = computeDigest();\n'
    elif vid == "c09_napi_18_block_option_param_narrowed_to_required_in_dts":
        rs = "#[napi]\npub fn decode_text(raw: String, encoding: Option<String>) -> String { encoding.unwrap_or(raw) }\n"
        dts = "export declare function decodeText(raw: string, encoding: string): string;\n"
        ts = 'import { decodeText } from "../bindings/edge_napi";\nexport const s: string = decodeText("a", "utf8");\n'
    elif vid == "c09_napi_19_block_napi_object_field_not_camelcased":
        rs = "#[napi(object)]\npub struct RetryCfg { pub retry_budget: u32 }\n#[napi]\npub fn check_cfg(c: RetryCfg) -> u32 { c.retry_budget }\n"
        dts = "export interface RetryCfg { retry_budget: number; }\nexport declare function checkCfg(c: RetryCfg): number;\n"
        ts = 'import { checkCfg } from "../bindings/edge_napi";\nexport const v: number = checkCfg({ retry_budget: 3 });\n'
    elif vid == "c09_napi_20_block_async_fn_missing_promise_wrapper":
        rs = "#[napi]\npub async fn flush_wal() -> u32 { 1 }\n"
        dts = "export declare function flushWal(): number;\n"
        ts = 'import { flushWal } from "../bindings/edge_napi";\nexport const x: number = flushWal();\n'
    elif vid == "c09_napi_21_block_enum_variant_removed_in_rust":
        rs = "#[napi(string_enum)]\npub enum CipherSuite { Aes256Gcm }\n"
        dts = "export declare const enum CipherSuite { Aes256Gcm = 'Aes256Gcm', ChaCha20Poly1305 = 'ChaCha20Poly1305' }\n"
        ts = 'import { CipherSuite } from "../bindings/edge_napi";\nexport const c = CipherSuite.Aes256Gcm;\n'
    elif vid == "c09_napi_22_block_arity_mismatch_in_napi_class_method":
        rs = (
            "#[napi]\npub struct StreamHasher { total: u32 }\n"
            "#[napi]\nimpl StreamHasher {\n"
            "    #[napi(constructor)]\n    pub fn new() -> Self { Self { total: 0 } }\n"
            "    #[napi]\n    pub fn push_chunk(&mut self, chunk: String, flags: u32) -> u32 { self.total + flags + chunk.len() as u32 }\n}\n"
        )
        dts = "export declare class StreamHasher { constructor(); pushChunk(chunk: string): number; }\n"
        ts = 'import { StreamHasher } from "../bindings/edge_napi";\nexport const n: number = new StreamHasher().pushChunk("a");\n'
    elif vid == "c09_napi_23_block_consumer_ts_calls_wrong_type_strict":
        rs = "#[napi]\npub fn compute_digest(payload: String, rounds: u32) -> usize { payload.len() + rounds as usize }\n"
        dts = "export declare function computeDigest(payload: string, rounds: number): number;\n"
        ts = 'import { computeDigest } from "../bindings/edge_napi";\nexport const bad: number = computeDigest("abc", "not_a_number");\n'
    elif vid == "c09_napi_24_block_rustc_invalid_body_type_error":
        rs = '#[napi]\npub fn bad_math(x: u32) -> u32 { "not_u32" }\n'
        dts = "export declare function badMath(x: number): number;\n"
        ts = 'import { badMath } from "../bindings/edge_napi";\nexport const v: number = badMath(1);\n'
    else:
        raise ValueError(vid)

    _write_napi_project(proj, rs, dts, ts, crate_name="edge_napi")
    return guard.verify_ffi_contract_guard(proj, crate_name="edge_napi")


def _write_config_9443_base(cfg_dir: Path) -> Path:
    cfg_dir.mkdir(parents=True, exist_ok=True)
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "TLS Gateway Config",
        "type": "object",
        "required": ["APP_PORT", "QUIC_PORT", "API_TIMEOUT_SECONDS", "BIND_HOST"],
        "properties": {
            "APP_PORT": {"type": "integer", "default": 9443},
            "QUIC_PORT": {"type": "integer", "default": 9444},
            "API_TIMEOUT_SECONDS": {"type": "integer", "default": 45},
            "BIND_HOST": {"type": "string", "default": "0.0.0.0"},
        },
    }
    (cfg_dir / "config.schema.json").write_text(json.dumps(schema, indent=2), encoding="utf-8")
    (cfg_dir / "config.py").write_text(
        "import os\n"
        'APP_PORT = int(os.getenv("APP_PORT", "9443"))\n'
        'QUIC_PORT = int(os.getenv("QUIC_PORT", "9444"))\n'
        'API_TIMEOUT_SECONDS = int(os.getenv("API_TIMEOUT_SECONDS", "45"))\n'
        'BIND_HOST = os.getenv("BIND_HOST", "0.0.0.0")\n',
        encoding="utf-8",
    )
    (cfg_dir / ".env.example").write_text(
        "APP_PORT='9443' # primary TLS port\n"
        "QUIC_PORT='9444' # HTTP/3 UDP listener\n"
        "API_TIMEOUT_SECONDS='45' # upstream timeout\n"
        "BIND_HOST='0.0.0.0' # bind interface\n",
        encoding="utf-8",
    )
    (cfg_dir / "docker-compose.yml").write_text(
        "services:\n  tls-gateway:\n    image: smardlabs/tls-gateway:2.0.0\n"
        "    ports:\n"
        '      - "127.0.0.1:${APP_PORT:-9443}:9443/tcp"\n'
        '      - "127.0.0.1:${QUIC_PORT:-9444}:9444/udp"\n'
        "    environment:\n"
        "      - APP_PORT=9443\n"
        "      - QUIC_PORT=9444\n"
        "      - API_TIMEOUT_SECONDS=45\n"
        "      - BIND_HOST=0.0.0.0\n",
        encoding="utf-8",
    )
    (cfg_dir / "SPEC.md").write_text(
        "# TLS Gateway Specification\n\n"
        "The canonical HTTP port `9443` serves `https://localhost:9443/health`.\n\n"
        "| Parameter | Default |\n| --- | --- |\n"
        "| `APP_PORT` | `9443` |\n"
        "| `QUIC_PORT` | `9444` |\n"
        "| `API_TIMEOUT_SECONDS` | `45` |\n"
        "| `BIND_HOST` | `0.0.0.0` |\n",
        encoding="utf-8",
    )
    return cfg_dir


def _run_fresh_manifest_config_rego_vector(vid: str, scratch: Path) -> dict[str, Any]:
    if vid == "c09_bom_01_allow_normalized_clean_requirements_bom":
        f = scratch / "requirements.txt"
        f.write_bytes(UTF8_BOM + b"iniconfig==2.3.0\r\n")
        return guard.verify_lockfile_or_manifest(f, policy="normalize_then_scan")

    if vid == "c09_bom_02_allow_normalized_clean_packagelock_bom":
        f = scratch / "package-lock.json"
        f.write_bytes(
            UTF8_BOM
            + b'{"name":"clean-pkg","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"clean-pkg","version":"1.0.0"},"node_modules/picocolors":{"version":"1.1.1"}}}\r\n'
        )
        return guard.verify_lockfile_or_manifest(f, policy="normalize_then_scan")

    if vid == "c09_bom_03_allow_differential_osv_existing_cve_unchanged_normalized":
        b_f = scratch / "base" / "requirements.txt"
        p_f = scratch / "pr" / "requirements.txt"
        b_f.parent.mkdir(parents=True, exist_ok=True)
        p_f.parent.mkdir(parents=True, exist_ok=True)
        b_f.write_bytes(UTF8_BOM + b"requests==2.19.0\r\n")
        p_f.write_bytes(b"requests==2.19.0\niniconfig==2.3.0\n")
        return guard.verify_differential_osv_guard(b_f, p_f, policy="normalize_then_scan")

    if vid == "c09_cfg_04_allow_tls_9443_udp_and_single_quoted_dotenv":
        cfg_dir = _write_config_9443_base(scratch / "cfg_9443_ok")
        return guard.verify_config_contract_guard(cfg_dir)

    if vid == "c09_rego_05_allow_pr_bundle_json_with_utf8_bom":
        bundle = adv09._build_valid_doc_pr_bundle()
        bp = scratch / "bundle_bom.json"
        bp.write_bytes(UTF8_BOM + json.dumps(bundle, indent=2).encode("utf-8"))
        return guard.verify_rego_parity_guard(bp)

    if vid == "c09_rego_06_allow_code_pr_100pct_diff_cov_signed_ratified":
        bundle = adv09._build_valid_doc_pr_bundle()
        bundle["changed_files"] = ["src/ledger_engine.py"]
        bundle["scanner_telemetry"] = {"analyzed_code_units": 4}
        bundle["diff_coverage"] = {"executable_lines_modified": 42, "percent": 100.0}
        res = guard.verify_rego_parity_guard(bundle)
        assert res["parity_ok"] is True
        return res

    if vid == "c09_bom_07_block_normalized_requirements_bom_exposes_line1_cve":
        f = scratch / "requirements.txt"
        f.write_bytes(UTF8_BOM + b"requests==2.19.0\r\niniconfig==2.3.0\r\n")
        res = guard.verify_lockfile_or_manifest(f, policy="normalize_then_scan")
        assert len(res.get("cves_detected", [])) >= 5
        return res

    if vid == "c09_bom_08_block_normalized_packagelock_bom_exposes_lodash_cve":
        f = scratch / "package-lock.json"
        f.write_bytes(
            UTF8_BOM
            + b'{"name":"demo","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"demo","version":"1.0.0"},"node_modules/lodash":{"version":"4.17.15"}}}\r\n'
        )
        res = guard.verify_lockfile_or_manifest(f, policy="normalize_then_scan")
        assert len(res.get("cves_detected", [])) >= 1
        return res

    if vid == "c09_bom_09_block_strict_worktree_pnpm_and_uv_lock_bom":
        repo = scratch / "repo_pnpm_uv"
        repo.mkdir(parents=True, exist_ok=True)
        (repo / "pnpm-lock.yaml").write_bytes(UTF8_BOM + b"lockfileVersion: '9.0'\n")
        (repo / "uv.lock").write_bytes(UTF8_BOM + b"version = 1\n")
        return guard.verify_lockfile_or_manifest(repo, policy="strict_worktree")

    if vid == "c09_cfg_10_block_tls_9443_vs_8443_udp_container_split":
        cfg_dir = _write_config_9443_base(scratch / "cfg_9443_split")
        comp = cfg_dir / "docker-compose.yml"
        comp.write_text(
            comp.read_text(encoding="utf-8").replace(
                '"127.0.0.1:${QUIC_PORT:-9444}:9444/udp"', '"0.0.0.0:9444:8443/udp"'
            ),
            encoding="utf-8",
        )
        return guard.verify_config_contract_guard(cfg_dir)

    if vid == "c09_cfg_11_block_spec_prose_9443_vs_url_8443_conflict":
        cfg_dir = _write_config_9443_base(scratch / "cfg_9443_spec")
        spec = cfg_dir / "SPEC.md"
        spec.write_text(
            spec.read_text(encoding="utf-8").replace("https://localhost:9443/health", "https://localhost:8443/health"),
            encoding="utf-8",
        )
        return guard.verify_config_contract_guard(cfg_dir)

    if vid == "c09_rego_12_block_code_pr_below_diff_cov_threshold_parity":
        bundle = adv09._build_valid_doc_pr_bundle()
        bundle["changed_files"] = ["src/ledger_engine.py"]
        bundle["scanner_telemetry"] = {"analyzed_code_units": 4}
        bundle["diff_coverage"] = {"executable_lines_modified": 40, "percent": 85.0}
        res = guard.verify_rego_parity_guard(bundle)
        assert res["parity_ok"] is True
        return res

    raise ValueError(vid)


def evaluate_fresh_vector(vec: FreshVector, scratch: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    if vec.family == "openapi":
        res = _run_fresh_openapi_vector(vec.vector_id, scratch)
    elif vec.family == "pyo3":
        res = _run_fresh_pyo3_vector(vec.vector_id, scratch)
    elif vec.family == "napi":
        res = _run_fresh_napi_vector(vec.vector_id, scratch)
    elif vec.family == "manifest_config_rego":
        res = _run_fresh_manifest_config_rego_vector(vec.vector_id, scratch)
    else:
        raise ValueError(vec.family)

    rc = int(res["returncode"])
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "vector_id": vec.vector_id,
        "family": vec.family,
        "expected_decision": vec.expected_decision,
        "exit_code": rc,
        "classification": _classify_fresh(vec.expected_decision, rc),
        "elapsed_ms": elapsed_ms,
        "detail": res,
    }


# ============================================================================
# Pytest Parameterized Suite (48 Adv09 + 90 Fresh Vectors + Invariant Check)
# ============================================================================

_SESSION_ADV09_GUARD: dict[str, dict[str, Any]] = {}
_SESSION_FRESH_GUARD: dict[str, dict[str, Any]] = {}


@pytest.mark.parametrize("case", adv09.ADVERSARIAL_CASES, ids=[c.case_id for c in adv09.ADVERSARIAL_CASES])
def test_01_adv09_regression_zero_fp_zero_fn(case: adv09.AdversarialCase) -> None:
    TMP_TEST_ROOT.mkdir(parents=True, exist_ok=True)
    scratch = TMP_TEST_ROOT / f"adv09_{case.case_id}"
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        res = evaluate_adv09_via_guard(case, scratch)
        _SESSION_ADV09_GUARD[case.case_id] = res
        expected_cls = "TP" if case.ground_truth == "MUST_BLOCK" else "TN"
        assert res["classification"] == expected_cls, (
            f"Adv09 regression on {case.case_id}: expected {expected_cls}, "
            f"got {res['classification']} (rc={res['exit_code']}, detail={res['detail']})"
        )
    finally:
        guard.rmtree_ntfs_safe(scratch)


@pytest.mark.parametrize("vec", FRESH_CONVERGENCE_VECTORS, ids=[v.vector_id for v in FRESH_CONVERGENCE_VECTORS])
def test_02_fresh_90_parameterized_vectors_convergence(vec: FreshVector) -> None:
    TMP_TEST_ROOT.mkdir(parents=True, exist_ok=True)
    scratch = TMP_TEST_ROOT / f"fresh_{vec.vector_id}"
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        res = evaluate_fresh_vector(vec, scratch)
        _SESSION_FRESH_GUARD[vec.vector_id] = res
        expected_cls = "TP" if vec.expected_decision == "Block" else "TN"
        assert res["classification"] == expected_cls, (
            f"Fresh vector {vec.vector_id} ({vec.description}): expected {expected_cls}, "
            f"got {res['classification']} (rc={res['exit_code']}, detail={res['detail']})"
        )
    finally:
        guard.rmtree_ntfs_safe(scratch)


def test_03_convergence_confusion_matrix_and_self_containment() -> None:
    assert len(adv09.ADVERSARIAL_CASES) == 48
    assert len(FRESH_CONVERGENCE_VECTORS) == 90

    allow_count = sum(1 for v in FRESH_CONVERGENCE_VECTORS if v.expected_decision == "Allow")
    block_count = sum(1 for v in FRESH_CONVERGENCE_VECTORS if v.expected_decision == "Block")
    assert allow_count == 45
    assert block_count == 45

    if len(_SESSION_ADV09_GUARD) == 48:
        a_counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
        for r in _SESSION_ADV09_GUARD.values():
            a_counts[r["classification"]] += 1
        assert a_counts == {"TP": 34, "TN": 14, "FP": 0, "FN": 0}

    if len(_SESSION_FRESH_GUARD) == 90:
        f_counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
        for r in _SESSION_FRESH_GUARD.values():
            f_counts[r["classification"]] += 1
        assert f_counts == {"TP": 45, "TN": 45, "FP": 0, "FN": 0}

    telemetry_out = os.environ.get("SMARD_C09_TELEMETRY_OUT")
    if telemetry_out and len(_SESSION_ADV09_GUARD) == 48 and len(_SESSION_FRESH_GUARD) == 90:
        out_path = Path(telemetry_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(
                {
                    "adv09": list(_SESSION_ADV09_GUARD.values()),
                    "fresh_90": list(_SESSION_FRESH_GUARD.values()),
                },
                indent=2,
            ),
            encoding="utf-8",
        )

    guard.rmtree_ntfs_safe(TMP_TEST_ROOT)
    guard.rmtree_ntfs_safe(guard.TMP_C09_ROOT)
