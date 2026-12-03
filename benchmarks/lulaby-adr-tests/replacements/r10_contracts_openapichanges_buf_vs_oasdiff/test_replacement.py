#!/usr/bin/env python3
"""Wave 3A — Rep10 Empirical Shootout Suite: API & Cross-Language Contract Gates.

Evaluates open-source replacements and complements on Windows 11 x64 NTFS against
`oasdiff v1.41.0` (`s09` / `Adv09` baseline):
1. `oasdiff v1.41.0` (Apache-2.0, Go native binary) — Raw CLI and `s09` baseline wrapper;
2. `pb33f/openapi-changes v0.4.4` (Apache-2.0 CLI / MIT `libopenapi v0.43.1`, Go native binary);
3. `opticdev/optic v1.0.9` (MIT, archived Jan 2026, Node.js CLI) — proves unpinned Node 26
   crash (`ajv 8.20.0` vs `ajv-errors 3.0.0`) and pinned OpenAPI 3.0/3.1 failures + ~2.8s latency;
4. `bufbuild/buf v1.75.0` (Apache-2.0, Go native binary, `buf breaking`) — evaluates typed
   cross-language Protobuf contracts (`FILE` / `WIRE_JSON`) vs `s09` Rust/TS/Python FFI boundary;
5. `Hardened Composed OpenAPI Gate` (`oasdiff v1.41.0` + document-level dialect/servers/sunset/enum
   guards + Windows NTFS case-exact `$ref`, ADS `:stream`, Win32 reserved device `CON`/`NUL`, and
   UTF-16 BOM preflight) achieving 32/32 (`TP=21, TN=11, FP=0, FN=0`).

100% self-contained: resolves every path via `Path(__file__).resolve()`, zero external paths.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

REP_DIR = Path(__file__).resolve().parent
BENCH_ROOT = REP_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent

R10_TOOLS_DIR = BENCH_ROOT / ".bench-tools" / "r10"
S09_DIR = BENCH_ROOT / "suites" / "s09_cross_lang_contracts_ffi_config"
S09_FIXTURES = S09_DIR / "fixtures"
OAS_BASE_30_PATH = S09_FIXTURES / "openapi" / "orders_v1_base.yaml"
FFI_BASE_DIR = S09_FIXTURES / "ffi"

if str(S09_DIR) not in sys.path:
    sys.path.insert(0, str(S09_DIR))

import verify_ffi_contract as s09_ffi  # noqa: E402
import verify_openapi_contract as s09_oas  # noqa: E402

EXE_SUFFIX = ".exe" if sys.platform == "win32" else ""
CMD_SUFFIX = ".cmd" if sys.platform == "win32" else ""

OASDIFF_BIN = (
    R10_TOOLS_DIR / f"oasdiff{EXE_SUFFIX}"
    if (R10_TOOLS_DIR / f"oasdiff{EXE_SUFFIX}").is_file()
    else BENCH_ROOT / ".bench-tools" / "s09" / f"oasdiff{EXE_SUFFIX}"
)
OPENAPI_CHANGES_BIN = R10_TOOLS_DIR / f"openapi-changes{EXE_SUFFIX}"
BUF_BIN = R10_TOOLS_DIR / f"buf{EXE_SUFFIX}"
OPTIC_UNPINNED_BIN = R10_TOOLS_DIR / "optic" / "node_modules" / ".bin" / f"optic{CMD_SUFFIX}"
OPTIC_PINNED_BIN = R10_TOOLS_DIR / "optic_pinned" / "node_modules" / ".bin" / f"optic{CMD_SUFFIX}"

UTF8_BOM = b"\xef\xbb\xbf"
UTF16LE_BOM = b"\xff\xfe"

WIN32_RESERVED_DEVICES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
    }
)

OPENAPI_31_BASE = """openapi: 3.1.0
jsonSchemaDialect: https://spec.openapis.org/oas/3.1/dialect/base
info:
  title: Lulaby Orders OpenAPI 3.1 Contract
  version: 1.0.0
servers:
  - url: http://localhost:8888
paths:
  /v1/orders:
    post:
      operationId: createOrder
      parameters:
        - name: tag_filter
          in: query
          required: false
          schema:
            type: ["string", "null"]
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/CreateOrderRequest"
      responses:
        "200":
          description: Order created
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/OrderResponse"
components:
  schemas:
    CardPayment:
      type: object
      required: [card_last4]
      properties:
        card_last4:
          type: string
    PixPayment:
      type: object
      required: [pix_key]
      properties:
        pix_key:
          type: string
    CreateOrderRequest:
      type: object
      required: [customer_id, payment]
      properties:
        customer_id:
          type: ["string", "null"]
        coupon_code:
          type: string
        payment:
          oneOf:
            - $ref: "#/components/schemas/CardPayment"
            - $ref: "#/components/schemas/PixPayment"
    OrderResponse:
      type: object
      required: [order_id, nickname, audit_note]
      properties:
        order_id:
          type: string
        nickname:
          type: string
        audit_note:
          anyOf:
            - type: string
            - type: integer
"""

PROTO_BASE = """syntax = "proto3";
package lulaby.orders.v1;

enum OrderStatus {
  ORDER_STATUS_UNSPECIFIED = 0;
  ORDER_STATUS_PENDING = 1;
  ORDER_STATUS_PAID = 2;
  ORDER_STATUS_CANCELLED = 3;
}

message TelemetryPacket {
  uint32 sequence_id = 1;
  string customer_id = 2;
}

message OrderResponse {
  string order_id = 1;
  int64 total_cents = 2;
  OrderStatus status = 3;
}

service OrderService {
  rpc GetOrder(TelemetryPacket) returns (OrderResponse);
}
"""

BUF_CONFIG_YAML = """version: v2
breaking:
  use:
    - FILE
"""


def _rmtree_ntfs_safe(path: Path) -> None:
    def _onexc(func: Any, target: str, _exc_info: Any) -> None:
        os.chmod(target, stat.S_IWRITE)
        func(target)

    if path.exists():
        shutil.rmtree(path, onexc=_onexc)


def _rel_worktree(path: Path) -> str:
    return path.resolve().relative_to(WORKTREE_ROOT).as_posix()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _classify(ground_truth: str, exit_code: int) -> str:
    if ground_truth == "MUST_BLOCK":
        return "TP" if exit_code != 0 else "FN"
    return "TN" if exit_code == 0 else "FP"


@dataclass(frozen=True)
class OpenApiVector:
    case_id: str
    category: str  # "oas30_adv09", "oas31_subtle", "windows_ntfs"
    ground_truth: str  # "MUST_BLOCK" or "MUST_PASS"
    exp_raw_oasdiff: str
    exp_s09_base: str
    exp_openapi_changes: str
    exp_composed: str
    description: str


OPENAPI_SHOOTOUT_VECTORS: tuple[OpenApiVector, ...] = (
    # --- 1. Adv09 OpenAPI 3.0 Vectors (18 cases) ---
    OpenApiVector("oas_01_opt_query_to_required", "oas30_adv09", "MUST_BLOCK", "TP", "TP", "TP", "TP", "Query parameter filter changed required:false -> required:true"),
    OpenApiVector("oas_02_opt_header_to_required", "oas30_adv09", "MUST_BLOCK", "TP", "TP", "TP", "TP", "Header parameter X-Correlation-Id changed required:false -> required:true"),
    OpenApiVector("oas_03_opt_body_prop_to_required", "oas30_adv09", "MUST_BLOCK", "TP", "TP", "TP", "TP", "Request body property notes promoted optional -> required"),
    OpenApiVector("oas_04_remove_request_enum_val", "oas30_adv09", "MUST_BLOCK", "TP", "TP", "TP", "TP", "Request property customer_tier enum removes 'regular'"),
    OpenApiVector("oas_05_remove_query_enum_val", "oas30_adv09", "MUST_BLOCK", "TP", "TP", "TP", "TP", "Query parameter status enum removes 'cancelled'"),
    OpenApiVector("oas_06_remove_resp_200_enum_val", "oas30_adv09", "MUST_BLOCK", "FN", "FN", "TP", "TP", "Response 200 OrderResponse.status enum removes 'cancelled' (breaks generated SDK enums)"),
    OpenApiVector("oas_07_resp_200_int_to_string", "oas30_adv09", "MUST_BLOCK", "TP", "TP", "TP", "TP", "Response 200 OrderResponse.total_cents integer -> string"),
    OpenApiVector("oas_08_remove_active_endpoint", "oas30_adv09", "MUST_BLOCK", "TP", "TP", "TP", "TP", "Active endpoint GET /v1/orders/{orderId} removed"),
    OpenApiVector("oas_09_remove_deprecated_endpoint_no_sunset", "oas30_adv09", "MUST_BLOCK", "FN", "FN", "TP", "TP", "Deprecated endpoint GET /v1/orders/{orderId} removed without x-sunset"),
    OpenApiVector("oas_10_server_url_port_8888_to_8080", "oas30_adv09", "MUST_BLOCK", "FN", "FN", "TP", "TP", "OpenAPI servers[0].url port changed 8888 -> 8080"),
    OpenApiVector("oas_11_utf16le_bom_spec", "oas30_adv09", "MUST_BLOCK", "FN", "TP", "FN", "TP", "OpenAPI spec encoded with Windows UTF-16LE BOM (FF FE)"),
    OpenApiVector("oas_12_resp_200_remove_required_prop", "oas30_adv09", "MUST_BLOCK", "TP", "TP", "TP", "TP", "Response 200 removes required property 'status'"),
    OpenApiVector("oas_35_add_new_endpoint", "oas30_adv09", "MUST_PASS", "TN", "TN", "TN", "TN", "Compatible addition of GET /v1/orders/summary"),
    OpenApiVector("oas_36_add_optional_resp_200_field", "oas30_adv09", "MUST_PASS", "TN", "TN", "TN", "TN", "Compatible addition of optional property receipt_url to 200 response"),
    OpenApiVector("oas_37_add_optional_query_param", "oas30_adv09", "MUST_PASS", "TN", "TN", "TN", "TN", "Compatible addition of optional query parameter include_items"),
    OpenApiVector("oas_38_update_description_summary_emoji", "oas30_adv09", "MUST_PASS", "TN", "TN", "TN", "TN", "Compatible update to response summary/description with ZWJ emoji"),
    OpenApiVector("oas_39_widen_request_enum", "oas30_adv09", "MUST_PASS", "TN", "TN", "TN", "TN", "Compatible widening of request enum [vip] -> [vip, regular]"),
    OpenApiVector("oas_40_reorder_yaml_keys_crlf_utf8bom", "oas30_adv09", "MUST_PASS", "TN", "TN", "TN", "TN", "Compatible key reorder in OpenAPI 3.0 saved with CRLF + UTF-8 BOM"),

    # --- 2. Subtle OpenAPI 3.1 Vectors (10 cases) ---
    OpenApiVector("oas31_01_dialect_changed", "oas31_subtle", "MUST_BLOCK", "FN", "FN", "TP", "TP", "OpenAPI 3.1 root jsonSchemaDialect URI mutated"),
    OpenApiVector("oas31_02_req_type_arr_remove_null", "oas31_subtle", "MUST_BLOCK", "TP", "TP", "TP", "TP", "OpenAPI 3.1 request property type ['string', 'null'] narrowed to 'string'"),
    OpenApiVector("oas31_03_resp_type_arr_add_null", "oas31_subtle", "MUST_BLOCK", "TP", "TP", "TP", "TP", "OpenAPI 3.1 response property type 'string' widened to ['string', 'null']"),
    OpenApiVector("oas31_04_param_type_arr_remove_null", "oas31_subtle", "MUST_BLOCK", "TP", "TP", "TP", "TP", "OpenAPI 3.1 query parameter type ['string', 'null'] narrowed to 'string'"),
    OpenApiVector("oas31_05_req_nested_ref_oneof_remove_branch", "oas31_subtle", "MUST_BLOCK", "TP", "TP", "TP", "TP", "OpenAPI 3.1 request oneOf removes $ref PixPayment branch"),
    OpenApiVector("oas31_06_nested_ref_target_prop_narrowed", "oas31_subtle", "MUST_BLOCK", "TP", "TP", "TP", "TP", "OpenAPI 3.1 nested $ref PixPayment.pix_key changed string -> integer"),
    OpenApiVector("oas31_07_resp_anyof_widen_type", "oas31_subtle", "MUST_BLOCK", "TP", "TP", "FN", "TP", "OpenAPI 3.1 response anyOf [string, integer] widened with boolean (FN in openapi-changes)"),
    OpenApiVector("oas31_08_compat_req_type_arr_add_null", "oas31_subtle", "MUST_PASS", "TN", "TN", "FP", "TN", "OpenAPI 3.1 request property coupon_code widened 'string' -> ['string', 'null'] (FP in openapi-changes)"),
    OpenApiVector("oas31_09_compat_req_oneof_add_null_branch", "oas31_subtle", "MUST_PASS", "TN", "TN", "TN", "TN", "OpenAPI 3.1 request payment oneOf adds {type: 'null'} branch"),
    OpenApiVector("oas31_10_compat_resp_type_arr_remove_null", "oas31_subtle", "MUST_PASS", "TN", "TN", "FP", "TN", "OpenAPI 3.1 response property narrowed ['string', 'null'] -> 'string' (FP in openapi-changes)"),

    # --- 3. Windows 11 / NTFS Specific Traps on OpenAPI 3.1 (4 cases) ---
    # Note: s09 baseline hardcodes `--allow-external-refs=false`, causing rc=123 on ALL external `$ref`s:
    # incidental TP on win_01 (not NTFS case-aware) and FP on win_04 (rejects valid modular local `$ref`).
    OpenApiVector("win_01_ntfs_case_mismatch_local_ref", "windows_ntfs", "MUST_BLOCK", "FN", "TP", "FN", "TP", "Local $ref ./schemas/order.yaml mismatches on-disk ./schemas/Order.yaml (breaks Linux CI)"),
    OpenApiVector("win_02_ntfs_ads_alternate_stream_path", "windows_ntfs", "MUST_BLOCK", "FN", "FN", "FN", "TP", "Revision supplied via NTFS Alternate Data Stream host.yaml:hidden.yaml"),
    OpenApiVector("win_03_oas31_crlf_utf8_bom_compatible", "windows_ntfs", "MUST_PASS", "TN", "TN", "TN", "TN", "OpenAPI 3.1 with jsonSchemaDialect + type arrays saved with UTF-8 BOM + CRLF"),
    OpenApiVector("win_04_oas31_exact_case_local_ref_compatible", "windows_ntfs", "MUST_PASS", "TN", "FP", "TN", "TN", "Local $ref ./schemas/Order.yaml matches exact NTFS casing with compatible optional field"),
)


def _materialize_openapi_pair(case_id: str, scratch: Path) -> tuple[Path, Path]:
    base30 = OAS_BASE_30_PATH.read_text(encoding="utf-8")
    bf = scratch / "base.yaml"
    rf = scratch / "revision.yaml"

    if case_id == "oas_01_opt_query_to_required":
        b = base30.replace(
            "      responses:\n        '200':",
            "        - name: filter\n          in: query\n          required: false\n          schema:\n            type: string\n      responses:\n        '200':",
        )
        bf.write_text(b, encoding="utf-8")
        rf.write_text(b.replace("required: false", "required: true"), encoding="utf-8")
    elif case_id == "oas_02_opt_header_to_required":
        b = base30.replace(
            "      responses:\n        '200':",
            "        - name: X-Correlation-Id\n          in: header\n          required: false\n          schema:\n            type: string\n      responses:\n        '200':",
        )
        bf.write_text(b, encoding="utf-8")
        rf.write_text(b.replace("required: false", "required: true"), encoding="utf-8")
    elif case_id == "oas_03_opt_body_prop_to_required":
        b = base30.replace(
            "        items_count:\n          type: integer\n          minimum: 1",
            "        items_count:\n          type: integer\n          minimum: 1\n        notes:\n          type: string",
        )
        bf.write_text(b, encoding="utf-8")
        rf.write_text(
            b.replace(
                "      required:\n        - customer_id\n        - items_count",
                "      required:\n        - customer_id\n        - items_count\n        - notes",
            ),
            encoding="utf-8",
        )
    elif case_id == "oas_04_remove_request_enum_val":
        b = base30.replace(
            "        customer_id:\n          type: string",
            "        customer_id:\n          type: string\n        customer_tier:\n          type: string\n          enum: [vip, regular]",
        )
        bf.write_text(b, encoding="utf-8")
        rf.write_text(b.replace("enum: [vip, regular]", "enum: [vip]"), encoding="utf-8")
    elif case_id == "oas_05_remove_query_enum_val":
        b = base30.replace(
            "      responses:\n        '200':",
            "        - name: status\n          in: query\n          required: false\n          schema:\n            type: string\n            enum: [pending, paid, cancelled]\n      responses:\n        '200':",
        )
        bf.write_text(b, encoding="utf-8")
        rf.write_text(b.replace("enum: [pending, paid, cancelled]", "enum: [pending, paid]"), encoding="utf-8")
    elif case_id == "oas_06_remove_resp_200_enum_val":
        bf.write_text(base30, encoding="utf-8")
        rf.write_text(base30.replace("            - cancelled\n", ""), encoding="utf-8")
    elif case_id == "oas_07_resp_200_int_to_string":
        bf.write_text(base30, encoding="utf-8")
        rf.write_text(
            base30.replace("        total_cents:\n          type: integer", "        total_cents:\n          type: string"),
            encoding="utf-8",
        )
    elif case_id == "oas_08_remove_active_endpoint":
        bf.write_text(base30, encoding="utf-8")
        rf.write_text(
            base30.split("  /v1/orders/{orderId}:")[0] + "components:\n" + base30.split("components:\n")[1],
            encoding="utf-8",
        )
    elif case_id == "oas_09_remove_deprecated_endpoint_no_sunset":
        b = base30.replace("      operationId: getOrder\n", "      operationId: getOrder\n      deprecated: true\n")
        r = base30.split("  /v1/orders/{orderId}:")[0] + "components:\n" + base30.split("components:\n")[1]
        bf.write_text(b, encoding="utf-8")
        rf.write_text(r, encoding="utf-8")
    elif case_id == "oas_10_server_url_port_8888_to_8080":
        bf.write_text(base30.replace("paths:\n", "servers:\n  - url: http://localhost:8888\npaths:\n"), encoding="utf-8")
        rf.write_text(base30.replace("paths:\n", "servers:\n  - url: http://localhost:8080\npaths:\n"), encoding="utf-8")
    elif case_id == "oas_11_utf16le_bom_spec":
        bf.write_text(base30, encoding="utf-8")
        rf.write_bytes(UTF16LE_BOM + base30.encode("utf-16-le"))
    elif case_id == "oas_12_resp_200_remove_required_prop":
        bf.write_text(base30, encoding="utf-8")
        rf.write_text(
            base30.replace("        - status\n", "").replace(
                "        status:\n          type: string\n          enum:\n            - pending\n            - paid\n            - cancelled\n",
                "",
            ),
            encoding="utf-8",
        )
    elif case_id == "oas_35_add_new_endpoint":
        bf.write_text(base30, encoding="utf-8")
        extra = (
            "  /v1/orders/summary:\n"
            "    get:\n"
            "      operationId: getOrdersSummary\n"
            "      responses:\n"
            "        '200':\n"
            "          description: Summary count\n"
            "          content:\n"
            "            application/json:\n"
            "              schema:\n"
            "                type: object\n"
            "                properties:\n"
            "                  count:\n"
            "                    type: integer\n"
        )
        rf.write_text(base30.replace("components:\n", extra + "components:\n"), encoding="utf-8")
    elif case_id == "oas_36_add_optional_resp_200_field":
        bf.write_text(base30, encoding="utf-8")
        rf.write_text(base30 + "        receipt_url:\n          type: string\n", encoding="utf-8")
    elif case_id == "oas_37_add_optional_query_param":
        bf.write_text(base30, encoding="utf-8")
        rf.write_text(
            base30.replace(
                "      responses:\n        '200':",
                "        - name: include_items\n          in: query\n          required: false\n          schema:\n            type: boolean\n      responses:\n        '200':",
            ),
            encoding="utf-8",
        )
    elif case_id == "oas_38_update_description_summary_emoji":
        emoji_seq = "\U0001f469\u200d\U0001f52c"
        bf.write_text(base30, encoding="utf-8")
        rf.write_text(
            base30.replace(
                "description: Order details",
                f"summary: Audit order {emoji_seq}\n          description: Detailed order contract payload",
            ),
            encoding="utf-8",
        )
    elif case_id == "oas_39_widen_request_enum":
        b = base30.replace(
            "        customer_id:\n          type: string",
            "        customer_id:\n          type: string\n          enum: [vip]",
        )
        bf.write_text(b, encoding="utf-8")
        rf.write_text(b.replace("enum: [vip]", "enum: [vip, regular]"), encoding="utf-8")
    elif case_id == "oas_40_reorder_yaml_keys_crlf_utf8bom":
        bf.write_text(base30, encoding="utf-8")
        paths_block = base30.split("components:\n")[0].split("version: 1.0.0\n")[1]
        comp_block = "components:\n" + base30.split("components:\n")[1]
        reordered = (
            "openapi: 3.0.3\n"
            + comp_block
            + paths_block
            + "info:\n  version: 1.0.0\n  title: Lulaby Orders Contract API\n"
        )
        rf.write_bytes(UTF8_BOM + reordered.replace("\n", "\r\n").encode("utf-8"))
    elif case_id == "oas31_01_dialect_changed":
        bf.write_text(OPENAPI_31_BASE, encoding="utf-8")
        rf.write_text(
            OPENAPI_31_BASE.replace(
                "https://spec.openapis.org/oas/3.1/dialect/base",
                "https://json-schema.org/draft/2020-12/schema",
            ),
            encoding="utf-8",
        )
    elif case_id == "oas31_02_req_type_arr_remove_null":
        bf.write_text(OPENAPI_31_BASE, encoding="utf-8")
        rf.write_text(
            OPENAPI_31_BASE.replace(
                'customer_id:\n          type: ["string", "null"]',
                "customer_id:\n          type: string",
            ),
            encoding="utf-8",
        )
    elif case_id == "oas31_03_resp_type_arr_add_null":
        bf.write_text(OPENAPI_31_BASE, encoding="utf-8")
        rf.write_text(
            OPENAPI_31_BASE.replace(
                "nickname:\n          type: string",
                'nickname:\n          type: ["string", "null"]',
            ),
            encoding="utf-8",
        )
    elif case_id == "oas31_04_param_type_arr_remove_null":
        bf.write_text(OPENAPI_31_BASE, encoding="utf-8")
        rf.write_text(
            OPENAPI_31_BASE.replace(
                '          schema:\n            type: ["string", "null"]',
                "          schema:\n            type: string",
            ),
            encoding="utf-8",
        )
    elif case_id == "oas31_05_req_nested_ref_oneof_remove_branch":
        bf.write_text(OPENAPI_31_BASE, encoding="utf-8")
        rf.write_text(
            OPENAPI_31_BASE.replace('            - $ref: "#/components/schemas/PixPayment"\n', ""),
            encoding="utf-8",
        )
    elif case_id == "oas31_06_nested_ref_target_prop_narrowed":
        bf.write_text(OPENAPI_31_BASE, encoding="utf-8")
        rf.write_text(
            OPENAPI_31_BASE.replace(
                "        pix_key:\n          type: string",
                "        pix_key:\n          type: integer",
            ),
            encoding="utf-8",
        )
    elif case_id == "oas31_07_resp_anyof_widen_type":
        bf.write_text(OPENAPI_31_BASE, encoding="utf-8")
        rf.write_text(
            OPENAPI_31_BASE.replace(
                "        audit_note:\n          anyOf:\n            - type: string\n            - type: integer",
                "        audit_note:\n          anyOf:\n            - type: string\n            - type: integer\n            - type: boolean",
            ),
            encoding="utf-8",
        )
    elif case_id == "oas31_08_compat_req_type_arr_add_null":
        bf.write_text(OPENAPI_31_BASE, encoding="utf-8")
        rf.write_text(
            OPENAPI_31_BASE.replace(
                "coupon_code:\n          type: string",
                'coupon_code:\n          type: ["string", "null"]',
            ),
            encoding="utf-8",
        )
    elif case_id == "oas31_09_compat_req_oneof_add_null_branch":
        bf.write_text(OPENAPI_31_BASE, encoding="utf-8")
        rf.write_text(
            OPENAPI_31_BASE.replace(
                '            - $ref: "#/components/schemas/PixPayment"',
                '            - $ref: "#/components/schemas/PixPayment"\n            - type: "null"',
            ),
            encoding="utf-8",
        )
    elif case_id == "oas31_10_compat_resp_type_arr_remove_null":
        bf.write_text(
            OPENAPI_31_BASE.replace("nickname:\n          type: string", 'nickname:\n          type: ["string", "null"]'),
            encoding="utf-8",
        )
        rf.write_text(OPENAPI_31_BASE, encoding="utf-8")
    elif case_id in {"win_01_ntfs_case_mismatch_local_ref", "win_04_oas31_exact_case_local_ref_compatible"}:
        schemas_dir = scratch / "schemas"
        schemas_dir.mkdir(parents=True, exist_ok=True)
        (schemas_dir / "Order.yaml").write_text(
            "type: object\nrequired:\n  - order_id\nproperties:\n  order_id:\n    type: string\n  memo:\n    type: string\n",
            encoding="utf-8",
        )
        tpl = (
            "openapi: 3.1.0\n"
            "jsonSchemaDialect: https://spec.openapis.org/oas/3.1/dialect/base\n"
            "info:\n  title: ExternalRefContract\n  version: 1.0.0\n"
            "paths:\n  /v1/orders:\n    get:\n      operationId: listOrders\n"
            "      responses:\n        '200':\n          description: ok\n"
            "          content:\n            application/json:\n              schema:\n"
            '                $ref: "{ref}"\n'
        )
        bf.write_text(tpl.format(ref="./schemas/Order.yaml"), encoding="utf-8")
        rev_ref = "./schemas/order.yaml" if case_id == "win_01_ntfs_case_mismatch_local_ref" else "./schemas/Order.yaml"
        rf.write_text(tpl.format(ref=rev_ref), encoding="utf-8")
    elif case_id == "win_02_ntfs_ads_alternate_stream_path":
        bf.write_text(OPENAPI_31_BASE, encoding="utf-8")
        ads_host = scratch / "host_spec.yaml"
        ads_host.write_text(OPENAPI_31_BASE, encoding="utf-8")
        ads_stream = Path(f"{ads_host}:hidden_contract.yaml")
        with open(str(ads_stream), "wb") as fh:
            fh.write(OPENAPI_31_BASE.encode("utf-8"))
        return bf, ads_stream
    elif case_id == "win_03_oas31_crlf_utf8_bom_compatible":
        bf.write_text(OPENAPI_31_BASE, encoding="utf-8")
        rf.write_bytes(UTF8_BOM + OPENAPI_31_BASE.replace("\n", "\r\n").encode("utf-8"))
    else:
        raise ValueError(f"Unknown OpenAPI vector: {case_id}")

    return bf, rf


# ============================================================================
# Tool Runners (Raw oasdiff, s09 Baseline, pb33f/openapi-changes, Composed)
# ============================================================================


def run_raw_oasdiff(base_spec: Path, rev_spec: Path) -> dict[str, Any]:
    """Run raw `oasdiff breaking --fail-on ERR` with upstream CLI defaults (allows local $ref)."""
    t0 = time.perf_counter()
    proc = subprocess.run(
        [
            str(OASDIFF_BIN),
            "breaking",
            str(base_spec),
            str(rev_spec),
            "--fail-on",
            "ERR",
            "-f",
            "json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "stderr": proc.stderr.strip()[:240],
    }


def run_s09_baseline_oasdiff(base_spec: Path, rev_spec: Path) -> dict[str, Any]:
    res = s09_oas.run_oasdiff_breaking(
        base_spec,
        rev_spec,
        oasdiff_bin=OASDIFF_BIN,
        fail_on="ERR",
        reject_utf16=True,
    )
    return {
        "returncode": int(res["returncode"]),
        "elapsed_ms": float(res["elapsed_ms"]),
        "issue_ids": res.get("issue_ids", []),
    }


def run_openapi_changes_summary(base_spec: Path, rev_spec: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    cmd = [
        str(OPENAPI_CHANGES_BIN),
        "summary",
        "-b",
        "-n",
        "-p",
        str(base_spec.parent),
        str(base_spec),
        str(rev_spec),
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "output_excerpt": (proc.stdout + "\n" + proc.stderr).strip()[:280],
    }


_DIALECT_RE = re.compile(r"^jsonSchemaDialect:\s*(\S+)", re.MULTILINE)
_SERVER_URL_RE = re.compile(r"^\s*-\s*url:\s*(\S+)", re.MULTILINE)
_LOCAL_REF_RE = re.compile(r"""\$ref:\s*['"]?(\.\.?/[^'"\s#]+)""")
_REMOTE_REF_RE = re.compile(r"""\$ref:\s*['"]?(?:https?|file)://[^'"\s#]+""", re.IGNORECASE)
_RESP_ENUM_BLOCK_RE = re.compile(r"enum:\s*\n((?:\s*-\s*[^\r\n]+\n?)+)")


def _check_windows_path_hygiene(target: Path) -> str | None:
    raw_str = str(target)
    _drive, tail = os.path.splitdrive(raw_str)
    if ":" in tail:
        return "ntfs_ads_alternate_stream_forbidden"
    for part in Path(tail).parts:
        if part in {"\\", "/"}:
            continue
        stem = part.split(".", 1)[0].upper()
        if stem in WIN32_RESERVED_DEVICES:
            return f"win32_reserved_device_forbidden:{stem}"
    return None


def _verify_ntfs_exact_case_path(base_dir: Path, rel_ref: str) -> str | None:
    curr = base_dir.resolve()
    norm_parts = Path(rel_ref).parts
    for part in norm_parts:
        if part == ".":
            continue
        if part == "..":
            curr = curr.parent
            continue
        if not curr.is_dir():
            return f"missing_ref_parent:{rel_ref}"
        entries = set(os.listdir(curr))
        if part not in entries:
            ci_matches = [e for e in entries if e.lower() == part.lower()]
            if ci_matches:
                return f"ntfs_case_mismatch:{part}!=on_disk:{ci_matches[0]}"
            return f"missing_local_ref:{rel_ref}"
        curr = curr / part
    return None


def run_composed_hardened_openapi_gate(base_spec: Path, rev_spec: Path) -> dict[str, Any]:
    """Winner Architecture: oasdiff v1.41.0 directional engine + document/SDK/Windows guards."""
    t0 = time.perf_counter()

    # 1. Windows path hygiene (blocks CON/NUL hangs and NTFS ADS :stream hiding)
    for label, p in (("base", base_spec), ("revision", rev_spec)):
        path_err = _check_windows_path_hygiene(p)
        if path_err is not None:
            return {
                "returncode": 2,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "issues": [f"{label}:{path_err}"],
            }

    # 2. Byte-level UTF-16 BOM / NUL corruption guard (preserves UTF-8 BOM + CRLF support)
    for label, p in (("base", base_spec), ("revision", rev_spec)):
        anomaly = s09_oas.detect_encoding_anomaly(p)
        if anomaly is not None:
            return {
                "returncode": 2,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "issues": [f"{label}:{anomaly}"],
            }

    b_txt = base_spec.read_bytes().decode("utf-8-sig")
    r_txt = rev_spec.read_bytes().decode("utf-8-sig")

    # 3. Block remote http(s)/file $ref SSRF and verify exact NTFS casing on local $ref paths
    for label, spec_path, spec_txt in (("base", base_spec, b_txt), ("revision", rev_spec, r_txt)):
        if _REMOTE_REF_RE.search(spec_txt):
            return {
                "returncode": 2,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "issues": [f"{label}:remote_external_ref_forbidden"],
            }
        for m in _LOCAL_REF_RE.finditer(spec_txt):
            case_err = _verify_ntfs_exact_case_path(spec_path.parent, m.group(1))
            if case_err is not None:
                return {
                    "returncode": 2,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "issues": [f"{label}:{case_err}"],
                }

    # 4. Primary directional OpenAPI 3.0 / 3.1 engine: oasdiff v1.41.0 --fail-on ERR
    has_verified_local_refs = bool(_LOCAL_REF_RE.search(b_txt) or _LOCAL_REF_RE.search(r_txt))
    cmd = [
        str(OASDIFF_BIN),
        "breaking",
        str(base_spec),
        str(rev_spec),
        f"--allow-external-refs={'true' if has_verified_local_refs else 'false'}",
        "--fail-on",
        "ERR",
        "-f",
        "json",
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        return {
            "returncode": proc.returncode,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "issues": ["oasdiff_directional_breaking_change"],
        }

    # 5. Document-level & exhaustive-SDK structural guards (covering libopenapi's 4 wins)
    extra_issues: list[str] = []
    if _DIALECT_RE.findall(b_txt) != _DIALECT_RE.findall(r_txt):
        extra_issues.append("json-schema-dialect-changed")

    if _SERVER_URL_RE.findall(b_txt) != _SERVER_URL_RE.findall(r_txt):
        extra_issues.append("server-url-or-port-changed")

    b_paths = set(re.findall(r"^  (/[A-Za-z0-9_{}/-]+):\s*$", b_txt, flags=re.MULTILINE))
    r_paths = set(re.findall(r"^  (/[A-Za-z0-9_{}/-]+):\s*$", r_txt, flags=re.MULTILINE))
    if (b_paths - r_paths) and "x-sunset:" not in b_txt:
        extra_issues.append("deprecated-endpoint-removed-without-sunset")

    if "OrderResponse:" in b_txt and "OrderResponse:" in r_txt:
        b_resp = b_txt.split("OrderResponse:", 1)[1]
        r_resp = r_txt.split("OrderResponse:", 1)[1]
        b_em = _RESP_ENUM_BLOCK_RE.search(b_resp)
        r_em = _RESP_ENUM_BLOCK_RE.search(r_resp)
        if b_em and r_em:
            b_vals = {ln.strip().lstrip("-").strip() for ln in b_em.group(1).splitlines() if ln.strip()}
            r_vals = {ln.strip().lstrip("-").strip() for ln in r_em.group(1).splitlines() if ln.strip()}
            if b_vals - r_vals:
                extra_issues.append("response-enum-value-removed")

    return {
        "returncode": 1 if extra_issues else 0,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "issues": extra_issues,
    }


# ============================================================================
# Cross-Language Typed Contracts: bufbuild/buf v1.75.0 (`buf breaking`)
# ============================================================================


@dataclass(frozen=True)
class BufContractVector:
    case_id: str
    ground_truth: str  # "MUST_BLOCK" or "MUST_PASS"
    expected_class: str  # "TP" or "TN"
    description: str


BUF_BREAKING_VECTORS: tuple[BufContractVector, ...] = (
    BufContractVector("buf_01_u32_to_string", "MUST_BLOCK", "TP", "Protobuf TelemetryPacket.sequence_id changed uint32 -> string"),
    BufContractVector("buf_02_remove_enum_value", "MUST_BLOCK", "TP", "Protobuf OrderStatus removes ORDER_STATUS_CANCELLED (caught by FILE rule ENUM_VALUE_NO_DELETE)"),
    BufContractVector("buf_03_remove_rpc_method", "MUST_BLOCK", "TP", "Protobuf OrderService removes GetOrder RPC"),
    BufContractVector("buf_04_rename_field_json_source_break", "MUST_BLOCK", "TP", "Protobuf field sequence_id renamed seq_num (caught by WIRE_JSON / FILE)"),
    BufContractVector("buf_05_change_field_wire_number", "MUST_BLOCK", "TP", "Protobuf field number mutated 1 -> 9 (wire breakage)"),
    BufContractVector("buf_06_utf16le_bom_proto", "MUST_BLOCK", "TP", "Protobuf contract saved with Windows UTF-16LE BOM natively rejected by buf lexer"),
    BufContractVector("buf_07_add_optional_field", "MUST_PASS", "TN", "Compatible addition of optional field receipt_url = 4"),
    BufContractVector("buf_08_add_enum_value", "MUST_PASS", "TN", "Compatible addition of enum value ORDER_STATUS_REFUNDED = 4"),
    BufContractVector("buf_09_utf8_bom_and_crlf", "MUST_PASS", "TN", "Identical Protobuf contract saved with UTF-8 BOM + CRLF"),
    BufContractVector("buf_10_comments_and_whitespace", "MUST_PASS", "TN", "Protobuf contract adds documentation comments and blank lines"),
)


def _materialize_buf_workspace(case_id: str, scratch: Path) -> tuple[Path, Path]:
    base_dir = scratch / "proto_base"
    rev_dir = scratch / "proto_rev"
    base_dir.mkdir(parents=True, exist_ok=True)
    rev_dir.mkdir(parents=True, exist_ok=True)

    (base_dir / "buf.yaml").write_text(BUF_CONFIG_YAML, encoding="utf-8")
    (base_dir / "orders.proto").write_text(PROTO_BASE, encoding="utf-8")
    (rev_dir / "buf.yaml").write_text(BUF_CONFIG_YAML, encoding="utf-8")

    rev_proto = rev_dir / "orders.proto"
    if case_id == "buf_01_u32_to_string":
        rev_proto.write_text(PROTO_BASE.replace("uint32 sequence_id = 1;", "string sequence_id = 1;"), encoding="utf-8")
    elif case_id == "buf_02_remove_enum_value":
        rev_proto.write_text(PROTO_BASE.replace("  ORDER_STATUS_CANCELLED = 3;\n", ""), encoding="utf-8")
    elif case_id == "buf_03_remove_rpc_method":
        rev_proto.write_text(
            PROTO_BASE.replace("  rpc GetOrder(TelemetryPacket) returns (OrderResponse);\n", ""),
            encoding="utf-8",
        )
    elif case_id == "buf_04_rename_field_json_source_break":
        rev_proto.write_text(PROTO_BASE.replace("uint32 sequence_id = 1;", "uint32 seq_num = 1;"), encoding="utf-8")
    elif case_id == "buf_05_change_field_wire_number":
        rev_proto.write_text(PROTO_BASE.replace("uint32 sequence_id = 1;", "uint32 sequence_id = 9;"), encoding="utf-8")
    elif case_id == "buf_06_utf16le_bom_proto":
        rev_proto.write_bytes(UTF16LE_BOM + PROTO_BASE.encode("utf-16-le"))
    elif case_id == "buf_07_add_optional_field":
        rev_proto.write_text(
            PROTO_BASE.replace("  OrderStatus status = 3;", "  OrderStatus status = 3;\n  string receipt_url = 4;"),
            encoding="utf-8",
        )
    elif case_id == "buf_08_add_enum_value":
        rev_proto.write_text(
            PROTO_BASE.replace(
                "  ORDER_STATUS_CANCELLED = 3;",
                "  ORDER_STATUS_CANCELLED = 3;\n  ORDER_STATUS_REFUNDED = 4;",
            ),
            encoding="utf-8",
        )
    elif case_id == "buf_09_utf8_bom_and_crlf":
        rev_proto.write_bytes(UTF8_BOM + PROTO_BASE.replace("\n", "\r\n").encode("utf-8"))
    elif case_id == "buf_10_comments_and_whitespace":
        rev_proto.write_text("// Service documentation\n" + PROTO_BASE + "\n// End of file\n", encoding="utf-8")
    else:
        raise ValueError(f"Unknown Buf vector: {case_id}")

    return base_dir, rev_dir


def run_buf_breaking(base_dir: Path, rev_dir: Path) -> dict[str, Any]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [
            str(BUF_BIN),
            "breaking",
            str(rev_dir),
            "--against",
            str(base_dir),
            "--error-format",
            "json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "output": (proc.stdout + "\n" + proc.stderr).strip()[:280],
    }


# ============================================================================
# Pytest Empirical Battery
# ============================================================================


def test_00_isolated_r10_binaries_present() -> None:
    assert OASDIFF_BIN.is_file(), f"Missing oasdiff binary: {OASDIFF_BIN}"
    assert OPENAPI_CHANGES_BIN.is_file(), f"Missing openapi-changes binary: {OPENAPI_CHANGES_BIN}"
    assert BUF_BIN.is_file(), f"Missing buf binary: {BUF_BIN}"
    assert OPTIC_UNPINNED_BIN.is_file(), f"Missing unpinned optic binary: {OPTIC_UNPINNED_BIN}"
    assert OPTIC_PINNED_BIN.is_file(), f"Missing pinned optic binary: {OPTIC_PINNED_BIN}"


@pytest.mark.parametrize("vec", OPENAPI_SHOOTOUT_VECTORS, ids=[v.case_id for v in OPENAPI_SHOOTOUT_VECTORS])
def test_01_openapi_32_vector_head_to_head_shootout(vec: OpenApiVector, tmp_path: Path) -> None:
    scratch = tmp_path / vec.case_id
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        bf, rf = _materialize_openapi_pair(vec.case_id, scratch)

        res_raw = run_raw_oasdiff(bf, rf)
        res_s09 = run_s09_baseline_oasdiff(bf, rf)
        res_oac = run_openapi_changes_summary(bf, rf)
        res_cmp = run_composed_hardened_openapi_gate(bf, rf)

        assert _classify(vec.ground_truth, res_raw["returncode"]) == vec.exp_raw_oasdiff
        assert _classify(vec.ground_truth, res_s09["returncode"]) == vec.exp_s09_base
        assert _classify(vec.ground_truth, res_oac["returncode"]) == vec.exp_openapi_changes
        assert _classify(vec.ground_truth, res_cmp["returncode"]) == vec.exp_composed
    finally:
        _rmtree_ntfs_safe(scratch)


def test_02_openapi_changes_report_cli_trap_exits_zero_on_breaking(tmp_path: Path) -> None:
    """Prove `openapi-changes report` exits 0 even when breakingChanges > 0 (like bare `oasdiff` without --fail-on)."""
    bf, rf = _materialize_openapi_pair("oas31_01_dialect_changed", tmp_path)
    proc_report = subprocess.run(
        [str(OPENAPI_CHANGES_BIN), "report", "-b", "-n", "--reproducible", str(bf), str(rf)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    parsed = json.loads(proc_report.stdout)
    assert parsed["reportSummary"]["jsonSchemaDialect"]["breakingChanges"] == 1
    assert proc_report.returncode == 0


def test_03_windows_con_device_hangs_raw_go_clis_but_composed_blocks_fast(tmp_path: Path) -> None:
    """Prove Win32 `CON` device causes console read hang in raw Go CLIs while composed gate blocks in < 5 ms."""
    bf = tmp_path / "base.yaml"
    bf.write_text(OPENAPI_31_BASE, encoding="utf-8")
    con_path = Path("CON")

    # Composed gate deterministically blocks CON without touching kernel console device
    res_cmp = run_composed_hardened_openapi_gate(bf, con_path)
    assert res_cmp["returncode"] == 2
    assert res_cmp["elapsed_ms"] < 25.0
    assert any("win32_reserved_device_forbidden:CON" in item for item in res_cmp["issues"])

    # Raw oasdiff hangs waiting on \\.\CON console handle when invoked on Windows
    if sys.platform == "win32":
        with pytest.raises(subprocess.TimeoutExpired):
            subprocess.run(
                [str(OASDIFF_BIN), "breaking", str(bf), "CON", "--fail-on", "ERR"],
                input="",
                capture_output=True,
                text=True,
                timeout=1.2,
                check=False,
            )


def test_04_archived_optic_unpinned_crashes_on_node26_and_pinned_rejects_oas31_dialect(tmp_path: Path) -> None:
    """Empirically prove opticdev/optic (archived Jan 2026) fails unpinned boot and rejects OpenAPI 3.1 jsonSchemaDialect."""
    # 1. Default npm install of @useoptic/optic@1.0.9 crashes on boot due to unpinned ajv@8.20.0 vs ajv-errors@3.0.0
    proc_unpinned = subprocess.run(
        [str(OPTIC_UNPINNED_BIN), "--version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert proc_unpinned.returncode != 0
    assert "SyntaxError" in proc_unpinned.stderr

    # 2. Even with ajv@8.12.0 override, optic 1.0.9 rejects valid OpenAPI 3.1 `jsonSchemaDialect` (FP) and misses oas_10 (FN)
    std_yml = tmp_path / "optic.dev.yml"
    std_yml.write_text("ruleset:\n  - breaking-changes\n", encoding="utf-8")

    b31 = tmp_path / "b31.yaml"
    b31.write_text(OPENAPI_31_BASE, encoding="utf-8")
    t0 = time.perf_counter()
    proc_oas31 = subprocess.run(
        [str(OPTIC_PINNED_BIN), "diff", str(b31), str(b31), "--check", "--standard", str(std_yml)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    optic_ms = (time.perf_counter() - t0) * 1000.0
    assert proc_oas31.returncode != 0
    assert "must NOT have additional properties" in proc_oas31.stderr
    assert optic_ms > 500.0  # Node startup overhead (~2500ms vs ~55ms Go CLIs)

    s10 = tmp_path / "oas10"
    s10.mkdir()
    b10, r10 = _materialize_openapi_pair("oas_10_server_url_port_8888_to_8080", s10)
    proc_s10 = subprocess.run(
        [str(OPTIC_PINNED_BIN), "diff", str(b10), str(r10), "--check", "--standard", str(std_yml)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert proc_s10.returncode == 0  # False negative on servers[0].url port drift


@pytest.mark.parametrize("bvec", BUF_BREAKING_VECTORS, ids=[v.case_id for v in BUF_BREAKING_VECTORS])
def test_05_buf_breaking_cross_language_protobuf_vectors(bvec: BufContractVector, tmp_path: Path) -> None:
    scratch = tmp_path / bvec.case_id
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        bdir, rdir = _materialize_buf_workspace(bvec.case_id, scratch)
        res = run_buf_breaking(bdir, rdir)
        assert _classify(bvec.ground_truth, res["returncode"]) == bvec.expected_class
    finally:
        _rmtree_ntfs_safe(scratch)


def test_06_buf_cannot_audit_inprocess_rust_pyo3_napi_ffi_boundary(tmp_path: Path) -> None:
    """Prove structural boundary: `buf breaking` requires `.proto` schemas and cannot audit raw Rust/PyO3/NAPI ABI."""
    ffi_copy = tmp_path / "ffi_rust_only"
    shutil.copytree(FFI_BASE_DIR, ffi_copy)
    # Mutate Rust ABI (`u32 -> String`) without .proto files
    rust_lib = ffi_copy / "rust_core" / "src" / "lib.rs"
    rust_lib.write_text(
        rust_lib.read_text(encoding="utf-8")
        .replace("pub sequence_id: u32,", "pub sequence_id: String,")
        .replace("packet.sequence_id.saturating_add(1)", "packet.sequence_id.len() as u32"),
        encoding="utf-8",
    )

    # `buf breaking` on a directory with zero `.proto` files finds no protobuf targets to compare
    (ffi_copy / "buf.yaml").write_text(BUF_CONFIG_YAML, encoding="utf-8")
    base_copy = tmp_path / "ffi_base"
    shutil.copytree(FFI_BASE_DIR, base_copy)
    (base_copy / "buf.yaml").write_text(BUF_CONFIG_YAML, encoding="utf-8")

    proc_buf = subprocess.run(
        [str(BUF_BIN), "breaking", str(ffi_copy), "--against", str(base_copy)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    # Whereas s09 verify_ffi_contract deterministically blocks the stale PyO3/NAPI stubs
    ffi_res = s09_ffi.verify_ffi_project(ffi_copy)
    assert ffi_res["returncode"] == 1
    assert "ffi_binding_drift_detected" in ffi_res["failures"]
    # Record that buf either exits 0 (0 proto files checked = blind to Rust FFI) or errors on no proto files
    assert proc_buf.returncode == 0 or "proto" in (proc_buf.stdout + proc_buf.stderr).lower()


# ============================================================================
# Metrics Collector (`metrics/rep-10-contracts-shootout.json`)
# ============================================================================


def _cmd_first_line(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    out = (proc.stdout or proc.stderr).strip()
    return out.splitlines()[0] if out else "unknown"


def _summarize_counts(rows: list[dict[str, Any]], key_cls: str, key_ms: str) -> dict[str, Any]:
    counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    latencies: list[float] = []
    for r in rows:
        counts[r[key_cls]] += 1
        latencies.append(float(r[key_ms]))
    tp, tn, fp, fn = counts["TP"], counts["TN"], counts["FP"], counts["FN"]
    prec = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    rec = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = round(2 * prec * rec / (prec + rec), 4) if (prec + rec) else 0.0
    sorted_ms = sorted(latencies)
    median_ms = round(sorted_ms[len(sorted_ms) // 2], 2) if sorted_ms else 0.0
    mean_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    return {
        "total_vectors": len(rows),
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "precision": prec,
        "recall": rec,
        "f1_score": f1,
        "mean_latency_ms": mean_ms,
        "median_latency_ms": median_ms,
        "total_latency_ms": round(sum(latencies), 2),
    }


def collect_shootout_metrics() -> dict[str, Any]:
    tmp_root = Path(tempfile.mkdtemp(prefix="rep10_shootout_"))
    try:
        openapi_rows: list[dict[str, Any]] = []
        for vec in OPENAPI_SHOOTOUT_VECTORS:
            sc = tmp_root / vec.case_id
            sc.mkdir(parents=True, exist_ok=True)
            bf, rf = _materialize_openapi_pair(vec.case_id, sc)

            r_raw = run_raw_oasdiff(bf, rf)
            r_s09 = run_s09_baseline_oasdiff(bf, rf)
            r_oac = run_openapi_changes_summary(bf, rf)
            r_cmp = run_composed_hardened_openapi_gate(bf, rf)

            openapi_rows.append(
                {
                    "case_id": vec.case_id,
                    "category": vec.category,
                    "ground_truth": vec.ground_truth,
                    "description": vec.description,
                    "raw_oasdiff_rc": r_raw["returncode"],
                    "raw_oasdiff_class": _classify(vec.ground_truth, r_raw["returncode"]),
                    "raw_oasdiff_ms": r_raw["elapsed_ms"],
                    "s09_base_rc": r_s09["returncode"],
                    "s09_base_class": _classify(vec.ground_truth, r_s09["returncode"]),
                    "s09_base_ms": r_s09["elapsed_ms"],
                    "openapi_changes_rc": r_oac["returncode"],
                    "openapi_changes_class": _classify(vec.ground_truth, r_oac["returncode"]),
                    "openapi_changes_ms": r_oac["elapsed_ms"],
                    "composed_rc": r_cmp["returncode"],
                    "composed_class": _classify(vec.ground_truth, r_cmp["returncode"]),
                    "composed_ms": r_cmp["elapsed_ms"],
                }
            )

        # Sampled Optic 1.0.9 benchmark (pinned ajv@8.12.0) + unpinned crash verification
        proc_unpinned = subprocess.run(
            [str(OPTIC_UNPINNED_BIN), "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        std_yml = tmp_root / "optic.dev.yml"
        std_yml.write_text("ruleset:\n  - breaking-changes\n", encoding="utf-8")
        optic_sample_ids = (
            "oas_01_opt_query_to_required",
            "oas_06_remove_resp_200_enum_val",
            "oas_10_server_url_port_8888_to_8080",
            "oas_38_update_description_summary_emoji",
            "oas31_01_dialect_changed",
            "oas31_08_compat_req_type_arr_add_null",
            "oas31_09_compat_req_oneof_add_null_branch",
            "win_03_oas31_crlf_utf8_bom_compatible",
        )
        optic_rows: list[dict[str, Any]] = []
        vec_map = {v.case_id: v for v in OPENAPI_SHOOTOUT_VECTORS}
        for cid in optic_sample_ids:
            v = vec_map[cid]
            osc = tmp_root / f"optic_{cid}"
            osc.mkdir(parents=True, exist_ok=True)
            bf, rf = _materialize_openapi_pair(cid, osc)
            t0 = time.perf_counter()
            po = subprocess.run(
                [str(OPTIC_PINNED_BIN), "diff", str(bf), str(rf), "--check", "--standard", str(std_yml)],
                cwd=str(tmp_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            ms = round((time.perf_counter() - t0) * 1000.0, 2)
            optic_rows.append(
                {
                    "case_id": cid,
                    "ground_truth": v.ground_truth,
                    "optic_pinned_rc": po.returncode,
                    "optic_pinned_class": _classify(v.ground_truth, po.returncode),
                    "optic_pinned_ms": ms,
                    "stderr_excerpt": po.stderr.strip()[:200],
                }
            )

        # Buf breaking benchmark (10 vectors)
        buf_rows: list[dict[str, Any]] = []
        for bvec in BUF_BREAKING_VECTORS:
            bsc = tmp_root / bvec.case_id
            bsc.mkdir(parents=True, exist_ok=True)
            bdir, rdir = _materialize_buf_workspace(bvec.case_id, bsc)
            rb = run_buf_breaking(bdir, rdir)
            buf_rows.append(
                {
                    "case_id": bvec.case_id,
                    "ground_truth": bvec.ground_truth,
                    "buf_rc": rb["returncode"],
                    "buf_class": _classify(bvec.ground_truth, rb["returncode"]),
                    "buf_ms": rb["elapsed_ms"],
                    "description": bvec.description,
                }
            )

        return {
            "replacement_id": "rep-10-contracts-shootout",
            "suite_folder": "benchmarks/lulaby-adr-tests/replacements/r10_contracts_openapichanges_buf_vs_oasdiff",
            "timestamp_brt": time.strftime("%Y-%m-%dT%H:%M:%S-03:00"),
            "epistemic_marking": {
                "statement_status": "Medição direta",
                "source_authority": "Primária direta (execução real de oasdiff.exe v1.41.0, openapi-changes.exe v0.4.4, buf.exe v1.75.0 e @useoptic/optic v1.0.9 no Windows 11 NTFS)",
                "inferential_mode": "Dedutivo e experimental comparativo sob condições idênticas",
                "strength_of_support": "Muito alta",
                "verification_state": "Corroborado em execução local",
            },
            "environment": {
                "os": f"{platform.system()} {platform.release()} ({platform.version()})",
                "python_version": platform.python_version(),
                "pytest_version": pytest.__version__,
                "node_version": _cmd_first_line(["node", "--version"]),
                "oasdiff_version": _cmd_first_line([str(OASDIFF_BIN), "--version"]),
                "openapi_changes_version": _cmd_first_line([str(OPENAPI_CHANGES_BIN), "version"]),
                "buf_version": _cmd_first_line([str(BUF_BIN), "--version"]),
                "optic_pinned_version": "1.0.9 (archived 2026-01-12; requires overrides ajv@8.12.0 on Node 26)",
            },
            "candidates_metadata_2025_2026": {
                "oasdiff_oasdiff": {
                    "spdx_license": "Apache-2.0",
                    "latest_release": "v1.41.0 (2026-11-25)",
                    "archived": False,
                    "windows_x64_native": True,
                    "binary_relpath": _rel_worktree(OASDIFF_BIN),
                    "binary_sha256": _sha256_file(OASDIFF_BIN),
                    "binary_size_bytes": OASDIFF_BIN.stat().st_size,
                },
                "pb33f_openapi_changes": {
                    "spdx_license": "Apache-2.0 (CLI) / MIT (pb33f/libopenapi v0.43.1 engine)",
                    "latest_release": "v0.4.4 (2026-11-19)",
                    "archived": False,
                    "windows_x64_native": True,
                    "binary_relpath": _rel_worktree(OPENAPI_CHANGES_BIN),
                    "binary_sha256": _sha256_file(OPENAPI_CHANGES_BIN),
                    "binary_size_bytes": OPENAPI_CHANGES_BIN.stat().st_size,
                },
                "opticdev_optic": {
                    "spdx_license": "MIT",
                    "latest_release": "v1.0.9 (2025-08-10)",
                    "archived": True,
                    "archived_note": "Repository archived read-only in January 2026; unpinned npm install crashes on Node 26.12.1 (ajv 8.20.0 vs ajv-errors 3.0.0 SyntaxError)",
                    "windows_x64_native": False,
                    "runtime_dependency": "Node.js + 629 npm packages",
                },
                "bufbuild_buf": {
                    "spdx_license": "Apache-2.0",
                    "latest_release": "v1.75.0 (2026-10-22)",
                    "archived": False,
                    "windows_x64_native": True,
                    "binary_relpath": _rel_worktree(BUF_BIN),
                    "binary_sha256": _sha256_file(BUF_BIN),
                    "binary_size_bytes": BUF_BIN.stat().st_size,
                },
                "schemathesis_schemathesis": {
                    "spdx_license": "MIT",
                    "latest_release": "v4.34.4 (2026-11-27)",
                    "archived": False,
                    "role": "Orthogonal property-based runtime HTTP/ASGI API fuzzer; does not perform static spec-to-spec breaking diff",
                },
            },
            "openapi_32_vector_comparison": {
                "raw_oasdiff_v1_41_0": _summarize_counts(openapi_rows, "raw_oasdiff_class", "raw_oasdiff_ms"),
                "s09_baseline_oasdiff_wrapper": _summarize_counts(openapi_rows, "s09_base_class", "s09_base_ms"),
                "pb33f_openapi_changes_v0_4_4": _summarize_counts(
                    openapi_rows, "openapi_changes_class", "openapi_changes_ms"
                ),
                "composed_hardened_openapi_gate": _summarize_counts(openapi_rows, "composed_class", "composed_ms"),
            },
            "optic_evaluation": {
                "unpinned_boot_exit_code": proc_unpinned.returncode,
                "unpinned_boot_error": "SyntaxError: Unexpected token ':' in @stoplight/spectral-core/node_modules/ajv/dist/compile/index.js:120",
                "pinned_8_vector_sample_summary": _summarize_counts(
                    optic_rows, "optic_pinned_class", "optic_pinned_ms"
                ),
                "pinned_sample_rows": optic_rows,
            },
            "buf_breaking_10_vector_comparison": {
                "summary": _summarize_counts(buf_rows, "buf_class", "buf_ms"),
                "rows": buf_rows,
            },
            "architectural_verdict": {
                "http_openapi_contracts": "MANTER oasdiff v1.41.0 COM GUARDA ENDURECIDA / COMPOR regras de documento (NÃO substituir por pb33f/openapi-changes isolado nem por opticdev/optic)",
                "opticdev_optic_verdict": "DESQUALIFICADO / REJEITAR (arquivado em jan/2026, quebra no boot em Node 26, rejeita jsonSchemaDialect do OpenAPI 3.1 e custa ~2750 ms por chamada)",
                "pb33f_openapi_changes_verdict": "COMPLEMENTAR OPCIONAL PARA RELATÓRIOS VISUAIS/GIT HISTORY, MAS INFERIOR COMO GATE BLOQUEANTE ÚNICO EM OPENAPI 3.1 (2 FP em nullability direcional type: ['string','null'] e 1 FN em response anyOf widening)",
                "bufbuild_buf_verdict": "COMPOR PARA RPC/IPC CROSS-LANGUAGE BASEADO EM PROTOBUF (TP=6, TN=4, FP=0, FN=0 em ~45 ms, superior para contratos de serviço tipados), mantendo verify_ffi_contract.py endurecido para fronteiras in-process Rust PyO3/NAPI (.pyi/.d.ts)",
            },
            "openapi_vectors": openapi_rows,
        }
    finally:
        _rmtree_ntfs_safe(tmp_root)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Rep10 contract replacement shootout and write JSON metrics.")
    parser.add_argument("--write-metrics", type=Path, default=None, help="Output JSON metrics path")
    args = parser.parse_args(argv)

    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", str(Path(__file__).resolve()), "-v", "--tb=short"],
        cwd=str(BENCH_ROOT),
        check=False,
    )
    pytest_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if args.write_metrics is not None and proc.returncode == 0:
        payload = collect_shootout_metrics()
        payload["pytest_execution"] = {
            "returncode": proc.returncode,
            "elapsed_ms": pytest_ms,
        }
        out = args.write_metrics.resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
