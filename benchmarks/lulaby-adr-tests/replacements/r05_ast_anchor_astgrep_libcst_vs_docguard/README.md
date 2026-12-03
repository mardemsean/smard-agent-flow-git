# Replacement Suite Rep05 — Polyglot AST Anchors & Doc-to-Code Lock (`ast-grep` + `LibCST` + Composite v3 vs `docguard` & `docsync`)

Self-contained Wave 3A empirical shootout evaluating 2025–2026 open-source structural AST/CST tools and Doc↔Code lock verifiers across all 5 stack languages (**Python 3.14**, **TypeScript ESM**, **Rust**, **PowerShell 7**, and **YAML GitHub Actions**) under Windows 11 NTFS traps (`UTF-8 BOM`, `CRLF`, `NTFS case-folding`, `CON`/`NUL` reserved stems, and `:stream` Alternate Data Streams).

## Isolated Binaries & Libraries (`.bench-tools/r05/`, git-ignored)

- **`ast-grep/ast-grep` v0.51.3** (`MIT`) — native Windows x64 CLI (`ast-grep.exe`) + PyO3 bindings (`ast-grep-py 0.51.3`)
- **`Instagram/LibCST` v1.9.0** (`MIT AND Apache-2.0 AND PSF-2.0`) — Rust-backed Concrete Syntax Tree parser/transformer
- **`tree-sitter` v0.27.0 + `tree-sitter-language-pack` v1.28.1** (`MIT`) — prebuilt Windows x64 language grammars
- **`PyYAML` v6.0.4** (`MIT`) — paired with strict duplicate-key-rejecting `SafeLoader`
- **PowerShell 7.6** (`MIT`) — native `[System.Management.Automation.Language.Parser]::ParseInput`
- **`raccioly/docguard` v0.51.0** (`MIT`) — Wave 1/2 baseline 1
- **`ubgo/docsync` `ds/v0.1.10`** (`Apache-2.0`) — Wave 1/2 baseline 2

## Reproducing Locally

From `benchmarks/lulaby-adr-tests/`:

```powershell
.\.bench-tools\r05\venv\Scripts\python.exe -m pytest replacements\r05_ast_anchor_astgrep_libcst_vs_docguard\test_replacement.py -v
```

Outputs structured telemetry to `metrics/rep-05-ast-anchor-shootout.json` and full Portuguese technical report in `reports/rep-05-ast-anchor-shootout.md`.
