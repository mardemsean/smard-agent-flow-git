# Suite 01 — Document and Code Traceability (`s01_doc_traceability`)

Empirical Windows 11 (NTFS, CRLF, UTF-8 BOM) benchmark battery evaluating:
- **Document-to-document lineage:** `Guardantix/doc-lattice` (`7.4.1`, isolated in `.bench-tools/s01/venv`)
- **Specification-to-code traceability:** `bearcove/tracey` (`1.4.0`, compiled from official release tarball into `.bench-tools/s01/bin/tracey.exe`)

## Reproducing Locally

From the `benchmarks/lulaby-adr-tests` root:

```powershell
.\.bench-tools\s01\venv\Scripts\pytest.exe suites\s01_doc_traceability\test_suite.py -v
```

Or directly via Python:

```powershell
.\.bench-tools\s01\venv\Scripts\python.exe suites\s01_doc_traceability\test_suite.py
```

All paths inside `test_suite.py` resolve strictly relative to `Path(__file__).resolve()`, and all `tracey` workspace daemons are terminated and garbage-collected (`tracey kill` + `tracey gc`) at the end of every test case.
