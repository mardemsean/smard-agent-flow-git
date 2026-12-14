<!-- doc-audience: human, preserve-voice -->
# Deterministic protocol: implementation and evidence

**State: draft; human ratification has not been received.**

This directory proposes a verification contract and supplies a Python policy
evaluator, Rego and Cedar policies, a structural JSON Schema, and an interactive
receipt recorder. Their presence does not establish that the proposed enforcement
chain has been deployed. The distinction matters: a policy can evaluate a claim
without proving who supplied it.

## Run the current checks

From the repository root, with Python 3.12 or later, `pytest`, `jsonschema`, Git,
Node.js and PowerShell 7 available:

```powershell
python -m pytest -q
npm test
pwsh -NoProfile -File protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly
```

The Python suite covers the published protocol. OPA and Cedar checks report a
skip when their optional binaries are absent; a skip is not a successful engine
verification. The existing benchmark installations are discovered under
`benchmarks/lulaby-adr-tests/.bench-tools/s07/opa.exe` and
`benchmarks/lulaby-adr-tests/.bench-tools/r01/bin/cedar.exe`. The npm command runs
the packaging tests and the repository's source-attribution check.

Historical experiments are selected explicitly:

```powershell
python -m pytest --collect-only -q tests benchmarks/lulaby-adr-tests
python -m pytest -q benchmarks/lulaby-adr-tests/convergence/c03_unicode_bidi_secrets_fresh_params/test_convergence.py benchmarks/lulaby-adr-tests/convergence/c04_python314_ast_anchor_fresh_params/test_convergence.py
```

Collection verifies that tests can be discovered; it does not execute them. The
benchmark tree requires its own tool installations, and some modules bootstrap
dependencies when imported. Fixtures are inputs to experiments and are excluded
from recursive test discovery.

The two historical convergence suites above produced **535 passed and 57 failed**
in the 2026-12-14 review. They import the current gatekeeper as their old `v2`
baseline and include assertions that old vulnerabilities must still reproduce.
The complete historical campaign therefore remains unrevalidated. Replaying a
comparison requires the exact baseline source, policy, tools and parameters;
changing its expected results would change the experiment. Its stored metrics
and reports remain historical records.

## What the checks establish

- `verify-bundle` evaluates supplied evidence fields with the Python evaluator.
  It does not currently invoke JSON Schema, Cedar or OPA as a combined pipeline.
  The composite Cedar adapter remains in the benchmark tree.
- The JSON Schema resolves its definitions locally and requires every violation
  list. The strict JSON loader and Python evaluator additionally enforce token
  types, finite numbers and the safe integer range. Standard JSON Schema treats
  `1.0` as an integer; schema validation alone is not the strict wire contract.
- The Cedar policy fixes the unprivileged coverage floor at 100 percent. A
  request cannot lower that floor through its own context. Zero analyzed units
  require explicit evidence that all changed code files are trivial initializers.
- `audit-worktree` checks Git-listed, non-ignored source/document formats and
  supported manifests. It handles exact filenames and BOM-marked text, and
  blocks enumeration, reading and decoding errors. It is not a scan of ignored
  files, every binary format, or all possible credential families.
- `-VerifyOnly` checks the exact bytes of all seven declared protocol targets and
  receipt-state consistency. The receipt remains pending. A matching digest
  proves byte correspondence, not the identity of an approver.

## Boundaries before enforcement

The values `verified`, `signer_zone`, `signer_role` and `root_policy_key_signed`
must come from an independently trusted verifier. Supplying those values in JSON
does not authenticate an OIDC attestation or a human signature. The interactive
receipt recorder rejects redirected input/output, but terminal interactivity
alone does not establish human identity.

The evidence envelope's deterministic HMAC key is public in the source. Its seal
can detect accidental changes under the existing API; it is not proof against a
party that can construct its own provenance metadata. Trusted metadata and
execution sinks require an enforced boundary outside that dictionary.

The proposed charter's deployment phases, historical timing ratios and zero-error
corpus results are not a production-readiness certificate. This draft needs
reproducible benchmark baselines and an authenticated evidence integration before
those claims can support enforcement. No ratification, merge, deployment or new
CI activation is performed by the checks above.
