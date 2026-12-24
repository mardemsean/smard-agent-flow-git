# How to Write an MCP Server Spec (`specs-mcp`)

An MCP server spec contracts a **Model Context Protocol (`MCP`)** server — defining its transport (`stdio` or local/authenticated HTTP), eager vs lazy tool surfaces, root-object JSON Schema input/output contracts, custom MCP resource URIs, per-call deadlines, and strict read-only vs mutating operational boundaries.

## When to Use `specs-mcp`
- Designing, auditing, or wrapping an MCP server for agent harnesses.
- Separating zero-side-effect discovery/query tools from state-mutating or external-network tools.
- Guaranteeing deterministic deadlines, typed root-object output schemas, and zero secret exposure in tool responses or logs.

## Authoring Steps
1. **Identify Transport & Surface (`Platform`, `Exposes`):** Name the MCP transport, exposed tools, declared schema symbols, and custom MCP resource URIs (`<scheme>://...`).
2. **Contract Typed Schemas & Deadlines (`Accepts`, `Returns`, `Raises`):** Reference explicit root-object input/output JSON Schema symbols with concrete field types, serialized byte caps, and deterministic deadline/validation errors.
3. **Enforce Read-Only & Secret-Hygiene Walls (`Must`, `Must not`, `Forbids`):** Keep read-only tools side-effect-free on disk and Git state, forbid unrequested subprocesses or GUI windows, and forbid reading or echoing secrets or personal workstation paths.

## Canonical `.sdd` Example

```text
Spec: Ontology Catalog MCP Server
Platform: Python3/MCP-Stdio

Purpose:
  Serve read-only ontological specification role metadata and the catalog index over MCP stdio from an immutable in-memory registry.

Owns:
  ./ontology_mcp_server.py
  ./test_ontology_mcp_server.py
  @OntologyCatalogMcpServer
  @GetOntologyRoleInputSchema
  @GetOntologyRoleOutputSchema

Exposes:
  eager tool @get_ontology_role
  @GetOntologyRoleInputSchema
  @GetOntologyRoleOutputSchema
  `smaf://spec-ontology/index`

Accepts:
  root JSON object matching @GetOntologyRoleInputSchema (`{ "role_id": string }`)

Returns:
  root JSON object (`<= 8 KiB` serialized UTF-8) matching @GetOntologyRoleOutputSchema (`{ "role_id": string, "default_placement": string, "summary": string }`)

Raises:
  @InvalidRoleIdError
  @UnknownOntologyRoleError
  @ToolDeadlineExceededError

Must:
  Validate tool arguments against @GetOntologyRoleInputSchema, raising @InvalidRoleIdError whenever `role_id` is missing, non-string, outside `1..64` characters, contains characters outside lowercase ASCII `a-z`, digits `0-9`, or `-`, or starts or ends with `-`.
  Look up syntactically valid `role_id` values in the immutable fifteen-role catalog, raising @UnknownOntologyRoleError when no canonical role matches.
  Validate every `@get_ontology_role` return value against @GetOntologyRoleOutputSchema (`role_id`, `default_placement`, and `summary` all non-empty strings within `<= 8 KiB` total serialized UTF-8 bytes).
  Serve `smaf://spec-ontology/index` as UTF-8 Markdown (`<= 32 KiB`) from the immutable in-memory catalog snapshot.
  Enforce an end-to-end `500 ms` per-call deadline across both `@get_ontology_role` and `smaf://spec-ontology/index`, raising @ToolDeadlineExceededError when execution exceeds `500 ms`.

Must not:
  Create, modify, or delete any file or Git ref during tool or resource execution.
  Read, print, or log environment secret variables, tokens, or personal workstation paths.

Forbids:
  @subprocess.Popen

Done when:
  `./test_ontology_mcp_server.py` verifies @InvalidRoleIdError input rejection, @UnknownOntologyRoleError lookup rejection, @GetOntologyRoleOutputSchema field-type and `<= 8 KiB` validation across all fifteen roles, `smaf://spec-ontology/index` `<= 32 KiB` UTF-8 serving, injected slow-lookup `500 ms` @ToolDeadlineExceededError enforcement on both tool and resource calls, zero filesystem/Git mutation, and zero secret leakage.

Scenario: valid role lookup returns schema-validated object
  Given canonical role `specs-service` exists in the immutable catalog
  When `@get_ontology_role` is called with `{ "role_id": "specs-service" }`
  Then the response matches @GetOntologyRoleOutputSchema within `<= 8 KiB`

Scenario: malformed role identifier raises input validation error
  Given argument `{ "role_id": "../specs-service" }`
  When `@get_ontology_role` is called
  Then @InvalidRoleIdError is raised

Scenario: well-formed unknown role raises lookup error
  Given argument `{ "role_id": "specs-nonexistent" }`
  When `@get_ontology_role` is called
  Then @UnknownOntologyRoleError is raised
```

## Verification Checklist
- Transport, tools, schema symbols, and `<scheme>://...` resource URIs are explicit; root-object input/output schemas and per-call deadlines are tested; read-only execution mutates zero files and leaks zero secrets.
