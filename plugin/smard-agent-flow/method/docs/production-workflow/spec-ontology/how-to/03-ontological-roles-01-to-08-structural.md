Version: 0.9.0
Website: https://github.com/mardemsean/smard-agent-flow-git
Changelog: Initial v0.9.0 how-to guide.
Copyright: 2026 Sean Mardem and SMard Labs®️

# How-To 03: Ontological Roles 01 to 08 (Structural and Inbound)

## Goal
Select the correct structural or inbound role among `root-project`, `repository`, `package`, `library`, `module`, `feature`, `service`, and `api`, and write a minimal valid contract for each.

## Prerequisites
- Read [INDEX.md](../INDEX.md) and `R1` and `R2` in [RULES.md](../../../../RULES.md). Human intent must be interviewed before drafting.
- Prepare the repository's canonical slug from `REPOSITORY-CONSTITUTION.md`. Never derive root file names from a temporary worktree folder name.
- Provenance and upstream licensing are recorded in [REFERENCIAS.md](../../../../REFERENCIAS.md) and [INDEX.md](../INDEX.md).

## Step-by-Step Procedure
1. **Settle platform first:** Resolve languages, runtime, and deployment targets before choosing roles. Offer a justified recommendation plus real alternatives with explicit trade-offs under the `Seven-Option Minimum Repertoire` and `Anti-Tensorization` rules.
2. **Classify by enduring boundary, not by ticket:** Ask what kind of thing exists after implementation finishes. Pick the narrowest role whose authority matches the subject.
3. **Use the selection table below to choose one primary role** per `.sdd` file. Link neighboring roles with `References` or `Depends on` instead of merging their authorities.

| # | Role | Choose when governing | Never absorb |
| :--- | :--- | :--- | :--- |
| 1 | `root-project` | Whole-project purpose, top-level layout, global invariants | Leaf logic or CLI command lists |
| 2 | `repository` | Monorepo partitions and cross-package dependency walls | Product feature rules or broad root `Owns` |
| 3 | `package` | One deliverable package boundary, exports, release gates | Sibling package trees (`../other-pkg`) |
| 4 | `library` | Reusable `@Symbol` API surface and caller contracts | Storage, network, or UI state inside core |
| 5 | `module` | A bounded source directory and its immediate child map | Deep leaf algorithms or recursive inventories |
| 6 | `feature` | One observable user or business capability | Unrelated capabilities or ticket history |
| 7 | `service` | Orchestration across models, policies, and ports | SQL/persistence internals or UI rendering |
| 8 | `api` | One inbound HTTP, RPC, CLI, or webhook entry contract | Direct storage writes or domain policy drift |

4. **Apply the minimal pattern for the chosen role:**

### Minimal Patterns for Roles 1 to 8
- **`root-project`:** Place `<canonical-root-slug>.sdd` at the content root. Minimum sections: `Spec`, `Purpose`, `Structure`, `Must`, `Must not`. Omit broad `Owns` so child specs retain write authority. Guide: [specs-root-project.md](../specs-root-project.md).
- **`repository`:** Place `<canonical-repo-slug>.sdd` at the monorepo root. Minimum sections: `Spec`, `Purpose`, `Structure`, `Must`, `Must not`. Map `./apps`, `./packages`, and `./docs`; forbid upward imports. Guide: [specs-repository.md](../specs-repository.md).
- **`package`:** Place `packages/<pkg>/<pkg>.sdd` inside the package root. Minimum sections: `Spec`, `Purpose`, `Structure`, `Owns`, `Exposes`, `Must`, `Must not`, `Done when`. Keep `Owns` limited to local `./src` and `./tests`. Guide: [specs-package.md](../specs-package.md).
- **`library`:** Place `<lib>.sdd` beside `<lib>.<ext>`. Minimum sections: `Spec`, `Purpose`, `Owns`, `Exposes`, `Accepts`, `Returns`, `Raises`, `Must`, `Must not`, `Done when`. Expose only public `@Symbol` names. Guide: [specs-library.md](../specs-library.md).
- **`module`:** Place `<dir>/<dir>.sdd` inside the governed directory. Minimum sections: `Spec`, `Purpose`, `Structure`, `Must`, `Must not`. Use narrow `Owns` and list immediate `Structure` children only. Guide: [specs-module.md](../specs-module.md).
- **`feature`:** Place `<capability>.feature.sdd` and link it via `References` from the governing directory spec. Minimum sections: `Spec`, `Purpose`, `References`, `Must`, `Must not`, `Scenario`, `Done when`. Write concrete `Given/When/Then` scenarios. Guide: [specs-feature.md](../specs-feature.md).
- **`service`:** Place `<unit>-service.sdd` beside `<unit>-service.<ext>`. Minimum sections: `Spec`, `Purpose`, `Owns`, `Depends on`, `Must`, `Must not`, `Raises`, `Scenario`, `Done when`. Declare collaborators in `Depends on`, never in `Owns`. Guide: [specs-service.md](../specs-service.md).
- **`api`:** Place `<endpoint>.api.sdd` beside `<endpoint>.api.<ext>` (or link via `References`). Minimum sections: `Spec`, `Purpose`, `Owns`, `Exposes`, `Accepts`, `Returns`, `Must`, `Must not`, `Done when`. Delegate business work to a service in `Depends on`. Guide: [specs-api.md](../specs-api.md).

5. **Check cross-role direction:**
   - `api` delegates to `service` or `feature`; `service` coordinates `library`, models, and adapters; `package` and `repository` wall boundaries above them.
   - Never let a lower role claim `Owns` over an upper role's entry files or over collaborator files.
6. **Draft in quarantine and verify negative boundaries:**
   - Author `specs/drafts/` artifacts first, pair a `docs/specs/` dossier when human rationale is needed, and leave 3A promotion to the Operator.
   - Reject these common role confusions during review:
     - Writing a feature backlog inside `root-project` instead of project-wide invariants. Move capabilities to `feature` specs.
     - Giving a `service` direct SQL or storage-engine code instead of a `Depends on` storage port. Delegate I/O to an `adapter`.
     - Treating a `package` or `library` spec as a release checklist. Keep durable public contracts and observable `Done when` checks.
     - Owning collaborator handlers inside an `api` spec. Restrict `Owns` to the route or handler files and their tests.

7. **Choose the Markdown dossier counterpart deliberately:**
   - For `root-project`, use root `SPECS.md`. For `package`, use `docs/specs/<pkg>.specs-package.md`.
   - For `library`, `module`, `feature`, `service`, `api`, and `repository`, use `docs/specs/<subject>.specs-<role>.md` so the dossier stem never collides with another role on the same subject.
   - Keep the dossier focused on human trade-offs, `Domain`, `Applies when`, and verification rationale. Do not copy mutable task progress into the dossier or `.sdd` after promotion.

## Complete Valid Example
Source-adjacent `api` contract in `./ingest-reading.api.sdd` (stem matches `./ingest-reading.api.ts`):

```sdd
Spec: Ingest Reading API

Purpose:
  Validate inbound sensor reading payloads and delegate accepted ingestion to @IngestReadingService.

Owns:
  ./ingest-reading.api.ts
  ./ingest-reading.api.test.ts

Exposes:
  `POST /readings`

Accepts:
  @IngestReadingRequest containing `sensorId` string and numeric `temperatureC`

Returns:
  `201` with @IngestReadingReceipt
  `400` with @ValidationErrorResponse
  `403` with @ForbiddenResponse

Raises:
  @InvalidReadingShapeError
  @IngestAccessDeniedError

Depends on:
  @IngestReadingService

Must:
  Validate JSON body shape and numeric `temperatureC` before calling @IngestReadingService.
  Return `201` with the receipt returned by @IngestReadingService on accepted readings.
  Map @IngestAccessDeniedError from the access policy to `403` with an empty detail body.

Must not:
  Write sensor rows directly from the handler or bypass @IngestReadingService.
  Echo submitted payload values inside `400` or `403` error responses.

Scenario: unauthenticated caller receives 403 without persistence
  Given an inbound `POST /readings` request that fails the access policy
  When the handler processes the request
  Then the response status is `403`
  And @IngestReadingService is never invoked

Done when:
  Tests pass for valid `201`, malformed `400`, denied `403` without service invocation, and zero direct storage or echo side effects.
```

## Expected Verification Result
- Each `.sdd` file represents exactly one of roles 1 to 8 and follows its placement and minimal section pattern.
- `Structure` lists immediate children only; `Owns` never covers sibling packages, collaborator services, or `.sdd` files.
- Every `api` entry delegates domain work via `Depends on` and has at least one passing negative `Scenario`.
- Every role-suffixed `.sdd` with a non-source stem has an explicit incoming `References` link from its governing spec.

## How to Roll Back
- While unpromoted, delete or reassign the draft inside `specs/drafts/` and remove any draft-only `References` entry that pointed to it.
- After promotion, do not reassign a role by moving files or renaming stems by hand. Submit a superseding spec draft to the Operator for fresh 3A promotion, and update child `References`, `Depends on`, and dossier links together in the same reviewed change.
