<!-- doc-audience: human, preserve-voice -->

# References

![Visual overview (02-decision-matrix): REFERENCIAS](docs/assets/v2-referencias.png)

A source can change what we build, what we discard or what we come to doubt.
Its authors deserve credit in each case. The six works below constitute the
founding documentary review. The [continuing register](#continuing-register)
also records sources considered later, including critical readings,
paraphrases, technical dependencies and alternatives set aside.

The method uses ABNT NBR 6023:2025 for references, ABNT NBR 10520:2023 for
citations in the text and ABNT NBR 6033:2022 for alphabetical ordering.
Titles and names retain the form supplied by the source. This English edition
uses English access labels. A preferred citation or DOI supplied by an author
helps identify the work. The ABNT reference identifies the edition actually
consulted. [Normalization guidance](https://sib.ufes.br/normalizacao).

## What the review was

Before the method was written, its author read six public repositories on the
software life cycle, to look for inspiration and to form a conviction. The
snapshots were taken on 14 October 2026, each one fixed at a commit. The roles
below are the author's own reading of each source.

| Source | Role in the review |
| --- | --- |
| Spec Kit (Delimarsky; Riem, 2026) | Specification-driven flow; with OpenSpec, a candidate for the official source of one same change. The documentary part of this method that covers the workflow for Git and CI/CD was heavily inspired by its Spec-Driven Development workflow documentation |
| OpenSpec (Fission AI, 2026) | Specification-driven flow; with Spec Kit, a candidate for the official source of one same change |
| BMAD-METHOD (BMad Code, 2026) | Complement for discovery and planning |
| The GitLab handbook (GitLab, [2026]) | Complement for discovery and planning; the product development flow |
| Google engineering practices documentation (Google, 2024) | Complement for review |
| Test-driven development (El Assas, 2026) | Complement for learning red-green-refactor |

The sources were read; they are not shipped with this repository. The line the
review kept is: problem, specification, plan, tasks, tests, PR and CI, release
and traceable results.

## References

BMAD CODE. **BMAD-METHOD**: breakthrough method for agile AI driven
development. [*S. l.*]: BMad Code, 2026. Code repository. Available at:
https://github.com/bmad-code-org/BMAD-METHOD. Accessed on: 14 Oct. 2026.

DELIMARSKY, Den; RIEM, Manfred. **Spec Kit**. Version 0.10.2. [*S. l.*]:
GitHub, 2026. Code repository. Available at:
https://github.com/github/spec-kit. Accessed on: 14 Oct. 2026.

EL ASSAS, Akram. **Test-driven development**: a comprehensive guide. [*S. l.*:
*s. n.*], 2026. Code repository. Available at:
https://github.com/aelassas/tdd. Accessed on: 14 Oct. 2026.

FISSION AI. **OpenSpec**: spec-driven development (SDD) for AI coding
assistants. [*S. l.*]: Fission AI, 2026. Code repository. Available at:
https://github.com/Fission-AI/OpenSpec. Accessed on: 14 Oct. 2026.

GITLAB. **The GitLab handbook**. [*S. l.*]: GitLab, [2026]. Content
repository. Available at:
https://gitlab.com/gitlab-com/content-sites/handbook. Accessed on: 14 Oct. 2026.

GOOGLE. **Google engineering practices documentation**. [*S. l.*]: Google,
2024. Documentation repository. Available at:
https://github.com/google/eng-practices. Accessed on: 14 Oct. 2026.

## How the founding references were written

A source that says how it wants to be cited is cited that way. Of the six, only
Spec Kit does: its `CITATION.cff`, at the commit of the snapshot, names two
authors, version 0.10.2 and the release date 2026-06-11. The other five carry
no citation file; they are entered under the owner of the repository, or under
the person when the repository is personal.

Well-known repositories of the field (for example `huggingface/transformers`,
`pytorch/pytorch`, `google-research/bert`) ask to be cited through a
`CITATION.cff` file or a BibTeX entry, with author, title, version or year, and
address; none of them gives a place of publication. The entries above keep the
ABNT order of elements, and `[S. l.]` (*sine loco*) is the ABNT mark for a
place that the source does not state.

## Evidence

The snapshots are recorded in
[docs/references/SUPERPAK-MANIFEST.json](docs/references/SUPERPAK-MANIFEST.json),
the manifest of the package *SMard-software-life-cycle-SUPERPAK*, created on
2026-10-14T04:11:52Z: official address, branch, commit, checksum of each
download and file counts, 9,552 source files in all.

| Repository | Commit | Date of the commit | License declared at the source |
| --- | --- | --- | --- |
| `github/spec-kit` | `96774bc52fd7dccc7185791e1cac7572b9e09dea` | 2026-10-13 | MIT, Copyright GitHub, Inc. |
| `Fission-AI/OpenSpec` | `9111a7654d7800391459431fff4eaf66e33a3d2e` | 2026-10-06 | MIT, Copyright (c) 2024 OpenSpec Contributors |
| `bmad-code-org/BMAD-METHOD` | `8f0d50e1817fdd8fcf05a20c524218222d13cd8d` | 2026-10-13 | MIT, Copyright (c) 2025 BMad Code, LLC |
| `google/eng-practices` | `3bb3ec25b3b0199f4940b1aa75f0ac5c5753301c` | 2024-09-19 | Creative Commons Attribution 3.0 Unported |
| `aelassas/tdd` | `aa81c10a1f251ed7f4c7fa3a64a79780a9f3f4fe` | 2026-07-13 | None declared |
| `gitlab-com/content-sites/handbook` | `d64ae3845579a3ac5f9a38af63710d9597225d53` | Not verified | Not verified; the snapshot holds a `LICENSE` file at its root |

Dates and licenses of the five GitHub repositories were confirmed at the source
on 2026-11-14, at the commits above. GitLab could not be reached on that day,
so the year of the handbook is given in brackets, as inferred from the date of
the snapshot.

The file inventory of the package (`FILE-INVENTORY.json`, one entry per file
with path, size and SHA-256) is not in this repository because of its size. Its
SHA-256 is `abf9f7702d963c82b04cc978e932708fd48dbcb0d6841908a846e15aa408764b`;
the SHA-256 of the manifest is
`c08c14e70f1fd29eed41ac2786b77d8e4ab1567ecbbe8286cd707be35230c476`.

## Whole-file comparison

On 2026-11-14 the SHA-256 of each file tracked in this repository was compared
with the 9,552 entries of the inventory. No file with content is identical to a
file of the six sources; the only matches are empty placeholder files.

This comparison finds copies of whole files. It does not find excerpts,
translations or paraphrase, and it is not a legal opinion.

## Licenses of the sources

A license of a source governs the reuse of its text, not the reading of it.
`aelassas/tdd` declares no license, so its text gives no permission of reuse;
it is cited here as a reading. The license of this repository and its relation
to Spec Kit are in the README, section *Attribution and license*, and in
[LICENSE](LICENSE).

## Continuing register

For each later source, the [project relations register](docs/references/PROJECT-RELATIONS.json)
records the act, its object and the evidence. A commit cited as a bibliographic
edition identifies what the reviewer inspected. The version used in a build or
an earlier consultation is stated separately when recoverable. The 2026-12-02
access dates below belong to this review. The snapshot manifest retains the
original acquisition date, six source identities and the digest of each archive.

### Recording an encounter

Record a source when it enters the work, including a suggestion, a clone for
inspection, a comparison, an objection, a refutation or a decision to exclude.
Keep the original author, the project or fork actually consulted, the specific
passage or artifact, the access date and what happened as a result. Add a
further relation to the same entry when the use changes. For copying,
translation, paraphrase or adaptation, name the source and the affected local
passage, give credit there, and record the applicable license, notice or
permission evidence when available. Keep unresolved rights or attribution
visible. Bibliographic credit and authorization for reuse answer separate
questions.

Record a missing identity or locator under `open_attributions`. Retain the
original observation when resolving or correcting it. For restricted evidence,
publish an attributable description and keep the locator with the authorized
operator. Before handoff or review, reconcile sources in the working notes,
including named tools, discussions and rejected alternatives. A link scan
cannot recover a reading that nobody recorded.

Maintainers edit the JSON, then run `node scripts/check-references.js --write`
from a clone to refresh the reading below. Run `npm run check:references` to
check the bibliography, project links and source evidence. Use the plugin's
sync command to distribute the refreshed canonical documents.

<!-- project-relations:begin -->

### Method, authorship and editorial decisions

AWSLABS. **aidlc-workflows**. 2026. Software or documentation repository. Available at: <https://github.com/awslabs/aidlc-workflows/tree/abc458999cd90147ebcefb9b8ea0dc492c2984be>. Accessed on: 29 Dec 2026.

SPDX: MIT-0 (MIT No Attribution, Copyright Amazon.com, Inc. or its affiliates). Inspected for traceability, scope profiles, review-finding continuity, and sensor truth-tables; no Bun/AWS/Kiro code copied and guard policies are never defaulted off.

CODERROB. **ddd-kit**. 2025. Software or documentation repository. Available at: <https://github.com/Coderrob/ddd-kit/tree/4f3891026bb9b28d0207efc481ebc026a8baa023>. Accessed on: 29 Dec 2026.

SPDX: GPL-3.0-only (LICENSE declares GNU GPL v3, conflicting with package.json:45 listing MIT). Strictly quarantined: zero code, tables, regexes, or schemas copied; cited only for high-level concepts of versioned UIDs and CLI/helper parity.

DIMONSMART. **Intent-Driven-Development**. 2026. Software or documentation repository. Available at: <https://github.com/DimonSmart/Intent-Driven-Development/tree/5482bbb8fff3f8533db9078690c2e27c3b30c055>. Accessed on: 29 Dec 2026.

SPDX: MIT declared in README.md and plugin metadata, no standalone LICENSE file on marketplace branch (v2.0.120). Strictly clean-room prose and code; zero PNG assets copied. Inspected for COSMIC E/X/R/W sizing (specs-size), counterfactual intent testing, and tripartite drift taxonomy.

INTENT-DRIVEN TEMPLATE CONTRIBUTORS. **intent-driven-template**. 2026. Software or documentation repository. Available at: <https://github.com/intent-driven-dev/intent-driven-template/tree/70bd9429fe1242eb5ec1c6baaa92109d755f5ad7>. Accessed on: 29 Dec 2026.

SPDX: MIT (LICENSE.md, Copyright (c) 2026 Intent-Driven Template Contributors). Inspected for three-zone commit isolation, declarative presets, and byte-immutable ADR supersession graphs; external vendor tool lock-in rejected.

KOPP, Oliver; ARMATO, Jacopo et al.. **Markdown Architectural Decision Records (MADR)**. 2025. Software or documentation repository. Available at: <https://github.com/adr/madr/tree/0aeec91ad7d208ecc1e8244b4d8b73ee11aeb26d>. Accessed on: 15 Dec 2026.

Consulted for single-decision architectural record structure in the v0.7.0 integration plan and template 14-ADR-MADR.md.

MNEMEHQ. **Mneme**. 2026. Software or documentation repository. Available at: <https://github.com/MnemeHQ/mneme/tree/9bd66d90ae7b6f17cff695a0dfe4733c7e37233d>. Accessed on: 15 Dec 2026.

Examined in the v0.7.0 integration plan as an advisory architectural-drift check; human authority remains required for ADR acceptance.

NORMIEG. **AI README Generator Skill**. 2026. Software or documentation repository. Available at: <https://github.com/normieg/Readme-gen/tree/d053e53d106633e9b4ac8ac17bfe056c012d00cd>. Accessed on: 2 Dec 2026.

Named in the README contribution as an example of a repository-aware documentation audit. The register dates inspection of the upstream README. Execution of the skill was not evidenced.

POCOCK, Matt. **Skills: grill-me**. 2026. Software or documentation repository. Available at: <https://github.com/mattpocock/skills/tree/62f43a18177be6ec82da242e59ffbc490a4c22ea>. Accessed on: 2 Dec 2026.

The earlier upstream and the first SMard revision share the description of grill-me verbatim and wording about branches of the design tree. The comparison identifies a textual antecedent. The route by which that wording reached SMard remains unresolved.

PROCIDA, Daniele. **Diátaxis**. 2026. Software or documentation repository. Available at: <https://github.com/evildmp/diataxis-documentation-framework/tree/957c09ca40b4a1edc23874f713e01937d50d54d5>. Accessed on: 2 Dec 2026.

The README review used its distinctions among reader needs to assess the placement of navigation, explanation and installation instructions.

ROBOCO-IO. **awesome-vibecoding**. 2026. Software or documentation repository. Available at: <https://github.com/roboco-io/awesome-vibecoding/tree/72ef8f65de07e644f3699580d827bd7a6d7531eb>. Accessed on: 29 Dec 2026.

SPDX: CC0-1.0 (Universal public-domain dedication for repository scripts/policies; linked external tools retain their own licenses). Inspected for deterministic anti-self-report risk tripwires and searched-vs-fetched evidence separation.

SHUQIAN; SUKITLY. **agentic-docs-templates**. 2026. Software or documentation repository. Available at: <https://github.com/Sukitly/agentic-docs-templates/tree/7e11cb0ed629257196804e57b00c1c4b63c14741>. Accessed on: 29 Dec 2026.

SPDX: MIT (Copyright (c) 2026 Shuqian). Inspected for single-fact ownership, reverse non-entry criteria, operational queues, and progressive brownfield documentation checks.

SMARD LABS. **smard-ledger-handoff**. 4.2.0. 2026. Software. Public description of the work. Available at: <https://github.com/mardemsean/smard-agent-flow-git/blob/f741fb7282576a3f7c1b17997e6b5c5cff401fe0/plugin/smard-agent-flow/skills/handoff/SKILL.md>. Accessed on: 2 Dec 2026.

The portable Flow handoff draws on the standalone handoff and the implementation maintained in the SMard skills collection. The lineage review compared M3–M5 and exercised the context reminder with synthetic inputs. The link identifies the public description of this restricted-access source.

SPECDD CONTRIBUTORS. **SpecDD**. 2026. Software or documentation repository. Available at: <https://github.com/specdd/specdd/tree/7f7fe774d5942d08fa149c31cd0da5626bf33055>. Accessed on: 29 Dec 2026.

SPDX: Apache-2.0 (LICENSE, no NOTICE file). Earlier consultation pinned ebca560ca78d37caeb0604c2c1efae1a30c97c46 (2026-12-24); v0.9.0 updates the clean-room pin to 7f7fe774d5942d08fa149c31cd0da5626bf33055, adding the sixteenth ontological role specs-event.md and preserving MIT licensing for SMard Agent Flow.

VAN DEN BREEMEN, Robert; ADR-KIT CONTRIBUTORS. **adr-kit**. 2026. Software or documentation repository. Available at: <https://github.com/rvdbreemen/adr-kit/tree/9d5eab729f56669d6cf12a17604e71eba5c62b68>. Accessed on: 2 Dec 2026.

The ADR review compared the document map, decision template and retrieval behaviour. The proposed retrieval pilot records an open empirical question. Consultation and critique establish credit regardless of whether the tool is adopted.

XU, Jingtao. **literate-agent**. 2026. Software or documentation repository. Available at: <https://github.com/jingtaozf/literate-agent/tree/2ee10f23ce1c6a4dc00c421f3b297ad2208986e9>. Accessed on: 2 Dec 2026.

The handoff review adapts lp-style-refactor. The research on agent-native phenomena informs its continuity checks. The README review also used the routing pattern in literate-org/README.org.

The SMard fork Epistemic-Driven-Development--literate-agent supplied the consulted copy. Upstream and fork expose the same commit for these passages. Jingtao Xu is named in the plugin manifest.

### Examples of citation practice

GOOGLE RESEARCH. **BERT**. 2020. Software or documentation repository. Available at: <https://github.com/google-research/bert/tree/eedf5716ce1268e56f0a50264a88cafad334ac61>. Accessed on: 2 Dec 2026.

Identified in the method as an example of an author-provided BibTeX citation. The README supplies the authors of the papers it asks readers to cite.

PYTORCH TEAM. **PyTorch**. 2026. Software or documentation repository. Available at: <https://github.com/pytorch/pytorch/tree/3abe81f2838ce24284d6ea732a8159a99e5faae1>. Accessed on: 2 Dec 2026.

Identified in the method as an example of a software citation file.

WOLF, Thomas et al.. **Transformers**. 2026. Software or documentation repository. Available at: <https://github.com/huggingface/transformers/tree/0a0d69b785b18273fa5b302d1eefa20c5960639a>. Accessed on: 2 Dec 2026.

Identified in the method as an example of author-provided citation metadata.

### Tools, formats and assets

CDNJS. **cdnjs**. 2026. Software or documentation repository. Available at: <https://github.com/cdnjs/cdnjs/tree/43079fba877a38c51a977bf5bf059b4ed8502da9>. Accessed on: 2 Dec 2026.

The HTML templates name cdnjs as the delivery service for the React and React DOM assets.

CITATION FILE FORMAT CONTRIBUTORS. **Citation File Format**. 2026. Software or documentation repository. Available at: <https://github.com/citation-file-format/citation-file-format/tree/a0d43140f595346865aabea812f2e328117c8c67>. Accessed on: 2 Dec 2026.

CITATION.cff declares format version 1.2.0 and supplies the metadata for citing SMard Agent Flow.

GIT PROJECT. **Git**. 2026. Software or documentation repository. Available at: <https://github.com/git/git/tree/566b6997dd4710b625c0882cf10a7443bf52d183>. Accessed on: 2 Dec 2026.

The method uses Git revision and diff evidence to recover session state.

GOOGLE. **Google Fonts**. 2026. Software or documentation repository. Available at: <https://github.com/google/fonts/tree/38f49ace70adb7c6cfa5953562eba3fd59a01cb7>. Accessed on: 2 Dec 2026.

The templates request the IBM font families through the Google Fonts CSS API.

IBM. **IBM Plex**. 2026. Software or documentation repository. Available at: <https://github.com/IBM/plex/tree/ba3013d72a8419a22c758cc51c44e04ac7ea565b>. Accessed on: 2 Dec 2026.

The two HTML report templates request IBM Plex Sans and IBM Plex Mono.

JSON SCHEMA PROJECT. **JSON Schema**. 2026. Software or documentation repository. Available at: <https://github.com/json-schema-org/json-schema-spec/tree/6c537d36f4781f48c27015e7f2bddaf7bcac0308>. Accessed on: 2 Dec 2026.

The coordination schemas declare the 2020-12 dialect.

MERMAID CONTRIBUTORS. **Mermaid**. 2026. Software or documentation repository. Available at: <https://github.com/mermaid-js/mermaid/tree/b6a4f927fbbe154c9ef039d664b39a3572586121>. Accessed on: 2 Dec 2026.

The cycle in the README is authored as a Mermaid flowchart.

MICROSOFT. **PowerShell**. 2026. Software or documentation repository. Available at: <https://github.com/PowerShell/PowerShell/tree/a3b84e764a9487c665594c4132de1553bed44bf8>. Accessed on: 2 Dec 2026.

PowerShell 7 runs the package checks and the method synchronization script.

MICROSOFT. **Windows Package Manager**. 2026. Software or documentation repository. Available at: <https://github.com/microsoft/winget-cli/tree/f311fc21e6dd90a7d5eea6c8ad73a9823d834f1c>. Accessed on: 2 Dec 2026.

The installer manifests follow the Windows Package Manager schema.

MICROSOFT. **Windows Package Manager Community Repository**. 2026. Software or documentation repository. Available at: <https://github.com/microsoft/winget-pkgs/tree/702728b50df9c9db2bcf0b4398b421f5af0a53e8>. Accessed on: 2 Dec 2026.

The plugin guide identifies community submission as pending.

NODE.JS CONTRIBUTORS. **Node.js**. 2026. Software or documentation repository. Available at: <https://github.com/nodejs/node/tree/f5d4cd3c878404fcfa7f3d37983ce37d44c04a27>. Accessed on: 2 Dec 2026.

The installer declares a Node.js runtime and uses its built-in test runner.

NPM CLI CONTRIBUTORS. **npm CLI**. 2026. Software or documentation repository. Available at: <https://github.com/npm/cli/tree/52b10b26312cfdc9865de40106f10d154af62691>. Accessed on: 2 Dec 2026.

The plugin guide offers npm and npx routes to the Node installer.

NSIS PROJECT. **NSIS: Nullsoft Scriptable Install System**. 2026. Software or documentation repository. Available at: <https://github.com/nsis-dev/nsis/tree/a96303eae3115221471bb127fa916a13d8bf9ecd>. Accessed on: 2 Dec 2026.

The release build invokes makensis to create the Windows setup.

PYTHON SOFTWARE FOUNDATION. **Python**. 2026. Software or documentation repository. Available at: <https://github.com/python/cpython/tree/cd023a788362ce81e268f512e7a05a263a209bf3>. Accessed on: 2 Dec 2026.

The repository calls Python 3 for the handoff prose audit. The exact interpreter build used by each operator is not recorded.

PYTHON-JSONSCHEMA. **jsonschema**. 2026. Software or documentation repository. Available at: <https://github.com/python-jsonschema/jsonschema/tree/64b62de5df4ec52d7679c770427329e86a22c395>. Accessed on: 2 Dec 2026.

The validator imports Draft202012Validator and its error handling.

PYTHON-JSONSCHEMA. **referencing**. 2026. Software or documentation repository. Available at: <https://github.com/python-jsonschema/referencing/tree/45e3c7f0b8191f6f433417d26a59e1e2857f0fcb>. Accessed on: 2 Dec 2026.

The validator imports Registry and Resource to resolve schema references.

REACT CONTRIBUTORS. **React and React DOM**. 18.3.1. 2024. Software or documentation repository. Available at: <https://github.com/react/react/tree/f1338f8080abd1386454a10bbf93d67bfe37ce85>. Accessed on: 2 Dec 2026.

The coordination report templates request the two production bundles from cdnjs.

RICE, Zachary; GITLEAKS CONTRIBUTORS. **Gitleaks**. 2026. Software or documentation repository. Available at: <https://github.com/gitleaks/gitleaks/tree/5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c>. Accessed on: 15 Dec 2026.

Invoked by the deterministic pre-commit, pre-push and CI guardrail checks to reject secret exposure before commit and merge.

SHIELDS.IO. **Shields.io**. 2026. Software or documentation repository. Available at: <https://github.com/badges/shields/tree/6cc1756497e875ccf1ed9487aff27a2c020f62ba>. Accessed on: 2 Dec 2026.

The README requests its visible license, status and harness badges from the project’s service.

WINE PROJECT. **Wine**. 2026. Software or documentation repository. Available at: <https://github.com/wine-mirror/wine/tree/26df2000ed4abeb6cf71479385b8e0ff0b9c255c>. Accessed on: 2 Dec 2026.

The release documentation records verification under Wine. The cited mirror identifies the project.

### Install targets and alternatives considered

GGML CONTRIBUTORS. **llama.cpp**. 2026. Software or documentation repository. Available at: <https://github.com/ggml-org/llama.cpp/tree/01d577473735b0c34839bf3b15cceaf50323366a>. Accessed on: 2 Dec 2026.

The installer inventory records this as an inference runtime outside the skill installation targets.

KILO CODE. **Kilo Code**. 2026. Software or documentation repository. Available at: <https://github.com/Kilo-Org/kilocode/tree/d1c58e8f4f6ef7ca1fbea26cba2fc08b4f1f4fac>. Accessed on: 2 Dec 2026.

The installer inventory names this harness and its destination. That mapping is the evidence for this relation.

MOONSHOT AI. **Kimi CLI**. 2026. Software or documentation repository. Available at: <https://github.com/MoonshotAI/kimi-cli/tree/9ab1286b8fe4e6bcd116949a27ce5e0ac3389c82>. Accessed on: 2 Dec 2026.

The installer inventory names this harness and its destination. That mapping is the evidence for this relation.

NOUS RESEARCH. **Hermes Agent**. 2026. Software or documentation repository. Available at: <https://github.com/NousResearch/hermes-agent/tree/90f5ed2c426c6eb41f8975d243e4f697033ee760>. Accessed on: 2 Dec 2026.

The installer inventory names this harness and its destination. That mapping is the evidence for this relation.

OLLAMA. **Ollama**. 2026. Software or documentation repository. Available at: <https://github.com/ollama/ollama/tree/abd187bdc55a9e6ebaf96fa0c6e142efd21a769d>. Accessed on: 2 Dec 2026.

The installer inventory records this as an inference runtime outside the skill installation targets.

OPENAI. **Codex CLI**. 2026. Software or documentation repository. Available at: <https://github.com/openai/codex/tree/a7e4b42b4a609a3403a7a12ebd2bdfb0390b06fa>. Accessed on: 2 Dec 2026.

The installer inventory names this harness and its destination. That mapping is the evidence for this relation.

OPENCODE. **OpenCode**. 2026. Software or documentation repository. Available at: <https://github.com/anomalyco/opencode/tree/9804b7f0adaaab023feb37f29236475faf5b9433>. Accessed on: 2 Dec 2026.

The installer inventory names this harness and its destination. That mapping is the evidence for this relation.

### Open questions of attribution and use

**Elephant-Goldfish Model (EGM).** Considered in the README contribution of 2026-12-02. No canonical project or responsible author was identified in that contribution. Preserve this record until a primary source resolves the attribution.

**grill-me transmission.** Two identified textual witnesses agree. The first local commit gives no source for the transfer. Retain the unresolved route even though the upstream work is credited above.

**Rights review of a technical-writing standard.** Credit belongs to the Aerospace, Security and Defence Industries Association of Europe. The operator holds the full bibliographic record and official notices. The scope of permission for the existing plugin text and for provider use of the mark remains unresolved.

<!-- project-relations:end -->
