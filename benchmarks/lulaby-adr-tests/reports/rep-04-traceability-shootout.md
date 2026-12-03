# Relatório Empírico — Substitutos de Rastreabilidade Bidirecional no Windows 11 (`rep-04-traceability-shootout`)

- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 16:02:00 -03:00`
- **Branch / Worktree autocontida:** `smard-agent-flow-lulaby-adr-tests` (`benchmarks/lulaby-adr-tests/`)
- **Suíte reproduzível (`pytest`):** [test_replacement.py](../replacements/r04_traceability_strictdoc_oft_mantra/test_replacement.py)
- **Métricas estruturadas (JSON):** [rep-04-traceability-shootout.json](../metrics/rep-04-traceability-shootout.json)
- **Referência da Onda 1 (linha de base):** [01-tracey-and-doc-lattice.md](./01-tracey-and-doc-lattice.md)

---

## 1. Bloco de Marcação Epistêmica

| Dimensão | Registro Auditável |
| :--- | :--- |
| **Tipo de afirmação** | **Medição direta** (execução real de 8 motores CLI e do verificador nativo sobre 12 vetores Windows 11, totalizando `130` subprocessos por rodada em duas rodadas completas) + **Observação primária** (inspeção de código-fonte do `mhatzl/mantra 0.9.0` e schemas oficiais do `reqstool 1.1.0`) + **Dedução** (eliminação de substituição única com base nas falhas estruturais medidas) + **Proposta** (promoção da arquitetura composta para o protocolo). |
| **Autoridade da fonte** | Primária direta: binários reais executados em `.bench-tools/r04/` e `.bench-tools/s01/`, metadados `dist-info`, `Cargo.toml`, GitHub API (`license.spdx_id`) e módulo real `protocol/smard_gatekeeper.py` (`SHA-256: fa0343989817635e31afc1625a5855f4e9b405d19ceff9a57e9194849c78f2a2`). |
| **Modo inferencial** | Experimental comparativo sob condições idênticas (Windows 11 `10.0.26300`, NTFS, `CRLF`, `UTF-8 BOM`, 5 superfícies poliglotas `.py`/`.ts`/`.rs`/`.ps1`/`.yml`, PowerShell 7 moderno, deriva documental e de código, requisitos órfãos, links quebrados, armadilhas NTFS `CON`/`NUL`/`:stream`/case-folding e herança de pipes Win32). |
| **Força do suporte** | Muito alta: `8 passed` em **2 rodadas consecutivas** de `pytest` (`167.26 s` na Rodada 1; `192.03 s` na Rodada 2), `130 == 130` subprocessos, `0` divergências item a item nos `9 × 12 = 108` pares `(motor, vetor)`. |
| **Estado de verificação** | **Corroborado em execução local** (duas rodadas reproduzidas em `CPython 3.14.7` / `pytest 9.2.0`; a decisão de homologação e promoção ao protocolo permanece exclusiva do operador soberano). |

---

## 2. Inventário de Motores Avaliados, Versões e Licenças SPDX

| Motor / Candidato | Papel na Bancada | Versão Exata | Licença SPDX Verificada | Origem / Provisionamento Isolado (Windows 11) |
| :--- | :--- | :--- | :--- | :--- |
| `Guardantix/doc-lattice` | Linha de base (docs) | `7.4.1` | `MIT` | PyPI em `.bench-tools/r04/venv` (Python puro) |
| `bearcove/tracey` | Linha de base (código) | `1.4.0` | `Apache-2.0` | Compilação local obrigatória (sem binário Win64 oficial; `rustc` + MinGW-w64 + Vite em `.bench-tools/s01/bin/tracey.exe`, `SHA-256: 3ccfa468...`) |
| `strictdoc-project/strictdoc` | Candidato A | `0.33.0` | `Apache-2.0` | PyPI em `.bench-tools/r04/venv` |
| `doorstop-dev/doorstop` | Candidato B | `3.2` | `LGPL-3.0-only` | PyPI em `.bench-tools/r04/venv` (copyleft fraco) |
| `useblocks/sphinx-codelinks` | Candidato C | `2.2.0` | `MIT AND Apache-2.0 WITH LLVM-exception` | PyPI em `.bench-tools/r04/venv` |
| `rhodium-org/throughline` | Candidato D | `6.1.0` | `Apache-2.0` | PyPI em `.bench-tools/r04/venv` (Python puro, sem daemon) |
| `itsallcode/openfasttrace` | Candidato E | `4.12.1` | `GPL-3.0-only` | Binário nativo GraalVM Win64 `.bench-tools/r04/bin/oft.exe` (`SHA-256: 3f52779e...`; copyleft forte, uso apenas como ferramenta externa) |
| `reqstool/reqstool-client` (`reqstool`) | Candidato F | `1.1.0` | `MIT` | PyPI em `.bench-tools/r04/venv` |
| `mhatzl/mantra` | Candidato G | `0.9.0` | `MIT` | Código-fonte clonado em `.bench-tools/r04/mantra-src/` (auditoria primária: coletor de texto plano ainda é stub no-op) |
| `throughline` + `verify_bridge_coverage` | **Composição Vencedora** | `6.1.0` + `smard_gatekeeper.py` | `Apache-2.0` + protocolo interno | PyPI (`throughline`) + primitivos já auditados em `protocol/smard_gatekeeper.py` |

---

## 3. Os 12 Vetores Idênticos de Avaliação (`V01`–`V12`)

Todos os motores foram submetidos exatamente aos mesmos 12 vetores (7 casos negativos esperados — onde bloquear configura **Falso Positivo, FP** — e 5 casos positivos/defeituosos esperados — onde deixar passar com código `0` configura **Falso Negativo, FN**):

- **Casos limpos / operacionais (devem aprovar — `TN` se aprova, `FP` se bloqueia):**
  - `V01_CLEAN_CRLF_4LANG`: cadeia limpa com `CRLF` nas 4 linguagens clássicas (`.py`, `.ts`, `.rs`, `.ps1`).
  - `V02_FIFTH_SURFACE_YAML`: inclusão da 5ª superfície poliglota (`workflows/gate.yml`).
  - `V03_UTF8_BOM_DOCS_AND_CODE`: `UTF-8 BOM` (`EF BB BF`) + `CRLF` em documentos e arquivos-fonte (inclusive na linha 1).
  - `V04_UTF8_BOM_CONFIG_AND_HTML_ENVELOPE`: `UTF-8 BOM` em arquivos de configuração (`.toml`, `.doorstop.yml`, `reqstool_config.yml`) ou envelope HTML (`<!-- doc-lattice -->`).
  - `V05_WINDOWS_RECONCILE_STAMP_WORKFLOW`: fluxo de reconciliação / carimbo / ratificação nativamente no Windows 11 (`win32`).
  - `V06_WIN32_PIPE_CAPTURE_NO_HANG`: captura via `stdout=PIPE` no Windows 11 sem vazamento de handle de pipe ou bloqueio de EOF por daemon em segundo plano.
  - `V07_PWSH7_MODERN_SYNTAX_SURFACE`: PowerShell 7 moderno (`--`, `--flag=value`, genéricos `.NET` aninhados).
- **Casos de violação / defeito (devem bloquear com código de saída diferente de zero — `TP` se bloqueia, `FN` se aprova):**
  - `V08_DOC_ADR_DRIFT`: edição normativa silenciosa em ADR/requisito sem reconciliar o artefato filho ou elevar revisão.
  - `V09_SPEC_CODE_STALE_DRIFT`: especificação evoluída (`+2` ou código alterado) deixando a implementação/teste defasado.
  - `V10_ORPHAN_UNCOVERED_REQ`: requisito órfão sem implementação nem verificação (obrigatório retornar código de saída `≠ 0`).
  - `V11_BROKEN_TRACE_LINK`: referência de rastreabilidade quebrada (âncora ou UID inexistente).
  - `V12_WIN32_NTFS_DEVICE_ADS_CASE_TRAP`: armadilhas NTFS de caminho (`src/CON.py`, `src/NUL .md`, fluxo alternativo `src/enforcer.py:secret_ads` e colisão de caixa `SRC/ENFORCER.PY`).

---

## 4. Placar Comparativo Objetivo (`TP`, `TN`, `FP`, `FN`, Latência em `ms` e Custo Windows)

Medições diretas da Rodada 2 (idênticas item a item à Rodada 1 em `TP/TN/FP/FN` e quadrantes de todos os 12 vetores):

| Arquitetura / Motor | TP | TN | FP | FN | Acerto | Média (`ms`) | Mediana (`ms`) | Custo Operacional no Windows 11 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`composed_throughline_smard_bridge` (Vencedor)** | **5** | **7** | **0** | **0** | **12/12 (100%)** | **`137.734`** | **`5.349`** | **Baixíssimo:** Python puro (`pip`/`uv`), zero daemon, zero compilação Rust/C, permissivo (`Apache-2.0`). |
| `baseline_hardened_wrapper` (Fallback) | 5 | 7 | 0 | 0 | 12/12 (100%) | `908.707` | `584.167` | **Alto:** exige compilar `tracey.exe` via Rust+MinGW+Vite, redirecionar `TemporaryFile` + `tracey kill` contra deadlock de pipe, e contornar `doc-lattice reconcile` quebrado em `win32`. |
| `doorstop_3_2` | 3 | 7 | 0 | 2 | 10/12 (83,3%) | `1585.125` | `1464.935` | **Médio:** PyPI simples, `LGPL-3.0-only`, mas lento (`~1,5 s`), exige pré-semeadura de SHA em arquivos externos e não possui guarda NTFS. |
| `throughline_6_1_0` (isolado) | 3 | 6 | 1 | 2 | 9/12 (75,0%) | `476.464` | `493.594` | **Baixo:** excelente DAG de documentos e ratificação SHA-256 (`Apache-2.0`), mas não varre código-fonte diretamente e falha em `throughline.toml` com BOM. |
| `openfasttrace_4_12_1` | 3 | 5 | 2 | 2 | 8/12 (66,7%) | `37.568` | `40.043` | **Médio-Alto:** binário GraalVM ultrarrápido (`~38 ms`), mas `GPL-3.0-only`, **ignora arquivos `.ps1`** (FP em PowerShell) e não detecta edição de prosa sem bump de versão. |
| `strictdoc_0_33_0` | 1 | 6 | 1 | 4 | 7/12 (58,3%) | `1864.094` | `2128.560` | **Médio-Alto:** pesado (`~1,9 s`), aceita requisito órfão com saída `0` (`FN`), não detecta deriva semântica/hash (`FN`) e quebra com `strictdoc.toml` em BOM (`FP`). |
| `baseline_raw_doc_lattice_tracey` (Onda 1 bruto) | 3 | 3 | 4 | 2 | 6/12 (50,0%) | `1052.759` | `1071.575` | **Muito Alto:** 4 FPs (`.yml`, BOM em envelope HTML, `reconcile` proibido em `win32`, deadlock de pipe) + 2 FNs (órfão sai com `0`, sem guarda NTFS). |
| `reqstool_1_1_0` | 2 | 4 | 3 | 3 | 6/12 (50,0%) | `3219.494` | `3218.820` | **Alto:** lento (`~3,2 s`), exige `annotations.yml` pré-gerado por plugins Java/Python (sem suporte nativo a `.rs`, `.ps1`, `.yml`) e sem checagem de deriva ou NTFS. |
| `sphinx_codelinks_2_2_0` | 0 | 6 | 1 | 5 | 6/12 (50,0%) | `3518.657` | `3613.792` | **Médio:** excelente extrator AST poliglota (inclusive PowerShell 7 com escopo `Invoke-Gate`), mas isolado é apenas extrator (saída `0` em links quebrados e órfãos) e falha em `ubproject.toml` com BOM. |
| `mhatzl/mantra 0.9.0` (auditoria primária) | — | — | — | — | **Inapto** | — | — | **Inviável para poliglota:** auditoria direta do código-fonte confirma que `PlainTextCollector::add_lines` é um stub vazio (`{}`) e só existe coletor para Rust (`pub mod rust;`). |

---

## 5. Matriz Detalhada por Vetor (`V01`–`V12`)

| Motor | V01 | V02 | V03 | V04 | V05 | V06 | V07 | V08 | V09 | V10 | V11 | V12 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `composed_throughline_smard_bridge` | TN | TN | TN | TN | TN | TN | TN | TP | TP | TP | TP | TP |
| `baseline_hardened_wrapper` | TN | TN | TN | TN | TN | TN | TN | TP | TP | TP | TP | TP |
| `doorstop_3_2` | TN | TN | TN | TN | TN | TN | TN | TP | **FN** | TP | TP | **FN** |
| `throughline_6_1_0` | TN | TN | TN | **FP** | TN | TN | TN | TP | **FN** | TP | TP | **FN** |
| `openfasttrace_4_12_1` | **FP** | TN | TN | TN | TN | TN | **FP** | **FN** | TP | TP | TP | **FN** |
| `strictdoc_0_33_0` | TN | TN | TN | **FP** | TN | TN | TN | **FN** | **FN** | **FN** | TP | **FN** |
| `baseline_raw_doc_lattice_tracey` | TN | **FP** | TN | **FP** | **FP** | **FP** | TN | TP | TP | **FN** | TP | **FN** |
| `reqstool_1_1_0` | **FP** | **FP** | TN | TN | TN | TN | **FP** | **FN** | **FN** | TP | TP | **FN** |
| `sphinx_codelinks_2_2_0` | TN | TN | TN | **FP** | TN | TN | TN | **FN** | **FN** | **FN** | **FN** | **FN** |

---

## 6. Diagnóstico Técnico dos Principais Achados (Proveniência Real)

1. **`OpenFastTrace 4.12.1` (`oft.exe`, `GPL-3.0-only`) — Rápido, mas cego a PowerShell (`.ps1`) e deriva silenciosa:**
   - **Medição direta:** Em `V02`–`V06`, rastreou `.py`, `.ts`, `.rs` e `.yml` com `UTF-8 BOM` + `CRLF` em `~37 ms`, fechando pipes Win32 limpos. Em `V09`, detectou corretamente a defasagem de versão (`spec~gov.py~2` vs código `~1`), emitindo `[outdated] → spec~gov.py~2` e `[outdated coverage]` com código de saída `1`. Em `V10` e `V11`, bloqueou requisito órfão e link quebrado com saída `1`.
   - **Falhas medidas:** Em `V01` e `V07`, o `TagImporter` do OpenFastTrace ignorou completamente `scripts/Invoke-Gate.ps1`, gerando falso positivo (`-impl, -utest`, saída `1`). Em `V08`, editar a prosa normativa de `docs/ADR.md` sem alterar manualmente `~1` para `~2` passou com código `0` (FN). Além disso, é licenciado sob `GPL-3.0-only`.
2. **`StrictDoc 0.33.0` (`Apache-2.0`) — Foco editorial, não gate rígido de CI:**
   - **Medição direta:** Suporta `.py`/`.ts`/`.rs`/`.ps1`/`.yml` e tolera `UTF-8 BOM` nos `.sdoc` (`file_open_read_utf8` usa `utf-8-sig`), mas retorna código `0` para requisitos órfãos sem implementação (`V10`, FN) e não possui hash de conteúdo para barrar deriva ADR→Spec ou Spec→Código (`V08`/`V09`, FN). Além disso, `strictdoc.toml` com `UTF-8 BOM` derruba o parser TOML com saída `1` (`V04`, FP).
3. **`Doorstop 3.2` (`LGPL-3.0-only`) — Melhor candidato isolado (`10/12`), mas limitado na ponte de código:**
   - **Medição direta:** Alcançou `0` falsos positivos (`TN=7`) e detectou deriva documental (`V08`), requisito órfão via `-Z -e` (`V10`) e arquivo referenciado ausente (`V11`). Porém, alterar código-fonte em `src/digest.rs` sem pré-semeadura manual de SHA passa com código `0` (`V09`, FN), não há validação NTFS (`V12`, FN) e a latência média (`1585.125 ms`) é 11x maior que a composição vencedora.
4. **`throughline 6.1.0` (`Apache-2.0`) — Melhor camada documental para Windows 11:**
   - **Medição direta:** Implementa nativamente no Windows 11 `init`, `ratify`, `review` e `check --strict` com impressão digital SHA-256 imune a `CRLF`/`UTF-8 BOM` nos arquivos `<UID>.yml`, sem daemon em segundo plano (pipe EOF limpo) e bloqueando deriva normativa (`V08`), órfãos (`V10`) e `dangling-link` (`V11`) com saída `1`. Suas únicas lacunas isoladas são `throughline.toml` com BOM (`V04`, FP trivial de pré-normalizar), ausência de varredura direta em código-fonte (`V09`) e ausência de guarda NTFS (`V12`).
5. **`sphinx-codelinks 2.2.0` (`MIT AND Apache-2.0 WITH LLVM-exception`) e `reqstool 1.1.0` (`MIT`):**
   - `sphinx-codelinks` extraiu escopos AST nas 5 superfícies (incluindo `Invoke-Gate` em PowerShell 7 com genéricos `.NET`), porém sua CLI `codelinks analyse` é apenas um extrator (retorna `0` mesmo com `@need-ids: NONEXISTENT_NEED_999`, `FN=5`) e falha em `ubproject.toml` com BOM (`V04`).
   - `reqstool 1.1.0` validou rigorosamente seus schemas JSON v1 (`requirements.yml`, `software_verification_cases.yml`, `annotations.yml`, `reqstool_config.yml`), retornou saída `200` em requisito incompleto (`V10`) e `1` em referência inexistente (`V11`), mas depende de `annotations.yml` pré-construído (sem extratores nativos para `.rs`, `.ps1`, `.yml`) e apresenta latência média de `3219.494 ms`.
6. **`mhatzl/mantra 0.9.0` (`MIT`) — Eliminado por inspeção primária de código-fonte:**
   - `langs/mantra-lang-tracing/src/collect/plain_text/mod.rs` contém literalmente `// TODO: implement plain text collector` e `pub fn add_lines(&mut self, lines: Lines<'_>) {}` (no-op).
   - `langs/mantra-lang-tracing/src/collect/mod.rs` declara apenas `pub mod rust;`, sem coletores para Python, TypeScript, PowerShell ou YAML.

---

## 7. Veredito Objetivo e Recomendação de Promoção ao Protocolo

- **Veredito:** **COMPOR (`COMPOSE`)** — **Substituir a camada documental+código bruta (`doc-lattice` + `tracey`) pela arquitetura composta `throughline 6.1.0` (`Apache-2.0`) + `verify_bridge_coverage` construída sobre `protocol/smard_gatekeeper.py`.**
- **Por que NÃO substituir por uma única ferramenta externa:** Nenhum dos 7 candidatos open-source avaliados atingiu `12/12` isoladamente no Windows 11 (o melhor isolado foi `Doorstop 3.2` com `10/12`, seguido de `throughline 6.1.0` com `9/12` e `OpenFastTrace 4.12.1` com `8/12`).
- **Por que a composição vence o fallback endurecido (`doc-lattice` + `tracey` + wrapper):**
  1. Ambos alcançam **`12/12` (`TP=5`, `TN=7`, `FP=0`, `FN=0`)**, mas a composição é **6,6x mais rápida na média** (`137.734 ms` vs `908.707 ms`) e **109x mais rápida na mediana** (`5.349 ms` vs `584.167 ms`).
  2. Elimina **100% da dívida operacional de Windows 11** do `tracey 1.4.0` (compilação manual Rust + MinGW-w64 MSVCRT + Vite, deadlock de herança de pipe do daemon) e do `doc-lattice 7.4.1` (`reconcile` bloqueado em `win32`).
  3. Mantém pilha 100% permissiva (`Apache-2.0` + código interno) e reutiliza diretamente as funções já auditadas `canonical_text_sha256` e `canonicalize_repo_path_ntfs` de `protocol/smard_gatekeeper.py`.
- **Proposta para promoção ao `protocol/` (sujeita à aprovação do operador):**
  1. Promover `verify_bridge_coverage` (varredura poliglota das 5 superfícies `.py`/`.ts`/`.rs`/`.ps1`/`.yml`, checagem de versão `+N`, bloqueio obrigatório de requisito órfão/sem teste com saída `1`, tolerância a `CRLF`/`UTF-8 BOM` e validação NTFS via `canonicalize_repo_path_ntfs`) como subcomando determinístico em `protocol/smard_gatekeeper.py`.
  2. Adotar `throughline 6.1.0` (com pré-normalização de BOM em `throughline.toml`) como motor opcional de governança e ratificação SHA-256 de documentos (`INT -> REQ -> ADR/NFR -> TEST`), mantendo o wrapper endurecido sobre `doc-lattice` + `tracey` apenas como fallback legado caso algum repositório já utilize frontmatter `doc-lattice` + `config.styx`.
