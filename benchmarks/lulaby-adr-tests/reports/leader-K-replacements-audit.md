# Laudo de Auditoria do Revisor Leader K — Esquadrão K (`Rep07`, `Rep08`, `Rep09`)

- **Escopo supervisionado (proporção 3:1 — Wave 3A Substitutos):**
  - `Rep07`: `benchmarks/lulaby-adr-tests/replacements/r07_gha_ghalint_poutine_vs_zizmor/` (`reports/rep-07-gha-shootout.md`, `metrics/rep-07-gha-shootout.json`)
  - `Rep08`: `benchmarks/lulaby-adr-tests/replacements/r08_boundaries_oxlint_boundaries_grimp/` (`reports/rep-08-boundaries-shootout.md`, `metrics/rep-08-boundaries-shootout.json`)
  - `Rep09`: `benchmarks/lulaby-adr-tests/replacements/r09_codegraph_scip_knot_vs_wingbox/` (`reports/rep-09-codegraph-shootout.md`, `metrics/rep-09-codegraph-shootout.json`)
- **Validador automatizado utilizado:** `benchmarks/lulaby-adr-tests/shared/verify_squad_k.py`
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 16:16 -03:00`
- **Ambiente de auditoria:** Windows 11 (`NTFS`), `CPython 3.14.7`, `pytest 9.2.0` (`benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe`)
- **Veredito Global do Esquadrão K:** **APROVADO (`3/3` suítes determinísticas, `overall_ok = true`, `exit 0`)**

---

## 1. Bloco de Marcação Epistêmica da Auditoria

- **Medição direta:** Reexecução independente completa via `shared/verify_squad_k.py` em duas rodadas consecutivas de `pytest` para cada uma das três suítes (`6` execuções reais totais: `2×53` em `Rep07`, `2×7` em `Rep08`, `2×8` em `Rep09`), execução real de `pwsh -NoProfile -File protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly`, varredura AST anti-mock e varredura de higiene Git (`git ls-files --cached --others --exclude-standard`).
- **Observação direta:** Leitura integral dos relatórios `rep-07-gha-shootout.md`, `rep-08-boundaries-shootout.md` e `rep-09-codegraph-shootout.md`, dos JSONs de métricas correspondentes e do código-fonte de `r07/test_replacement.py`.
- **Dedução:** Com 100% de paridade item a item nas duas rodadas independentes de todas as três suítes, `0` mocks, `0` violações de autocontenção/higiene Git e integridade criptográfica intacta em `protocol/*`, os três confrontos empíricos estão prontos para subsidiar a decisão final de promoção do protocolo.
- **Proposta:** Aprovar o Esquadrão K para consolidação da Wave 3A, promovendo os vencedores medidos abaixo (ratificação final reservada ao operador).
- **Estado de verificação:** **Corroborado em execução independente local** (`overall_ok = true` após intervenção corretiva em `Rep07`).

---

## 2. Resultado da Reexecução Independente Dupla (`pytest`) e Validação Automatizada

Fonte: execução final de `benchmarks/lulaby-adr-tests/shared/verify_squad_k.py` (`exit 0`, `overall_ok = true`).

| Suíte | Rodada 1 (`pytest`) | Latência Rodada 1 (`ms`) | Rodada 2 (`pytest`) | Latência Rodada 2 (`ms`) | Paridade 100% | Mocks | Conteúdo (SPDX / `ms` / Epistêmica / TP-TN-FP-FN) | Veredito da Auditoria |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`r07_gha_ghalint_poutine_vs_zizmor`** | `53 passed` (`rc=0`) | `41389.03 ms` | `53 passed` (`rc=0`) | `40437.71 ms` | **Sim (100%)** | `0` | **OK** (`34` campos `ms`, `MIT`/`Apache-2.0`/`GPL-3.0-only`) | **APROVADA** *(após ajuste de estabilidade Win32)* |
| **`r08_boundaries_oxlint_boundaries_grimp`** | `7 passed` (`rc=0`) | `77386.93 ms` | `7 passed` (`rc=0`) | `78074.11 ms` | **Sim (100%)** | `0` | **OK** (`241` campos `ms`, `MIT`/`Apache-2.0`/`BSD-2-Clause`) | **APROVADA** |
| **`r09_codegraph_scip_knot_vs_wingbox`** | `8 passed` (`rc=0`) | `73377.30 ms` | `8 passed` (`rc=0`) | `75343.14 ms` | **Sim (100%)** | `0` | **OK** (`24` campos `ms`, `MIT`/`Apache-2.0`) | **APROVADA** |

---

## 3. Auditoria de Integridade do Protocolo, Autocontenção e Higiene Git

| Controle Auditado | Resultado Medido | Detalhe |
| :--- | :---: | :--- |
| **`Sign-SmardDeterministicProtocol.ps1 -VerifyOnly`** | **PASS (`exit 0`)** | `OK_PROTOCOL_DIGESTS_VERIFIED` em `602.03 ms`; todos os 4 alvos canônicos, codificações/EOL e invariantes da máquina de estados intactos. |
| **Autocontenção de caminhos (`path_violations_squad_k`)** | **PASS (`0` violações)** | Zero caminhos absolutos da máquina, zero caminhos externos, zero tokens proibidos em todos os `12` arquivos rastreados/não-ignorados do Esquadrão K. |
| **Higiene Git (`hygiene_issues_squad_k` e `bench_wide`)** | **PASS (`0` desvios)** | Zero arquivos `.txt`, zero binários `.exe`/`.whl`/`.zip`/`.scip` fora de `.gitignore`, zero diretórios `node_modules`/`.bench-tools`/`.tmp_runs` expostos. |
| **Ausência de mocks (`mock_issues`)** | **PASS (`0` desvios)** | Varredura AST confirmou zero uso de `unittest.mock`, `MagicMock`, `AsyncMock` ou `monkeypatch` de subprocessos nas 3 suítes. |

---

## 4. Desvios Detectados em Tempo Real e Ações Corretivas

1. **`Rep07` — Intermitência transitória Win32 sob carga de enxame (corrigida pelo Revisor Leader K):**
   - **Achado:** Na primeira auditoria completa via `verify_squad_k.py` (rodando concorrentemente com dezenas de subagentes), a Rodada 1 de `r07` passou (`53 passed` em `38104.86 ms`), mas a Rodada 2 apresentou `3 failed, 50 passed` em `69687.53 ms` porque `jactionlint_default` retornou erro transitório em `M01_pwsh_2nd_order_iex_pr_title` sob contenção extrema de 8 threads simultâneas.
   - **Verificação:** Três rodadas isoladas subsequentes em `r07` retornaram `TP=14, FP=0, M01 rc=0` (`3/3`), confirmando falha transitória de spawn/contenção de SO e não divergência semântica do motor.
   - **Correção aplicada em `replacements/r07_gha_ghalint_poutine_vs_zizmor/test_replacement.py`:** Redução do paralelismo padrão de `max_workers=8` para `max_workers=4` e inclusão de uma única retentativa em `_run_proc` restrita estritamente a códigos Win32 NTSTATUS (`returncode < 0` ou `returncode >= 0xC0000000`), mantendo 100% intocados todos os códigos reais `0..255`.
   - **Revalidação:** Nova execução completa do `verify_squad_k.py` aprovou `r07` com `53/53 passed` nas duas rodadas (`41389.03 ms` e `40437.71 ms`, paridade 100%).
2. **`Rep08` — Vazamento transitório de caminho absoluto em saída capturada no JSON (saneado antes da entrega final):**
   - **Achado:** Durante o monitoramento intermediário em tempo real, o validador detectou caminhos absolutos nas linhas `669` e `701` de `metrics/rep-08-boundaries-shootout.json`.
   - **Resolução:** O executor `Rep08` sanitizou os caminhos antes de concluir a suíte e o relatório; a auditoria final confirmou `path_violations_squad_k = []`.
3. **`Rep09` — Sem desvios na auditoria:** Passou de primeira nas duas rodadas independentes (`8/8 passed`) e em todos os critérios de conteúdo e higiene.

---

## 5. Síntese dos Vencedores Empíricos do Esquadrão K

| Missão | Decisão Empírica | Vencedor Medido | Placar (`TP/TN/FP/FN`, `F1`) e Latência | Principais Rejeitados e Motivo |
| :--- | :--- | :--- | :--- | :--- |
| **`Rep07`** *(GHA)* | **MANTER E COMPOR COM GUARDA ENDURECIDA** | **Hardened Trinca + Guarda NTFS** (`zizmor 1.33.1` `MIT` BOM-normalizado + `jactionlint 2.7.0` `MIT` calibrado + `Invoke-SmardPwshAstGate.ps1` + AST Pwsh 3ª ordem) | `28/28 TP`, `20/20 TN`, `0 FP`, `0 FN`, `F1 = 1.0000`; `2367.25 ms` mediana sob 8 workers (`447.61 ms` dedicado) | `poutine 1.1.6` (`0/28 TP` na CLI Windows por bug `\`), `ghalint 1.6.0` (`+0 TP`, `1 FP`, cego a `.YML`), `action-validator 0.6.0` (`GPL-3.0-only`, `0` achados reais, `FP` em BOM), `actionlint 1.7.12` (`+0 TP`, `1 FP`), `octoscan 0.1.7` (`GPL-3.0-only`, `3 FP`, fail-open em `NUL`), `sisakulint v0.4.4` (não compila no Windows). |
| **`Rep08`** *(Fronteiras)* | **SUBSTITUIR / COMPOR** | **Python:** `grimp 3.20` (`BSD-2-Clause`) em processo + guarda AST/NTFS/`__init__.py` (`grimp_composed_hardened`)<br>**TypeScript:** `oxlint 1.96.0` + `eslint-plugin-boundaries 7.4.5` + `eslint-import-resolver-oxc 0.15.0` (todos `MIT`) + guarda BOM/NTFS | **Python:** `8/8 TP`, `4/4 TN`, `0 FP`, `0 FN`, `F1 = 1.0000`, `7.74 ms` média (`7.26 ms` mediana — `>52×` mais rápido que `import-linter`/`tach`)<br>**TS:** `8/8 TP`, `4/4 TN`, `0 FP`, `0 FN`, `F1 = 1.0000`, `1123.84 ms` média (`947.39 ms` mediana) | `dependency-cruiser 18.9.0` (falha aberta `0 modules`, `0/8 TP` sob `typescript@7.0.2`), `eslint 10` + `typescript-eslint` (crash `exit 2` sob TS 7.0 e `2,24×` mais lento), `biome 2.6.10` (`4 FN` sem aliases `tsconfig`), `import-linter 2.17` / `tach 0.35.3` / `archunitpython 1.8.1` / `pytest-archon 0.0.7` (`FN` em `__init__.py *`, caixa NTFS ou imports dinâmicos). |
| **`Rep09`** *(Grafo/SCIP)* | **SUBSTITUIR / COMPOR** | **`SmardScipAstCompositeSelector`** (Python 3.14 AST endurecido + decodificador binário SCIP sobre `pyrefly 1.5.2 --report-scip` `MIT` + gate `ty 1.1.0` `MIT` + PPR + `COSE_Sign1` Tag 18) | `11/11 TP`, `38/38 TN`, `0 FP`, `0 FN`, `F1 = 1.0000`; `301.84 ms` mediana (`6,4×` mais rápido que `wingbox` endurecido) | `wingbox 0.19.2` (`5 FN` irredutíveis mesmo com guarda, `1945.16 ms`), `@sourcegraph/scip-python 0.6.8` (crash imediato `Invalid regular expression` no Windows 11, `F1 = 0`), `arbor 3.1.1` (`6 FN`, `0` arestas de import Python, falsos positivos em homônimos), `graphicle 0.1.22` (`7 FN`), `repomix 1.19.0` (`9 FN`), `knot v1.16.2` (sem binário Windows + exige Qdrant/Neo4j). |
