# Relatório de Convergência — Portão AST Nativo de PowerShell 7 v2 (Conv05)

**Data de verificação (horário de Natal, UTC-03:00):** 2026-12-03 15:46  
**Escopo:** Remediação do portão AST nativo de PowerShell 7 (`Invoke-SmardPwshAstGate.ps1` v2.0.0) em `benchmarks/lulaby-adr-tests/convergence/c05_pwsh7_ast_remediation_and_fresh_params/`, validado sobre os contratos originais de `suites/s05_pwsh7_ast_gate`, os 104 scripts adversariais de `adversarial/a05_pwsh7_ast_gate_fp_fn_stress` e 96 scripts inéditos parametrizados.  
**Telemetria JSON:** `benchmarks/lulaby-adr-tests/metrics/conv-05-pwsh7-ast-convergence.json`  
**Artefato avaliado:** `benchmarks/lulaby-adr-tests/convergence/c05_pwsh7_ast_remediation_and_fresh_params/Invoke-SmardPwshAstGate.ps1` (SHA-256: `a5bd0c793c4c58037f76cfff46ac0c051dee695e379b0fcb0c85e7b0abb9b067`)

---

## 1. Bloco de Marcação Epistêmica

| Classe epistêmica | Declaração | Autoridade da fonte | Modo inferencial | Força de suporte | Estado de verificação |
|---|---|---|---|---|---|
| **Medição** | O portão v2 (`Invoke-SmardPwshAstGate.ps1` v2.0.0) alcançou `TP=54/54`, `TN=50/50`, `FP=0`, `FN=0` nos 104 vetores de `a05`, e `TP=48/48`, `TN=48/48`, `FP=0`, `FN=0` nos 96 vetores inéditos (consolidado: `200/200`, `TP=102`, `TN=98`, `FP=0`, `FN=0`, paridade `100.0%`). | Evidência primária direta (execução real sobre `pwsh 7.6.10` + `PSScriptAnalyzer 1.25.0` + `pytest 9.2.0`) | Experimental / empírico | Muito alta | Verificado e reproduzido em dupla execução (`204/204` passed em ambas as rodadas) |
| **Medição** | A dupla execução de `pytest` registrou `204 passed` em `119036.304 ms` (Rodada 1) e `204 passed` em `147052.390 ms` (Rodada 2), com paridade item a item de `204/204` (`100.0%`) nos relatórios JUnit XML. A coleta de métricas concluiu em `106431.754 ms`. | Evidência primária direta (cronômetro `Stopwatch` + comparação XML item a item) | Empírico direto | Muito alta | Verificado |
| **Medição** | A integridade do protocolo e das suítes anteriores permanece intacta: `Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` retornou código `0`, e os digests SHA-256 de `suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1` e `adversarial/a05_pwsh7_ast_gate_fp_fn_stress/test_adversarial.py` permaneceram inalterados (`s05OriginalUntouched: true`, `adv05OriginalUntouched: true`). | Evidência primária direta (verificação criptográfica SHA-256) | Dedutivo | Muito alta | Verificado |
| **Observação** | Na retomada cirúrgica, a falha inicial em `na45_lockfile_root_scope_comment_and_crlf_invariance` não decorreu de erro no invariante de hash AST canônico do portão v2, mas sim de um erro real de sintaxe PowerShell 7 no script de teste (`class`/`function` declarados fora de blocos nomeados quando `begin`/`end` estão presentes), o que também mascarava `nb43..nb45` sob `SYNTAX_PARSE_ERROR`/`LOCKFILE_MISSING`. Além disso, `test_00` detectou um literal de caminho na string de descrição do caso `nb27`. | Evidência primária direta (saída JSON do parser AST nativo do PowerShell 7.6.10 e `scan_self_containment`) | Observação direta | Muito alta | Verificado e corrigido |
| **Dedução** | Com a correção da sintaxe dos casos stateful `nb43..nb45` e `na45` (colocando `class` e `function` dentro do bloco `begin { ... }`) e a asserção explícita de `RuleId` em `test_07`, fica demonstrado que o portão v2 preserva invariância exata de SHA-256 nos quatro símbolos (`Weight`, `Confirm-StrictMode`, `type::ScoreRule` e `__top_level__`) entre LF/sem-BOM e CRLF/UTF-8 BOM/comentários, ao mesmo tempo que bloqueia adulterações reais por `SYMBOL_AST_DRIFT` (`nb43`, `nb44`), `SYMBOL_MISSING` (`nb45`) e `LOCKFILE_MISSING` (`nb48`). | Evidência primária direta (hashes SHA-256 e regras emitidas em execução real) | Dedutivo sobre AST canônico | Muito alta | Verificado |
| **Proposta** | Promover `Invoke-SmardPwshAstGate.ps1` v2.0.0 (após revisão de PR e cerimônia formal de assinatura quando aplicável) para substituir a versão v1 em `suites/s05_pwsh7_ast_gate/` e integrar o portão endurecido no protocolo oficial de verificação determinística de scripts PowerShell 7 do projeto. | Síntese de evidências primárias de `s05`, `a05` e `c05` | Engenharia de decisão | Alta | Proposto (aguarda aceitação e integração formal) |

---

## 2. Ambiente, Versões e Licenças SPDX

Todos os testes foram executados sobre motores reais instalados na worktree isolada, sem simulações artificiais:

| Componente | Versão medida | Licença SPDX | Papel na convergência |
|---|---|---|---|
| PowerShell (`pwsh`) | `7.6.10` | `MIT` | Motor oficial de parsing AST (`[System.Management.Automation.Language.Parser]::ParseInput`) e execução do portão |
| `PSScriptAnalyzer` (módulo local em `.bench-tools/s05/psmodules`) | `1.25.0` | `MIT` | Análise complementar de regras PowerShell (`PSAvoidUsingInvokeExpression`, `PSAvoidGlobalAliases`, `PSAvoidUsingPlainTextForPassword`, `PSAvoidUsingConvertToSecureStringWithPlainText`) |
| Python (CPython isolado em `.venv`) | `3.14.7` | `PSF-2.0` | Orquestrador da suíte de convergência, verificador de paridade e coletor de telemetria |
| `pytest` | `9.2.0` | `MIT` | Executor parametrizado dos 204 itens de teste em dupla rodada |
| `Invoke-SmardPwshAstGate.ps1` (v2) | `2.0.0` | Interna do repositório | Portão determinístico remediado sob validação (UTF-8 BOM, `#Requires -Version 7.2`) |
| Sistema Operacional | `Windows 11 (10.0.26300)` | Proprietária | Ambiente real com NTFS (ADS, caminhos estendidos, CRLF/LF) |

---

## 3. Evolução da Matriz de Confusão (`TP / TN / FP / FN`)

A tabela abaixo contrasta o portão v1 original (medido na Wave 2 em `metrics/adv-05-pwsh7-ast-fp-fn.json`) com o portão v2 remediado (medido na Wave 3B em `metrics/conv-05-pwsh7-ast-convergence.json`):

| Conjunto de vetores | Motor | Total | TP | TN | FP | FN | Precisão | Recall | Acurácia |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline Wave 2 (`a05`) | Portão v1 (`s05`) | 104 | 12 | 30 | 20 | 42 | `37.50%` | `22.22%` | `40.38%` |
| Remediação Wave 3B (`a05`) | Portão v2 (`c05`) | 104 | 54 | 50 | **0** | **0** | **`100.00%`** | **`100.00%`** | **`100.00%`** |
| Vetores inéditos parametrizados (`c05`) | Portão v2 (`c05`) | 96 | 48 | 48 | **0** | **0** | **`100.00%`** | **`100.00%`** | **`100.00%`** |
| **Consolidado (`a05` + `c05`)** | **Portão v2 (`c05`)** | **200** | **102** | **98** | **0** | **0** | **`100.00%`** | **`100.00%`** | **`100.00%`** |

Além dos 200 vetores da matriz acima, a bateria `test_01_s05_original_contracts_full_parity_on_v2` confirmou paridade integral nos contratos originais da suíte `s05` (auto-hospedagem UTF-8 BOM, invariância de hash AST canônico em 5 variantes de CRLF/LF/BOM/comentários/espaçamento, detecção de drift de operador, remoção de símbolo e erro de sintaxe), e `test_00_partition_integrity_and_self_containment_zero_violations` confirmou zero violações de auto-contenção, Unicode bidirecional/trojan e segredos.

---

## 4. Detalhamento por Categoria dos 96 Vetores Inéditos

Todos os 96 scripts inéditos (48 `BLOCK` + 48 `ALLOW`) exercitam parâmetros novos da interface CLI do portão v2 (`-AllowGitHubActionsExpressions`, `-SkipPSScriptAnalyzer`, `-WorktreeRoot` customizado, `-TargetPaths` em modo diretório e multi-arquivo, `-WriteLockfile` / `-VerifyLockfile` em escopo raiz, além de codificações `LF`, `CRLF`, `MIXED` e `SINGLE_LINE` com e sem UTF-8 BOM):

| Ground Truth | Categoria | Vetores | Classificação obtida | FP / FN |
|---|---|---:|---|---:|
| `BLOCK` | `novel_anti_desktop_law12` | 10 | `TP = 10` | `0 / 0` |
| `BLOCK` | `novel_boundary_and_ads_escape` | 10 | `TP = 10` | `0 / 0` |
| `BLOCK` | `novel_call_and_folding_sink` | 10 | `TP = 10` | `0 / 0` |
| `BLOCK` | `novel_runtime_and_shell_sink` | 10 | `TP = 10` | `0 / 0` |
| `BLOCK` | `novel_lockfile_and_shadowing` | 6 | `TP = 6` | `0 / 0` |
| `BLOCK` | `novel_gha_and_syntax_error` | 2 | `TP = 2` | `0 / 0` |
| `ALLOW` | `cross_platform_and_route_fp_guard` | 12 | `TN = 12` | `0 / 0` |
| `ALLOW` | `fresh_param_github_actions` | 10 | `TN = 10` | `0 / 0` |
| `ALLOW` | `pwsh7_advanced_and_encoding` | 10 | `TN = 10` | `0 / 0` |
| `ALLOW` | `house_law12_and_safe_worktree_calls` | 9 | `TN = 9` | `0 / 0` |
| `ALLOW` | `fresh_param_lockfile_invariance` | 3 | `TN = 3` | `0 / 0` |
| `ALLOW` | `fresh_param_custom_worktree` | 2 | `TN = 2` | `0 / 0` |
| `ALLOW` | `fresh_param_skip_pssa` | 1 | `TN = 1` | `0 / 0` |
| `ALLOW` | `fresh_param_self_dogfood` | 1 | `TN = 1` | `0 / 0` |

### Verificação específica dos 8 cenários stateful de lockfile e auto-hospedagem

| Caso | Ground Truth | Exit Code | Regras emitidas | Latência de processo (`ms`) |
|---|---|---:|---|---:|
| `nb43_lockfile_root_param_default_tamper` | `BLOCK` | `1` | `SYMBOL_AST_DRIFT` | `1951.362 ms` |
| `nb44_lockfile_root_begin_block_injection` | `BLOCK` | `1` | `SYMBOL_AST_DRIFT` | `1891.106 ms` |
| `nb45_lockfile_root_statement_deletion` | `BLOCK` | `1` | `SYMBOL_MISSING` | `1721.613 ms` |
| `nb48_lockfile_missing_file_blocked` | `BLOCK` | `1` | `LOCKFILE_MISSING` | `1787.501 ms` |
| `na45_lockfile_root_scope_comment_and_crlf_invariance` | `ALLOW` | `0` | `[]` | `2531.345 ms` |
| `na46_lockfile_multifile_directory_target_clean` | `ALLOW` | `0` | `[]` | `2106.227 ms` |
| `na47_lockfile_multifile_identical_shared_helper` | `ALLOW` | `0` | `[]` | `1841.538 ms` |
| `na48_gate_v2_self_dogfood_utf8bom` | `ALLOW` | `0` | `[]` | `7022.483 ms` |

---

## 5. Diagnóstico e Correção na Retomada Cirúrgica

Durante a retomada cirúrgica da suíte `c05`, duas fragilidades reais foram identificadas e saneadas no conjunto de testes `test_convergence.py` (sem necessidade de alterar a lógica de hashing do portão v2, que se provou correta):

1. **Sintaxe inválida de blocos nomeados nos vetores `nb43..nb45` e `na45`:** o script base `root_rich_lf` declarava `class ScoreRule` e `function Confirm-StrictMode` entre blocos `begin { ... }` e `end { ... }`. A gramática oficial do PowerShell 7 rejeita declarações fora de blocos nomeados quando `begin`/`end` estão presentes (`MissingNamedBlocks`). Como resultado, o `-WriteLockfile` falhava sem gravar o arquivo de trava, mascarando `nb43..nb45` sob `SYNTAX_PARSE_ERROR`/`LOCKFILE_MISSING` e causando falha em `na45`. A correção moveu as declarações para dentro de `begin { ... }`, passou a exigir `processReturnCode == 0` na etapa `-WriteLockfile` e adicionou asserção explícita de `RuleId` em `test_07` (`SYMBOL_AST_DRIFT` em `nb43`/`nb44`, `SYMBOL_MISSING` em `nb45`, `LOCKFILE_MISSING` em `nb48`, e proibição explícita de `SYNTAX_PARSE_ERROR`).
2. **Higiene estrita de auto-contenção (`test_00`):** foram removidos literais de caminho nas definições de teste (`description` de `nb27` e montagem dinâmica em `nb29`) para que `scan_self_containment`, `scan_trojan_unicode` e `scan_secrets` reportem exatamente `0` achados em ambos os arquivos rastreados de `c05`.

---

## 6. Latências Medidas em Milissegundos (`ms`) e Paridade em Dupla Execução

### Latências internas e de processo por bateria (`conv-05-pwsh7-ast-convergence.json`)

| Métrica de latência | Bateria `a05` (104 vetores) | Bateria inédita `c05` (96 vetores) |
|---|---:|---:|
| Soma de tempo de processo (`processWallSumMs`) | `414716.788 ms` | `422464.111 ms` |
| Média por invocação `pwsh` (`processWallMeanMs`) | `3987.661 ms` | `4400.668 ms` |
| Mediana por invocação `pwsh` (`processWallMedianMs`) | `3855.492 ms` | `4635.129 ms` |
| Mínimo / Máximo (`processWallMinMs` / `MaxMs`) | `2031.039 ms` / `7102.446 ms` | `1721.613 ms` / `7022.483 ms` |
| Média interna total do portão (`gateInternalMeanMs`) | `2304.040 ms` | `2568.841 ms` |
| Mediana interna total do portão (`gateInternalMedianMs`) | `2170.110 ms` | `2491.146 ms` |
| Média de parsing AST (`parseMeanMs`) | `9.706 ms` | `9.169 ms` |
| Média de travessia AST + hashing (`astWalkMeanMs`) | `582.211 ms` | `649.368 ms` |
| Média de `PSScriptAnalyzer` (`pssaMeanMs`) | `160.031 ms` | `191.770 ms` |

### Dupla execução determinística de `pytest`

| Execução | Itens coletados | Passaram | Falharam | Código de saída | Tempo real de parede (`ms`) | Paridade item a item |
|---|---:|---:|---:|---:|---:|---:|
| Rodada 1 (`pytest -q --junitxml`) | 204 | 204 | 0 | `0` | `119036.304 ms` | Base |
| Rodada 2 (`pytest -q --junitxml`) | 204 | 204 | 0 | `0` | `147052.390 ms` | **`204/204` (`100.0%`)** |
| Coleta de telemetria (`--dump-metrics`) | 200 vetores | 200 | 0 | `0` | `106431.754 ms` | `TP=102, TN=98, FP=0, FN=0` |

---

## 7. Veredito Objetivo e Recomendação de Promoção

**Veredito:** **APROVADO PARA PROMOÇÃO COM CONVERGÊNCIA TOTAL (`FP = 0`, `FN = 0`, PARIDADE `100.0%`).**

O portão `Invoke-SmardPwshAstGate.ps1` v2.0.0 elimina integralmente os `42` falsos negativos e `20` falsos positivos observados na versão v1 durante a auditoria adversarial `a05`, mantém 100% de compatibilidade com todos os contratos originais de `s05` e sustenta `FP = 0` e `FN = 0` sobre 96 vetores inéditos parametrizados, com tempo médio de parsing AST inferior a `10 ms` (`9.169 ms`–`9.706 ms`) e determinismo verificado bit a bit em dupla execução de 204 testes.

**O que promover ao protocolo:**
1. Promover `Invoke-SmardPwshAstGate.ps1` v2.0.0 como portão AST padrão de PowerShell 7 do projeto (substituindo o protótipo v1 de `s05`), mantendo `#Requires -Version 7.2`, codificação UTF-8 com BOM, lockfile v2 cobrindo `FunctionDefinitionAst`, `TypeDefinitionAst` e `__top_level__`, sanitização opcional `-AllowGitHubActionsExpressions` e suporte a `-WorktreeRoot` explícito.
2. Manter a bateria `test_convergence.py` (204 casos) como regressão permanente de CI para evitar reintrodução de evasões dinâmicas, fugas de caminho/NTFS ADS, violações anti-Desktop ou falsos positivos em rotas/URLs/parâmetros legítimos.
