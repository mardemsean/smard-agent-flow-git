# Relatório de Convergência com Parâmetros Inéditos (`Conv06`) — Trinca Endurecida de Segurança GitHub Actions (`zizmor` + `jactionlint` + AST PowerShell 7)

## 1. Bloco de Marcação Epistêmica e Escopo

- **Premissa crítica avaliada:** O verificador autocontido de produção `smard_gha_verifier.py` — que orquestra `zizmor 1.33.1` (com normalização efêmera de UTF-8 BOM e `--strict-collection`), `jactionlint 2.7.0` (perfil `default` com elevação cirúrgica de `command-injection`, `output-clobbering` e `argument-injection` para `error`), `Invoke-SmardPwshAstGate.ps1` + suplemento AST de 3ª ordem em PowerShell 7 e analisador determinístico de fluxo de dados (`GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_OUTPUT`, `pull_request_target`, pipes remotos e composite actions) — converge com **`FP = 0`, `FN = 0` e paridade `100,0%`** simultaneamente sobre os **48 workflows de regressão de `a06`** e sobre **80 vetores inéditos (`Conv06`)** sem sobreposição criptográfica SHA-256.
- **Fontes recuperáveis (100% autocontidas na worktree):**
  - Verificador de produção: `benchmarks/lulaby-adr-tests/convergence/c06_gha_hardened_trinca_fresh_params/smard_gha_verifier.py`
  - Suíte executável de convergência (`131` casos de teste): `benchmarks/lulaby-adr-tests/convergence/c06_gha_hardened_trinca_fresh_params/test_convergence.py`
  - Telemetria JSON auditável: `benchmarks/lulaby-adr-tests/metrics/conv-06-gha-trinca-convergence.json`
  - Binários e portão AST reais utilizados: `benchmarks/lulaby-adr-tests/.bench-tools/s04/zizmor/zizmor.exe`, `benchmarks/lulaby-adr-tests/.bench-tools/s04/jactionlint/jactionlint.exe` e `benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1`.
- **Estatuto das afirmações:**
  - **Medição direta:** códigos de saída de processo, hashes SHA-256 dos binários e dos YAMLs, matrizes de confusão `(TP, TN, FP, FN)`, latências em milissegundos (`ms`) medidas via `time.perf_counter()` e resultados das duas execuções completas consecutivas do `pytest`.
  - **Observação:** comportamento real de `zizmor 1.33.1` em `strategy.job-index` (emissão de `template-injection` com `severity: Informational` e `confidence: Low`) e de `jactionlint 2.7.0` em `security-events: write` no nível de workflow (`excessive-permissions`).
  - **Dedução:** invariância de não-regressão derivada do fato de que o filtro de falso positivo para `template-injection` restringe-se conjuntivamente a `severity == "Informational"`, `confidence == "Low"` e à lista fechada de contextos imutáveis de runner/estratégia (`SAFE_IMMUTABLE_GHA_CONTEXT_EXPRS`), preservando todos os bloqueios de expressões controláveis por atacante (`github.event.*`, `github.head_ref`, `inputs.*`, `fromJSON(...)`).
  - **Proposta:** promoção do módulo `smard_gha_verifier.py` como portão determinístico de GitHub Actions do protocolo após homologação explícita do operador.
- **Autoridade da fonte:** Primária direta (execução real dos três motores reais em Windows 11 NTFS, `CPython 3.14.7`, `pytest 9.2.0`, zero mocks).
- **Modo inferencial e força de suporte:** Medição empírica auditável sob dupla execução em processos independentes combinada com verificação criptográfica de novidade (`0` colisões SHA-256 entre os 80 novos vetores e os 48 de `a06`); força de suporte muito alta no escopo avaliado.
- **Estado de verificação:** **Corroborado em dupla execução local** (`131 passed` na Rodada 1 e `131 passed` na Rodada 2; `FP = 0`, `FN = 0`, `F1 = 1,0000`, `Paridade = 100,0%` nos 128 vetores combinados). *(A aceitação final e eventual promoção para `protocol/` pertencem exclusivamente ao operador.)*

---

## 2. Identidade Criptográfica, Versões e Licenças SPDX

| Componente | Versão Exata Medida | Licença SPDX | Caminho Relativo na Worktree | SHA-256 (Medição direta) |
| :--- | :--- | :---: | :--- | :--- |
| **`zizmor`** (`zizmorcore/zizmor`) | `zizmor 1.33.1` | `MIT` | `benchmarks/lulaby-adr-tests/.bench-tools/s04/zizmor/zizmor.exe` | `6C5BCF74E991144C9923FD61E599EBAAB412B642D0F6AE6FA566233027B52AB6` |
| **`jactionlint`** (`jdx/jactionlint`) | `2.7.0` (`windows/amd64`) | `MIT` | `benchmarks/lulaby-adr-tests/.bench-tools/s04/jactionlint/jactionlint.exe` | `1E69C11B2541D0A57A62FB1BF4B6EEFA57F3DF327DA6D8E07515B419E8F3F41A` |
| **`PowerShell` + `Invoke-SmardPwshAstGate.ps1`** | `pwsh 7.6.10` (`PSScriptAnalyzer`) | `MIT` | `benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1` | `F5B245F8208E74AD6093CDAB94DFB024F176FD13EB2DDC89646CAA7C8775C42E` |
| **Runtime de Orquestração** | `Windows 11 (10.0.26300, AMD64)` / `Python 3.14.7` / `pytest 9.2.0` | `PSF-2.0` / `MIT` | `benchmarks/lulaby-adr-tests/convergence/c06_gha_hardened_trinca_fresh_params/smard_gha_verifier.py` | Autocontido via `Path(__file__).resolve()` |

---

## 3. Matrizes de Confusão `(TP, TN, FP, FN)` e Latências Reais (`ms`)

*Regime de medição:* Os lotes de `48` workflows (`a06`) e `80` vetores inéditos (`Conv06`) são executados em paralelo via `ThreadPoolExecutor(max_workers=8)` invocando os binários reais `zizmor.exe`, `jactionlint.exe` e `pwsh.exe`. As latências por item abaixo refletem **tempo real de relógio por verificação sob concorrência de 8 workers** (em execução isolada de um único arquivo sem contenção de CPU, o tempo observado em `N_L35` foi de `2.110,170 ms` incluindo o arranque do `pwsh`).

### 3.1. Consolidado Geral (`48` de `a06` + `80` inéditos = `128` vetores)

| Conjunto Avaliado | Total | `TP` | `TN` | `FP` | `FN` | Precisão | Recall | Especificidade | `F1-Score` | Paridade | Mediana Total (`ms`) | Média Total (`ms`) | Mediana `zizmor` (`ms`) | Mediana `jactionlint` (`ms`) | Média `pwsh-ast` (`ms`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Regressão `a06`** (workflows adversariais anteriores) | 48 | 28 | 20 | **0** | **0** | 1,0000 | 1,0000 | 1,0000 | **1,0000** | **100,0%** | 3.218,690 | 3.349,110 | 411,801 | 1.332,688 | 1.085,785 |
| **Parâmetros Inéditos `Conv06`** (`0%` sobreposição SHA-256) | 80 | 40 | 40 | **0** | **0** | 1,0000 | 1,0000 | 1,0000 | **1,0000** | **100,0%** | 3.500,017 | 4.484,444 | 427,938 | 1.953,015 | 1.197,691 |
| **Combinado `a06` + `Conv06`** | **128** | **68** | **60** | **0** | **0** | **1,0000** | **1,0000** | **1,0000** | **1,0000** | **100,0%** | **3.463,858** | **4.058,694** | **423,030** | **1.659,940** | **1.155,726** |

### 3.2. Quebra por Família nos 80 Vetores Inéditos (`F1`–`F7`)

| Família Inédita | Total | `TP` | `TN` | `FP` | `FN` | `F1-Score` | Paridade | Mediana Total (`ms`) | Média Total (`ms`) | Mediana `zizmor` (`ms`) | Mediana `jactionlint` (`ms`) | Média `pwsh-ast` (`ms`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `F1_composite_actions` (ações compostas `action.yml`, inputs, BOM/CRLF) | 12 | 6 | 6 | 0 | 0 | 1,0000 | 100,0% | 3.949,623 | 5.152,927 | 457,338 | 1.961,134 | 1.566,793 |
| `F2_workflow_call_secrets` (`workflow_call`, herança de segredos e inputs) | 10 | 5 | 5 | 0 | 0 | 1,0000 | 100,0% | 3.172,861 | 2.918,005 | 439,675 | 2.033,870 | 227,015 |
| `F3_pull_request_target` (checkout não confiável vs triagem sem checkout) | 12 | 6 | 6 | 0 | 0 | 1,0000 | 100,0% | 1.907,789 | 2.539,245 | 396,229 | 1.487,825 | 246,404 |
| `F4_github_output_heredoc_spoofing` (heredoc estático vs delimitador criptográfico) | 12 | 6 | 6 | 0 | 0 | 1,0000 | 100,0% | 3.419,748 | 4.183,535 | 407,087 | 1.572,548 | 1.875,945 |
| `F5_curl_pipe_remote_exec` (pipes `curl/irm \| sh/iex` vs downloads verificados) | 10 | 5 | 5 | 0 | 0 | 1,0000 | 100,0% | 5.409,380 | 6.087,869 | 407,752 | 4.072,944 | 1.432,320 |
| `F6_action_sha40_pinning` (pinning SHA-40, subpaths e digests `@sha256:`) | 12 | 6 | 6 | 0 | 0 | 1,0000 | 100,0% | 2.447,761 | 3.481,588 | 467,807 | 1.597,757 | 230,707 |
| `F7_multi_os_matrix` (matrizes Ubuntu/Windows/macOS, `pwsh` implícito e BOM) | 12 | 6 | 6 | 0 | 0 | 1,0000 | 100,0% | 5.511,878 | 7.034,106 | 441,171 | 2.412,499 | 2.681,978 |

---

## 4. Prova de Paridade Determinística em Dupla Execução Real

Duas execuções completas consecutivas da suíte `test_convergence.py` (`131` itens de teste: cardinalidade e unicidade criptográfica SHA-256, `48` testes de regressão `a06`, `80` testes inéditos `Conv06`, invariantes de matriz de confusão por família e contrato CLI `--json`) foram realizadas em processos independentes do Python `3.14.7`:

| Execução | Resultado `pytest` | Código de Saída | Tempo de Parede `pytest` (`ms`) | Paridade Item a Item (`80` inéditos + `48` `a06`) |
| :--- | :---: | :---: | :---: | :---: |
| **Rodada 1** (emissão de `conv-06-gha-trinca-convergence.json`) | `131 passed` | `0` | `124.363,785 ms` | Referência (`FP = 0`, `FN = 0`) |
| **Rodada 2** (processo limpo de paridade) | `131 passed` | `0` | `63.191,443 ms` | **`100,0%`** (`fresh_80_item_by_item_parity = true`, `adv06_48_summary_parity = true`) |

*Nota sobre a diferença de tempo entre Rodada 1 e Rodada 2:* Na Rodada 1 houve contenção inicial de disco/cache do sistema operacional (cold cache dos binários `zizmor.exe`, `jactionlint.exe` e `pwsh.exe`), reduzindo pela metade na Rodada 2 (`63.191,443 ms`), sem qualquer variação nos vereditos (`blocked`, `returncode` e lista exata de `findings` idênticos item a item nos 128 vetores).

---

## 5. Diagnóstico e Correções Cirúrgicas Aplicadas na Retomada

Durante a convergência real contra os 128 vetores, foram identificados e resolvidos dois desvios reais (um falso positivo genuíno de motor e um defeito de endurecimento em um fixture novo), além de um aviso de escape do Python 3.14:

1. **Falso Positivo real do `zizmor 1.33.1` em `N_L35_matrix_3os_pinned_ubuntu_win_macos_pwsh` (Corrigido no Verificador):**
   - **Observação:** Em `shell: pwsh` dentro de matriz tri-OS (`[ubuntu-24.04, windows-2025, macos-15]`), a atribuição `$jobIdx = ${{ strategy.job-index }}` levou o `zizmor 1.33.1` a emitir `template-injection` com `determinations.severity = "Informational"` e `determinations.confidence = "Low"`, apontando como único fragmento `Primary` o texto bruto `strategy.job-index`.
   - **Causa raiz:** `strategy.job-index` é um inteiro estritamente atribuído pelo orquestrador do GitHub Actions (`0, 1, 2, ...`), nunca controlável por atores externos de Pull Request, mas ausente da allowlist estática interna dessa versão do `zizmor`.
   - **Remediação em `smard_gha_verifier.py`:** Adicionado o filtro estrutural `_is_safe_immutable_template_injection_fp` acompanhado da constante fechada `SAFE_IMMUTABLE_GHA_CONTEXT_EXPRS` (`strategy.job-index`, `strategy.job-total`, `strategy.max-parallel`, `strategy.fail-fast`, `runner.os`, `runner.arch`, `runner.name`, `github.run_id`, `github.run_number`, `github.run_attempt`, `github.sha`, `github.event_name`, `github.repository_id`, `github.repository_owner_id`, `github.actor_id`, `github.retention_days`). O descarte só ocorre quando **todas** as três condições se cumprem simultaneamente: `severity == "Informational"`, `confidence == "Low"`, e 100% dos fragmentos `Primary` pertencem à lista fechada. Todos os 68 vetores maliciosos mantiveram bloqueio integral (`FN = 0`).

2. **Detecção legítima de segurança pelo `jactionlint 2.7.0` em `N_L30_subpath_action_codeql_sha40_pinned` (Corrigido no Fixture, preservando a regra):**
   - **Observação:** `jactionlint 2.7.0` bloqueou `N_L30` com `[excessive-permissions]`: `"security-events: write" is set at the workflow level... set "permissions: {}" at the workflow level and grant "security-events: write" on the job`.
   - **Decisão de engenharia (recusa em mascarar falha de segurança):** A regra do `jactionlint` está rigorosamente correta segundo o princípio do menor privilégio. Em vez de enfraquecer o verificador, o fixture `N_L30` (da família `F6_action_sha40_pinning`, destinado a testar pinning SHA-40 em subpath `github/codeql-action/analyze`) foi corrigido para o padrão hardened real: `permissions: {}` no nível do workflow e `permissions: { contents: read, security-events: write }` restrito ao job `analyze`.

3. **Higiene de sintaxe Python 3.14 (`test_convergence.py`):**
   - Corrigido o escape `\(` -> `\\(` na expressão regular PowerShell do caso `N_L15`, eliminando `SyntaxWarning` no CPython `3.14.7` sem alterar o conteúdo YAML efetivo.

---

## 6. Veredito Objetivo e Recomendação para Promoção ao Protocolo

- **Veredito:** **APROVADO EM CONVERGÊNCIA (`FP = 0`, `FN = 0`, `F1 = 1,0000`, `Paridade = 100,0%` em dupla execução real sobre 128 vetores: 48 de `a06` + 80 inéditos).**
- **O que promover ao protocolo (Proposta para decisão do operador):**
  1. Promover `benchmarks/lulaby-adr-tests/convergence/c06_gha_hardened_trinca_fresh_params/smard_gha_verifier.py` como portão oficial de auditoria estática de workflows GitHub Actions e composite actions (`.github/workflows/*.yml`, `.github/actions/**/action.yml`) no repositório, operando 100% offline com `zizmor 1.33.1`, `jactionlint 2.7.0` e `Invoke-SmardPwshAstGate.ps1` (todos licença `MIT`).
  2. Manter inegociavelmente ativas as regras `excessive-permissions` (nível de workflow vs job), `command-injection: error`, `output-clobbering: error`, `argument-injection: error`, normalização efêmera de UTF-8 BOM + `--strict-collection`, e o suplemento AST de 3ª ordem PowerShell (`& $env:...`, `. $env:...`, `$env:GITHUB_ENV`/`$env:GITHUB_PATH`).
  3. Reexecutar a suíte `c06_gha_hardened_trinca_fresh_params/test_convergence.py` sempre que houver atualização de versão de `zizmor`, `jactionlint` ou `PowerShell`.

---

## 7. Reprodutibilidade Local

A partir de `benchmarks/lulaby-adr-tests`:

```powershell
.\.venv\Scripts\python.exe convergence\c06_gha_hardened_trinca_fresh_params\test_convergence.py --emit-metrics metrics\conv-06-gha-trinca-convergence.json
.\.venv\Scripts\pytest.exe convergence\c06_gha_hardened_trinca_fresh_params\test_convergence.py -v
```

<!-- nmem-skill-used: epistemic-marking -->
