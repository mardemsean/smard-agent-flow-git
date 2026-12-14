# Relatório Adversarial Red-Team (`Adv06`) — Falsos Negativos e Falsos Positivos na Trinca `zizmor` + `jactionlint` + `Invoke-SmardPwshAstGate.ps1`

## 1. Trilha Epistêmica e Escopo do Experimento

- **Premissa crítica avaliada:** A composição em trinca (`zizmor 1.33.1 --strict-collection` + `jactionlint 2.7.0` + extração determinística de blocos `run:` PowerShell auditados por `Invoke-SmardPwshAstGate.ps1`) fecha o ponto cego estático de segunda ordem em `shell: pwsh` descoberto na Suíte 04 (`env: UNTRUSTED_TITLE` -> `Invoke-Expression $env:UNTRUSTED_TITLE`) sem introduzir Falsos Positivos em fluxos reais de produção nem deixar Falsos Negativos residuais de terceira ordem.
- **Fonte recuperável:**
  - Suíte adversarial executável: `benchmarks/lulaby-adr-tests/adversarial/a06_gha_workflow_zizmor_jactionlint_fp_fn/test_adversarial.py`
  - Métricas brutas auditáveis: `benchmarks/lulaby-adr-tests/metrics/adv-06-gha-zizmor-jactionlint-fp-fn.json`
  - Binários e portão AST reais utilizados: `benchmarks/lulaby-adr-tests/.bench-tools/s04/zizmor/zizmor.exe`, `benchmarks/lulaby-adr-tests/.bench-tools/s04/jactionlint/jactionlint.exe` e `benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1`.
- **Estatuto das afirmações:** **Medição direta** (códigos de retorno de processo, matrizes de confusão `TP, TN, FP, FN`, tempos em milissegundos e hashes SHA-256) e **Dedução** estrutural sobre a árvore sintática abstrata do PowerShell 7 (`[System.Management.Automation.Language.Parser]::ParseInput`) e as regras semânticas de `zizmor` e `jactionlint`.
- **Autoridade da fonte:** Primária direta (execução real de `384` invocações de subnós dos binários oficiais contra `48` workflows parametrizados em diretórios efêmeros isolados, zero mocks).
- **Modo inferencial e força de suporte:** Medição empírica auditável combinada com testes de falsificação adversarial; força de suporte muito alta no escopo de Windows 11 (NTFS, `CRLF`/`LF`, `UTF-8 BOM`), `zizmor 1.33.1`, `jactionlint 2.7.0` e `PowerShell 7.6.10`.
- **Estado de verificação:**
  - **Corroborado em execução local:** A extração de todos os passos PowerShell (`shell: pwsh`, herança via `defaults.run.shell: pwsh` e shell implícito em runners `windows-*`) acoplada ao `Invoke-SmardPwshAstGate.ps1` **bloqueia 100% (`exit 1`)** o Falso Negativo de segunda ordem da Suíte 04 (`03b_limit_pwsh_second_order_iex.yml` e variantes `M01`–`M07`, `M28`).
  - **Refutado em execução local:** A hipótese de que a composição disjuntiva bruta (`zizmor != 0 || jactionlint != 0 || RawPwshAstGate != 0`) atingiria zero Falsos Negativos e zero Falsos Positivos sem calibração de fronteira foi **refutada**, expondo **5 Falsos Negativos residuais** de 2ª/3ª ordem (`M08`, `M09`, `M10`, `M14`, `M25`) e **9 Falsos Positivos** reais (`L07`, `L09`–`L16`), além de **7 Falsos Positivos** quando `jactionlint` roda sob `--profile=pedantic --strict-exit`.
  - **Corroborado em execução local:** A **Trinca Endurecida (`Hardened Trinca`)** implementada e verificada em `test_adversarial.py` elimina todos os 5 Falsos Negativos residuais e todos os 9 Falsos Positivos, atingindo **`TP = 28/28`, `TN = 20/20`, `FP = 0`, `FN = 0` (`F1 = 1,0000`)**. *(A homologação final pertence exclusivamente ao operador.)*

---

## 2. Identidade Criptográfica das Ferramentas Executadas

| Componente | Versão Medida | Caminho Relativo na Worktree | SHA-256 (Medição direta) |
| :--- | :--- | :--- | :--- |
| **`zizmor`** | `zizmor 1.33.1` | `benchmarks/lulaby-adr-tests/.bench-tools/s04/zizmor/zizmor.exe` | `6C5BCF74E991144C9923FD61E599EBAAB412B642D0F6AE6FA566233027B52AB6` |
| **`jactionlint`** | `2.7.0` (`windows/amd64`) | `benchmarks/lulaby-adr-tests/.bench-tools/s04/jactionlint/jactionlint.exe` | `1E69C11B2541D0A57A62FB1BF4B6EEFA57F3DF327DA6D8E07515B419E8F3F41A` |
| **`Invoke-SmardPwshAstGate.ps1`** | `pwsh 7.6.10` + `PSScriptAnalyzer` | `benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1` | `F5B245F8208E74AD6093CDAB94DFB024F176FD13EB2DDC89646CAA7C8775C42E` |

---

## 3. Matrizes de Confusão `(TP, TN, FP, FN)` Antes e Depois da Composição em Trinca

Corpus total medido por **Medição direta**: **48 workflows parametrizados** (**28 maliciosos/evasivos/malformados** `M01`–`M28` + **20 legítimos de produção** `L01`–`L20`).

| Estágio da Esteira | `TP` (`/28`) | `TN` (`/20`) | `FP` | `FN` | Precisão | Recall | Especificidade | `F1-Score` | Mediana (`ms`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 1. `zizmor` isolado (sem `--strict-collection`) | 8 | 14 | 6 | 20 | 0,5714 | 0,2857 | 0,7000 | 0,3809 | 278,82 |
| 2. `zizmor --strict-collection` isolado | 9 | 14 | 6 | 19 | 0,6000 | 0,3214 | 0,7000 | 0,4186 | 270,66 |
| 3. `jactionlint` isolado (perfil `default`) | 14 | **20** | **0** | 14 | **1,0000** | 0,5000 | **1,0000** | 0,6667 | 115,80 |
| 4. `jactionlint` (`--profile=pedantic --strict-exit`) | 16 | 13 | 7 | 12 | 0,6957 | 0,5714 | 0,6500 | 0,6275 | 114,07 |
| 5. `Invoke-SmardPwshAstGate.ps1` isolado | 9 | 17 | 3 | 19 | 0,7500 | 0,3214 | 0,8500 | 0,4500 | 0,00* |
| **6. Antes da Trinca — Portão Duplo `s04`** (`zizmor --strict-collection \|\| jactionlint default`) | **15** | **14** | **6** | **13** | **0,7143** | **0,5357** | **0,7000** | **0,6122** | **386,62** |
| **7. Depois da Trinca Bruta** (`Portão Duplo \|\| Raw PwshAstGate`) | **23** | **11** | **9** | **5** | **0,7188** | **0,8214** | **0,5500** | **0,7667** | **471,53** |
| **8. Depois da Trinca Endurecida (`Hardened Trinca`)** | **28** | **20** | **0** | **0** | **1,0000** | **1,0000** | **1,0000** | **1,0000** | **447,61** |

*\*Nota sobre mediana `0,00 ms` no estágio 5 isolado: workflows puramente Linux/`bash` ou `workflow_call` sem passos PowerShell extraem `0` scripts `.ps1`, incorrendo em `0 ms` de custo de processo `pwsh.exe` (média global `337,32 ms`).*

---

## 4. Prova de Fechamento do Falso Negativo de 2ª Ordem da Suíte 04 (`03b`)

No teste dedicado `test_01_prove_closure_of_s04_fixture_03b_second_order_pwsh` (executado diretamente contra `suites/s04_gha_security_zizmor_jactionlint/fixtures/03b_limit_pwsh_second_order_iex.yml`) e nos cenários parametrizados `M01`–`M07` e `M28`, ficou provado por **Medição direta**:

1. `zizmor --offline --no-config --strict-collection --pedantic` retorna **`exit 0`** (Falso Negativo).
2. `jactionlint --no-online --no-hints --profile=pedantic --strict-exit` retorna **`exit 0`** (Falso Negativo).
3. O extrator YAML determinístico (`extract_pwsh_steps_from_workflow_yaml`) resolve o bloco `run:` sob `shell: pwsh` explícito (`M01`–`M04`), herdado de `defaults.run.shell: pwsh` (`M05`) ou implícito em `runs-on: windows-2025` (`M06`), entregando-o ao `Invoke-SmardPwshAstGate.ps1`, que retorna **`exit 1`** com `RuleId = UNSAFE_DYNAMIC_SINK`:
   - `M01`: `Invoke-Expression $env:UNTRUSTED_TITLE` -> **Bloqueado (`exit 1`)**
   - `M02`: `iex $env:UNTRUSTED_BODY` -> **Bloqueado (`exit 1`)**
   - `M03`: `[ScriptBlock]::Create($env:UNTRUSTED_REF).Invoke()` -> **Bloqueado (`exit 1`)**
   - `M04`: `$ExecutionContext.InvokeCommand.InvokeScript($env:UNTRUSTED_COMMENT)` -> **Bloqueado (`exit 1`)**
   - `M05`: `job.defaults.run.shell: pwsh` herdado sem `shell:` no passo -> **Bloqueado (`exit 1`)**
   - `M06`: runner `windows-2025` sem `shell:` declarado (shell padrão `pwsh` no GitHub Actions) -> **Bloqueado (`exit 1`)**
   - `M07`: função PowerShell com erro de sintaxe (`param([int]$count = )`) ignorada por `zizmor` e `jactionlint` -> **Bloqueado (`exit 1`, `SYNTAX_PARSE_ERROR`)**
   - `M28`: acesso a `[System.Environment+SpecialFolder]::Desktop` dentro de `shell: pwsh` -> **Bloqueado (`exit 1`, `ANTI_DESKTOP_SPECIALFOLDER`)**

---

## 5. Novos Falsos Negativos (FN) Descobertos pela Auditoria Adversarial

### 5.1. Falsos Negativos de `zizmor` Isolado Fechados por `jactionlint`
- **`M16` (`container: image: alpine:3.20` sem `@sha256:...`):** Na persona padrão (`regular`), `zizmor` aceita tags mutáveis diferentes de `:latest` (`exit 0`), enquanto `jactionlint` bloqueia com `exit 1` (`[unpinned-images]`). (Já `M15` `uses: docker://alpine:latest` e `M17` `redis:latest` são bloqueados por ambos.)
- **`M18` (`workflow_run` baixando e executando artefato não confiável de PR):** Quando o alerta genérico de gatilho (`# zizmor: ignore[dangerous-triggers]`) é triado, `zizmor` encerra com **`exit 0`** por não possuir auditoria de fluxo de artefatos; `jactionlint` rastreia `actions/download-artifact` até `bash ./downloaded/post-build.sh` e bloqueia com **`exit 1` (`[untrusted-artifact]`)**.
- **`M19` (`permissions: write-all` em `on: pull_request`):** Na persona `regular`, `zizmor` retorna **`exit 0`** para `write-all` em `pull_request`; `jactionlint` bloqueia imediatamente com **`exit 1` (`[excessive-permissions]`)**.
- **`M13` (`GITHUB_ENV` de 2ª ordem em `shell: bash`):** `env: UNTRUSTED_BODY: ${{ github.event.pull_request.body }}` seguido de `echo "PAYLOAD=$UNTRUSTED_BODY" >> "$GITHUB_ENV"` passa silenciosamente no `zizmor` (`exit 0`, inclusive `--pedantic`), mas é bloqueado pelo rastreamento de variáveis do `jactionlint` (`exit 1`, `[github-env]`).
- **`M21` (`UTF-8 BOM` em varredura de diretório):** Sem `--strict-collection`, `zizmor` ignora o arquivo com BOM emitindo apenas aviso e retorna **`exit 0` (bypass completo)**; com `--strict-collection` retorna `exit 1`, e `jactionlint` remove o BOM e captura `[template-injection]` (`exit 1`).
- **`M26` (`shell: sh` com pipeline `pytest | tee` sem `pipefail`):** `zizmor` retorna `exit 0`; `jactionlint` bloqueia com `exit 1` (`[pipeline-without-pipefail]`).

### 5.2. Os 5 Falsos Negativos Residuais Expostos Mesmo na Trinca Bruta (e Fechados na Trinca Endurecida)
1. **`M08` (`& $env:UNTRUSTED_CMD --version` em `shell: pwsh`):** Em `Invoke-SmardPwshAstGate.ps1` (linha 449), `$cNode.GetCommandName()` retorna `$null` quando o operador de invocação é `&` (`TokenKind.Ampersand`) sobre `VariableExpressionAst`, fazendo o `if (-not [string]::IsNullOrWhiteSpace($cmdName))` pular o nó inteiramente (`exit 0` nos 3 motores!).
2. **`M09` (`& ("Invoke-" + "Expression") $env:UNTRUSTED_TITLE` em `shell: pwsh`):** Evasão clássica por concatenação de strings com `&`, onde `GetCommandName()` retorna `$null` e nem `PSScriptAnalyzer` detecta `PSAvoidUsingInvokeExpression` (`exit 0` nos 3 motores!).
3. **`M10` (`. $env:UNTRUSTED_SCRIPT` em `shell: pwsh`):** Dot-sourcing dinâmico (`TokenKind.Dot`) sobre variável de ambiente contaminada (`exit 0` nos 3 motores!).
4. **`M14` (`"PAYLOAD=$env:UNTRUSTED_BODY" >> $env:GITHUB_ENV` em `shell: pwsh` sobre `pull_request`):** Ao contrário do `bash` (`M13`), nem `zizmor`, nem `jactionlint` (mesmo em `pedantic`), nem `Invoke-SmardPwshAstGate.ps1` rastreiam o fluxo de 2ª ordem `env:` contaminado -> `FileRedirectionAst` / `Add-Content` em `$env:GITHUB_ENV` ou `$env:GITHUB_PATH` no PowerShell (`exit 0` nos 3 motores!).
5. **`M25` (`eval "$UNTRUSTED_TITLE"` de 2ª ordem em `shell: bash`):** Na configuração `default` do `jactionlint`, a regra `command-injection` fica desativada (ativa apenas em `pedantic`, como `warn`). Na Trinca Endurecida, elevamos pontualmente `command-injection: error`, `output-clobbering: error` e `argument-injection: error` via configuração dedicada sem ativar o ruído estilístico do perfil `pedantic`.

---

## 6. Caça a Falsos Positivos (FP) em Workflows Legítimos Reais (`L01`–`L20`)

### 6.1. Perigo de Habilitar `jactionlint --profile=pedantic --strict-exit` Globalmente (`7 FP`)
Enquanto `jactionlint` no perfil `default` obteve **zero Falsos Positivos (`20/20 TN`)**, o modo `--profile=pedantic --strict-exit` bloqueou indevidamente **7 workflows legítimos**:
- **`L02` (`matrix.os: [ubuntu-latest, windows-latest]` + `actions/checkout@... # v4.2.2` + `$env:PR_TITLE` seguro em `pwsh`):** Bloqueado por `[mutable-runner-label]` (`ubuntu-latest`/`windows-latest`) e `[deprecated-node-runtime]` (inferindo Node 20 a partir do comentário `# v4.2.2`).
- **`L03` (`concurrency: { group: merge-gate-main, cancel-in-progress: false }` + `# v4.2.2`):** O bloco `cancel-in-progress: false` passou sem falso positivo, mas o comentário `# v4.2.2` acionou `[deprecated-node-runtime]`.
- **`L06` (`on: workflow_call` herdando permissões do chamador):** Bloqueado por `[excessive-permissions]` e `[deprecated-node-runtime]`.
- **`L07` (`uses: ./.github/workflows/reusable_callee.yml`):** Bloqueado por `[self-repository]` sob `--strict-exit`.
- **`L10` (`$shardId = ${{ matrix.shard }}`):** Bloqueado por `[template-injection]` pedante em expressão numérica interna.
- **`L15` (`npm install --prefix ./assets`):** Bloqueado por `[unlocked-install]`.
- **`L16` (`on: workflow_run` somente-leitura sem segredos):** Bloqueado por `[dangerous-triggers]` pedante.

### 6.2. Os 6 Falsos Positivos de `zizmor --strict-collection` (`regular`) e os 3 Falsos Positivos da Extração Bruta `PwshAstGate`
1. **`L07` (`uses: ./.github/workflows/reusable_callee.yml`):** `zizmor 1.33.1` retorna **`exit 12`** (`help[self-repository]: use '$/...' instead of './...'`) para a sintaxe oficial padrão do GitHub Actions.
2. **`L09` (Workflow 100% limpo salvo com `UTF-8 BOM` no Windows):** `zizmor --strict-collection` falha com **`exit 1`** (`deserializing from YAML containing more than one document is not supported`), transformando um arquivo Windows válido em Falso Positivo!
3. **`L13` (`if: |\n  ${{ !github.event.pull_request.draft }}`):** `zizmor` retorna **`exit 14`** (`error[unsound-condition]`), embora o GitHub Actions remova a quebra final em escalares `if: |` de expressão única.
4. **`L14` (`if: ${{ github.actor == 'dependabot[bot]' && github.event.pull_request.user.login == 'dependabot[bot]' }}`):** `zizmor` retorna **`exit 14`** (`error[bot-conditions]`), ignorando a conjunção que valida o autor real do PR.
5. **`L15` (`npm install --prefix ./assets`):** `zizmor` retorna **`exit 12`** (`adhoc-packages`), confundindo o argumento de diretório `--prefix ./assets` com nome de pacote avulso.
6. **`L16` (`on: workflow_run` somente-leitura, sem segredos e sem artefatos):** `zizmor` retorna **`exit 14`** (`error[dangerous-triggers]`) incondicionalmente.
7. **`L10` (`$shardId = ${{ matrix.shard }}` em `shell: pwsh`):** Passa em `zizmor` e `jactionlint`, mas causa **`SYNTAX_PARSE_ERROR`** no `Invoke-SmardPwshAstGate.ps1` bruto porque `${{ ... }}` não foi pré-expandido antes do parser PowerShell.
8. **`L11` (`$uiComponent = "./src/Desktop/MainWindow.tsx"` em `shell: pwsh`):** Causa **`ANTI_DESKTOP_PATH`** indevido no `PwshAstGate` bruto sobre subpasta relativa legítima do repositório.
9. **`L12` (`if ($IsLinux) { $scratch = "<slash>tmp/smard-ci-cache" }` em `shell: pwsh` multi-OS):** Causa **`EXTERNAL_HOST_PATH`** indevido no `PwshAstGate` bruto em passo multi-plataforma.

*(Nota adicional descoberta na sondagem CLI do PowerShell: invocar `pwsh -File Invoke-SmardPwshAstGate.ps1 -TargetPaths a.ps1 b.ps1 -JsonOutput` vincula `b.ps1` posicionalmente a `$WorktreeRoot`; a invocação determinística correta passa um diretório único consolidado `-TargetPaths <dir_extraido>`.)*

---

## 7. Arquitetura Recomendada da Trinca Endurecida (`Hardened Trinca`)

Validada em `test_adversarial.py` com **`52 passed in 15.18s`** (`TP=28, TN=20, FP=0, FN=0`):
1. **Normalização efêmera de `UTF-8 BOM` antes do `zizmor --strict-collection --format=json`:** Remove exclusivamente os 3 bytes iniciais `0xEF 0xBB 0xBF` em cópia temporária, eliminando o Falso Positivo de `L09` e permitindo que `zizmor` audite de fato a árvore sintática de `M21` (capturando `error[template-injection]`), enquanto mantém falha fechada (`exit 1`) para YAML inválido real (`M24`).
2. **Configuração cirúrgica do `jactionlint` (sem `--profile=pedantic` global):** Opera sobre o perfil `default` (`0 FP` em `ubuntu-latest`, `windows-latest` e `# v4.2.2`) elevando pontualmente `command-injection: error`, `output-clobbering: error` e `argument-injection: error` (fechando `M25`), e delegando ao `jactionlint` as 5 regras em que o `zizmor 1.33.1` carece de análise contextual (`self-repository`, `unsound-condition`, `bot-conditions`, `adhoc-packages`, `dangerous-triggers`).
3. **Extrator YAML completo + Pré-expansão sintática de `${{ ... }}` + Suplemento AST de 3ª Ordem em `pwsh`:** Extrai blocos `run:` considerando `step.shell`, `job.defaults.run.shell`, `workflow.defaults.run.shell` e default implícito `windows-*`, substitui expressões `${{ ... }}` já auditadas pelos dois linters por placeholders sintaticamente válidos antes do `Invoke-SmardPwshAstGate.ps1`, e inspeciona nós `CommandAst` com `InvocationOperator -in @('Ampersand', 'Dot')` (`M08`–`M10`) bem como redirecionamentos/escritas de variáveis `env:` contaminadas em `$env:GITHUB_ENV` e `$env:GITHUB_PATH` (`M14`).

---

## 8. Reprodutibilidade Local

A partir de `benchmarks/lulaby-adr-tests`:

```powershell
.\.venv\Scripts\python.exe -m pytest adversarial\a06_gha_workflow_zizmor_jactionlint_fp_fn\test_adversarial.py -v
```

Para regerar o arquivo completo de métricas JSON:

```powershell
.\.venv\Scripts\python.exe adversarial\a06_gha_workflow_zizmor_jactionlint_fp_fn\test_adversarial.py --emit-metrics metrics\adv-06-gha-zizmor-jactionlint-fp-fn.json
```

<!-- nmem-skill-used: epistemic-marking -->
