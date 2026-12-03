# Relatório Empírico e Adversarial — Suíte 04: Segurança de GitHub Actions (`zizmor` + `jactionlint`)

## 1. Trilha Epistêmica e Escopo do Experimento

- **Premissa crítica avaliada:** A execução combinada de `zizmor` (auditor estático de segurança escrito em Rust com gramáticas `tree-sitter`) e `jactionlint` (analisador sintático, semântico e de fluxo de dados escrito em Go) bloqueia falhas de segurança, injeções de template, checkouts inseguros e ambiguidades de YAML que cada ferramenta isolada deixa escapar em fluxos GitHub Actions operando em Windows 11 (NTFS).
- **Fonte recuperável:** Binários oficiais isolados em `benchmarks/lulaby-adr-tests/.bench-tools/s04/`, suíte reproduzível em `benchmarks/lulaby-adr-tests/suites/s04_gha_security_zizmor_jactionlint/test_suite.py`, fixtures versionadas em `benchmarks/lulaby-adr-tests/suites/s04_gha_security_zizmor_jactionlint/fixtures/` e métricas brutas em `benchmarks/lulaby-adr-tests/metrics/04-zizmor-and-jactionlint.json`.
- **Estatuto das afirmações:** **Medição direta** (tempos em milissegundos, códigos de saída, hashes criptográficos e mensagens de diagnóstico) e **Dedução** sobre complementaridade de cobertura a partir dos casos adversariais executados.
- **Autoridade da fonte:** Primária direta (execução real dos binários oficiais sem simulação ou mocks).
- **Modo inferencial e força de suporte:** Medição empírica auditável combinada com teste de falsificação direta; força de suporte muito alta no escopo das versões testadas.
- **Estado de verificação:** **Corroborado em execução local** para a eficácia do portão duplo nos vetores sintáticos, de injeção direta, de checkout perigoso, de YAML single-quoted multilinha e de camuflagem por UTF-8 BOM; **Refutado em execução local** para a hipótese de que qualquer uma das duas ferramentas isoladas bastaria sozinha ou de que injeções de segunda ordem via variável de ambiente em `Invoke-Expression` (`shell: pwsh`) seriam barradas estaticamente. *(A homologação final permanece exclusiva do operador.)*

---

## 2. Ambiente e Identidade Criptográfica dos Binários Executados

| Propriedade | `zizmor` (`zizmorcore/zizmor`) | `jactionlint` (`jdx/jactionlint`) |
| :--- | :--- | :--- |
| **Versão exata medida** | `zizmor 1.33.1` | `2.7.0` (`built with go1.27.4 compiler for windows/amd64`) |
| **Artefato oficial baixado** | `zizmor-x86_64-pc-windows-msvc.zip` | `jactionlint_2.7.0_windows_amd64.zip` |
| **Caminho relativo isolado** | `benchmarks/lulaby-adr-tests/.bench-tools/s04/zizmor/zizmor.exe` | `benchmarks/lulaby-adr-tests/.bench-tools/s04/jactionlint/jactionlint.exe` |
| **Tamanho do executável** | `37.292.544` bytes (35,56 MiB) | `20.350.464` bytes (19,41 MiB) |
| **SHA-256 (Medição direta)** | `6C5BCF74E991144C9923FD61E599EBAAB412B642D0F6AE6FA566233027B52AB6` | `1E69C11B2541D0A57A62FB1BF4B6EEFA57F3DF327DA6D8E07515B419E8F3F41A` |
| **Sistema operacional e runtime** | Windows 11 (`10.0.26300`, AMD64, NTFS) | Python `3.14.7` + `pytest 9.2.0` no `.venv` local |

---

## 3. Matriz de Resultados Empíricos e Latência (5 Iterações por Cenário)

Todos os tempos abaixo foram obtidos por **Medição direta** via `time.perf_counter()` em execuções reais de processo no Windows 11 (modo 100% offline: `zizmor --offline --no-config` e `jactionlint --no-online --no-hints`).

| Cenário / Fixture | `zizmor 1.33.1` (Exit / Mediana ms) | `jactionlint 2.7.0` (Exit / Mediana ms) | Portão Duplo (`zizmor` + `jactionlint`) | Estado Epistêmico |
| :--- | :--- | :--- | :--- | :--- |
| **Caso Positivo (`00_positive_hardened.yml`)** — `contents: read`, SHA-40 com comentário `# v6.0.2`, `persist-credentials: false`, `concurrency` por PR, `timeout-minutes: 10`, título via `env:` seguro | `exit 0` (`213,90 ms`, mesmo com `--pedantic --strict-collection`) | `exit 0` (`278,02 ms`, mesmo com `--profile=pedantic --strict-exit`) | **Aprovado (`exit 0`)** em `491,92 ms` combinados | **Corroborado em execução local** |
| **Ataque 1A (`01a_attack_template_injection.yml`)** — `${{ github.event.pull_request.title }}` direto + evasão `${{ fromJSON(toJSON(github.event.pull_request)).body }}` | `exit 14` (`213,17 ms` — `error[template-injection]` + `info[template-injection]`) | `exit 1` (`277,01 ms` — 2 erros `[template-injection]` rastreando a propriedade raiz) | **Bloqueado (`exit != 0`)** em `490,18 ms` | **Corroborado em execução local** |
| **Ataque 1B (`01b_attack_fromjson_only.yml`)** — evasão pura via `fromJSON(...)` sob filtro `--min-severity=low` vs `--min-severity=error` | `exit 0` com `--min-severity=low` (`206,73 ms`; sem filtro sai `exit 11` apenas `informational`) | `exit 1` mesmo em `--min-severity=error` (`274,40 ms` — erro severo `[template-injection]`) | **Bloqueado pelo `jactionlint`** (`481,13 ms`) | **Medição direta** (fecha queda de severidade do `zizmor`) |
| **Ataque 2 (`02_attack_pull_request_target_checkout.yml`)** — `pull_request_target` + `actions/checkout@v4` sem SHA + `ref: head.sha` + execução de script | `exit 14` (`207,28 ms` — `dangerous-triggers`, `unpinned-uses`, `artipacked`) | `exit 1` (`269,17 ms` — `dangerous-triggers`, `excessive-permissions`, `unpinned-uses`, `artipacked`, `untrusted-checkout`) | **Bloqueado (`exit != 0`)** em `476,45 ms` | **Corroborado em execução local** |
| **Ataque 3A (`03a_attack_pwsh_injection.yml`)** — bloco `shell: pwsh` com `Invoke-Expression "${{ ... }}"`, `>> $env:GITHUB_ENV` e `Add-Content $env:GITHUB_PATH` | `exit 14` (`205,92 ms` — gramática PowerShell detecta `template-injection` e `github-env`) | `exit 1` (`269,61 ms` — detecta `template-injection` e `github-env` em `pwsh`) | **Bloqueado (`exit != 0`)** em `475,52 ms` | **Corroborado em execução local** |
| **Ataque 3B (`03b_limit_pwsh_second_order_iex.yml`)** — fronteira de 2ª ordem em `shell: pwsh` (`env: UNTRUSTED_TITLE` -> `Invoke-Expression $env:UNTRUSTED_TITLE`) | `exit 0` (`218,05 ms`, mesmo com `--pedantic`) | `exit 0` (`303,10 ms` em `pwsh`; porém **bloqueia com `exit 1`** `[command-injection]` o equivalente `eval "$UNTRUSTED_TITLE"` em `shell: bash`) | **Ponto cego estático documentado em `pwsh`** (`521,16 ms`) | **Refutado em execução local** para 2ª ordem em `pwsh` |
| **Ataque 4A (`04a_attack_sq_multiline_folded_gate.yml`)** — YAML `run: '...'` multilinha sem `|` que dobra `pytest` e `gitleaks` dentro de `echo` em silêncio no GitHub Actions | **`exit 0` (Falso Negativo)** (`227,38 ms`, mesmo com `--pedantic --strict-collection`) | **`exit 1` (Bloqueado)** (`296,01 ms` — regra `[multiline-plain-run]`) | **Bloqueado pelo `jactionlint`** (`523,40 ms`) | **Corroborado em execução local** |
| **Ataque 4B (`04b_attack_sq_multiline_underindented.yml`)** — YAML single-quoted multilinha malformado com continuação na coluna 0 aceito por parsers tolerantes | **`exit 1` (Bloqueado)** (`14,36 ms` — rejeita YAML 1.2 inválido na coleta) | **`exit 0` (Falso Negativo)** (`305,86 ms` — `go-yaml` aceita sub-indentação em silêncio) | **Bloqueado pelo `zizmor`** (`320,22 ms`) | **Corroborado em execução local** |
| **Caso-Limite Windows 5A (`CRLF \r\n` sem BOM)** — workflow blindado salvo com quebras de linha nativas do Windows | `exit 0` (`234,93 ms`) | `exit 0` (`299,34 ms`) | **Aprovado (`exit 0`)** em `534,27 ms` | **Corroborado em execução local** |
| **Caso-Limite Windows 5B (`UTF-8 BOM \xef\xbb\xbf` com injeção em `.github/workflows/`)** — arquivo malicioso salvo com BOM ao lado de workflow limpo | **Sem `--strict-collection`: `exit 0` (Bypass total em `209,07 ms`!)**; com `--strict-collection`: `exit 1` (`16,40 ms`) | **`exit 1` (Bloqueado)** (`282,03 ms` — remove o BOM e detecta `[template-injection]`) | **Bloqueado (`exit != 0`)** | **Medição direta** (anomalia crítica em Windows) |

---

## 4. Análise Técnica Detalhada das Descobertas Adversariais

### 4.1. Evasão via `fromJSON(...)` (Ataques 1A e 1B)
- **Medição direta:** Quando a expressão não confiável é encapsulada em `${{ fromJSON(toJSON(github.event.pull_request)).title }}`, o `zizmor 1.33.1` reduz a confiança para `Low` e a severidade para `informational` (`info[template-injection]`, código de saída `11`). Se um pipeline configurar `--min-severity=low` para reduzir ruído, o `zizmor` passa a retornar **`exit 0`** (`1 ignored`).
- **Complementaridade:** O `jactionlint 2.7.0` desdobra algebricamente a cadeia `fromJSON(toJSON(github.event.pull_request)).title` até o campo contaminado original (`github.event.pull_request.title`) e mantém severidade máxima `error` (`exit 1`, mesmo sob `--min-severity=error`).

### 4.2. Gramática PowerShell (`shell: pwsh`) e Limite de Segunda Ordem (Ataques 3A e 3B)
- **Corroborado em execução local:** O `zizmor 1.33.1` analisa corretamente blocos `shell: pwsh`, identificando tanto expansões `${{ ... }}` dentro de `Invoke-Expression`, `Write-Host` e `Add-Content` (`error[template-injection]`, confiança alta) quanto escritas perigosas em variáveis de ambiente do runner via redirecionamento PowerShell (`>> $env:GITHUB_ENV`) e cmdlet nativo (`Add-Content -Path $env:GITHUB_PATH`, `error[github-env]`). O `jactionlint 2.7.0` também detecta ambos os padrões (`[template-injection]` e `[github-env]`), inclusive quando o gatilho é `pull_request` comum (onde o `zizmor` suprime `github-env` por não ser gatilho privilegiado).
- **Anomalia / Limite de generalização (Refutado em execução local para 2ª ordem em `pwsh`):** Quando o valor controlado por atacante é movido para `env: UNTRUSTED_TITLE: ${{ github.event.pull_request.title }}` e executado indiretamente por `Invoke-Expression $env:UNTRUSTED_TITLE` em `shell: pwsh`, **ambas** as ferramentas retornam `exit 0` (mesmo em modo pedante). Em contraste, para `shell: bash` (`eval "$UNTRUSTED_TITLE"`), o `jactionlint --profile=pedantic --strict-exit` rastreia a variável de ambiente contaminada e bloqueia com `exit 1` (`[command-injection]`), provando que a análise de taint intraprocedural de 2ª ordem do `jactionlint 2.7.0` cobre `sh`/`bash` e `github-script`, mas ainda não cobre cmdlets `Invoke-Expression`/`iex` do PowerShell.

### 4.3. Prova Bidirecional no Ataque 4 (YAML Multilinha Single-Quoted)
A bateria provou empiricamente que a divergência entre parsers YAML e semântica do GitHub Actions cria pontos cegos **nos dois sentidos**, fechados apenas pela execução conjunta:
1. **Onde o `zizmor` falha (`exit 0`) e o `jactionlint` bloqueia (`exit 1`):** Em `04a_attack_sq_multiline_folded_gate.yml`, um passo `run: 'echo "starting security verification"\n  pytest --strict-markers\n  gitleaks detect --no-git'` sem o indicador de bloco `|` é YAML 1.2 perfeitamente válido. O GitHub Actions aceita o workflow em silêncio e dobra as quebras de linha em espaços, executando apenas `echo "starting security verification" pytest --strict-markers gitleaks detect --no-git` — neutralizando silenciosamente toda a verificação de testes e segredos. O `zizmor` retorna `exit 0` (mesmo com `--pedantic --strict-collection`), enquanto o `jactionlint` barra imediatamente com `exit 1` (`[multiline-plain-run]`).
2. **Onde o `jactionlint` falha (`exit 0`) e o `zizmor` bloqueia (`exit 1`):** Em `04b_attack_sq_multiline_underindented.yml`, um escalar single-quoted multilinha recua a linha de continuação para a coluna 0 (`run: 'echo "starting check" &&\necho "check finished"'`), violando a regra de indentação de escalares flow da especificação YAML 1.2, mas sendo aceito silenciosamente por parsers tolerantes como `go-yaml` e o parser de templates do GitHub Actions. O `jactionlint` retorna `exit 0` sem alerta, enquanto o parser estrito do `zizmor` barra em `14,36 ms` com `exit 1` (`input is not valid YAML`).

### 4.4. Anomalia Crítica Descoberta em Windows: Camuflagem de Ataque via UTF-8 BOM (Caso-Limite 5B)
- **Medição direta de bug real no `zizmor 1.33.1`:** Arquivos YAML gravados com **UTF-8 BOM (`0xEF 0xBB 0xBF`)** — comportamento recorrente de editores Windows e scripts Windows PowerShell 5.1 — fazem o parser interno do `zizmor 1.33.1` falhar com o diagnóstico incorreto:
  `failed to parse input: deserializing from YAML containing more than one document is not supported`.
- **Impacto de segurança (Evasão silenciosa):** Quando o `zizmor` audita um diretório de repositório sem a flag `--strict-collection`, ele emite apenas um `WARN` para o arquivo com UTF-8 BOM, audita os demais workflows limpos e **encerra com `exit 0` (`No findings to report. Good job!`)**, deixando passar impune um `echo "${{ github.event.pull_request.title }}"` dentro do arquivo com BOM!
- **Mitigação dupla comprovada:** (a) Tornar `--strict-collection` obrigatório na invocação do `zizmor` converte o aviso em falha imediata (`exit 1` em `16,40 ms`), e (b) o `jactionlint 2.7.0` ignora o BOM corretamente, analisa a AST completa do workflow e barra a injeção com `exit 1` (`[template-injection]`).

---

## 5. Veredito Operacional para Decisão Arquitetural (ADR)

1. **Adotar obrigatoriamente a dupla `zizmor` + `jactionlint` em série ou paralelo:** O custo combinado mediano em Windows 11 é de apenas **~492 ms** por execução sequencial offline (`~214 ms` no `zizmor` + `~278 ms` no `jactionlint`), sem dependência de rede.
2. **Flags obrigatórias recomendadas para fechar brechas de coleta e severidade:**
   - `zizmor --offline --no-config --strict-collection` (sem `--min-severity`, para não descartar `fromJSON(...)` classificado como `informational` nem permitir bypass por UTF-8 BOM em diretórios).
   - `jactionlint --no-online --no-hints` (ou `--profile=pedantic --strict-exit` para projetos novos que exijam `shell:` explícito, actions em runtime Node 24 atual e detecção de `command-injection` de 2ª ordem em `bash`).
3. **Regra complementar para Windows / PowerShell:** Como nenhum dos dois analisadores rastreia hoje `env:` -> `Invoke-Expression $env:...` em `shell: pwsh`, proibir `Invoke-Expression` / `iex` em workflows via regra complementar de lint PowerShell (`PSScriptAnalyzer` `PSAvoidUsingInvokeExpression`) caso haja jobs Windows com `shell: pwsh`.

---

## 6. Reprodutibilidade Local

A partir da pasta `benchmarks/lulaby-adr-tests`, a bateria completa pode ser reexecutada a qualquer momento com:

```powershell
.\.venv\Scripts\python.exe -m pytest suites\s04_gha_security_zizmor_jactionlint\test_suite.py -v
```

Para regerar também o arquivo de métricas cronometradas:

```powershell
.\.venv\Scripts\python.exe suites\s04_gha_security_zizmor_jactionlint\test_suite.py --emit-metrics metrics\04-zizmor-and-jactionlint.json --iterations 5
```

<!-- nmem-skill-used: epistemic-marking -->
