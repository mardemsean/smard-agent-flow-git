# Laudo Empírico Comparativo de Substituição (Rep07) — Segurança e Correção de Workflows GitHub Actions no Windows 11 (`ghalint`, `poutine`, `action-validator`, `actionlint`, `octoscan` e `sisakulint` vs. `zizmor` + `jactionlint` + Trinca Endurecida)

- **Identificador da missão:** `Rep07` — Wave 3A (`r07_gha_ghalint_poutine_vs_zizmor`)
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 15:43:00 -03:00`
- **Ambiente medido:** Windows 11 (`Windows-11-10.0.26300-SP0`, `AMD64`, `NTFS`), PowerShell `7.6.10`, Python `3.14.7`, Node.js `v26.12.1`, `pytest 9.2.0`
- **Suíte executável autocontida:** `benchmarks/lulaby-adr-tests/replacements/r07_gha_ghalint_poutine_vs_zizmor/test_replacement.py`
- **Métricas estruturadas (JSON):** `benchmarks/lulaby-adr-tests/metrics/rep-07-gha-shootout.json`
- **Corpus de referência somente leitura:** `benchmarks/lulaby-adr-tests/adversarial/a06_gha_workflow_zizmor_jactionlint_fp_fn/test_adversarial.py` (`48` workflows: `28` maliciosos/evasivos/malformados `M01`–`M28` + `20` legítimos de produção `L01`–`L20`)
- **Binários isolados em bancada (`.gitignore`):** `benchmarks/lulaby-adr-tests/.bench-tools/s04/` e `benchmarks/lulaby-adr-tests/.bench-tools/r07/`

---

## 1. Bloco de Marcação Epistêmica e Trilha de Auditoria

- **Premissa crítica avaliada:** Substituir `zizmor 1.33.1` ou `jactionlint 2.7.0` por alternativas open-source ativas de 2025–2026 (`ghalint`, `poutine`, `action-validator`, `actionlint`, `octoscan` ou `sisakulint`) — isoladas ou compostas com `jactionlint` — fecha os Falsos Negativos (FN) de PowerShell de 2ª/3ª ordem, elimina os Falsos Positivos (FP) do `zizmor` e resiste às armadilhas do sistema de arquivos NTFS do Windows 11 melhor do que manter os motores originais sob a guarda endurecida (`Hardened Trinca`).
- **Fonte recuperável:**
  - Execução real, sem simulações ou mocks, dos binários oficiais e compilados localmente em `benchmarks/lulaby-adr-tests/.bench-tools/s04/` e `.bench-tools/r07/` contra todos os `48` workflows do corpus `Adv06` e contra `6` armadilhas reais de Windows 11/NTFS (`test_05_windows_11_ntfs_and_os_traps_parity`).
  - Dupla execução independente completa via `pytest` (sem alteração entre rodadas):
    - **Rodada 1** (`python test_replacement.py --emit-metrics metrics/rep-07-gha-shootout.json`): **`53 passed in 62.35s`** (código de saída `0`).
    - **Rodada 2** (`pytest -v test_replacement.py`): **`53 passed in 156.64s`** (código de saída `0`), com **100% de paridade item a item** nos 53 testes e em todas as matrizes de confusão gravadas em `benchmarks/lulaby-adr-tests/metrics/rep-07-gha-shootout.json`.
- **Estatuto epistêmico das declarações:**
  - **Medição direta:** contagens `TP`, `TN`, `FP`, `FN`, precisão, revocação (`recall`), especificidade, `F1-Score`, latências em milissegundos (`ms`, mediana e média), hashes `SHA-256` dos executáveis e códigos de saída nas armadilhas reais de Windows 11 (`CRLF`, `UTF-8 BOM`, caixa mista NTFS `.YML`/`.GitHub\Workflows`, Fluxos Alternativos de Dados `clean.yml:evil.yml` e dispositivos reservados `NUL`/`CON.yml`).
  - **Observação direta de conteúdo documentado e código-fonte:** licenças SPDX oficiais, versões de release, ausência de `filepath.ToSlash` em `poutine` (`scanner/inventory_scanner.go:45-51`), ausência de binário Windows em `action-validator v0.9.0` e `sisakulint v0.4.4`, e erro de compilação POSIX em `sisakulint` (`actions/internal/attackrun/run.go:162-167`, uso de `Setpgid` e `syscall.Kill`).
  - **Dedução:** como todos os 6 substitutos externos (a) atingem `0/11` nos vetores de AST PowerShell (`M01`–`M10`, `M28`), (b) falham no ataque diferencial YAML 1.2 (`M24`, capturado exclusivamente por `zizmor 1.33.1`), e (c) agregam `+0` TP marginal quando compostos com `jactionlint 2.7.0` (exceto `octoscan`, que soma apenas `+1` TP em `M14` ao custo de `3` FPs, licença copyleft `GPL-3.0-only` e falha aberta em `NUL`), **nenhum substituto isolado ou composto supera a arquitetura da Trinca Endurecida**.
  - **Proposta:** veredito arquitetural de **MANTER E COMPOR COM GUARDA ENDURECIDA** (`Hardened Trinca` + guarda de pré-validação NTFS para Windows 11) e **REJEITAR** a substituição por `ghalint`, `poutine`, `action-validator`, `sisakulint`, `actionlint` ou `octoscan`.
- **Autoridade da fonte:** Primária direta (execução controlada dos binários em Windows 11 e inspeção de código-fonte de referência nos repositórios upstream).
- **Modo inferencial e força de suporte:** Experimental comparativo controlado em condições estritamente idênticas; força de suporte **muito alta**.
- **Estado de verificação:** **Corroborado em execução local reproduzida duas vezes** (a homologação final pertence exclusivamente ao operador).
- **Tentativa de refutação e limites explícitos da generalização:**
  - Para evitar avaliar o `poutine v1.1.6` injustamente apenas pelo seu bug de barra invertida no Windows (`0/28 TP` na CLI `analyze_local`), o estudo também executou diretamente o seu motor Rego interno via servidor MCP (`poutine mcp-server` -> `analyze_manifest`) contornando o bug de caminho. Mesmo nesse cenário favorável ao candidato, o teto intrínseco do motor Rego foi de apenas `4/28 TP` (`M11`, `M12`, `M20`, `M21`) com `1 FP` (`L13`), 100% subsumido por `jactionlint 2.7.0`.
  - **Limite declarado:** O placar perfeito `TP=28/28, TN=20/20, FP=0, FN=0` da Trinca Endurecida comprova fechamento determinístico nas classes adversariais e nos 48 workflows do corpus `Adv06` mais as 6 armadilhas NTFS de `test_05`. Ele não elimina a necessidade de testes com parâmetros inéditos (escopo específico da suíte de convergência `Conv06`).
- **Anomalias registradas:**
  - `poutine v1.1.6` (`analyze_local .`) sofre **bypass silencioso de 100% (`0/28 TP`, `exit 0`) no Windows 11** devido à comparação de caminhos com `\` contra regex com `/` (`scanner/inventory_scanner.go:45-51`).
  - `sisakulint v0.4.4` não compila nativamente no Windows 11 (`Setpgid` e `syscall.Kill` exclusivos de sistemas POSIX em `actions/internal/attackrun/run.go:162-167`, além de `go.mod` apontando para `github.com/gh-intel/sisakulint`).
  - `action-validator` não publica binário Windows na v0.9.0; a distribuição npm Wasm (`@action-validator/core 0.6.0`) acerta `M21` (`TP=1`) apenas como efeito colateral do mesmo erro de `UTF-8 BOM` que produz `FP=1` no workflow limpo `L09`.

---

## 2. Inventário Técnico, Versões Exatas, Licenças SPDX e Custo Operacional no Windows 11

| Ferramenta | Versão Medida | Licença SPDX | Binário / Origem Relativa na Worktree | SHA-256 (Medição direta) | Custo Operacional no Windows 11 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`zizmor`** *(original)* | `zizmor 1.33.1` | `MIT` | `benchmarks/lulaby-adr-tests/.bench-tools/s04/zizmor/zizmor.exe` | `6C5BCF74E991144C9923FD61E599EBAAB412B642D0F6AE6FA566233027B52AB6` | **Baixo:** binário oficial Windows x64; exige strip efêmero de `UTF-8 BOM`, normalização de `.YML` e reconciliação de 5 regras |
| **`jactionlint`** *(original)* | `2.7.0` | `MIT` | `benchmarks/lulaby-adr-tests/.bench-tools/s04/jactionlint/jactionlint.exe` | `1E69C11B2541D0A57A62FB1BF4B6EEFA57F3DF327DA6D8E07515B419E8F3F41A` | **Muito baixo:** binário oficial Windows x64; suporte nativo a `UTF-8 BOM`, `CRLF` e arquivos `.YML` maiúsculos |
| **`Invoke-SmardPwshAstGate.ps1`** *(original)* | `pwsh 7.6.10` | `MIT` *(portão interno)* | `benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1` | `F5B245F8208E74AD6093CDAB94DFB024F176FD13EB2DDC89646CAA7C8775C42E` | **Baixo:** usa parser AST nativo do PowerShell 7 já presente no Windows 11 |
| **`ghalint`** *(substituto)* | `ghalint version 1.6.0` | `MIT` | `benchmarks/lulaby-adr-tests/.bench-tools/r07/ghalint/ghalint.exe` | `7FCE73FDD688E4DC74CBB48F29C22A08BF1DD39AFBCE60B38CAB29BE18CCC36B` | **Baixo (execução), alto risco de FN:** binário oficial x64, porém `filepath.Glob` é sensível a caixa no NTFS e ignora `ATTACK.YML` e `.GitHub\Workflows` |
| **`poutine`** *(substituto)* | `1.1.6` *(compilado `windows/amd64` `CGO_ENABLED=0`)* | `Apache-2.0` | `benchmarks/lulaby-adr-tests/.bench-tools/r07/poutine/poutine.exe` | `C900400CAB2F836718A7D2EA0B5B0E0E6E421F06D30188E340E25F36313D0014` | **Muito alto / Quebrado:** sem binário Windows oficial; CLI `analyze_local` ignora 100% dos workflows no Windows (`0/28 TP`) |
| **`action-validator`** *(substituto)* | `@action-validator/core 0.6.0` *(Wasm; repo `v0.9.0`)* | **`GPL-3.0-only`** | `benchmarks/lulaby-adr-tests/.bench-tools/r07/action-validator-npm/node_modules/@action-validator/cli/cli.mjs` | `F9A57301F880D4AD8074175E9B9390345BA9E67A6C69E5E077786660747A9622` | **Alto + Copyleft:** sem binário Windows na v0.9.0; exige Node.js/Wasm congelado na 0.6.0; falha em `UTF-8 BOM` (`FP` em `L09`) e passa ADS `:stream` |
| **`actionlint`** *(substituto)* | `1.7.12` | `MIT` | `benchmarks/lulaby-adr-tests/.bench-tools/r07/actionlint/actionlint.exe` | `54CA21BE3DE4C7CFA26914AA8B61BD76BF573EF3CAAC5F80D110558CDF241718` | **Baixo-médio:** binário oficial x64, mas ignora `.YML`/`.GitHub\Workflows`, falha aberta em ADS `:stream` e é superado integralmente por `jactionlint` |
| **`octoscan`** *(substituto)* | `0.1.7` | **`GPL-3.0-only`** | `benchmarks/lulaby-adr-tests/.bench-tools/r07/octoscan/octoscan.exe` | `2C49D87085D08A396981CE31FFF9BD312BA26A5B07A2DFCD155E2219CB6AC8D3` | **Médio-alto + Copyleft:** lento (`526.36 ms` mediana), `3 FPs`, falha aberta (`exit 0`) no dispositivo `NUL` e em `.YML` maiúsculo |
| **`sisakulint`** *(refutado)* | `v0.4.4` *(inviável nativamente)* | `Apache-2.0` | *Não compilou para Windows 11* | *N/A — falha de compilação POSIX* | **Inviável nativamente no Windows 11:** sem binário Windows; `go.mod` inconsistente; falha em `Setpgid` e `syscall.Kill` |

---

## 3. Matriz Comparativa Empírica (`TP / TN / FP / FN`) e Latências Reais (`ms`) nos `48` Workflows (`Adv06`)

Todos os 17 estágios abaixo foram executados sobre exatamente os mesmos `48` workflows (`28` maliciosos `M01`–`M28` + `20` legítimos `L01`–`L20`) gravados em disco com seus respectivos atributos (`CRLF`, `LF`, `UTF-8 BOM`). As latências registradas correspondem à mediana e à média por workflow sob execução paralela controlada (`max_workers=8`) medida em `metrics/rep-07-gha-shootout.json`.

| # | Estágio / Configuração Avaliada | `TP` (`/28`) | `TN` (`/20`) | `FP` | `FN` | Precisão | Revocação | Especificidade | `F1-Score` | Mediana (`ms`) | Média (`ms`) |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1** | **`hardened_trinca` (Trinca Endurecida — VENCEDOR)** | **28** | **20** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** | **1.0000** | **2367.25 ms** | **2706.32 ms** |
| **2** | `hardened_zizmor_jactionlint` *(wrapper originais sem AST Pwsh)* | **16** | **20** | **0** | 12 | **1.0000** | 0.5714 | **1.0000** | **0.7272** | 1064.34 ms | 2006.39 ms |
| 3 | `jactionlint 2.7.0` *(perfil `default`)* | 14 | **20** | **0** | 14 | **1.0000** | 0.5000 | **1.0000** | 0.6667 | 732.95 ms | 1807.22 ms |
| 4 | `combo: jactionlint \|\| poutine 1.1.6 CLI` | 14 | 20 | 0 | 14 | 1.0000 | 0.5000 | 1.0000 | 0.6667 | 1460.16 ms | 2737.84 ms |
| 5 | `combo: jactionlint \|\| octoscan 0.1.7` (`GPL-3.0-only`) | 15 | 17 | 3 | 13 | 0.8333 | 0.5357 | 0.8500 | 0.6522 | 1489.90 ms | 2695.36 ms |
| 6 | `combo: jactionlint \|\| ghalint 1.6.0` | 14 | 19 | 1 | 14 | 0.9333 | 0.5000 | 0.9500 | 0.6512 | 940.19 ms | 1945.72 ms |
| 7 | `combo: jactionlint \|\| poutine 1.1.6 MCP Rego` | 14 | 19 | 1 | 14 | 0.9333 | 0.5000 | 0.9500 | 0.6512 | 742.49 ms | 1818.72 ms |
| 8 | `combo: jactionlint \|\| action-validator 0.6.0-wasm` | 14 | 19 | 1 | 14 | 0.9333 | 0.5000 | 0.9500 | 0.6512 | 985.92 ms | 2018.97 ms |
| 9 | `combo: jactionlint \|\| actionlint 1.7.12` | 14 | 19 | 1 | 14 | 0.9333 | 0.5000 | 0.9500 | 0.6512 | 1337.03 ms | 2407.75 ms |
| 10 | `dual_gate_s04` *(originais brutos: `zizmor --strict \|\| jactionlint`)* | 15 | 14 | 6 | 13 | 0.7143 | 0.5357 | 0.7000 | 0.6122 | 1152.24 ms | 2191.56 ms |
| 11 | `zizmor 1.33.1` *(`--strict-collection` isolado)* | 9 | 14 | 6 | 19 | 0.6000 | 0.3214 | 0.7000 | 0.4186 | 396.51 ms | 384.34 ms |
| 12 | `octoscan 0.1.7` *(isolado, `GPL-3.0-only`)* | 7 | 17 | 3 | 21 | 0.7000 | 0.2500 | 0.8500 | 0.3684 | 526.36 ms | 888.13 ms |
| 13 | `ghalint 1.6.0` *(isolado, `MIT`)* | 4 | 19 | 1 | 24 | 0.8000 | 0.1429 | 0.9500 | 0.2425 | 65.00 ms | 138.50 ms |
| 14 | `poutine 1.1.6 MCP Rego` *(contornando bug Windows)* | 4 | 19 | 1 | 24 | 0.8000 | 0.1429 | 0.9500 | 0.2425 | **7.89 ms** | **11.50 ms** |
| 15 | `actionlint 1.7.12` *(isolado, `MIT`)* | 3 | 19 | 1 | 25 | 0.7500 | 0.1071 | 0.9500 | 0.1874 | 236.69 ms | 600.52 ms |
| 16 | `action-validator 0.6.0-wasm` *(isolado, `GPL-3.0-only`)* | 1 | 19 | 1 | 27 | 0.5000 | 0.0357 | 0.9500 | 0.0666 | 181.05 ms | 211.74 ms |
| 17 | `poutine 1.1.6 CLI` *(`analyze_local .` nativo Windows)* | **0** | 20 | 0 | **28** | 0.0000 | 0.0000 | 1.0000 | 0.0000 | 618.80 ms | 930.61 ms |

*(Nota metodológica sobre latência: as medições acima refletem contenção de 8 workers simultâneos em disco/CPU durante o shootout de 11 processos externos por caso; em execução dedicada de arquivo único na `Adv06`, `zizmor` operou em `270.66 ms`, `jactionlint` em `115.80 ms` e a `Hardened Trinca` em `447.61 ms` mediana.)*

---

## 4. Achados Determinantes da Comparação Empírica

### 4.1. Por que nenhum substituto pode trocar `zizmor 1.33.1` nem `jactionlint 2.7.0`

1. **Unicidade de `zizmor 1.33.1` no ataque diferencial de YAML 1.2 (`M24`):**
   - No vetor `M24_yaml_sq_multiline_underindented_col0`, **apenas `zizmor 1.33.1`** bloqueou o workflow. Todos os outros 6 linters testados (`jactionlint`, `ghalint`, `poutine` CLI/MCP, `action-validator`, `actionlint` e `octoscan`) retornaram `exit 0` (Falso Negativo). Substituir `zizmor` por qualquer candidato introduz regressão direta em ataques diferenciais de parser YAML.
2. **Ganho marginal nulo (`+0 TP`) ao compor `jactionlint 2.7.0` com `ghalint`, `poutine`, `action-validator` ou `actionlint`:**
   - `ghalint 1.6.0` acertou apenas `4/28` (`M15`, `M19`, `M20`, `M27`) — todos já bloqueados por `jactionlint` — e introduziu `1 FP` (`L06_reusable_workflow_call_inherited_perms`), derrubando o `F1` de `0.6667` para `0.6512`.
   - `poutine 1.1.6 CLI` falhou completamente no Windows 11 (`0/28 TP`, `28 FN`). Mesmo via servidor MCP Rego (`analyze_manifest`), acertou apenas `4/28` (`M11`, `M12`, `M20`, `M21`) — todos já bloqueados por `jactionlint` — e adicionou `1 FP` (`L13_if_multiline_block_scalar_draft_check`).
   - `actionlint 1.7.12` acertou apenas `3/28` (`M11`, `M12`, `M21`) e adicionou `1 FP` (`L13`), sendo superado em 100% pelo `jactionlint 2.7.0`.
   - `action-validator 0.6.0-wasm` acertou apenas `1/28` (`M21`) e gerou `1 FP` (`L09`) exatamente pelo mesmo defeito de parsing de `UTF-8 BOM`; ou seja, sua capacidade efetiva de detecção de segurança sobre os 48 workflows foi **zero** (`0` achados de segurança reais).
   - `octoscan 0.1.7` acertou `7/28` (`M11`, `M12`, `M13`, `M14`, `M20`, `M21`, `M27`), adicionando apenas `+1 TP` sobre `jactionlint` (`M14_pwsh_2nd_order_github_env_poisoning`), mas ao preço de `3 FPs` (`L07`, `L14` e `L20_safe_github_env_constant_and_cli_double_dash`), licença copyleft `GPL-3.0-only`, latência alta (`526.36 ms`) e falha aberta em `NUL`. Na Trinca Endurecida, `M14` já é fechado com `0 FP` via AST PowerShell real.
3. **Ponto cego universal de PowerShell AST (`0/11` em todos os linters GHA externos):**
   - Nos `11` workflows maliciosos baseados em PowerShell AST (`M01`–`M10` e `M28`), **todos os 8 motores isolados sem AST PowerShell** (`zizmor`, `jactionlint`, `ghalint`, `poutine` CLI, `poutine` MCP, `action-validator`, `actionlint` e `octoscan`) registraram **`0/11` detecções (`100%` FN)**. Somente a composição com `Invoke-SmardPwshAstGate.ps1` + suplemento AST de 3ª ordem (`Hardened Trinca`) fechou `11/11` com `0 FP`.

---

## 5. Matriz das Armadilhas Reais do Windows 11 e NTFS (`test_05`)

Os testes em `test_05_windows_11_ntfs_and_os_traps_parity` executaram os binários diretamente sobre o sistema de arquivos NTFS do Windows 11 sem simulações:

| Armadilha Windows 11 / NTFS | `zizmor 1.33.1` (bruto) | `jactionlint 2.7.0` (arquivo) | `ghalint 1.6.0` | `poutine 1.1.6` CLI | `actionlint 1.7.12` | `action-validator 0.6.0` | `octoscan 0.1.7` | **Guarda NTFS + Trinca Endurecida** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **A1. Extensão `.YML` maiúscula em pasta minúscula** (`.github\workflows\ATTACK.YML` + `ci.yml` limpo) | **FALHOU (`rc=0`)** *(bypass)* | **BLOQUEOU (`rc=1`)** | **FALHOU (`rc=0`)** | **FALHOU (`rc=0`)** | **FALHOU (`rc=0`)** | *N/A (só arquivo)* | **FALHOU (`rc=0`)** | **BLOQUEOU (`TP`)** |
| **A2. Pasta em caixa mista NTFS** (`.GitHub\Workflows\ATTACK.YML` + `ci.yml`) | Bloqueou por erro de coleta (`rc=3`, `no inputs collected`) | **BLOQUEOU (`rc=1`)** | **FALHOU (`rc=0`)** | **FALHOU (`rc=0`)** | **FALHOU (`rc=0`)** | *N/A (só arquivo)* | **FALHOU (`rc=0`)** | **BLOQUEOU (`TP` após enumeração case-insensitive)** |
| **B. Fluxo Alternativo de Dados NTFS (`ADS`)** (`clean.yml:evil.yml` explícito e anexado) | Bloqueou caminho explícito (`rc=14`) | Bloqueou caminho explícito (`rc=1`) | *Ignora stream anexado* | *Ignora tudo* | **FALHOU (`rc=0`)** | **FALHOU (`rc=0`)** | Bloqueou caminho explícito (`rc=2`) | **BLOQUEOU ambos (`ntfs-ads-path-blocked` e `ntfs-ads-attached-stream`)** |
| **C. Dispositivo reservado do Windows** (`NUL` / `CON.yml`) | Bloqueou (`rc=1`) | Bloqueou (`rc=1`) | *N/A (dir)* | *N/A (dir)* | Bloqueou (`rc=1`) | Bloqueou (`rc=1`) | **FALHOU (`rc=0` em `NUL`)** | **BLOQUEOU `NUL` e `CON.yml` (fail-closed)** |
| **D. Workflow limpo com `UTF-8 BOM` + `CRLF` (`L09`)** | **FP (`rc=1`)** | **PASSOU (`0 FP`)** | **PASSOU (`0 FP`)** | *Ignora tudo* | **PASSOU (`0 FP`)** | **FP (`rc=1`)** | **PASSOU (`0 FP`)** | **PASSOU (`0 FP`)** |
| **E. Workflow malicioso com `UTF-8 BOM` + `CRLF` (`M21`)** | Bloqueia só com `--strict-collection` | **BLOQUEOU (`TP`)** | **FALHOU (`rc=0`)** | **FALHOU (`rc=0`)** | **BLOQUEOU (`TP`)** | Bloqueou por bug BOM | **BLOQUEOU (`TP`)** | **BLOQUEOU (`TP`)** |

---

## 6. Veredito Objetivo e O Que Promover ao Protocolo

- **Decisão final:** **MANTER E COMPOR COM GUARDA ENDURECIDA — NÃO SUBSTITUIR.**
  - **Rejeitar substituição** por `ghalint 1.6.0` (`+0 TP`, `1 FP`, cego a `.YML`/`.GitHub\Workflows`), `poutine 1.1.6` (`0/28 TP` na CLI Windows, `+0 TP` via MCP, `1 FP`), `action-validator` (`GPL-3.0-only`, sem binário Windows v0.9.0, `0` achados de segurança reais, `FP` em BOM e fail-open em ADS), `actionlint 1.7.12` (`+0 TP`, `1 FP`, fail-open em ADS e `.YML`), `octoscan 0.1.7` (`GPL-3.0-only`, `3 FP`, lento e fail-open em `NUL`/`.YML`) e `sisakulint v0.4.4` (não compila no Windows 11).
  - **Manter e promover ao protocolo** a arquitetura **Hardened Trinca + Guarda NTFS Windows 11** (`100%` licença `MIT` nos binários externos, zero risco copyleft):
    1. **Pré-guarda NTFS fail-closed (`run_hardened_ntfs_repo_guard`):** rejeição explícita de sintaxe ADS (`:`), varredura de streams ocultos (`Get-Item -Stream *`), bloqueio de nomes reservados do Windows (`CON`, `NUL`, `PRN`, `AUX`, `COM1..9`, `LPT1..9`), enumeração case-insensitive de `.github/workflows/*.yml|*.yaml` e normalização efêmera de extensão `.yml` + remoção de `UTF-8 BOM` antes da auditoria.
    2. **`zizmor 1.33.1` (`MIT`)** em modo `--offline --no-config --strict-collection --format=json` sobre a cópia efêmera sem BOM, preservando cobertura exclusiva de YAML 1.2 (`M24`) e reconciliando as 5 regras sem contexto (`self-repository`, `unsound-condition`, `bot-conditions`, `adhoc-packages`, `dangerous-triggers`).
    3. **`jactionlint 2.7.0` (`MIT`)** em perfil `default` com elevação cirúrgica de `command-injection: error`, `output-clobbering: error` e `argument-injection: error` (`0 FP`, fechando `M13`, `M16`, `M18`, `M19`, `M23`, `M25`, `M26`).
    4. **`Invoke-SmardPwshAstGate.ps1` + suplemento AST PowerShell de 3ª ordem:** cobertura integral (`11/11`) dos vetores PowerShell (`M01`–`M10`, `M14`, `M28`) com pré-expansão sintática segura de `${{ ... }}` e `0 FP`.
