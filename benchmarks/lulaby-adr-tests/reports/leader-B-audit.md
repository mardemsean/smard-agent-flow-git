# Laudo de Auditoria em Tempo Real — Revisor Leader B (Esquadrão B: Suítes 04, 05 e 06)

- **Revisor responsável:** Revisor Leader B (supervisão empírica 3:1 em tempo real)
- **Data/hora da auditoria (Natal, UTC-03:00):** `2026-12-03 09:14 BRT`
- **Validador automatizado transversal:** `benchmarks/lulaby-adr-tests/shared/verify_squad_b.py`
- **Escopo auditado:**
  1. `s04_gha_security_zizmor_jactionlint` (`suites/s04_gha_security_zizmor_jactionlint/test_suite.py`, `reports/04-zizmor-and-jactionlint.md`, `metrics/04-zizmor-and-jactionlint.json`)
  2. `s05_pwsh7_ast_gate` (`suites/s05_pwsh7_ast_gate/test_suite.py`, `suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1`, `reports/05-pwsh7-native-ast-vs-treesitter.md`, `metrics/05-pwsh7-native-ast-vs-treesitter.json`)
  3. `s06_arch_boundaries_py_ts_rust` (`suites/s06_arch_boundaries_py_ts_rust/test_suite.py`, `reports/06-arch-boundaries-py-ts-rust-opengrep.md`, `metrics/06-arch-boundaries-py-ts-rust-opengrep.json`)

---

## 1. Trilha Epistêmica do Laudo

- **Premissa crítica auditada:** As três suítes empíricas do Esquadrão B (`s04`, `s05` e `s06`) executam binários reais sem mocks, são 100% autocontidas na worktree (zero caminhos absolutos externos, zero arquivos `.txt`, zero artefatos binários ou `node_modules`/`.bench-tools` vazando fora do `.gitignore`), produzem resultados determinísticos sob dupla reexecução independente via `pytest` e separam rigorosamente medições reais, versões exatas, latências em milissegundos e casos positivos versus negativos.
- **Fonte recuperável:** Saída estruturada de `benchmarks/lulaby-adr-tests/shared/verify_squad_b.py`, código-fonte das três suítes em `benchmarks/lulaby-adr-tests/suites/`, relatórios em `benchmarks/lulaby-adr-tests/reports/` e telemetria JSON em `benchmarks/lulaby-adr-tests/metrics/`.
- **Estatuto das declarações:** **Medição direta** (códigos de retorno, tempos de execução em milissegundos, contagens de testes e varreduras `git ls-files`) e **Observação direta de conteúdo documentado** (confronto cruzado linha a linha entre código, JSON de métricas e relatórios Markdown).
- **Autoridade da fonte:** Primária direta (reexecução independente pelo Revisor Leader B sobre o interpretador `benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe` — `Python 3.14.7`, `pytest 9.2.0`).
- **Modo inferencial e força de suporte:** Dedutivo para as garantias de higiene Git, autocontenção de caminhos e determinismo de saída; força de suporte **muito alta** no escopo de Windows 11 (`10.0.26300`, NTFS).
- **Estado de verificação:** **Reproduzido e corroborado em execução independente** pelo Revisor Leader B. *(A homologação/confirmação final permanece prerrogativa exclusiva do operador.)*

---

## 2. Veredito Consolidado por Suíte

| Suíte | Artefatos Verificados (`suites/` · `reports/` · `metrics/`) | Rodada 1 (`pytest`) | Rodada 2 (`pytest`) | Determinismo (`rc` + desfecho por teste) | Autocontenção & Higiene Git | Auditoria de Relatório & Métricas | Veredito do Revisor Leader B |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`s04_gha_security_zizmor_jactionlint`** | Completos (`test_suite.py` + 8 fixtures YAML + `.md` + `.json`) | `exit 0` · `7 passed` (`25115.27 ms`) | `exit 0` · `7 passed` (`10126.36 ms`) | **Determinístico (`7/7` idênticos)** | `0` desvios | Completo e fiel ao JSON | **APROVADA (Corroborada)** |
| **`s05_pwsh7_ast_gate`** | Completos (`test_suite.py` + `Invoke-SmardPwshAstGate.ps1` + `.md` + `.json`) | `exit 0` · `8 passed` (`30276.27 ms`) | `exit 0` · `8 passed` (`28408.69 ms`) | **Determinístico (`8/8` idênticos)** | `0` desvios | Completo e fiel ao JSON | **APROVADA (Corroborada)** |
| **`s06_arch_boundaries_py_ts_rust`** | Completos (`test_suite.py` + 31 arquivos de fixtures poliglotas + `.md` + `.json`) | `exit 0` · `12 passed` (`22861.13 ms`) | `exit 0` · `12 passed` (`8975.37 ms`) | **Determinístico (`12/12` idênticos)** | `0` desvios | Completo e fiel ao JSON | **APROVADA (Corroborada)** |

**Total reexecutado independentemente pelo Revisor Leader B:** `27 passed, 0 failed, 0 skipped, 0 errors` na Rodada 1 e `27 passed, 0 failed, 0 skipped, 0 errors` na Rodada 2 (`54/54` execuções individuais de teste aprovadas sem oscilação).

---

## 3. Auditoria de Autocontenção (100% Self-Contained Worktree) e Higiene Git

Medição direta realizada via `git ls-files --cached --others --exclude-standard` combinada com varredura integral de expressões regulares em `verify_squad_b.py` e inspeção complementar sobre todos os **50 arquivos visíveis ao Git** pertencentes ao Esquadrão B (incluindo este laudo):

1. **Caminhos absolutos externos fora da worktree:** **`0` ocorrências** (`path_violations_squad_b: []`).
2. **Caminhos absolutos da própria worktree chumbados em código, JSON ou Markdown:** **`0` ocorrências** — todas as suítes resolvem rotas exclusivamente via `Path(__file__).resolve()` (em Python) e `$PSScriptRoot` (em PowerShell 7), sanitizando saídas de ferramentas nos JSONs de métricas para marcadores portáteis `<worktree>`.
3. **Proibição absoluta de arquivos `.txt`:** **`0` arquivos `.txt`** em todo o diretório `benchmarks/lulaby-adr-tests/` (`hygiene_issues_bench_wide: []`).
4. **Isolamento de binários, `node_modules`, `.venv`, `target` e `.bench-tools`:** **`0` vazamentos fora de `.gitignore`** (`hygiene_issues_squad_b: []`). Todos os binários pesados (`zizmor.exe`, `jactionlint.exe`, `opengrep.exe` + DLLs MinGW, `cargo-deny.exe`), módulos PowerShell (`PSScriptAnalyzer`), mini-venvs Python e pacotes Node (`dependency-cruiser`, `typescript@6.0.3` e `typescript@7.0.2`) residem estritamente sob `.bench-tools/s04`, `.bench-tools/s05` e `.bench-tools/s06`, enquanto sandboxes de teste operam sob `.tmp_runs/` (ambos cobertos por `benchmarks/lulaby-adr-tests/.gitignore`).

### Ajuste Realizado pelo Revisor Leader B durante a Auditoria
- **Desvio detectado no validador inicial:** A versão preliminar de `shared/verify_squad_b.py` procurava artefatos em `reports/` e `metrics/` apenas pelo prefixo `s04*`, `s05*`, `s06*`, enquanto a convenção canônica adotada pelos executores em `reports/` e `metrics/` utiliza os prefixos numéricos `04-*`, `05-*` e `06-*` (`04-zizmor-and-jactionlint`, `05-pwsh7-native-ast-vs-treesitter`, `06-arch-boundaries-py-ts-rust-opengrep`).
- **Correção imediata aplicada:** As funções `find_matching_artifact` e `belongs_to_squad_b` em `shared/verify_squad_b.py` foram atualizadas para cobrir tanto `s04*`/`s05*`/`s06*` quanto `04-*`/`05-*`/`06-*`, garantindo que os relatórios `.md` e métricas `.json` fossem incluídos tanto na checagem de conteúdo quanto na varredura estrita contra caminhos absolutos e higiene Git. Nenhum arquivo das três suítes precisou de reparo corretivo, pois os três executores entregaram código, relatórios e métricas sem desvios.

---

## 4. Verificação Detalhada de Conteúdo Empírico por Suíte

### 4.1. Suíte 04 — `s04_gha_security_zizmor_jactionlint`
- **Versões exatas medidas e verificadas:** `zizmor 1.33.1` (`SHA-256: 6C5BCF74E991144C9923FD61E599EBAAB412B642D0F6AE6FA566233027B52AB6`) e `jactionlint 2.7.0` (`go1.27.4 windows/amd64`, `SHA-256: 1E69C11B2541D0A57A62FB1BF4B6EEFA57F3DF327DA6D8E07515B419E8F3F41A`), orquestrados em `Python 3.14.7` + `pytest 9.2.0`.
- **Latências reais em milissegundos (5 iterações offline):** Caso positivo blindado medido em `213.90 ms` (`zizmor`) + `278.02 ms` (`jactionlint`) = `491.92 ms` sequenciais; casos adversariais entre `14.36 ms` e `305.86 ms` por ferramenta. Valores do relatório conferem exatamente com `metrics/04-zizmor-and-jactionlint.json`.
- **Separação casos positivos vs negativos e achados adversariais:**
  - *Positivos:* `00_positive_hardened.yml` (LF) e `5A` (CRLF sem BOM) aprovados com `exit 0` mesmo sob `--pedantic --strict-collection` e `--profile=pedantic --strict-exit`.
  - *Negativos e diferenciais comprovados:* (a) queda de severidade do `zizmor` em `fromJSON(toJSON(...))` (`exit 0` sob `--min-severity=low`) coberta por `jactionlint` (`exit 1`); (b) diferencial bidirecional em YAML single-quoted multilinha (`04a` dobra `pytest`/`gitleaks` em `echo` e passa no `zizmor` com `exit 0`, mas é bloqueado pelo `jactionlint` `[multiline-plain-run]`; `04b` sub-indentado passa no `jactionlint` com `exit 0`, mas é bloqueado pelo parser YAML 1.2 estrito do `zizmor` em `14.36 ms`); (c) bypass silencioso em Windows quando workflow malicioso contém `UTF-8 BOM` em varredura de diretório do `zizmor` sem `--strict-collection` (`exit 0`), neutralizado por `--strict-collection` (`exit 1`) e pelo `jactionlint` (`exit 1`); (d) ponto cego estático documentado com honestidade epistêmica para `env:` -> `Invoke-Expression $env:...` de 2ª ordem em `shell: pwsh`.

### 4.2. Suíte 05 — `s05_pwsh7_ast_gate`
- **Versões exatas medidas e verificadas:** `pwsh 7.6.10` (`[System.Management.Automation.Language.Parser]::ParseInput`), `PSScriptAnalyzer 1.25.0`, `Python 3.14.7`, `tree-sitter 0.27.0` e `tree-sitter-powershell 0.26.4`.
- **Latências reais em milissegundos:** Decomposição transparente entre tempo total de processo (`653.746 ms` a `1258.567 ms` incluindo carga fria de `pwsh -NoProfile`), parse nativo `Parser::ParseInput` (`4.580 ms` a `8.150 ms` em scripts completos; `0.3401 ms` médio após JIT em linhas de comando), caminhamento + hash AST canônico (`104.170 ms` a `638.705 ms`) e `PSScriptAnalyzer` (`54.461 ms` a `92.055 ms`), contra `0.0337 ms` médio do `tree-sitter-powershell`. Valores conferem 1:1 com `metrics/05-pwsh7-native-ast-vs-treesitter.json`.
- **Separação casos positivos vs negativos e achados adversariais:**
  - *Positivos:* Autoteste dogfooding (`0` violações em `4671` tokens), gravação de lockfile em `LF` sem BOM e prova matemática de invariância de SHA-256 (`7c1e35cf...` e `d2157744...` idênticos) sob adição pesada de comentários, tabulações/espaços internos, conversão `CRLF` e `UTF-8 BOM`, além de `0 / 12` (`0.0%`) falsos positivos em comandos reais de agentes.
  - *Negativos e refutações:* Bloqueio determinístico (`exit 1`) de deriva semântica mínima (`* 2` -> `+ 2`, `$MaxDepth = 2` -> `3`, remoção de função), sintaxe quebrada (`SYNTAX_PARSE_ERROR`), 3 formatos de caminhos externos fora da worktree (`EXTERNAL_PATH_OUTSIDE_WORKTREE`), 4 vetores de Área de Trabalho (`ANTI_DESKTOP_PATH`, `ANTI_DESKTOP_SPECIALFOLDER`, `ANTI_DESKTOP_GETFOLDERPATH`, `ANTI_DESKTOP_CMDLET_ARG`) e 3 sumidouros dinâmicos (`Invoke-Expression`, `iex`, `[ScriptBlock]::Create`), além da refutação empírica de `tree-sitter-powershell 0.26.4` como bloqueador sintático devido a `9 / 12` (`75.0%`) falsos erros em comandos válidos com `--`, `--flag=value` e tipos `.NET` aninhados `[Outer+Inner]`.

### 4.3. Suíte 06 — `s06_arch_boundaries_py_ts_rust`
- **Versões exatas medidas e verificadas:** `Python 3.14.7`, `import-linter 2.17` (`grimp 3.20`), `tach 0.35.3`, `Node.js v26.12.1`, `dependency-cruiser 18.9.0`, `typescript 6.0.3` (funcional) vs `typescript 7.0.2` (armadilha), `opengrep 2.1.0`, `cargo 1.97.1` / `rustc 1.97.1` e `cargo-deny 0.22.3`.
- **Latências reais em milissegundos:** Todos os 12 cenários cronometrados individualmente entre `60.04 ms` (`cargo check` ciclo) e `768.11 ms` (`depcruise` invasão + ciclo ESM), com `total_benchmark_wall_ms = 10418.91 ms`, idênticos a `metrics/06-arch-boundaries-py-ts-rust-opengrep.json`.
- **Separação casos positivos vs negativos e achados adversariais:**
  - *Positivos (`01` a `04`):* Arquitetura limpa `infra -> application -> domain` aprovada (`exit 0`) em Python (`lint-imports` `360.09 ms`, `tach` `665.13 ms`), TypeScript ESM com aliases (`depcruise` `687.43 ms`), Rust workspace (`cargo check` `398.45 ms`, `cargo-deny` `243.07 ms`) e `opengrep` (`335.93 ms`).
  - *Negativos e armadilhas Windows/fail-open (`05` a `12`):* (a) fecho transitivo em pacote não declarado `unlisted_bridge` bloqueado por `import-linter` (`exit 1`, `300.71 ms`), mas ignorado por `tach` padrão (`exit 0`); (b) falso-negativo silencioso (`0 modules cruised`, `exit 0`) de `dependency-cruiser 18.9.0` quando pareado com `typescript@7.0.2`, corrigido ao fixar `typescript@6.0.3` (`exit 3`); (c) evasão por caixa mista NTFS (`../Infra/SECRET_ENV.js` gerando vértice fantasma e `exit 0` na regra padrão), bloqueada com regex inline `^(?i:src/(application|infra)/)` (`exit 1`, `594.75 ms`); (d) falha de `tomllib` no `import-linter` sob `UTF-8 BOM` em `pyproject.toml` (`exit 1`) versus tolerância de `tach`, `cargo-deny` e `opengrep`; (e) fail-open de `opengrep` em pastas ignoradas pelo Git sem `--no-git-ignore` (`nothing to scan`, `exit 0`), corrigido com `--no-git-ignore` (`exit 1`).

---

## 5. Comando de Reprodução do Validador Transversal

A partir da raiz da worktree ou de `benchmarks/lulaby-adr-tests`:

```powershell
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe .\benchmarks\lulaby-adr-tests\shared\verify_squad_b.py
```

`nmem-skill-used: epistemic-marking`
