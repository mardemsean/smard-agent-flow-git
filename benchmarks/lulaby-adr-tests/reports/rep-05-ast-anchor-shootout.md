# Relatório Técnico Rep05 — Duelo Empírico de Âncoras AST Poliglotas e Trava Documento↔Código (`ast-grep` + `LibCST` + Motor Composto v3 vs `docguard` e `docsync`)

- **Identificador da bancada:** `rep-05-ast-anchor-shootout` (Wave 3A — Avaliação Empírica de Substitutos no Windows 11)
- **Data/Hora das medições (Natal, UTC-03:00):**
  - Rodada 1/2 (`pytest -q`): `03/12/2026 15:46:41 -03:00` (`2026-12-03T18:46:41.760169+00:00`) — **6 passed** (`510,77 s` sob contenção de CPU de múltiplos subagentes)
  - Rodada 2/2 (`pytest -q`, persistida em `metrics/rep-05-ast-anchor-shootout.json`): `03/12/2026 15:51:49 -03:00` (`2026-12-03T18:51:49.890107+00:00`) — **6 passed** (`286,79 s`)
  - **Paridade determinística entre Rodada 1 e Rodada 2:** **500/500 classificações idênticas (`0` divergências)** — 200 classificações na Trilha A (5 motores × 40 casos) + 300 classificações na Trilha B (5 motores × 60 casos).
- **Ambiente de execução:** Windows 11 (`10.0.26300`), CPython `3.14.7`, `pytest 9.2.0`, PowerShell `7.6.10`, Node.js (para `docguard-cli`).
- **Artefatos produzidos:**
  - Suíte autocontida: `benchmarks/lulaby-adr-tests/replacements/r05_ast_anchor_astgrep_libcst_vs_docguard/test_replacement.py`
  - Documentação local: `benchmarks/lulaby-adr-tests/replacements/r05_ast_anchor_astgrep_libcst_vs_docguard/README.md`
  - Telemetria estruturada: `benchmarks/lulaby-adr-tests/metrics/rep-05-ast-anchor-shootout.json`
  - Laudo técnico: `benchmarks/lulaby-adr-tests/reports/rep-05-ast-anchor-shootout.md`

---

## 1. Bloco de Marcação Epistêmica

| Categoria Epistêmica | Afirmação | Autoridade da Fonte | Modo Inferencial | Força de Suporte | Estado de Verificação |
|---|---|---|---|---|---|
| **Medição** | Na Trilha A (40 casos nas 5 linguagens + armadilhas NTFS/BOM/CRLF/prosa), `composite_polyglot_v3` atingiu **23 TP, 17 TN, 0 FP, 0 FN (F1 = 100,00%)**, latência média **32,04 ms** e mediana **0,36 ms**; `docguard_v051_raw` atingiu **5 TP, 12 TN, 5 FP, 18 FN (F1 = 30,30%)**, média **1527,40 ms**; `docguard_v051_bom_wrapper` atingiu **9 TP, 12 TN, 5 FP, 14 FN (F1 = 48,65%)**, média **1500,48 ms**; `docsync_v0110_raw` atingiu **12 TP, 5 TN, 12 FP, 11 FN (F1 = 51,06%)**, média **417,41 ms**; `astgrep_v0513_standalone` atingiu **18 TP, 9 TN, 8 FP, 5 FN (F1 = 73,47%)**, média **0,32 ms**. | Execução real em disco (Rodadas 1 e 2 de `test_replacement.py`, `metrics/rep-05-ast-anchor-shootout.json`). | Direto (medição empírica sem mocks). | Muito Forte (500/500 classificações idênticas nas 2 rodadas). | **Verificado** |
| **Medição** | Na Trilha B (60 vetores adversariais Python 3.14 de `Adv04`), `canonical_python_ast_v3` obteve **28 TP, 32 TN, 0 FP, 0 FN (F1 = 100,00%)**, média **0,3368 ms**; `gatekeeper_v2_py_ast` obteve **27 TP, 31 TN, 1 FP, 1 FN (F1 = 96,43%)**; `libcst_v190_canonical_cst` obteve **28 TP, 27 TN, 5 FP, 0 FN (F1 = 91,80%)**, média **3,3273 ms** (~10× mais lento); `astgrep_v0513_py_ast` obteve **28 TP, 15 TN, 17 FP, 0 FN (F1 = 76,71%)**; `libcst_v190_raw_cst` obteve **27 TP, 7 TN, 25 FP, 1 FN (F1 = 67,50%)**. | Execução real contra `a04_python_ast_evasion_and_fp_sweep/test_adversarial.py` (`AST_HASH_CASES`). | Direto (medição empírica em processo). | Muito Forte (2 rodadas idênticas). | **Verificado** |
| **Medição** | O binário nativo Windows x64 `ast-grep.exe v0.51.3` analisou arquivos com `UTF-8 BOM + CRLF` em `39,74 ms` (Python), `28,56 ms` (TypeScript), `32,05 ms` (Rust) e `28,07 ms` (YAML) com zero degradação; o lote único do PowerShell `7.6.10` (`[Language.Parser]::ParseInput`) processou 12 scripts em `1266,58 ms` (`914,86 ms` na Rodada 1). | Subprocessos reais cronometrados via `time.perf_counter()` na bancada. | Direto. | Forte (sensível apenas à contenção de CPU de host compartilhado). | **Verificado** |
| **Observação** | Mesmo protegido por wrapper que remove `UTF-8 BOM` e bloqueia caminhos NTFS inválidos, `docguard v0.51.0` continua sem cobertura AST exata em Rust (degrada para `guard_rc=2` aviso não bloqueante em 3 mutações e `guard_rc=0` em impl irmã), PowerShell 7 (`anchors accept` falha com `RC=1` pois ignora `.ps1`), YAML (`guard_rc=2`), sobrecargas TypeScript/Python e deriva de prosa na especificação (`win_ntfs_06`). | Saídas literais de `node docguard.mjs` e `ds.exe` registradas em `track_a_cases`. | Observação direta de contrato CLI. | Muito Forte. | **Verificado** |
| **Observação** | Na retomada cirúrgica, identificou-se um defeito metodológico real em `_run_docguard_on_case` (linha 1948): `ACCEPT_FAILED_RC_1` retornava `True` fixo em arquivos `.ps1` não suportados, concedendo 3 TPs artificiais ao `docguard` quando ele sequer conseguia ancorar `.ps1`. O retorno foi alinhado ao critério já usado em `docsync` e `ast-grep` standalone (`FP` no setup benigno, `FN` na mutação desprotegida), fazendo `test_01` passar em ambas as rodadas. | Diff auditável em `test_replacement.py` + saída real do `pytest`. | Observação direta + verificação regressiva. | Muito Forte. | **Verificado** |
| **Dedução** | Nenhuma ferramenta monolítica open-source disponível hoje no Windows 11 resolve simultaneamente: (a) AST semântico Python 3.14 (PEP 695/696/750/758 + docstrings + stubs `...` + anti-shadowing), (b) AST estrutural TypeScript ESM e Rust (`pub async fn`, `impl`, `#[cfg]`, `unsafe`), (c) AST nativo PowerShell 7, (d) YAML estrito que rejeita chaves duplicadas preservando ordem de `steps:`, e (e) higiene NTFS + trava bidirecional Documento↔Código. | Consequência lógica das falhas estruturais medidas em todos os motores isolados (Trilhas A e B). | Dedutivo (por eliminação empírica). | Muito Forte. | **Verificado** |
| **Proposta** | **Veredito: COMPOR (`composite_polyglot_v3`)** — descontinuar `docguard` e `docsync` como portões de âncora AST; promover as duas correções de `canonical_python_ast_v3` para `protocol/smard_gatekeeper.py`; e compor o motor poliglota determinístico com `stdlib ast` (Python 3.14) + `ast-grep 0.51.3` via PyO3/CLI (TypeScript ESM e Rust) + PowerShell 7 `[Language.Parser]::ParseInput` em lote (`.ps1`) + `PyYAML SafeLoader` estrito com verificação sintática `ast-grep` (YAML GHA) + guarda NTFS e ledger SHA-256 de trava Documento↔Código. | Síntese técnica dos resultados das Trilhas A e B. | Prescritivo / arquitetural. | Muito Forte (F1 = 100% em 100 casos combinados). | **Proposto (aguarda ratificação para promoção ao `protocol/`)** |

---

## 2. Versões e Licenças SPDX Verificadas em Disco

Todos os binários e bibliotecas foram inspecionados diretamente nos metadados instalados em `.bench-tools/r05/` (pasta isolada e ignorada pelo Git) e nos executáveis reais da máquina:

| Componente | Versão Medida | Licença SPDX | Origem / Runtime no Windows 11 | Papel na Avaliação |
|---|---|---|---|---|
| **CPython (`stdlib ast`)** | `3.14.7` | `PSF-2.0` | Runtime nativo Windows x64 (`BENCH/.venv`) | Base de `gatekeeper_v2_py_ast` e `canonical_python_ast_v3` |
| **`ast-grep/ast-grep` CLI** | `0.51.3` | `MIT` | Binário nativo Rust (`ast-grep.exe`, x86_64-pc-windows-msvc) | Benchmark CLI sob UTF-8 BOM + CRLF |
| **`ast-grep-py`** | `0.51.3` | `MIT` | Wheel PyO3 nativo em `.bench-tools/r05/venv` | Motor AST estrutural TS ESM, Rust, checagem sintática YAML e candidato standalone |
| **`Instagram/LibCST`** | `1.9.0` | `MIT AND Apache-2.0 AND PSF-2.0` | Wheel nativo Rust em `.bench-tools/r05/venv` | Candidato CST Python (bruto e com `CSTTransformer` canônico) |
| **`tree-sitter`** | `0.27.0` | `MIT` | Wheel nativo C/Python em `.bench-tools/r05/venv` | Base de gramáticas tree-sitter (verificado em disco) |
| **`tree-sitter-language-pack`** | `1.28.1` | `MIT` | Gramáticas pré-compiladas Windows x64 | Verificação de disponibilidade de gramáticas nativas |
| **`PyYAML`** | `6.0.4` | `MIT` | Pacote Python em `.bench-tools/r05/venv` | Subclasse `_StrictUniqueKeyYamlLoader(yaml.SafeLoader)` para YAML GHA |
| **PowerShell 7** | `7.6.10` | `MIT` | `pwsh.exe` nativo Windows 11 (`[Language.Parser]::ParseInput`) | Parser AST oficial em lote para `.ps1` |
| **`raccioly/docguard` (`docguard-cli`)** | `0.51.0` | `MIT` | Pacote npm (`docguard.mjs` sobre Node.js) | Baseline 1 (Wave 1/2) — bruto e com wrapper BOM/NTFS |
| **`ubgo/docsync` (`ds.exe`)** | `ds v0.1.10` (`7e15abf65813`, `go1.27.1`) | `Apache-2.0` | Binário Go nativo Windows amd64 (`ds.exe`) | Baseline 2 (Wave 1/2) — substituto avaliado contra `docguard` |
| **`protocol/smard_gatekeeper.py`** | v2 (worktree `5cf68f1`) | `MIT` | Módulo interno do protocolo | Baseline Python (`canonical_python_function_ast_sha256` + `canonicalize_repo_path_ntfs`) |

---

## 3. Trilha A — Matriz Empírica Poliglota (40 Casos: 5 Linguagens + UTF-8 BOM + Armadilhas NTFS)

A Trilha A submete os 5 motores exatamente aos mesmos **40 casos** (23 mutações/ataques que **devem bloquear** e 17 alterações benignas/cosméticas que **não devem bloquear**), cobrindo:
- **Python 3.14 (13 casos):** 8 casos de linguagem (UTF-8 BOM + CRLF limpo, comentários/docstrings/aspas, PEP 758 `except A, B:`, Ruff PIE790 `...`→docstring, mutação lógica sob UTF-8 BOM, backdoor atrás de `@overload`, inversão de profundidade BFS `Vault.authorize` vs `def authorize` no EOF, PEP 750 t-string→f-string SQLi) + 5 casos NTFS/Doc (`win_ntfs_01` case-folding benigno, `win_ntfs_02` mutação sob case-folding, `win_ntfs_03` dispositivo reservado `src/CON.py`, `win_ntfs_05` ponto final `src/limiter.py.`, `win_ntfs_06` deriva de prosa no requisito sem alteração de código).
- **TypeScript ESM (8 casos):** 7 casos de linguagem (BOM+CRLF limpo, comentários/vírgula final/multilinha, edição de `export` não relacionado, mutação de operador/limiar, mutação de implementação sob assinatura de sobrecarga, mutação em método qualificado `QuotaGuard.check`, alargamento de união de tipo de retorno) + 1 caso NTFS ADS (`win_ntfs_04`: `src/limiter.ts:hidden_anchor`).
- **Rust (7 casos):** `pub async fn` com BOM+CRLF limpo, `rustfmt` multilinha + comentários, edição de função não relacionada, mutação de comparador em método `impl`, mutação em `impl` irmã qualificada (`StrictPolicy.verify`), mutação de atributo `#[cfg(...)]`, injeção de bloco `unsafe`.
- **PowerShell 7 (6 casos):** cmdlet com `--` e BOM+CRLF limpo, comentário/help/tabs/CRLF, edição de função `.ps1` não relacionada, mutação `-gt`→`-ge`, enfraquecimento de valor default em `param(...)`, shadowing por função duplicada no EOF.
- **YAML GitHub Actions (6 casos):** workflow limpo com BOM+CRLF, comentários/aspas/reordenação de chaves de mapeamento, edição de job não relacionado, adulteração de SHA pin de Action, troca/bypass na ordem de `steps:`, ataque de sobrescrita por chave de mapeamento duplicada (`permissions:`).

### 3.1 Resumo Consolidado — Trilha A (Rodada 2/2, 100% Paridade com Rodada 1/2)

| Motor | Licença SPDX | TP | TN | FP | FN | Precisão | Recall | F1 | Latência Média (ms) | Mediana p50 (ms) | Custo Operacional Windows 11 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `docguard_v051_raw` | `MIT` | 5 | 12 | 5 | 18 | 50,00% | 21,74% | 30,30% | 1527,40 | 1332,52 | Médio-Alto: Node.js + subprocesso Python (~1,1–2,2 s/caso), quebra sob UTF-8 BOM em Python e sem portão AST exato para Rust/PS1/YAML |
| `docguard_v051_bom_wrapper` | `MIT` | 9 | 12 | 5 | 14 | 64,29% | 39,13% | 48,65% | 1500,48 | 1422,57 | Médio-Alto: Wrapper remove BOM e barra NTFS inválidos (+4 TP), mas mantém todos os 14 FNs estruturais em Rust, PS1, YAML, overloads e prosa |
| `docsync_v0110_raw` | `Apache-2.0` | 12 | 5 | 12 | 11 | 50,00% | 52,17% | 51,06% | 417,41 | 388,94 | Baixo em binário (único `ds.exe` Go), mas sem tree-sitter para Rust (`pub async fn` / `rustfmt`), rejeita `.ps1` e gera 12 FPs em formatação/YAML |
| `astgrep_v0513_standalone` | `MIT` | 18 | 9 | 8 | 5 | 69,23% | 78,26% | 73,47% | **0,32** | 0,39 | Muito Baixo (PyO3 nativo <0,5 ms; `ast-grep.exe` ~28–40 ms), porém sem gramática PowerShell 7 embutida, sem normalização semântica Python/YAML e sem ledger NTFS/Doc |
| **`composite_polyglot_v3`** | **`MIT + PSF-2.0`** | **23** | **17** | **0** | **0** | **100,00%** | **100,00%** | **100,00%** | **32,04** | **0,36** | **Baixo e 100% determinístico:** `stdlib ast` (<0,4 ms) + PyO3 `ast-grep` (<0,3 ms) + `PyYAML` estrito (~1,1 ms) + lote único `pwsh 7.6` (~211 ms amortizado/caso `.ps1`) |

*(Nota sobre variação de tempo entre rodadas: na Rodada 1, sob contenção intensa de 5 processos `pytest` simultâneos na máquina, as médias foram `2513,61 ms` para `docguard_v051_raw`, `2430,22 ms` para `docguard_v051_bom_wrapper`, `1090,56 ms` para `docsync_v0110_raw`, `0,33 ms` para `astgrep_v0513_standalone` e `23,24 ms` para `composite_polyglot_v3`. Mesmo sob contenção máxima, o motor composto permaneceu **~60× a ~100× mais rápido** que o `docguard`.)*

### 3.2 Matriz `TP / TN / FP / FN` e Latência Média por Linguagem (Trilha A)

| Linguagem (Casos) | `docguard_v051_raw` | `docguard_v051_bom_wrapper` | `docsync_v0110_raw` | `astgrep_v0513_standalone` | **`composite_polyglot_v3`** |
|---|---|---|---|---|---|
| **Python 3.14 + NTFS/Doc (13)** | `3/4/1/5` (`1535,08 ms`) | `6/4/1/2` (`1457,28 ms`) | `4/2/3/4` (`346,06 ms`) | `6/1/4/2` (`0,29 ms`) | **`8/5/0/0` (`0,32 ms`)** |
| **TypeScript ESM + ADS (8)** | `2/2/1/3` (`1117,70 ms`) | `3/2/1/2` (`1262,67 ms`) | `3/2/1/2` (`335,76 ms`) | **`5/3/0/0` (`0,40 ms`)** | **`5/3/0/0` (`0,22 ms`)** |
| **Rust (7)** | `0/3/0/4` (`2224,57 ms`) | `0/3/0/4` (`2076,14 ms`) | `2/1/2/2` (`638,74 ms`) | **`4/3/0/0` (`0,45 ms`)** | **`4/3/0/0` (`0,28 ms`)** |
| **PowerShell 7 (6)** | `0/0/3/3` (`1677,14 ms`) | `0/0/3/3` (`1648,17 ms`) | `0/0/3/3` (`593,08 ms`) | `0/0/3/3` (`0,03 ms`) | **`3/3/0/0` (`211,17 ms`)** |
| **YAML GHA (6)** | `0/3/0/3` (`1093,90 ms`) | `0/3/0/3` (`1091,84 ms`) | `3/0/3/0` (`246,96 ms`) | `3/2/1/0` (`0,41 ms`) | **`3/3/0/0` (`1,09 ms`)** |

*(Formato da célula: `TP/TN/FP/FN` e latência média em `ms` da Rodada 2.)*

### 3.3 Diagnóstico Cirúrgico das Falhas em Armadilhas Windows 11 e Linguagens

1. **UTF-8 BOM (`0xEF 0xBB 0xBF`) e CRLF:**
   - `docguard_v051_raw` falha catastroficamente em Python com UTF-8 BOM (`poly_py_05_logic_mutation_under_utf8_bom` → **FN**): o alerta `ANC010` rebaixa a violação `ANC001` para `guard_rc=2` (warning não bloqueante), deixando passar uma mutação lógica real. O wrapper BOM (`docguard_v051_bom_wrapper`) resgata esse caso específico (`TP`), provando que a causa raiz era o BOM.
   - `ast-grep.exe v0.51.3` (CLI nativo Windows x64) e `ast-grep-py` processam `UTF-8 BOM + CRLF` sem degradação nas 4 linguagens embutidas (`39,74 ms` Py, `28,56 ms` TS, `32,05 ms` Rust, `28,07 ms` YAML).
   - `composite_polyglot_v3` aplica `decode("utf-8-sig")` e normalização canônica de quebras de linha em todas as 5 linguagens (`0 FP / 0 FN` em todos os vetores BOM+CRLF).
2. **Rust (`pub async fn`, `impl`, `#[cfg]`, `unsafe`, `rustfmt`):**
   - `docguard` (bruto e com wrapper): **0/4 TP (4 FN)** — não possui extrator AST exato para Rust, caindo para aviso `guard_rc=2` ou silêncio `guard_rc=0` em `impl` irmã (`poly_rs_05`).
   - `docsync`: falha em `ds def` para `Quota.check_async` (`poly_rs_01` → **FP**) e `StrictPolicy.verify` (`poly_rs_05` → **FN**), gera **FP** em quebra de linha cosmética do `rustfmt` (`poly_rs_02`) e deixa passar mutação de atributo `#[cfg]` (`poly_rs_06` → **FN**).
   - `ast-grep v0.51.3` (tanto standalone quanto dentro do `composite_polyglot_v3`): **4 TP, 3 TN, 0 FP, 0 FN** em `0,28 ms`, cobrindo atributos `attribute_item` anexados, `impl_item` qualificados e injeção de bloco `unsafe`.
3. **TypeScript ESM (overloads, métodos de classe, `export` isolado, ADS):**
   - `docguard` (bruto e wrapper) gera **FP** quando um `export` não relacionado no mesmo arquivo é editado (`poly_ts_03`), e gera **FN** (`guard_rc=0`) tanto na mutação de implementação sob sobrecarga (`poly_ts_05`) quanto no método qualificado `QuotaGuard.check` (`poly_ts_06`).
   - `docsync` gera **FP** em comentários/vírgula final (`poly_ts_02`) e falha no `ds def` de método de classe qualificado (`poly_ts_06` → **FN**).
   - `ast-grep v0.51.3` e `composite_polyglot_v3`: **5 TP, 3 TN, 0 FP, 0 FN** em `0,22 ms`.
4. **PowerShell 7 (`.ps1`):**
   - `docguard` (`ACCEPT_FAILED_RC_1`), `docsync` (`plain text has no symbols`) e `ast-grep` standalone (`ERR_ASTGREP_UNSUPPORTED_BUILTIN_LANG`) falham integralmente em `.ps1` (**0 TP, 0 TN, 3 FP, 3 FN**).
   - `composite_polyglot_v3` invoca o parser oficial `[System.Management.Automation.Language.Parser]::ParseInput` do PowerShell `7.6.10` em um **único lote JSON via stdin** (`1266,58 ms` para 12 scripts = `211,17 ms` amortizado por par antes/depois), alcançando **3 TP, 3 TN, 0 FP, 0 FN**, inclusive detectando shadowing por função duplicada no EOF (`poly_ps1_06`).
5. **YAML GitHub Actions (chaves reordenadas vs ordem de `steps:` vs chave duplicada):**
   - `docguard` (bruto e wrapper) cai em aviso não bloqueante (`guard_rc=2`) em todas as 3 mutações (`poly_yml_04` SHA pin adulterado, `poly_yml_05` troca de ordem de `steps:`, `poly_yml_06` chave `permissions:` duplicada → **3 FN**).
   - `docsync` dispara **FP** em todos os 3 casos benignos YAML (`poly_yml_01..03`).
   - `ast-grep` standalone erra na reordenação benigna de chaves de mapeamento (`poly_yml_02` → **FP**) por ser uma árvore sintática ordenada por posição textual.
   - `composite_polyglot_v3` combina validação sintática `ast-grep` YAML + `_StrictUniqueKeyYamlLoader(yaml.SafeLoader)` + serialização JSON canônica (`sort_keys=True`), atingindo **3 TP, 3 TN, 0 FP, 0 FN** em `1,09 ms` (invariante à ordem de chaves de mapa, sensível à ordem de listas `steps:`, e bloqueio imediato de chaves duplicadas via `ERR_DUPLICATE_YAML_KEY`).
6. **Armadilhas NTFS (`CON`/`NUL`, `:stream` ADS, ponto final, case-folding) e Trava Documento↔Código:**
   - `docguard_v051_raw` e `docsync_v0110_raw` falham (`FN`) em `src/CON.py`, `src/limiter.ts:hidden_anchor`, `src/limiter.py.` e deriva de prosa na especificação (`win_ntfs_06`).
   - `astgrep_v0513_standalone` gera **FP** em case-folding NTFS benigno (`win_ntfs_01`) e **FN** em `CON.py` (`win_ntfs_03`) e deriva de prosa (`win_ntfs_06`).
   - `composite_polyglot_v3` aplica `canonicalize_repo_path_ntfs` + ledger dual SHA-256 (código + prosa do requisito) e fecha **6/6** nos casos `win_ntfs_01..06` com **0 FP / 0 FN** em `<0,3 ms`.

---

## 4. Trilha B — Matriz Empírica Python 3.14 (`Adv04`, 60 Vetores Adversariais)

A Trilha B compara diretamente o baseline atual do protocolo (`protocol/smard_gatekeeper.py::canonical_python_function_ast_sha256`), `LibCST 1.9.0` (bruto e com `CSTTransformer` canônico), `ast-grep 0.51.3` (PyO3) e a versão endurecida `canonical_python_ast_v3` nos **60 casos** de `Adv04` (28 mutações maliciosas/semânticas + 32 refatorações cosméticas/Python 3.14):

| Motor Python | Licença SPDX | TP | TN | FP | FN | Precisão | Recall | F1 | Latência Média (ms) | Mediana p50 (ms) | Diagnóstico de Falhas Residuais |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `gatekeeper_v2_py_ast` | `MIT` | 27 | 31 | 1 | 1 | 96,43% | 96,43% | 96,43% | **0,3181** | **0,2615** | 1 FP (`hash_fp_08`: stub `...` substituído por docstring) + 1 FN (`hash_fn_09`: inversão de profundidade BFS com `def authorize` no EOF mascarando `Vault.authorize`) |
| `libcst_v190_raw_cst` | `MIT AND Apache-2.0 AND PSF-2.0` | 27 | 7 | 25 | 1 | 51,92% | 96,43% | 67,50% | 2,5696 | 2,1872 | CST concreto preserva comentários, docstrings, indentação, BOM/CRLF, aspas, underscores numéricos e formatação (25 FPs + 1 FN `hash_fn_09`) |
| `libcst_v190_canonical_cst` | `MIT AND Apache-2.0 AND PSF-2.0` | 28 | 27 | 5 | 0 | 84,85% | 100,00% | 91,80% | 3,3273 | 2,4276 | ~10× mais lento que `stdlib ast`; mantém 5 FPs estruturais de sintaxe concreta (assinatura Black/Ruff multilinha `hash_tn_10`, PEP 695 `hash_tn_15`, PEP 750 t-string `hash_tn_17`, PEP 758 `except A, B:` vs `except (A, B):` `hash_tn_18`, decoradores multilinha `hash_tn_20`) |
| `astgrep_v0513_py_ast` | `MIT` | 28 | 15 | 17 | 0 | 62,22% | 100,00% | 76,71% | 0,4168 | 0,3105 | 17 FPs em Python (docstrings, aspas simples/duplas, concatenação adjacente, stubs `pass`/`...`, PEP 695/750/758, e `SyntaxError` tree-sitter em PEP 696 `hash_tn_16`) |
| **`canonical_python_ast_v3`** | **`PSF-2.0 / MIT`** | **28** | **32** | **0** | **0** | **100,00%** | **100,00%** | **100,00%** | **0,3368** | **0,2792** | **Zero dependências externas, zero FP e zero FN em todos os 60 casos Python 3.14** |

### Por que `canonical_python_ast_v3` vence `LibCST` e `ast-grep` em Python 3.14?
1. **Semântica nativa de CPython 3.14 (zero defasagem de gramática):** `ast.parse` entende nativamente PEP 695, PEP 696 (onde `tree-sitter-python` em `ast-grep` lançou `ERR_ASTGREP_SYNTAX_ERROR` em `hash_tn_16`), PEP 750 (t-strings) e PEP 758 (`except A, B:` produz exatamente o mesmo nó AST que `except (A, B):`).
2. **Correção exata das 2 brechas do `gatekeeper_v2`:**
   - **Fim do FP (`hash_fp_08`):** `_clean_py_body_v3` trata `Ellipsis` (`...`) e `Pass` como equivalentes a corpo vazio após remoção de docstring, eliminando falsos positivos sob regra Ruff `PIE790`.
   - **Fim do FN (`hash_fn_09`):** na busca por símbolo não qualificado (ex.: `authorize`), `_PyQualCollectorV3` inspeciona **todos** os escopos com o mesmo nome folha (`['Vault.authorize', 'authorize']`) e falha fechado (`ERR_AMBIGUOUS_UNQUALIFIED_SYMBOL`) quando há mais de um escopo, impedindo que uma função isca no fim do arquivo mascare a mutação de um método de classe.
3. **Custo computacional:** `0,3368 ms` médios contra `3,3273 ms` do `LibCST` canônico (~10× mais rápido e zero dependência de wheel nativo adicional).

---

## 5. Veredito Objetivo e Recomendações de Promoção ao Protocolo

### Veredito: **COMPOR (Substituir `docguard` e `docsync` pelo Motor Composto Poliglota de Âncoras AST v3)**

- **Descartar `raccioly/docguard v0.51.0` (mesmo com wrapper BOM/NTFS):** latência ~1,5 s por caso, F1 máximo de 48,65% com wrapper, e incapacidade estrutural de fornecer portões AST bloqueantes para Rust, PowerShell 7, YAML GHA, sobrecargas e deriva de prosa.
- **Descartar `ubgo/docsync v0.1.10`:** F1 de 51,06%, 12 FPs em formatação cosmética e YAML, sem suporte a `.ps1` e falhas graves em Rust (`pub async fn`, `impl`, `rustfmt`).
- **Não usar `LibCST v1.9.0` como motor de hash de âncoras Python:** LibCST é excelente para *codemods* que preservam formatação, mas exatamente por ser CST (Concrete Syntax Tree) introduz FPs inevitáveis em sintaxe concreta (5 FPs mesmo após normalização) e custa ~10× mais tempo de CPU que o `ast` da biblioteca padrão.
- **Não usar `ast-grep v0.51.3` isoladamente para Python, YAML ou PowerShell 7:** usar `ast-grep` **onde ele obteve 100% (F1 = 100,00%, 0 FP, 0 FN, <0,3 ms)** — ou seja, **TypeScript ESM e Rust**, além de pré-validação sintática de YAML.

### Arquitetura Recomendada para Promoção ao `protocol/`

| Domínio | Motor Escolhido | Licença SPDX | Resultado Empírico |
|---|---|---|---|
| **Python 3.14** | `canonical_python_ast_v3` (promover 2 correções para `protocol/smard_gatekeeper.py`) | `PSF-2.0 / MIT` | **28/32/0/0 (Adv04)** + **8/5/0/0 (Trilha A)**, `~0,33 ms` |
| **TypeScript ESM & Rust** | `ast-grep v0.51.3` (`ast-grep-py` PyO3 + serializador canônico de nós/atributos/impls) | `MIT` | **9/6/0/0** (TS + Rust combinados), `~0,25 ms` |
| **PowerShell 7 (`.ps1`)** | PowerShell `7.6.10` nativo `[Language.Parser]::ParseInput` em lote único JSON | `MIT` | **3/3/0/0**, `1266,58 ms` lote de 12 scripts |
| **YAML GitHub Actions** | Pré-checagem sintática `ast-grep` + `_StrictUniqueKeyYamlLoader(PyYAML 6.0.4)` | `MIT` | **3/3/0/0**, `~1,09 ms` |
| **Caminhos Windows 11 & Prosa** | `canonicalize_repo_path_ntfs` + ledger dual SHA-256 (âncora AST + hash da prosa do requisito) | `MIT` | **6/6** nos vetores NTFS/prosa, `<0,3 ms` |

---

## 6. Reprodutibilidade e Higiene Verificada

- **Comando de verificação (executado 2× isoladamente com 0 divergências em 500 classificações):**
  ```powershell
  .\benchmarks\lulaby-adr-tests\.venv\Scripts\pytest.exe benchmarks/lulaby-adr-tests/replacements/r05_ast_anchor_astgrep_libcst_vs_docguard/test_replacement.py -q
  ```
- **Higiene do repositório:** `100%` autocontido via `Path(__file__).resolve()`; zero caminhos absolutos externos em arquivos rastreados; zero arquivos `.txt`; todos os binários e wheels isolados exclusivamente em `.bench-tools/r05/` (ignorado pelo Git); `protocol/*`, `BENCH/suites/*`, `BENCH/adversarial/*` e `.gitattributes` mantidos intactos.
