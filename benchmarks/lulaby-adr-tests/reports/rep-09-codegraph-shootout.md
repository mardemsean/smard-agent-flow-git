# Relatório Rep09 — Substitutos de Grafo de Código, Grafo de Chamadas e Indexador SCIP (`wingbox 0.19.2` vs. Candidatos Open-Source no Windows 11)

- **Identificador da rodada:** `r09_codegraph_scip_knot_vs_wingbox` (`Rep09` — Wave 3A)
- **Data/hora da medição final (Natal, UTC-03:00):** `2026-12-03 15:49 BRT` (`2026-12-03T18:49:03Z`)
- **Diretório autocontido da avaliação:** `benchmarks/lulaby-adr-tests/replacements/r09_codegraph_scip_knot_vs_wingbox/`
- **Motor composto candidato:** `benchmarks/lulaby-adr-tests/replacements/r09_codegraph_scip_knot_vs_wingbox/smard_scip_ast_selector.py`
- **Bateria reproduzível (`pytest`):** `benchmarks/lulaby-adr-tests/replacements/r09_codegraph_scip_knot_vs_wingbox/test_replacement.py`
- **Métricas estruturadas JSON:** `benchmarks/lulaby-adr-tests/metrics/rep-09-codegraph-shootout.json`
- **Ferramentas isoladas (ignoradas pelo Git):** `benchmarks/lulaby-adr-tests/.bench-tools/r09/`

---

## 1. Bloco de Marcação Epistêmica

| Dimensão Epistêmica | Classificação | Detalhamento |
| :--- | :--- | :--- |
| **Tipo de afirmação** | **Medição direta** (métricas, latências em `ms`, códigos de saída e contagens `TP/TN/FP/FN`); **Observação direta de conteúdo documentado** (inspeção de código-fonte dos pacotes instalados em `.bench-tools/r09/` e saídas JSON/S-exp); **Dedução** (análise comparativa e seleção arquitetural); **Proposta** (promoção ao protocolo) | Nenhuma métrica foi estimada ou simulada por mocks; todos os 8 motores foram executados contra arquivos reais em NTFS no Windows 11 |
| **Autoridade da fonte** | **Primária direta** | Execução real em `Windows 11 (10.0.26300)` com `CPython 3.14.7`, `pytest 9.2.0` e binários verificados por `SHA-256` em `.bench-tools/r09/` |
| **Modo inferencial** | **Experimental controlado e dedutivo** | Os 8 motores foram submetidos exatamente aos mesmos `49` vetores (`11` positivos + `38` negativos), cobrindo as falhas das ondas `s10` e `Adv10`, armadilhas NTFS do Windows 11 e vetor inédito de chamada encadeada resolvida por compilador |
| **Força de suporte** | **Muito alta** | Dupla execução consecutiva de `pytest` (`8 passed` em `122.47 s` e `8 passed` em `111.26 s`, `0 failed`) com paridade 100% em todos os contadores `TP/TN/FP/FN` e listas de falhas, além de `Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` com `exit 0` |
| **Estado de verificação** | **Corroborado em execução local** | Ratificação final de promoção ao protocolo reservada ao operador |

---

## 2. Catálogo de Candidatos, Versões Exatas, Licenças SPDX e Triagem Primária

Todos os candidatos instalados foram isolados em `benchmarks/lulaby-adr-tests/.bench-tools/r09/` (fora do rastreamento Git). As licenças SPDX, versões e hashes `SHA-256` foram verificados diretamente em disco nos artefatos instalados (**Medição direta**).

### 2.1 Motores Executados na Bancada Windows 11

| Candidato / Componente | Versão Exata | Licença SPDX | Empacotamento / Origem no Windows 11 | Tamanho e `SHA-256` Verificados em Disco |
| :--- | :---: | :---: | :--- | :--- |
| **Original:** `aileron-tech/wingbox` | `0.19.2` | `MIT` | Python wheel (`tree-sitter 0.25.2`) em `.bench-tools/r09/venv` | `wingbox.exe`: `46.080 B` (`ADC212E2...D9E1`) |
| **Guarda sobre original:** `wingbox 0.19.2` + `run_wingbox_hardened_guard` | `0.19.2` + wrapper local | `MIT` | Staging efêmero com remoção de BOM, `.git` isolado, filtro `CON`/`NUL`, sanitização e `ty` opcional | Mesmo executável `wingbox.exe` + `ty.exe` |
| **Candidato 1:** `@sourcegraph/scip-python` | `0.6.8` | `MIT` | npm em `.bench-tools/r09/node/node_modules/@sourcegraph/scip-python` | `package.json`: `"version": "0.6.8"`, `"license": "MIT"` |
| **Candidato 2:** `Anandb71/arbor` | `3.1.1` | `MIT` | Binário nativo Rust Windows `x86_64` | Zip `7.727.804 B` (`8BC37799...0CF49`); `arbor.exe` `33.234.944 B` (`C8F5B122...8ED4`) |
| **Candidato 3:** `Graphicle-AI/graphicle` | `0.1.22` | `Apache-2.0` | Binário nativo Rust Windows `x86_64` MSVC (`graphicle-graph.exe`) | Zip `72.401.059 B` (`92B6D8D5...284C`); `graphicle-graph.exe` `139.442.376 B` (`9FAEBC16...3F77`) |
| **Candidato 4:** `yamadashy/repomix` | `1.19.0` | `MIT` | npm + WASM Tree-sitter em `.bench-tools/r09/node` | `package.json`: `"version": "1.19.0"`, `"license": "MIT"` |
| **Base Wave 1:** `SmardContextSelector` (`s10`) | `s10` (baseline) | Interno (stdlib) | Python `3.14.7` stdlib puro em `suites/s10_...` | Sem binários externos |
| **Vencedor Composto:** `SmardScipAstCompositeSelector` | Python `3.14.7` + `pyrefly 1.5.2` + `ty 1.1.0` | `MIT` (`pyrefly`, `ty`) + stdlib | AST endurecido + decodificador binário SCIP (`pyrefly --report-scip`) + gate rápido `ty` + PPR + `COSE_Sign1` Tag 18 | `pyrefly.exe`: `35.241.984 B` (`556D7830...1D7A`); `ty.exe`: `36.767.536 B` (`4F2FA83B...31E2`) |

### 2.2 Candidatos Desqualificados na Pesquisa Primária (Sem Execução Viável no Windows 11)

- **`raultov/knot` (`v1.16.2`, SPDX: `MIT`, Rust):** desqualificado na triagem primária por **não disponibilizar binário Windows `x86_64`** nos releases oficiais (apenas Linux/macOS) e exigir daemons externos pesados (**Qdrant + Neo4j**) para construção e consulta do grafo de código, violando o requisito de baixa fricção operacional e ausência de serviços residentes no Windows 11. (**Observação direta de conteúdo documentado**).
- **`nuanced-dev/nuanced-py` (SPDX: `MIT`):** repositório **arquivado oficialmente em 2025-06-26**, portanto inativo no ciclo 2025–2026. (**Observação direta de conteúdo documentado**).

---

## 3. Matriz Empírica Comparativa Sob Condições Idênticas (`49` Vetores: `11` Positivos + `38` Negativos)

Todos os números abaixo são **Medição direta** extraída da execução final validada de `metrics/rep-09-codegraph-shootout.json` (`2026-12-03T18:49:03Z`, rodada 2 de 2 idêntica em `TP/TN/FP/FN` e lista de falhas à rodada 1).

| Candidato | `TP` (/11) | `TN` (/38) | `FP` | `FN` | Precisão | Revocação | **F1** | Mediana (`ms`) | Faixa (`min`–`max ms`) | Custo Operacional Windows 11 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`smard_scip_ast_ty_composite` (VENCEDOR)** | **11** | **38** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** | **`301.84 ms`** | `289.09`–`15850.46 ms`* | **Baixo** (stdlib Python 3.14 + `pyrefly` e `ty` nativos Rust `MIT` em venv `uv`, zero daemon) |
| `wingbox_0_19_2_hardened_guard` | 6 | 38 | 0 | 5 | 1.0000 | 0.5455 | 0.7059 | `1945.16 ms` | `1716.12`–`2993.02 ms` | **Alto** (cópia completa de staging + `git init` efêmero por invocação em NTFS + spawn Python) |
| `arbor_3_1_1` | 5 | 38 | 0 | 6 | 1.0000 | 0.4545 | 0.6250 | `99.37 ms` | `73.13`–`1259.04 ms` | **Baixo** (1 binário Rust `33,2 MB`, `MIT`, zero daemon) |
| `graphicle_0_1_22` | 4 | 38 | 0 | 7 | 1.0000 | 0.3636 | 0.5333 | `380.10 ms` | `292.21`–`457.68 ms` | **Baixo** (1 binário Rust MSVC `139,4 MB`, `Apache-2.0`, zero daemon em `--code-only`) |
| `smard_ast_s10_baseline` | 6 | 32 | 6 | 5 | 0.5000 | 0.5455 | 0.5217 | `421.83 ms` | `407.19`–`12544.41 ms`* | **Muito baixo** (Python 3.14 stdlib puro, zero dependências externas) |
| `wingbox_0_19_2_raw` (Original) | 3 | 38 | 0 | 8 | 1.0000 | 0.2727 | 0.4286 | `1643.23 ms` | `922.04`–`1994.96 ms` | **Médio** (Python + 10 pacotes `tree-sitter`; lento por `multiprocessing` spawn no Windows) |
| `repomix_1_19_0` | 2 | 38 | 0 | 9 | 1.0000 | 0.1818 | 0.3077 | `1106.14 ms` | `953.38`–`1175.88 ms` | **Médio-Alto** (Node.js + 129 pacotes npm + WASM Tree-sitter) |
| `scip_python_0_6_8` | 0 | 0 | 38 | 11 | 0.0000 | 0.0000 | 0.0000 | `262.91 ms` | `234.01`–`296.16 ms` | **Inviável** (crash imediato no Windows 11 nativo antes de indexar qualquer arquivo) |

*\*Nota sobre o pico `max ms` inicial em `smard_scip_ast_ty_composite` e `smard_ast_s10_baseline`: a primeira amostra inclui a partida a frio em diretório sem `.git` sob contenção de disco/antivírus Windows; nas 3 execuções aquecidas consecutivas sobre o repositório rico (`s_rich`), `smard_scip_ast_ty_composite` estabilizou em `289–302 ms` com overlay SCIP completo do `pyrefly 1.5.2` ativo.*

---

## 4. Análise Empírica Detalhada das Falhas e Armadilhas de Windows 11

### 4.1 `@sourcegraph/scip-python 0.6.8` — Crash Fatal Imediato no Windows 11 (`test_01`)
- **Evidência direta:** ao executar `scip-python.cmd index . --project-name p` sobre um arquivo Python válido de 2 linhas, o processo encerra imediatamente com `exit != 0` e exceção `SyntaxError: Invalid regular expression: /\\/g` originada em `dist/scip-python/src/virtualenv/PythonEnvironment.ts:4` (`new RegExp(path.sep, 'g')`, onde `path.sep` no Windows é `\` sem escape).
- **Consequência:** `TP=0/11`, `TN=0/38`, `FP=38`, `FN=11`, `F1=0.0000`. Inutilizável em Windows 11 nativo sem fork/patch de upstream. (**Corroborado em execução local**).

### 4.2 `wingbox 0.19.2` Bruto vs. `wingbox 0.19.2` com Guarda Endurecida (`test_02`, `test_03`, `test_04`, `test_08`)
- **O que a guarda externa consegue remediar (`FN` cai de `8` para `5`):**
  1. Isolar o repositório em staging temporário com `git init` evita o falso-verde `:files 0` em pastas sem `.git` sob `.gitignore` pai (`test_02`);
  2. Remover `0xEF 0xBB 0xBF` antes de invocar `wingbox` elimina o erro `Invalid statement (at line 1, column 1)` em `pyproject.toml` com `UTF-8 BOM` (`test_03`);
  3. Acoplar `ty 1.1.0` detecta incompatibilidade de tipos PEP 695 entre arquivos (`fn_01`), e pós-processar o `.sexp` neutraliza controles BiDi/segredos (`fn_09_10`).
- **O que permanece estruturalmente quebrado no núcleo do `wingbox 0.19.2` (`5 FN` irredutíveis):**
  1. **`pos_04_named_setuptools_package_dir`:** `wingbox/_scripts/lang/python/roots.py:42` lê somente `package-dir.get("")` e ignora mapeamentos nomeados (`billing_core = "packages/billing_v2"`), mantendo `0` arestas de importação para `billing_core`;
  2. **`win_03_ntfs_case_folding_import_resolution`:** sob importação com caixa divergente no NTFS (`from Case_Mod.Tax_Unit import calc_vat` contra `case_mod/tax_unit.py`), `wingbox` perde a aresta entre arquivos (`:edges 0` em `test_04`);
  3. **`fn_05_novel_scip_chained_receiver_method`:** sem tipo inferido pelo compilador, não conecta `make_proc().finalize_batch()` a `domain/z_proc.py::LedgerProcessor`;
  4. **`fn_08a` e `fn_08b`:** ausência completa de ajuste a orçamento de tokens (`max_tokens=650`) e de validação de orçamento malformado (`NaN`/`Inf`/`bool`);
  5. **Custo de latência e I/O:** mediana de `1945.16 ms` (`6.4x` mais lento que a composição vencedora) devido à cópia integral do projeto para staging + `git init` + spawn Python.

### 4.3 `arbor 3.1.1` — Descoberta Empírica Crítica Sobre Heurística de Nome Simples (`test_02`, `test_03`, `test_05`, `test_08`)
- **Pontos fortes reais:** executável Rust nativo único (`33,2 MB`, `MIT`), menor latência mediana da bancada (`99.37 ms`), respeita teto `--tokens 650` e valida CLI com `clap`.
- **Limitações estruturais medidas (`6 FN` + comportamento frágil de resolução):**
  1. **Não interpreta `pyproject.toml` nem importações Python (`test_03`):** a inspeção direta de `.arbor/graph.json` confirmou **`0` arestas do tipo `imports`**. O `arbor` encontrou `execute_settlement` como chamador de `settle_invoice` exclusivamente por **casamento global de nome simples** (`confidence: 1.0`), e falhou imediatamente ao encontrar importação com alias (`from billing_core.settlement import settle_invoice as run_settle`, onde `execute_alias` ficou fora de `callers`). Em diagnóstico adicional com homônimo não importado (`unimported_decoy.py::settle_invoice`), `arbor` emitiu **aresta falsa positiva** (`confidence: 0.95`) para o módulo nunca importado (**Medição direta**).
  2. **Armadilha `.gitignore` pai (`test_02`):** sem `.git`/`pyproject.toml` local, sobe para a raiz da worktree pai e perde símbolos locais (`win_01`).
  3. **Demais `FN`s (`fn_03`, `fn_05`, `fn_06`, `fn_01`, `fn_09_10`):** perde reexportações de 2 saltos com alias (`PublicEngine -> CoreEngine`), chamadas encadeadas sem menção ao tipo (`build_processor().finalize_ledger()`), decoradores `@dataclass(frozen=True)`, erros de tipo PEP 695 entre arquivos e sanitização Trojan Unicode / segredos / `COSE_Sign1`.

### 4.4 `graphicle 0.1.22` e `repomix 1.19.0`
- **`graphicle 0.1.22` (`Apache-2.0`, `F1=0.5333`, `FN=7`, `380.10 ms`):** no modo `--code-only --no-gitignore`, supera a armadilha `.gitignore` pai e resolve `src/`, porém classifica o pacote mapeado `[tool.setuptools.package-dir]` (`billing_core`) como externo (`"external": true`), falha em barris de 2 saltos com alias, receptores encadeados SCIP, decoradores, checagem PEP 695, teto estrito de `650` tokens na consulta e sanitização/envelope de segurança.
- **`repomix 1.19.0` (`MIT`, `F1=0.3077`, `FN=9`, `1106.14 ms`):** empacotador linear de repositório (zero grafo de chamadas/importações); cai na armadilha `.gitignore` pai (`Total Files: 0 files`, `exit 0`), estoura orçamento de `650` tokens sem corte por relevância estrutural e não remove controles BiDi/Unicode Tags (`U+202E` / `U+E0000..`) nem sela proveniência `COSE_Sign1`.

### 4.5 `SmardContextSelector` (`s10` Base) vs. Composição Vencedora `SmardScipAstCompositeSelector`
- O motor base `s10` apresentou `6 FP` (`fp_06_unimported_homonym`, `fp_04_pep695_scoped_typevar` e os `4` casos de palavras-chave benignas em hashes/UUID/headers do `Adv10 FP-SCS-01`) e `5 FN` (`fn_03` barril 2 saltos com alias, `fn_05` método encadeado SCIP, `fn_06` remoção de `@dataclass`, `fn_01` ausência de gate de tipo e `fn_08b` orçamento booleano `True`), fechando com `F1=0.5217`.
- **Correção cirúrgica validada durante a retomada Rep09:** em `smard_scip_ast_selector.py::SmardScipAstCompositeSelector.check_types_fast`, detectou-se que o gate rápido `ty 1.1.0` falhava em projetos com `[tool.setuptools.package-dir]` nomeado (`billing_core = "packages/billing_v2"`), pois apenas `_run_pyrefly_scip` criava o diretório temporário de mapeamento de pacotes. Ao replicar o mapeamento efêmero seguro em `check_types_fast` (com limpeza garantida em `finally`), `ty 1.1.0` passou a resolver `billing_core.settlement` com `exit 0` (`test_03` verde).
- **Resultado da composição vencedora (`SmardScipAstCompositeSelector`):**
  - **`TP=11/11`, `TN=38/38`, `FP=0`, `FN=0`, `F1=1.0000`**;
  - Resolve `UTF-8 BOM` + `CRLF` em `pyproject.toml` e fontes Python 3.14;
  - Resolve `src/` e `[tool.setuptools.package-dir]` nomeado (importação direta e com alias), bem como cadeias de barril de 2 saltos vencendo distratores;
  - Integra arestas verificadas pelo compilador via decodificador binário SCIP sobre `pyrefly 1.5.2 --report-scip --use-ignore-files=false` (`test_05`: liga `app/workflow.py::run_flow -> domain/z_processor.py::SettlementProcessor` mesmo quando `workflow.py` jamais importa `SettlementProcessor`);
  - Isola armadilhas NTFS do Windows 11: resolve importação case-folded registrando alerta de portabilidade (`ntfs_case_folded_import`), detecta e ignora streams `:stealth_ads` sem vazar seu conteúdo via `FindFirstStreamW` (`ntfs_ads_attached_stream_ignored`) e rejeita explicitamente sementes com `:` ou nomes reservados DOS (`CON`, `NUL`, `COM1`, `AUX`);
  - Preserva decoradores (`@dataclass(frozen=True)`), isola `TypeVar` PEP 695 `[T]` e homônimos não importados (`0 FP`), valida estritamente `max_tokens` (`TokenBudgetError` para `NaN`/`Inf`/`bool`/`<0`) e sela todos os trechos em envelopes `COSE_Sign1` (RFC 9052 Tag 18) pós-sanitização Unicode e redação endurecida de segredos.

---

## 5. Verificação de Reprodutibilidade e Integridade

- **Execução 1 (`pytest` completo):** `8 passed in 122.47s (0:02:02)`, `exit 0`.
- **Execução 2 (`pytest` completo):** `8 passed in 111.26s (0:01:51)`, `exit 0`.
- **Paridade entre execuções:** `100%` idêntica em todos os contadores `(TP, TN, FP, FN, precision, recall, f1_score)` e listas de falhas de todos os `8` candidatos (`metrics/rep-09-codegraph-shootout.json`).
- **Higiene da worktree:** zero caminhos absolutos externos em `replacements/r09_codegraph_scip_knot_vs_wingbox/*.py`, zero arquivos `.txt` criados, zero binários rastreados fora de `.gitignore`.
- **Integridade do protocolo:** `pwsh -NoProfile -File protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` -> `OK_PROTOCOL_DIGESTS_VERIFIED` (`exit 0`).

---

## 6. Veredito Objetivo e Recomendações de Promoção ao Protocolo

- **Veredito:** **SUBSTITUIR / COMPOR** — descartar definitivamente `aileron-tech/wingbox 0.19.2` (mesmo com guarda endurecida) e `@sourcegraph/scip-python 0.6.8`; **adotar a composição `SmardScipAstCompositeSelector`** (AST Python 3.14 endurecido + decodificador binário SCIP sobre `pyrefly 1.5.2 --report-scip --use-ignore-files=false` + barreira rápida de tipos `ty 1.1.0 --no-respect-ignore-files` + Personalized PageRank + envelopes `COSE_Sign1` Tag 18).
- **Papel opcional secundário (`Proposta`):** `arbor 3.1.1` (`MIT`, `99.37 ms`) pode atuar apenas como utilitário auxiliar rápido de exploração poliglota (TypeScript/Rust/Go), **nunca** como fonte autoritativa de grafo de importações Python nem como barreira de segurança/contexto para LLMs.
- **O que promover ao protocolo e à suíte canônica (`Proposta`):**
  1. Promover `smard_scip_ast_selector.py` para substituir `wingbox` e atualizar `SmardContextSelector` com: (a) redator de segredos com aspas obrigatórias + whitelist de SHA-40/SHA-256/UUID/headers (`FP-SCS-01`), (b) subtração de `type_params` PEP 695 e bloqueio de homônimos não importados (`FP-SCS-02`/`FP-06`), (c) tabela transitiva de reexportação em barris com alias (`FN-SCS-01..03`), (d) preservação de decoradores (`FN-SCS-04`), (e) validação estrita `type(max_tokens) is int` (`FN-SCS-05`), (f) guardas NTFS (`CON`/`NUL`, `:stream` via `FindFirstStreamW`, alerta de case-folding) e (g) overlay SCIP do `pyrefly 1.5.2` + mapeamento efêmero de `[tool.setuptools.package-dir]` no gate `ty 1.1.0`.

`nmem-skill-used: epistemic-marking`
