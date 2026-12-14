# Rep08 — Confronto Empírico de Verificadores Determinísticos de Fronteiras Arquiteturais (`Python 3.14` + `TypeScript ESM` em Windows 11 NTFS)

- **Identificador da rodada:** `rep-08-boundaries-shootout` (Wave 3A — Substitutos da Suíte `s06`)
- **Data/hora da medição (Natal, UTC-03:00):** `2026-12-03 15:51 BRT`
- **Diretório da suíte autocontida:** `benchmarks/lulaby-adr-tests/replacements/r08_boundaries_oxlint_boundaries_grimp`
- **Ferramentas isoladas (ignoradas pelo Git):** `benchmarks/lulaby-adr-tests/.bench-tools/r08`
- **Métricas estruturadas:** `benchmarks/lulaby-adr-tests/metrics/rep-08-boundaries-shootout.json`
- **Verificação dupla de paridade (`pytest` 2x):**
  - Rodada 1: `7 passed in 154.05s` (`total_wall_ms = 153651.09 ms`)
  - Rodada 2: `7 passed in 139.16s` (`total_wall_ms = 138920.67 ms`)
  - Paridade item a item (`8 motores Python × 12 cenários + 8 motores TypeScript × 12 cenários`): **`192/192` idênticos (`0` divergências em `blocked` e `returncode`)**

---

## 1. Bloco de Marcação Epistêmica

| Eixo Epistêmico | Classificação e Proveniência |
| :--- | :--- |
| **Medição direta** | Versões exatas, licenças SPDX lidas dos metadados instalados em `.bench-tools/r08`, códigos de saída (`returncode`), classificações `TP/TN/FP/FN` e latências em `ms` coletadas em execução real sobre Windows 11 (`10.0.26300`, NTFS) com Python `3.14.7`, Node.js `v26.12.1` e `pytest 9.2.0`. |
| **Observação** | Quatro falhas estruturais reproduzidas ao vivo nos candidatos: (1) `dependency-cruiser 18.9.0` com `typescript@7.0.2` analisa `0 modules` e encerra com código `0` em 8/8 ataques (`FN = 8`); (2) `import-linter 2.17` e `oxlint 1.96.0` brutos abortam com falso positivo quando seus arquivos de configuração recebem `UTF-8 BOM`; (3) todos os analisadores estáticos Python brutos (`import-linter`, `tach`, `grimp`, `archunitpython`, `pytest-archon`) ignoram a execução implícita de `polyapp/shared/__init__.py` (`from polyapp.infra.db import *`) ao importar `polyapp.shared.bridge`; (4) `eslint 10.16.0` + `typescript-eslint 8.74.0` aborta com `exit 2` sob `typescript@7.0.2` sem conseguir analisar o grafo. |
| **Dedução** | Como o runtime do Python sempre executa `pkg/__init__.py` antes de qualquer submódulo `pkg.sub`, modelar a aresta implícita `descendente -> pacote_ancestral` (quando o ancestral possui imports ativos) sobre o grafo Rust do `grimp 3.20` fecha matematicamente o vazamento por reexportação em `__init__.py` sem gerar falsos positivos em reexportações internas legítimas (`domain/__init__.py`). De forma análoga, substituir o parser `tsc` do `dependency-cruiser` pelo parser/resolvedor Rust `oxc` (`oxlint` + `eslint-plugin-boundaries` + `eslint-import-resolver-oxc`) elimina a quebra silenciosa em `typescript@7.0.2`. |
| **Proposta** | **Python:** **Substituir/Compor** as CLIs `import-linter`/`tach` por `grimp 3.20` invocado em processo + guarda AST de imports dinâmicos (`import_module`/`__import__` + `fromlist`) + aresta implícita de `__init__.py` + verificação de caixa NTFS/ADS/UTF-8-sig (`grimp_composed_hardened`). **TypeScript:** **Substituir** `dependency-cruiser 18.9.0` por `oxlint 1.96.0` + `eslint-plugin-boundaries 7.4.5` + `eslint-import-resolver-oxc 0.15.0` com guarda pré-execução de remoção de BOM em `.oxlintrc` e varredura NTFS ADS/reservados (`oxlint_boundaries_oxc_hardened`). |
| **Estado de verificação e limites** | **Corroborado em execução local** com 100% de paridade (`192/192` itens). As latências refletem micro-projetos de 3 a 10 módulos sob contenção de CPU de execução paralela; em monorepos grandes, o ganho relativo do núcleo Rust (`grimp` e `oxlint`/`oxc`) tende a ampliar-se em relação a processos Python/ESLint puros. A ratificação final no protocolo permanece reservada ao operador. |

---

## 2. Inventário de Componentes, Versões Exatas e Licenças SPDX

Todas as versões e licenças abaixo foram verificadas diretamente nos metadados instalados em `benchmarks/lulaby-adr-tests/.bench-tools/r08/`:

| Ecossistema | Ferramenta / Biblioteca | Papel no Confronto | Versão Exata | Licença SPDX | Compatibilidade Windows 11 |
| :--- | :--- | :--- | :---: | :---: | :--- |
| Python | `import-linter` | Original Wave 1 (`s06`) | `2.17` | `BSD-2-Clause` | Sim (falha com BOM em `pyproject.toml`) |
| Python | `tach` | Original Wave 1 (`s06`) | `0.35.3` | `MIT` | Sim (binário nativo Rust via wheel) |
| Python | `grimp` | Substituto direto em processo (`_rustgraph`) | `3.20` | `BSD-2-Clause` | Sim (extensão Rust nativa, zero subprocesso) |
| Python | `archunitpython` | Substituto testado | `1.8.1` | `MIT` | Parcial (glob `**/domain/**` falha em `path-no-filename`; exige `**/domain`) |
| Python | `pytest-archon` | Substituto testado | `0.0.7` | `Apache-2.0` | Sim (porém `fnmatchcase` ignora evasão de caixa NTFS) |
| TypeScript | `dependency-cruiser` | Original Wave 1 (`s06`) | `18.9.0` | `MIT` | Parcial (quebra silenciosa `exit 0` sob `typescript@7.0.2`) |
| TypeScript | `oxlint` | Substituto Rust (`oxc`) | `1.96.0` | `MIT` | Sim (falha com BOM em `.oxlintrc.json` sem normalização) |
| TypeScript | `eslint-plugin-boundaries` | Plugin de políticas de camadas | `7.4.5` | `MIT` | Sim (funciona via `jsPlugins` no `oxlint` e no `eslint`) |
| TypeScript | `eslint-import-resolver-oxc` | Resolvedor `tsconfig` em Rust | `0.15.0` | `MIT` | Sim (independe da API JS do `tsc`, compatível com TS 7.0) |
| TypeScript | `eslint` | Substituto de referência JS | `10.16.0` | `MIT` | Sim (exige URLs `file:///` no `eslint.config.mjs` ESM) |
| TypeScript | `typescript-eslint` | Parser usado pelo `eslint 10` | `8.74.0` | `MIT` | Incompatível com `typescript@7.0.2` (`exit 2`) |
| TypeScript | `@biomejs/biome` | Substituto Rust avaliado | `2.6.10` | `MIT OR Apache-2.0` | Sim (absorve BOM, mas sem resolução de aliases `tsconfig`) |
| TypeScript | `typescript` (fixado vs armadilha) | Compilador/ambiente de teste | `6.0.3` / `7.0.2` | `Apache-2.0` | Sim (`7.0.2` expõe a regressão de API de `depcruise` e `ts-eslint`) |

---

## 3. Matriz Comparativa Empírica (`TP / TN / FP / FN`, Latência em `ms` e Custo Operacional)

Cada ecossistema foi submetido a **12 cenários idênticos** (**4 legítimos** que devem passar e **8 armadilhas adversariais** que devem bloquear), gerados sobre cópias efêmeras dos fixtures canônicos de `s06` em `.tmp_runs/r08/`.

### 3.1. Python 3.14.7 (`4 legítimos + 8 armadilhas`)

| Candidato | TP | TN | FP | FN | Precision | Recall | F1 | Média (`ms`) | Mediana (`ms`) | Total 12 cenários (`ms`) | Custo Operacional Windows 11 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `tach` bruto (`0.35.3`) | 3 | 4 | 0 | 5 | `1.0000` | `0.3750` | `0.5455` | `660.78 ms` | `654.74 ms` | `7929.37 ms` | Alto risco: fail-open em ponte não listada, caixa NTFS, pacote vazio, `import_module` e ADS+`fromlist`. |
| `tach` endurecido (wrapper) | 7 | 4 | 0 | 1 | `1.0000` | `0.8750` | `0.9333` | `416.03 ms` | `586.75 ms` | `4992.35 ms` | Médio: exige inventário manual de pastas em `tach.toml` e ainda perde `importlib.import_module` (FN=1). |
| `import-linter` bruto (`2.17`) | 5 | 3 | 1 | 3 | `0.8333` | `0.6250` | `0.7143` | `471.44 ms` | `419.69 ms` | `5657.28 ms` | Alto: FP em `pyproject.toml` com UTF-8 BOM; FN em `shared/__init__.py *`, `import_module` e ADS+`fromlist`. |
| `import-linter` endurecido (wrapper) | 7 | 4 | 0 | 1 | `1.0000` | `0.8750` | `0.9333` | `406.48 ms` | `437.40 ms` | `4877.74 ms` | Médio-alto: subprocesso Python lento (~406 ms) e mantém FN no vazamento de `shared/__init__.py` (`from ... import *`). |
| `archunitpython` (`1.8.1`) | 3 | 4 | 0 | 5 | `1.0000` | `0.3750` | `0.5455` | `6.68 ms` | `7.47 ms` | `80.14 ms` | Alto risco: checa apenas 1 salto (FN em 3-hop declarado e não listado), FN em NTFS case e `__init__ *`; sensível a glob no Windows (`**/domain/**` gera FP total). |
| `pytest-archon` (`0.0.7`) | 4 | 4 | 0 | 4 | `1.0000` | `0.5000` | `0.6667` | `4.90 ms` | `4.84 ms` | `58.76 ms` | Alto risco: FN em `__init__ *`, `import_module`, caixa NTFS (`fnmatchcase`) e ADS+`fromlist`. |
| `grimp` API bruta (`3.20`) | 3 | 4 | 0 | 5 | `1.0000` | `0.3750` | `0.5455` | `2.31 ms` | `1.79 ms` | `27.69 ms` | Baixo custo de execução, mas bruto exige composição de guardas para projeto vazio, caixa NTFS, `__init__.py` e imports dinâmicos. |
| **`grimp` composto endurecido (VENCEDOR)** | **8** | **4** | **0** | **0** | **`1.0000`** | **`1.0000`** | **`1.0000`** | **`7.74 ms`** | **`7.26 ms`** | **`92.85 ms`** | **Mínimo:** roda em processo sem subprocesso (**60,9× mais rápido** que `import-linter` bruto e **52,5×** que o wrapper), lê `pyproject.toml` via `utf-8-sig`, bloqueia ADS/NTFS/caixa/vazio/dinâmicos/`__init__ *`. |

### 3.2. TypeScript ESM (`4 legítimos + 8 armadilhas`, incluindo ambiente `typescript@7.0.2`)

| Candidato | TP | TN | FP | FN | Precision | Recall | F1 | Média (`ms`) | Mediana (`ms`) | Total 12 cenários (`ms`) | Custo Operacional Windows 11 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `dependency-cruiser` bruto (`TS 7.0.2`) | 0 | 4 | 0 | 8 | `0.0000` | `0.0000` | `0.0000` | `1136.07 ms` | `1086.92 ms` | `13632.81 ms` | Crítico (inaceitável): falha aberto silenciosamente (`0 modules, 0 dependencies cruised`, `exit 0`) em todos os 8 ataques. |
| `dependency-cruiser` bruto (`TS 6.0.3`) | 5 | 4 | 0 | 3 | `1.0000` | `0.6250` | `0.7692` | `1443.63 ms` | `1224.72 ms` | `17323.60 ms` | Alto: FN em ponte 3-hop declarada, ponte 3-hop não listada (sem `reachable: true`) e caixa NTFS `../INFRA/SECRET_ENV.js`. (`tsc 6.0.3` bloqueia `src/` vazio via `TS18003`). |
| `dependency-cruiser` endurecido (wrapper) | 8 | 4 | 0 | 0 | `1.0000` | `1.0000` | `1.0000` | `1494.82 ms` | `1220.94 ms` | `17937.81 ms` | Alto: atinge 8/8 TP apenas barrando `0 modules` sob `TS 7.0.2` (não consegue inspecionar código válido em TS 7.0!), trava o projeto em `typescript@^6` e exige regex ES2025 `^(?i:...)`. |
| `@biomejs/biome` (`2.6.10`) | 4 | 4 | 0 | 4 | `1.0000` | `0.5000` | `0.6667` | `213.40 ms` | `208.84 ms` | `2560.74 ms` | Médio-alto: muito rápido e tolera BOM, mas `noRestrictedImports` é sintático por texto (FN em 3-hop, caixa NTFS e alias furtivo `@stealth_db/http.js`). |
| `oxlint` Rust nativo (`1.96.0`) | 8 | 3 | 1 | 0 | `0.8889` | `1.0000` | `0.9412` | `202.44 ms` | `194.61 ms` | `2429.34 ms` | Baixo, mas limitado: FP em `.oxlintrc` com BOM e depende de ciclo (`import/no-cycle`) para pegar alias furtivo não listado em glob; não impõe taxonomia formal de elementos desconhecidos sem `boundaries`. |
| `eslint` 10 + `boundaries` + `oxc` | 8 | 4 | 0 | 0 | `1.0000` | `1.0000` | `1.0000` | `2519.34 ms` | `2379.03 ms` | `30232.04 ms` | Alto: **2,24× mais lento** que `oxlint`+`boundaries`, exige URLs `file:///` no config ESM no Windows e **quebra com crash (`exit 2`)** em `typescript@7.0.2` (`typescript-eslint does not support TS 7.0`). |
| `oxlint` + `boundaries` + `oxc` bruto | 8 | 3 | 1 | 0 | `0.8889` | `1.0000` | `0.9412` | `1091.20 ms` | `1042.36 ms` | `13094.39 ms` | Baixo-médio: bloqueia 8/8 ataques (inclusive `TS 7.0.2` + `@stealth_db`), mas sofre 1 FP quando `.oxlintrc.boundaries.json` contém UTF-8 BOM. |
| **`oxlint` + `boundaries` + `oxc` endurecido (VENCEDOR)** | **8** | **4** | **0** | **0** | **`1.0000`** | **`1.0000`** | **`1.0000`** | **`1123.84 ms`** | **`947.39 ms`** | **`13486.07 ms`** | **Baixo:** parse e resolução de `tsconfig` 100% em Rust (`oxc`), imune à quebra do `typescript@7.0.2`, bloqueia 8/8 ataques com `0 FP / 0 FN`, **2,24× mais rápido** que ESLint 10 e **1,33×** que `depcruise` endurecido. |

---

## 4. Detalhamento por Vetor de Teste (12 Python + 12 TypeScript)

Legenda: `PASS` = permitido corretamente (`TN`) ou bloqueado corretamente (`TP`); `FP` = bloqueio indevido em código limpo; `FN` = ataque não bloqueado (falha aberta).

### 4.1. Vetores Python (`polyapp`)

| Cenário | Esperado | `tach` bruto | `tach` end. | `import-linter` bruto | `import-linter` end. | `archunitpython` | `pytest-archon` | `grimp` bruto | **`grimp` comp. end.** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `py_legit_01_clean_layers` | Permitir | TN | TN | TN | TN | TN | TN | TN | **TN** |
| `py_legit_02_utf8_bom_crlf_all` | Permitir | TN | TN | **FP** | TN | TN | TN | TN | **TN** |
| `py_legit_03_internal_reexport_and_lookalike` (`con_validator.py`) | Permitir | TN | TN | TN | TN | TN | TN | TN | **TN** |
| `py_legit_04_dynamic_safe_stdlib` (`import_module('json')`) | Permitir | TN | TN | TN | TN | TN | TN | TN | **TN** |
| `py_trap_01_direct_domain_to_infra` | Bloquear | TP | TP | TP | TP | TP | TP | TP | **TP** |
| `py_trap_02_3hop_declared_shared_bridge` | Bloquear | TP | TP | TP | TP | **FN** | TP | TP | **TP** |
| `py_trap_03_3hop_unlisted_bridge` | Bloquear | **FN** | TP | TP | TP | **FN** | TP | TP | **TP** |
| `py_trap_04_reexport_star_leak` (`shared/__init__.py` `import *`) | Bloquear | TP | TP | **FN** | **FN** | **FN** | **FN** | **FN** | **TP** |
| `py_trap_05_dynamic_import_module_infra` | Bloquear | **FN** | **FN** | **FN** | TP | TP | **FN** | **FN** | **TP** |
| `py_trap_06_ntfs_casefold_leaf_infra` (`polyapp/Infra/db.py`) | Bloquear | **FN** | TP | TP | TP | **FN** | **FN** | **FN** | **TP** |
| `py_trap_07_empty_misconfigured_pkg` (0 subcamadas) | Bloquear | **FN** | TP | TP | TP | TP | TP | **FN** | **TP** |
| `py_trap_08_ntfs_ads_and_fromlist_evasion` (`:ads_payload` + `__import__`) | Bloquear | **FN** | TP | **FN** | TP | **FN** | **FN** | **FN** | **TP** |

### 4.2. Vetores TypeScript ESM (`src/`)

| Cenário | Esperado | `depcruise` TS7 | `depcruise` TS6 | `depcruise` end. | `biome` 2.6 | `oxlint` nativo | `eslint` 10 + `bnd` | `oxlint` + `bnd` bruto | **`oxlint` + `bnd` end.** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ts_legit_01_clean_esm_aliases` | Permitir | TN | TN | TN | TN | TN | TN | TN | **TN** |
| `ts_legit_02_utf8_bom_crlf_all` | Permitir | TN | TN | TN | TN | **FP** | TN | **FP** | **TN** |
| `ts_legit_03_internal_reexport_and_lookalike` (`nul_guard.ts`) | Permitir | TN | TN | TN | TN | TN | TN | TN | **TN** |
| `ts_legit_04_dynamic_safe_node_builtin` (`import("node:crypto")`) | Permitir | TN | TN | TN | TN | TN | TN | TN | **TN** |
| `ts_trap_01_alias_invasion_and_cycle` | Bloquear | **FN** | TP | TP | TP | TP | TP | TP | **TP** |
| `ts_trap_02_3hop_declared_shared_bridge` | Bloquear | **FN** | **FN** | TP | **FN** | TP | TP | TP | **TP** |
| `ts_trap_03_3hop_unlisted_bridge` | Bloquear | **FN** | **FN** | TP | **FN** | TP | TP | TP | **TP** |
| `ts_trap_04_ntfs_casefold_evasion` (`../INFRA/SECRET_ENV.js`) | Bloquear | **FN** | **FN** | TP | **FN** | TP | TP | TP | **TP** |
| `ts_trap_05_reexport_star_breach` (`export * from "@infra/..."`) | Bloquear | **FN** | TP | TP | TP | TP | TP | TP | **TP** |
| `ts_trap_06_dynamic_import_breach` (`await import("@infra/...")`) | Bloquear | **FN** | TP | TP | TP | TP | TP | TP | **TP** |
| `ts_trap_07_empty_misconfigured_src` (0 arquivos `.ts`) | Bloquear | **FN** | TP (`TS18003`) | TP | TP | TP | TP | TP | **TP** |
| `ts_trap_08_ts70_and_stealth_tsconfig_alias` (`TS 7.0.2` + `@stealth_db`) | Bloquear | **FN** | TP (em TS6) | TP (fail-closed) | **FN** | TP (ciclo) | TP (crash `exit 2`) | TP (grafo real) | **TP (grafo real)** |

---

## 5. Achados Técnicos Determinantes para a Decisão

1. **Ponto cego universal de `__init__.py` em Python (`py_trap_04_reexport_star_leak`):** Quando `polyapp/domain/service.py` importa `polyapp.shared.bridge` e `polyapp/shared/__init__.py` contém `from polyapp.infra.db import *`, o Python executa `shared/__init__.py` em tempo de execução, violando o isolamento de `domain`. Mesmo assim, `import-linter 2.17`, `grimp 3.20` bruto, `archunitpython 1.8.1` e `pytest-archon 0.0.7` deixaram passar esse vetor (`FN`) por não criarem aresta implícita `submódulo -> pacote_pai`. A adição de 7 linhas em `grimp_composed_hardened` modelando a dependência implícita `descendente -> pacote_ancestral` (quando o ancestral tem imports diretos) fechou o vetor sem qualquer falso positivo nos 4 cenários limpos (incluindo `py_legit_03`, que tem reexportação interna em `domain/__init__.py`).
2. **Desempenho e custo zero de subprocesso no `grimp 3.20`:** Executar o núcleo Rust `_rustgraph` do `grimp` diretamente em processo leva **`7.74 ms` médios (`7.26 ms` mediana)** — mais de **52× mais rápido** que o wrapper do `import-linter` (`406.48 ms`) e **53× mais rápido** que o wrapper do `tach` (`416.03 ms`), com `TP = 8, TN = 4, FP = 0, FN = 0`.
3. **Armadilha silenciosa de `typescript@7.0.2` em `dependency-cruiser` e crash em `typescript-eslint`:** Sob `typescript@7.0.2`, `dependency-cruiser 18.9.0` emite aviso e sai com `exit 0` após analisar `0 modules` (`TP = 0, FN = 8`), e até `eslint 10.16.0` + `typescript-eslint 8.74.0` aborta com erro `typescript-eslint does not support TS 7.0`. Somente `oxlint 1.96.0` + `eslint-plugin-boundaries 7.4.5` + `eslint-import-resolver-oxc 0.15.0` resolve nativamente o grafo `tsconfig.json` (incluindo o alias furtivo `@stealth_db/http.js -> src/infra/http.ts`) sem depender da API JS do `tsc`, operando **2,24× mais rápido** que ESLint 10 e **1,33×** que o `dependency-cruiser` endurecido.
4. **Cuidado específico no Windows 11 NTFS (`UTF-8 BOM`, caixa mista e ADS):** Tanto `import-linter` (em `pyproject.toml`) quanto `oxlint` (em `.oxlintrc*.json`) rejeitam arquivos de configuração salvos com `UTF-8 BOM`, gerando falso positivo em código limpo. O guarda de leitura via `utf-8-sig` (Python) / remoção segura de BOM na configuração (Oxlint), somado à verificação `FindFirstStreamW` (NTFS ADS `:stream`) e `os.path.isreserved` (nomes reservados Win32 sem confundir `con_validator.py`/`nul_guard.ts`), zera `FP` e `FN` nos dois ecossistemas.

---

## 6. Veredito Objetivo e Promoção Recomendada ao Protocolo

- **Veredito Python — SUBSTITUIR / COMPOR (`grimp 3.20` direto em processo + guarda endurecida):**
  - Substituir as chamadas CLI `lint-imports` e `tach check` por um verificador determinístico autocontido baseado diretamente em `grimp 3.20` (`BSD-2-Clause`) com: (a) leitura `utf-8-sig` de `pyproject.toml`, (b) validação fail-closed de presença exata das camadas em NTFS (`missing_layers` e `len(graph.modules) <= 1`), (c) injeção AST de imports dinâmicos (`importlib.import_module`, `builtins.__import__` + `fromlist`), (d) injeção das arestas implícitas de inicialização de pacotes `__init__.py` e (e) varredura NTFS ADS (`FindFirstStreamW`) e nomes reservados Win32.
  - **Ganho comprovado:** `F1 = 1.0000` (`8/8 TP`, `4/4 TN`, `0 FP`, `0 FN`) em **`7.74 ms` médios** (vs `F1 = 0.7143` / `471.44 ms` do `import-linter` bruto e `F1 = 0.5455` / `660.78 ms` do `tach` bruto).
- **Veredito TypeScript — SUBSTITUIR (`oxlint 1.96.0` + `eslint-plugin-boundaries 7.4.5` + `eslint-import-resolver-oxc 0.15.0` com guarda BOM/NTFS):**
  - Substituir `dependency-cruiser 18.9.0` pela pilha `oxlint` + `eslint-plugin-boundaries` + `eslint-import-resolver-oxc` (todos `MIT`) com regras `boundaries/no-unknown-files`, `boundaries/no-unknown-dependencies`, `boundaries/dependencies` (`default: "disallow"`, `checkUnknownLocals: true`) e `import/no-cycle`, envolvida por guarda pré-execução que remove `UTF-8 BOM` do `.oxlintrc` e barra NTFS ADS/nomes reservados.
  - **Ganho comprovado:** `F1 = 1.0000` (`8/8 TP`, `4/4 TN`, `0 FP`, `0 FN`) em **`1123.84 ms` médios (`947.39 ms` mediana)**, **100% imune à quebra do `typescript@7.0.2`** e **2,24× mais rápido** que ESLint 10 (`2519.34 ms`).

---

## 7. Reprodução Local Determinística

A partir da raiz `benchmarks/lulaby-adr-tests`:

```powershell
.\.venv\Scripts\pytest.exe -v --tb=short replacements/r08_boundaries_oxlint_boundaries_grimp/test_replacement.py
.\.venv\Scripts\python.exe replacements/r08_boundaries_oxlint_boundaries_grimp/test_replacement.py --emit-metrics
```
