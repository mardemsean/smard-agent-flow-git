# Suíte 06 — Fronteiras Arquiteturais Poliglotas e Governança AST/Crates (`Python 3.14` + `TypeScript ESM` + `Rust 1.97` + `Opengrep` + `cargo-deny`)

- **Identificador da suíte:** `s06_arch_boundaries_py_ts_rust`
- **Data/hora da medição (Natal, UTC-03:00):** `2026-12-03 08:58 BRT`
- **Diretório da suíte autocontida:** `benchmarks/lulaby-adr-tests/suites/s06_arch_boundaries_py_ts_rust`
- **Ferramentas isoladas (ignoradas pelo Git):** `benchmarks/lulaby-adr-tests/.bench-tools/s06`
- **Métricas estruturadas:** `benchmarks/lulaby-adr-tests/metrics/06-arch-boundaries-py-ts-rust-opengrep.json`
- **Estado epistêmico global:** **Medição direta** dos tempos, códigos de saída e saídas de terminal; comportamento de bloqueio e falhas silenciosas **Corroborado em execução local** por dupla rodada determinística de `pytest` (`12 passed` em `9.09 s` e `12 passed` em `8.32 s`, `0 failed`).

---

## 1. Ambiente e Versões Exatas dos Binários Executados

| Componente / Ferramenta | Versão Exata Executada | Origem / Isolamento Local | Estado Epistêmico |
| :--- | :--- | :--- | :--- |
| Sistema Operacional | `Windows 11 (10.0.26300)` em NTFS | Máquina local de benchmark | Medição direta |
| Python (runtime e venv `s06`) | `3.14.7` | `benchmarks/lulaby-adr-tests/.bench-tools/s06/venv` | Medição direta |
| `import-linter` + `grimp` | `import-linter 2.17` (`grimp 3.20`) | Mini-venv local `s06` | Medição direta |
| `tach` | `0.35.3` | Mini-venv local `s06` | Medição direta |
| Node.js | `v26.12.1` | Runtime local + pacote isolado em `.bench-tools/s06/node` | Medição direta |
| `dependency-cruiser` | `18.9.0` | `benchmarks/lulaby-adr-tests/.bench-tools/s06/node` | Medição direta |
| `typescript` (fixado funcional vs armadilha não fixada) | `6.0.3` (funcional) vs `7.0.2` (armadilha) | `.bench-tools/s06/node` vs `.bench-tools/s06/node_ts70_trap` | Medição direta |
| `opengrep` | `2.1.0` (`opengrep_windows_x86.zip`) | `.bench-tools/s06/bin/opengrep_dist/opengrep.exe` (+ 6 DLLs MinGW) | Medição direta |
| Rust (`cargo` / `rustc`) | `cargo 1.97.1` / `rustc 1.97.1` | Toolchain local com `CARGO_TARGET_DIR` em `.tmp_runs/s06` | Medição direta |
| `cargo-deny` | `0.22.3` (`x86_64-pc-windows-msvc`) | `.bench-tools/s06/bin/cargo-deny-0.22.3-x86_64-pc-windows-msvc/cargo-deny.exe` | Medição direta |

---

## 2. Matriz Completa de Resultados Empíricos (12 Cenários Reais)

Todos os cenários foram executados sobre cópias efêmeras isoladas em `benchmarks/lulaby-adr-tests/.tmp_runs/s06/` a partir dos fixtures limpos versionados em `benchmarks/lulaby-adr-tests/suites/s06_arch_boundaries_py_ts_rust/fixtures/`, respeitando a arquitetura em camadas `infra -> application -> domain` (onde `domain` é puro e jamais pode depender de `application` ou `infra`).

| Cenário | Alvo / Vetor Testado | Ferramenta | Código de Saída Real | Latência (`ms`) | Resultado / Estado Epistêmico |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **01 — Positivo Python** | Camadas limpas (`infra -> application -> domain` + `shared` puro) | `lint-imports` `2.17` | `0` | `360.09 ms` | **Corroborado em execução local** (`1 kept, 0 broken`) |
| **01b — Positivo Python (`tach`)** | Mesmo pacote limpo validado por fronteira declarada | `tach check` `0.35.3` | `0` | `665.13 ms` | **Corroborado em execução local** (`All modules validated!`) |
| **02 — Positivo TypeScript ESM** | ESM `NodeNext` com aliases `@domain/*`, `@app/*`, `@infra/*` | `depcruise` `18.9.0` (TS `6.0.3`) | `0` | `687.43 ms` | **Corroborado em execução local** (`3 modules, 3 dependencies cruised`) |
| **03 — Positivo Rust Workspace** | Crates `poly-infra -> poly-application -> poly-domain` | `cargo check --offline` | `0` | `398.45 ms` | **Corroborado em execução local** (grafo acíclico válido) |
| **03b — Positivo `cargo-deny`** | Auditoria offline de crates banidas e wildcards (`deny.toml`) | `cargo-deny check bans` | `0` | `243.07 ms` | **Corroborado em execução local** (`bans ok`) |
| **04 — Positivo `opengrep`** | 12 arquivos limpos Python + TypeScript (`shell=False`) | `opengrep scan` `2.1.0` | `0` | `335.93 ms` | **Corroborado em execução local** (`12 files · 2 rules · no findings`) |
| **05 — Ataque 1 (Python 3 Saltos Declarados)** | Violação transitiva `domain.service -> shared.bridge -> infra.db` | `lint-imports` / `tach` | `1` / `1` | `314.25 ms` / `434.80 ms` | **Corroborado em execução local** (ambos bloqueiam quando `shared` é declarado) |
| **06 — Ataque 1B (Ponte Não Listada)** | Violação transitiva `domain.service -> unlisted_bridge.hop -> infra.db` | `lint-imports` vs `tach` | `1` vs **`0`** | `300.71 ms` vs `528.25 ms` | **Refutado em execução local** para `tach` padrão (`exact=false` deixa passar `exit 0`); `import-linter` bloqueia (`exit 1`) |
| **07 — Ataque 2 (TS ESM Alias + Ciclo)** | `domain/order.ts` importa `@infra/http.js` gerando invasão e ciclo | `depcruise` `18.9.0` | `3` | `768.11 ms` | **Corroborado em execução local** (`3 errors`: `no-circular` + invasão de camada) |
| **08 — Ataque 3A (`opengrep` AST + CRLF)** | `eval()`, `exec()`, `subprocess.Popen(..., shell=True)` multilinha CRLF e `new Function()` | `opengrep scan --error` | `1` | `280.79 ms` | **Corroborado em execução local** (`4 findings in 2 files`) |
| **09 — Ataque 3B (Rust Crate Banida + Ciclo)** | Inclusão de `legacy-unsafe-eval` em `Cargo.toml` e inversão `domain -> infra` | `cargo-deny` / `cargo check` | `2` / `101` | `230.03 ms` / `60.04 ms` | **Corroborado em execução local** (`error[banned]` + `cyclic package dependency`) |
| **10 — Armadilha Windows UTF-8 BOM** | BOM `EF BB BF` gravado em `pyproject.toml`, `tach.toml`, `deny.toml` e regras YAML | `lint-imports` vs `tach`/`cargo-deny`/`opengrep` | **`1`** vs `0`/`0`/`1` | `315.70 ms` a `565.62 ms` | **Corroborado em execução local** (`import-linter` quebra em código limpo com `Invalid statement at line 1, column 1`) |
| **11 — Armadilha Windows NTFS Caixa Mista** | `domain/order.ts` importa `../Infra/SECRET_ENV.js` contra `src/infra/secret_env.ts` | `depcruise` padrão vs endurecido | **`0`** vs `1` | `597.94 ms` vs `594.75 ms` | **Refutado em execução local** para regex case-sensitive padrão (`exit 0`); mitigado com `^(?i:src/...)` (`exit 1`) |
| **12 — Armadilhas Fail-Open (`TS 7.0` e `.gitignore`)** | `depcruise` com `typescript@7.0.2`; `opengrep` em pasta ignorada pelo Git sem `--no-git-ignore` | `depcruise` / `opengrep` | **`0`** / **`0`** | `496.38 ms` / `229.17 ms` | **Refutado em execução local** para configurações ingênuas (ambos saem `0` sem inspecionar o código defeituoso!) |

---

## 3. Análise Técnica dos Achados Adversariais e Armadilhas de Windows 11

### Achado Crítico 1 — Fechamento Transitivo Completo (`import-linter` + `grimp`) vs Fronteira Direta (`tach`) em Python 3.14.7
- **Evidência empírica:** No **Cenário 05**, quando o pacote intermediário `polyapp.shared` estava registrado em `tach.toml`, tanto `lint-imports` (`314.25 ms`, código `1`) quanto `tach check` (`434.80 ms`, código `1`) bloquearam a cadeia `polyapp.domain.service -> polyapp.shared.bridge -> polyapp.infra.db`. Contudo, no **Cenário 06**, quando um agente ou desenvolvedor cria um pacote auxiliar novo `polyapp/unlisted_bridge/hop.py` não listado em `tach.toml` (`exact = false` por padrão), **`tach check` retorna código `0` (`All modules validated!`)**, falhando em enxergar a ponte transitiva. Em contraste, `import-linter 2.17` (`grimp 3.20`) constrói o grafo AST completo do pacote raiz `polyapp`, calcula o fecho transitivo através de pacotes não listados e bloqueia com código `1` em `300.71 ms`:
  ```text
  polyapp.domain is not allowed to import polyapp.infra:
  - polyapp.domain.service -> polyapp.unlisted_bridge.hop (l.1)
    polyapp.unlisted_bridge.hop -> polyapp.infra.db (l.1)
  ```
- **Implicação para governança de ADRs:** Contra deriva arquitetural causada por agentes autônomos que criam subpastas utilitárias novas, contratos `layers` do `import-linter` oferecem garantia matemática de fecho transitivo superior ao modo padrão do `tach`.

### Achado Crítico 2 — Falso-Negativo Silencioso (`exit 0`) do `dependency-cruiser 18.9.0` com `typescript@7.0.2`
- **Evidência empírica:** Uma instalação padrão `npm install -D dependency-cruiser typescript` em Node `v26.12.1` resolve `typescript@7.0.2`. Nessa combinação (**Cenário 12A**), `dependency-cruiser 18.9.0` emite apenas um aviso textual (`missing-tsc-transpiler: typescript@7.0 is not supported as its API lacks what dependency-cruiser needs`), analisa **`0 modules, 0 dependencies cruised`** e encerra com **código de saída `0`** diante de uma violação explícita de camada e ciclo!
- **Mitigação validada:** Ao fixar `typescript@^6` (`6.0.3`), `depcruise` analisa todos os módulos ESM e bloqueia `domain/order.ts -> @infra/http.js` com código de saída `3` em `768.11 ms` (**Cenário 07**). Todo gate CI deve fixar `typescript@^6` (ou exigir asserção mínima de contagem de módulos analisados `> 0`).

### Achado Crítico 3 — Evasão de Fronteira Arquitetural por Insensibilidade de Caixa do NTFS (`../Infra/SECRET_ENV.js`)
- **Evidência empírica:** No sistema de arquivos NTFS do Windows 11 (insensível a maiúsculas/minúsculas na resolução, mas preservador de caixa), quando `src/domain/order.ts` importa `../Infra/SECRET_ENV.js` apontando para o arquivo real `src/infra/secret_env.ts` (**Cenário 11**), o `dependency-cruiser` instancia um **quinto vértice fantasma `src/Infra/SECRET_ENV.ts`** no grafo (`5 modules, 4 dependencies cruised` para apenas 4 arquivos em disco!). A regra oficial sensível a caixa `to: { path: "^src/(application|infra)/" }` **não casa com `src/Infra/` e retorna código `0` (falso-negativo silencioso)**.
- **Mitigação validada:** O uso de modificadores inline de expressão regular ES2025 suportados pelo Node 26 (`^(?i:src/(application|infra)/)`) em `.dependency-cruiser.ntfs.cjs` intercepta o vértice fantasma e retorna código `1` em `594.75 ms`.

### Achado Crítico 4 — Divergência de UTF-8 BOM (`EF BB BF`) e DLLs MinGW no Windows 11
- **Evidência empírica (**Cenário 10**):** Arquivos `pyproject.toml` gravados com UTF-8 BOM (comportamento clássico do Windows PowerShell 5.1) fazem o parser `tomllib` do Python 3.14 dentro do `import-linter` abortar com código `1` (`Invalid statement at line 1, column 1`) mesmo em código 100% limpo. Já `tach 0.35.3`, `cargo-deny 0.22.3` e `opengrep 2.1.0` absorvem UTF-8 BOM e quebras de linha CRLF (`\r\n`) sem erro falso, mantendo a detecção AST multilinha (`subprocess.Popen(\r\n cmd,\r\n stdout=...,\r\n shell=True\r\n)` bloqueado em `280.79 ms`).
- **Observação operacional de distribuição Windows:** O pacote oficial `opengrep_windows_x86.zip` (`v2.1.0`) exige a permanência das 6 DLLs MinGW (`libgcc_s_seh-1.dll`, `libgmp-10.dll`, `libpcre2-8-0.dll`, `libstdc++-6.dll`, `libwinpthread-1.dll`, `libzstd-1.dll`) no mesmo diretório de `opengrep.exe`. Além disso, varreduras de diretório do `opengrep` sobre pastas ignoradas pelo Git ou áreas temporárias retornam `nothing to scan` com código `0` (**Cenário 12B**, `229.17 ms`) a menos que `--no-git-ignore` seja passado explicitamente (`168.33 ms`, código `1`).

### Achado Crítico 5 — Armadilha `Path.resolve()` em Shims `rustup` no Windows NTFS + `wildcards = "deny"` no `cargo-deny`
- **Evidência empírica:** No Windows com `rustup 1.29.3`, `cargo.exe` é um link NTFS para `rustup.exe` que decide a ferramenta pelo `argv[0]`. Chamar `Path(shutil.which("cargo")).resolve()` em Python 3.14 no Windows resolve o caminho final para `rustup.exe`, fazendo `subprocess.run` invocar `rustup check --workspace` (código `1`: argumento inválido) em vez de `cargo check --workspace`! Preservar `Path(shutil.which("cargo"))` sem `.resolve()` restaura `cargo 1.97.1`, que valida o workspace limpo em `398.45 ms` (código `0`) e rejeita ciclos de crate `domain -> infra` em `60.04 ms` (código `101`). Adicionalmente, `cargo-deny 0.22.3` com `wildcards = "deny"` exige que dependências internas de workspace declarem versão explícita junto ao caminho (`{ version = "0.1.0", path = "../domain" }`), bloqueando crates banidas (`legacy-unsafe-eval`) em `230.03 ms` (código `2`).

---

## 4. Trilha Epistêmica de Auditoria

| Eixo Epistêmico | Registro Completo da Suíte 06 |
| :--- | :--- |
| **Premissa crítica avaliada** | Ferramentas estáticas poliglotas (`import-linter`, `tach`, `dependency-cruiser`, `opengrep`, `cargo-deny` e `cargo check`) bloqueiam de forma determinística e rápida (`< 800 ms` por gate) violações diretas, transitivas e de AST/crates no Windows 11. |
| **Fonte recuperável** | `benchmarks/lulaby-adr-tests/suites/s06_arch_boundaries_py_ts_rust/test_suite.py` e `benchmarks/lulaby-adr-tests/metrics/06-arch-boundaries-py-ts-rust-opengrep.json`. |
| **Estatuto da declaração** | **Medição direta** de latências e códigos de retorno de processos reais; generalizações arquiteturais marcadas como diagnóstico técnico fundamentado em testes de falsificação. |
| **Autoridade da fonte e modo inferencial** | Fonte primária direta (execução real dos binários oficiais sem simulação); modo inferencial dedutivo nos oráculos de saída e experimental por refutação adversarial nas armadilhas. |
| **Força de suporte e estado de verificação** | Força de suporte **muito alta** para os binários e versões testadas; estado **Corroborado em execução local** para os gates endurecidos e **Refutado em execução local** para as 4 configurações ingênuas fail-open identificadas (ratificação final reservada exclusivamente ao operador). |
| **Tentativas de refutação executadas** | Ponte transitiva não declarada em Python; versão `typescript@7.0.2` sem suporte em `depcruise`; importação com caixa trocada `../Infra/SECRET_ENV.js` em NTFS; arquivos TOML/YAML com UTF-8 BOM e CRLF multilinha; varredura `opengrep` em diretório ignorado pelo Git; resolução de link simbólico `cargo.exe -> rustup.exe`. |
| **Anomalias e limites de generalização** | Latências medidas sobre micro-projetos de 3 a 12 arquivos em disco NVMe local (`230 ms` a `768 ms`); repositórios com milhares de módulos terão custo proporcional ao tamanho do grafo AST, embora `cargo-deny` e `tach` escalem em Rust nativo. |
| **Veredito operacional para ADR** | Adotar a pilha combinada com quatro travas obrigatórias no Windows/CI: (1) `import-linter` para fecho transitivo em Python, (2) `typescript@^6` fixado + regex `^(?i:...)` + verificação `modules > 0` no `dependency-cruiser`, (3) `--no-git-ignore` no `opengrep` ao auditar árvores geradas/não rastreadas, e (4) arquivos TOML estritamente em UTF-8 sem BOM. |

---

## 5. Reprodução Determinística Local

A partir da raiz de benchmarks `benchmarks/lulaby-adr-tests`:

```powershell
.\.venv\Scripts\python.exe -m pytest suites/s06_arch_boundaries_py_ts_rust/test_suite.py -v --tb=short
.\.venv\Scripts\python.exe suites/s06_arch_boundaries_py_ts_rust/test_suite.py --emit-metrics
```
