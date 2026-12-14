# Relatório Empírico — Suíte 01 (`s01_doc_traceability`): `Guardantix/doc-lattice` e `bearcove/tracey` no Windows 11 (NTFS, CRLF e UTF-8 BOM)

- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 09:25:00 -03:00`
- **Worktree autocontida:** `benchmarks/lulaby-adr-tests/` (raiz relativa do benchmark)
- **Suíte reproduzível:** [test_suite.py](../suites/s01_doc_traceability/test_suite.py) (`13 passed in 25.83s`, código de saída `0`, `98` subprocessos cronometrados)
- **Métricas estruturadas:** [01-tracey-and-doc-lattice.json](../metrics/01-tracey-and-doc-lattice.json)
- **Teto epistêmico aplicado neste relatório:** **Corroborado em execução local** / **Medição direta** / **Refutado em execução local** (o julgamento final permanece exclusivo do operador).

---

## 1. Ambiente e Provisionamento Isolado (`.bench-tools\s01\`)

| Componente | Versão Executada | Origem / Método de Provisionamento | Tempo Medido | Estado Epistêmico |
| :--- | :--- | :--- | :--- | :--- |
| Sistema Operacional | `Windows NT 10.0.26300.0` (Windows 11 NTFS) | Host local | — | Medição direta |
| PowerShell | `7.6.10` | Host local | — | Medição direta |
| Python + `uv` | `CPython 3.14.7` + `uv 0.12.5` | `.bench-tools\s01\venv` (`uv venv --python 3.14`) | `1270 ms` (resolução) | Medição direta |
| `doc-lattice` | `7.4.1` (+ `pytest 9.2.0`) | PyPI isolado em `.bench-tools\s01\venv` | `734 ms` (instalação) | Medição direta |
| `bearcove/tracey` | `tracey 1.4.0 (built 2026-12-03)` | Tarball oficial `v1.4.0/source.tar.gz` compilado localmente com `rustc 1.97.1` (`x86_64-pc-windows-gnu`) + WinLibs MinGW-w64 GCC `16.2.0` MSVCRT + `Node v26.12.1` (`Vite 7.3.0`) em `.bench-tools\s01\bin\tracey.exe` | `191000 ms` (build Rust/C) + `1960 ms` (bundle Vite) | Medição direta |

### Achado crítico de distribuição do `bearcove/tracey` no Windows 11
- **Premissa avaliada:** existência de binário pré-compilado oficial para Windows em `gh release download -R bearcove/tracey`.
- **Veredito:** **Refutado em execução local** (com suporte em inspeção primária de `dist-manifest.json` e `dist-workspace.toml:15`).
- **Evidência auditável:** Nas releases `v1.4.0` (mais recente), `v1.3.0`, `v1.2.0` e `v1.1.5`, os únicos alvos publicados pela pipeline `cargo-dist 0.30.2` são `aarch64-apple-darwin`, `aarch64-unknown-linux-gnu` e `x86_64-unknown-linux-gnu`. Não há ativo `.zip` nem `.exe` para Windows.
- **Obstáculos reais ao compilar `v1.4.0` no Windows 11:**
  1. As 45 gramáticas Tree-sitter em C (`arborium-* v2.16.0`) exigem compilador C e `dlltool`/`as` GNU compatíveis com MSVCRT (misturar `llvm-dlltool` UCRT com `ld.exe` GNU gera violação de execução de dados `0xC0000005` na tabela de importação ao iniciar o binário; compilar com WinLibs MinGW-w64 MSVCRT resolve integralmente e produz `TRACEY_VER_EXIT=0`).
  2. `crates/tracey/build.rs:14-18,223` falha em sessões não interativas do Cargo no Windows reclamando `Node.js is required but not found!` mesmo com `node.exe` (`v26.12.1`) presente no `PATH` do sistema, exigindo pré-compilar `OUT_DIR/dashboard/dist` via `pnpm.mjs run build` (`1960 ms`) para satisfazer a guarda incremental de `crates/tracey/build.rs:201-207`.

---

## 2. Arquitetura das Fixtures Reais Testadas

As fixtures versionadas em `suites/s01_doc_traceability/fixtures/baseline/` implementam simultaneamente:
1. **Cadeia documental de 3 níveis com 6 arestas rastreadas pelo `doc-lattice` (`lattice_format: 2`):**
   - `docs/REQUIREMENT-ZERO.md` (`id: requirement-zero`, `authority: binding`, `layer: design`)
   - `docs/ADR-001.md` (`id: adr-001`, `authority: binding`, `layer: technical`, derivando de `requirement-zero`, `requirement-zero#core-governance-intent` e `requirement-zero#polyglot-surface-mandate`)
   - `docs/SPEC-001.md` (`id: spec-001`, `authority: derived`, `layer: production`, derivando de `adr-001`, `adr-001#decision` e `requirement-zero#polyglot-surface-mandate`)
2. **Superfícies poliglotas (5 linguagens) rastreadas a partir de `docs/SPEC-001.md`:**
   - **Python (`.py`):** `src/enforcer.py` (`# r[impl gov.python.hash]`) + `tests/test_enforcer.py` (`# r[verify gov.python.hash]`)
   - **TypeScript (`.ts`):** `src/schema.ts` (`// r[impl gov.typescript.schema]`) + `tests/schema.test.ts` (`// r[verify gov.typescript.schema]`)
   - **Rust (`.rs`):** `src/digest.rs` (`// r[impl gov.rust.digest]`) + `tests/digest_test.rs` (`// r[verify gov.rust.digest]`)
   - **PowerShell (`.ps1`):** `scripts/Invoke-Gate.ps1` (`# r[impl gov.powershell.hook]`) + `tests/Invoke-Gate.Tests.ps1` (`# r[verify gov.powershell.hook]`)
   - **YAML (`.yml`):** `workflows/gate.yml` (`# r[impl gov.yaml.pipeline]` e `# r[verify gov.yaml.pipeline]`)

---

## 3. Resultados Empíricos — Casos Positivos, Negativos e Casos-Limite Windows 11

| Caso de Teste (`pytest`) | Ferramenta e Comando | Codificação / Fim de Linha | Código de Saída Real | Latência (`ms`) | Estado Epistêmico | Resultado Observado |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| `test_01` (Positivo CRLF) | `doc-lattice check --format json` | UTF-8 sem BOM + `CRLF` | `0` | `529.354` | Medição direta | `6/6` vínculos `OK`, hashes SHA-256 truncados de 128 bits íntegros |
| `test_01` (Positivo CRLF) | `doc-lattice lint` / `links` / `graph` | UTF-8 sem BOM + `CRLF` | `0` / `0` / `0` | `521.013` / `488.783` / `513.012` | Medição direta | `0` violações de autoridade e `0` links/fragmentos quebrados |
| `test_01` (Positivo CRLF) | `tracey query validate` (daemon frio) | UTF-8 sem BOM + `CRLF` | `0` | `131.410` | Medição direta | `0` erros nas 4 linguagens suportadas (`.py`, `.ts`, `.rs`, `.ps1`) |
| `test_01` (Positivo CRLF) | `tracey query --json status` (daemon quente) | UTF-8 sem BOM + `CRLF` | `0` | `19.885` | Medição direta | `totalRules=4`, `coveredRules=4`, `verifiedRules=4`, `staleRules=0` |
| `test_01` (Positivo CRLF) | `tracey pre-commit <workspace>` | UTF-8 sem BOM + `CRLF` | `0` | `76.914` | Medição direta | Índice Git limpo validado sem falso positivo |
| `test_02` (Positivo BOM) | `doc-lattice check` / `lint` / `links` | `UTF-8 BOM` + `CRLF` (cerca `---`) | `0` / `0` / `0` | `520.270` / `521.113` / `517.856` | Corroborado em execução local | `frontmatter_parser.py:124` remove `U+FEFF` antes de `---`; `6/6` `OK` |
| `test_02` (Positivo BOM) | `tracey query validate` + `status` | `UTF-8 BOM` + `CRLF` | `0` / `0` | `135.467` / `17.695` | Corroborado em execução local | `4/4` cobertos e `4/4` verificados com BOM nos `.md` e fontes |
| `test_03` (Negativo 1 — Deriva ADR) | `doc-lattice check --format json` | UTF-8 sem BOM + `CRLF` | `1` | `560.608` | Medição direta | Alterar `ADR-001.md` sem atualizar `SPEC-001.md` marca `spec-001 -> adr-001` e `adr-001#decision` como `STALE` |
| `test_03` (Análise de Impacto) | `doc-lattice impact adr-001 --format json` | UTF-8 sem BOM + `CRLF` | `0` | `565.785` | Medição direta | Lista `spec-001` (`depth: 1`) como documento afetado a jusante |
| `test_04` (Negativo — Autoridade) | `doc-lattice lint --format json` | UTF-8 sem BOM + `CRLF` | `1` | `583.011` | Medição direta | Rebaixar `ADR-001.md` para `exploratory` acusa 2 violações em `spec-001` (`derived`) |
| `test_05` (Negativo — Link quebrado) | `doc-lattice links` | UTF-8 sem BOM + `CRLF` | `1` | `577.667` | Medição direta | Detecta `#removed-heading` inexistente em `docs/ADR-001.md` |
| `test_06` (Armadilha Windows `win32`) | `doc-lattice reconcile --all` e `--dry-run` | UTF-8 sem BOM + `CRLF` | `2` / `2` | `603.380` / `616.429` | Refutado em execução local | Falha fatal `RECONCILE_PERSISTENCE: reconcile locking is not supported on this platform (win32)` |
| `test_07` (Armadilha UTF-8 BOM) | `doc-lattice check` (`<!-- doc-lattice`) | `UTF-8 BOM` + `CRLF` | `2` | `591.372` | Medição direta | Falha fatal `FRONTMATTER_ERROR` quando BOM precede envelope de comentário HTML |
| `test_08` (Negativo 2a — Sem `+N`) | `tracey pre-commit` -> `tracey bump` | UTF-8 sem BOM + `CRLF` | `1` -> `0` | `158.110` -> `207.014` | Corroborado em execução local | Detecta edição de `gov.rust.digest` sem bump (saída `1`); `tracey bump` grava `r[gov.rust.digest+2]` preservando `CRLF` |
| `test_09` (Negativo 2b — Código defasado) | `tracey query validate` | UTF-8 sem BOM + `CRLF` | `1` | `144.939` | Medição direta | Bump `+2` em `SPEC-001.md` acusa 2 erros `StaleRequirement` (`src\digest.rs:2` e `tests\digest_test.rs:3`) |
| `test_10` (Negativo 2c — Sem `impl`/`verify`) | `tracey query validate --deny warnings` | UTF-8 sem BOM + `CRLF` | `0` | `20.729` | Refutado em execução local | Lacuna grave de gate CI: retorna `0` mesmo com `uncoveredCount=1` e `untestedCount=1`; `tracey validate --min-coverage 80` falha (`1`, flag inexistente) |
| `test_11` (Defeito 5ª superfície `.yml`) | `tracey query validate` (`workflows/**/*.yml`) | UTF-8 sem BOM + `CRLF` | `1` | `136.344` | Medição direta | Falha `IncludeUnparseableFile: unsupported file extension '.yml'` em `workflows\gate.yml` |
| `test_12` (Limite BOM na linha 1 / Styx) | `tracey query status` | `UTF-8 BOM` no byte `0` | `0` | `136.376` / `140.888` | Corroborado em execução local | `arborium` extrai `# r[impl ...]` colado ao BOM na linha 1 (`.py`, `.ps1`) e `facet-styx` aceita BOM em `config.styx` (`4/4` cobertos) |
| `test_13` (Armadilha Pipe Windows) | `Popen(['tracey', 'query', 'validate'], stdout=PIPE)` | UTF-8 sem BOM + `CRLF` | `0` (CLI) + pipe preso | `140.693` | Medição direta | O CLI encerra em `140.693 ms`, mas o `tracey daemon` destacado herda o handle Win32 de `stdout` e bloqueia leitores de pipe por até `600 s` |

---

## 4. Análise Técnica das Falhas e Armadilhas Descobertas (Proveniência `arquivo:linha`)

### 4.1. `doc-lattice 7.4.1` — Excelente motor de leitura no Windows, mas `reconcile` inoperante em `win32`
1. **Bloqueio total do subcomando `reconcile` no Windows (`DL-WIN-01` — Corroborado em execução local):**
   Em `doc_lattice/reconcile_transaction.py:70`, a constante `_LOCKING_SUPPORTED = os.name != "nt"` bloqueia a aquisição de lock transacional no Windows. Como `doc_lattice/cli/commands/reconcile.py:448` envolve **inclusive `--dry-run`** dentro de `with reconcile_lock(project.project_root):`, qualquer chamada a `doc-lattice reconcile` no Windows 11 termina com código `2` (`RECONCILE_PERSISTENCE`). Para reconciliar hashes `seen:` no Windows sem alterar a biblioteca, é necessário ler o campo `"actual"` emitido por `doc-lattice check --format json`.
2. **Assimetria de UTF-8 BOM entre cerca YAML (`---`) e envelope HTML (`<!-- doc-lattice`) (`DL-BOM-02` — Corroborado em execução local):**
   `doc_lattice/frontmatter_parser.py:124-137` remove `U+FEFF` silenciosamente quando o arquivo usa `---`, porém lança `FrontmatterError` (código `2`) quando `U+FEFF` precede `<!-- doc-lattice`, pois renderizadores CommonMark deixam de reconhecê-lo como comentário HTML oculto. Como `Set-Content -Encoding utf8BOM` no PowerShell grava BOM, documentos no Windows devem padronizar cercas `---` ou UTF-8 sem BOM.
3. **Divergência entre âncoras explícitas `{#id}` e validação de links (`DL-SLUG-03` — Corroborado em execução local):**
   `doc-lattice check` registra `## Decision {#custom}` como `adr-001#custom`, mas `doc-lattice links` valida links Markdown contra o slug renderizado pelo GitHub (`#decision-custom`). Usar cabeçalhos ATX limpos (`## Decision` -> `#decision`) mantém `check` e `links` 100% alinhados.

### 4.2. `bearcove/tracey 1.4.0` — Forte em deriva de versão (`+N`), mas com 4 barreiras severas para CI poliglota no Windows 11
1. **Rejeição da 5ª superfície `.yml`/`.yaml` (`TR-YAML-03` — Refutado em execução local para YAML):**
   Embora `Cargo.toml:67` compile `arborium-yaml v2.16.0` dentro do binário e `crates/tracey/src/data.rs:309` defina ícone para `"yaml" | "yml"`, a constante `SUPPORTED_EXTENSIONS` (`crates/tracey-core/src/sources.rs:19-84`) e `code_units::extract` (`crates/tracey-core/src/code_units.rs:150-184`) omitem `.yml` e `.yaml`. Incluir `workflows/**/*.yml` em `.config/tracey/config.styx` derruba `tracey query validate` com código `1` (`IncludeUnparseableFile`); excluí-lo torna impossível rastrear requisitos diretamente em workflows YAML.
2. **Ponto cego de saída `0` para requisitos sem implementação ou sem teste (`TR-GATE-04` — Refutado em execução local como gate autônomo de cobertura):**
   Em `crates/tracey/src/main.rs:499-531`, `QueryCommand::Uncovered`, `QueryCommand::Untested` e `QueryCommand::Stale` retornam tupla fixa `(output, false)` (código de saída sempre `0`). Além disso, `tracey query validate` (mesmo com `--deny warnings`) valida apenas erros estruturais e referências defasadas (`StaleRequirement`), retornando `0` quando um requisito não possui nenhum `impl` nem `verify`. O comando `tracey validate --min-coverage 80` anunciado em `docs/content/_index.md:105` **não existe** na árvore de comandos `v1.4.0` (retorna `1` com `unknown flag: --min-coverage`), e a sintaxe `tracey query validate [ROOT]` documentada em `docs/content/guide/cli-reference.md:188` falha com `unexpected argument` porque `[ROOT]` pertence a `tracey query [ROOT] validate`. Para bloquear cobertura incompleta em CI, é obrigatório inspecionar o JSON de `tracey query --json status` (`coveredRules < totalRules` ou `verifiedRules < totalRules`).
3. **Deadlock de pipes Win32 no auto-start do daemon (`TR-WIN-02` — Corroborado em execução local):**
   Em `crates/tracey/src/daemon/client.rs:431-452`, `spawn_daemon` invoca `std::process::Command::spawn()` com `DETACHED_PROCESS`. No Windows, `CreateProcessW` usa `bInheritHandles = TRUE`, fazendo o `tracey daemon` herdar os handles de escrita dos pipes `stdout`/`stderr` do processo pai. Qualquer automação (`subprocess.run(..., capture_output=True)`, hooks de agentes ou steps de CI baseados em pipes) fica bloqueada aguardando EOF por até `600 s` (`DEFAULT_IDLE_TIMEOUT_SECS`), apesar de o processo cliente terminar em `~140 ms`. Redirecionar `stdout`/`stderr` para arquivos temporários (`tempfile.TemporaryFile`) elimina completamente o bloqueio.

---

## 5. Trilha de Auditoria Epistêmica e Recomendações Práticas para o Método

- **Premissa crítica avaliada:** Viabilidade de combinar `doc-lattice` + `tracey` como gate determinístico da cadeia `REQUIREMENT-ZERO -> ADR -> SPEC -> código/testes (.py, .ts, .rs, .ps1, .yml)` em Windows 11 (CRLF + UTF-8 BOM).
- **Fontes primárias auditadas:** Código-fonte instalado de `doc-lattice 7.4.1` (`frontmatter_parser.py`, `hashing.py`, `reconcile_transaction.py`, `cli/commands/reconcile.py`, `lint.py`, `check.py`) e código-fonte oficial `bearcove/tracey v1.4.0` (`dist-workspace.toml`, `crates/tracey/build.rs`, `crates/tracey/src/main.rs`, `crates/tracey/src/bump.rs`, `crates/tracey/src/data.rs`, `crates/tracey/src/daemon/client.rs`, `crates/tracey-core/src/sources.rs`, `crates/tracey-core/src/code_units.rs`).
- **Síntese operacional (Proposta condicionada às medições acima):**
  1. **`doc-lattice 7.4.1` é imediatamente viável como gate de leitura (`check`, `lint`, `links`, `impact`) no Windows 11** (`~500 ms` por comando em Python 3.14.7, compatível com `CRLF` e com `UTF-8 BOM` em frontmatter `---`), desde que acompanhado de um micro-script Python de 20 linhas que atualize `seen:` a partir de `doc-lattice check --format json` para contornar a recusa de `reconcile` em `win32`.
  2. **`bearcove/tracey 1.4.0` cumpre bem a detecção de requisito alterado sem bump (`tracey pre-commit`, `158 ms`) e de código defasado após bump `+N` (`StaleRequirement`, `145 ms`) em `.py`, `.ts`, `.rs` e `.ps1` (inclusive com `CRLF` e `UTF-8 BOM`)**, mas exige três proteções obrigatórias no Windows 11: (a) binário pré-compilado versionado internamente ou cacheado pela equipe, (b) invocação com redirecionamento para arquivo temporário + `tracey kill` ao final para evitar herança de pipes do daemon, e (c) asserção explícita sobre `tracey query --json status` (`coveredRules == totalRules` e `verifiedRules == totalRules`) mais verificador complementar para arquivos `.yml`.
