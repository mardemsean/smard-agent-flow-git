# Suíte 02 — Âncoras AST Determinísticas: `raccioly/docguard` vs `ubgo/docsync`

- **Data e hora da execução (Natal, UTC-03:00):** `2026-12-03 09:03:36 (UTC-03:00)`
- **Ambiente medido:** Windows 11 (`10.0.26300`, NTFS), PowerShell `7.6.10`, Python `3.14.7`, Node.js `v26.12.1`, Rust `rustc 1.97.1 (8bab26f4f 2026-07-14)`
- **Binários isolados executados (`.bench-tools/s02/`):**
  - `raccioly/docguard`: `docguard v0.51.0` (`docguard-cli@0.51.0`, commit `d766702b6650`)
  - `ubgo/docsync`: `ds v0.1.10, commit 7e15abf65813, 2026-11-22T16:15:13Z, go1.27.1` (`DS_UPDATE=off`, `--no-update`)
- **Suíte reproduzível:** `benchmarks/lulaby-adr-tests/suites/s02_ast_anchor_docguard_docsync/test_suite.py` (`6 passed in 11.82s` via `pytest`)
- **Métricas estruturadas:** `benchmarks/lulaby-adr-tests/metrics/02-docguard-vs-docsync.json`

---

## 1. Síntese Executiva e Resolução da Divergência (Etapa 1 vs Gemini Web)

| Hipótese avaliada | Ferramenta | Estado epistêmico | Resultado empírico no Windows 11 |
|---|---|---|---|
| O modo determinístico de âncoras do `docguard` (`.docguard-anchor-lock.jsonl` + `docguard guard`, sem `--semantic`) é invariante a comentários, docstrings, espaços, vírgulas finais e quebras `CRLF` vs `LF` em Python e TypeScript | `docguard v0.51.0` | **Corroborado em execução local** (suportado por medição direta e leitura do código-fonte) | `exit 0` (`850,31 ms`); os hashes AST canônicos `dg1:sha256:...` (`python-ast@3.14` e `babel@7`) permaneceram idênticos byte a byte antes e depois da reformatação `CRLF` + comentários. |
| O modo determinístico do `docguard` bloqueia mutações lógicas reais (`>` para `>=` ou `100` para `101`) sem chamada de modelo de linguagem | `docguard v0.51.0` | **Corroborado em execução local** (medição direta) | `exit 1` (`936,50 ms`, `outcome: "errors"`), emitindo `ANC001` com severidade efetiva `error` nos extratores `py-ast` e `js-ast`. |
| O `docguard v0.51.0` funciona sem degradação com arquivos **UTF-8 com BOM** (`0xEF 0xBB 0xBF`) no Windows | `docguard v0.51.0` | **Refutado em execução local para Python**; **Corroborado em execução local para TypeScript** | **Anomalia crítica descoberta:** `anchors.mjs:256` decodifica o buffer com `bytes.toString('utf8')`, preservando `U+FEFF` na string enviada ao `ast.parse()` do Python (`py-anchors.mjs:171`), o que dispara `SyntaxError: invalid non-printable character U+FEFF`, rebaixa o arquivo para `pattern@1` (`ANC010 warn`) e **rebaixa `ANC001` de `error` (`exit 1`) para `warn` (`exit 2`)**, enfraquecendo o bloqueio em Python com BOM. TypeScript (`babel@7`) aceita BOM normalmente. |
| O `ubgo/docsync` (`ds check --json`) suporta **UTF-8 com BOM** + `CRLF` em Python e TypeScript (invariante a comentários e bloqueando mudança lógica) | `ds v0.1.10` | **Corroborado em execução local** (medição direta) | `exit 0` limpo (`101,31 ms`), `exit 0` após adição de comentários/quebras (`106,59 ms`, hash de fluxo de tokens `tree-sitter` inalterado), preserva o BOM no byte 0 após `ds def`, e retorna `exit 1` (`unacked`) quando `>` vira `>=`. |
| O `ubgo/docsync` possui ancoragem sintática plena (nível AST/`tree-sitter`) para **Rust (`.rs`)** | `ds v0.1.10` | **Refutado em execução local** (medição direta e inspeção de `ext/treesitter` e `extract/code.go`) | Embora `docs/SPEC.md:127` cite Rust na tabela conceitual, o binário `ds v0.1.10` compila `tree-sitter` apenas para `sql, python, javascript, tsx, typescript, go`. Arquivos `.rs` caem no extrator heurístico `code` (`extract/code.go`), onde: (1) `ds def src/quota.rs#Quota.check` falha com `exit 2`; (2) `pub async fn` falha com `exit 2` por erro de ordem na expressão regular (`extract/code.go:92`); e (3) uma simples quebra de linha estilo `rustfmt` (`used > self.limit` em duas linhas) gera **falso positivo com `exit 1` (`unacked`)**. |
| O `ubgo/docsync` suporta ancoragem nativa em scripts **PowerShell 7 (`.ps1`)** | `ds v0.1.10` | **Refutado em execução local** (medição direta e inspeção de `extract/comment.go`) | `.ps1` não existe na tabela `Styles` (`extract/comment.go:60-138`). `ds def src/deploy.ps1#Test-Quota` falha com `exit 2`; `ds def src/deploy.ps1:1` falha com `exit 2` (`no comment carrier for this file type: .ps1`); e comentários `# ds:def` escritos manualmente em `.ps1` são ignorados pelo `ds scan` (`0 defs`), quebrando citações com `exit 1` (`state: "broken"`). |

---

## 2. Inspeção de Código-Fonte de Referência (`arquivo:linha`)

A leitura direta dos repositórios oficiais clonados nas tags exatas instaladas explica de forma determinística cada comportamento medido no terminal:

1. **`raccioly/docguard` (`v0.51.0`, commit `d766702b6650`):**
   - **Serialização AST canônica em Python (`cli/scanners/py-anchors.mjs:66-86`):** A função `ser(value, root)` percorre a árvore `ast.AST` do próprio interpretador Python omitindo posições (`lineno`, `col_offset`), comentários (ignorados por `ast.parse`), docstrings (`docstring_node` em `py-anchors.mjs:57-62`, removida em `:78-79`) e o próprio identificador raiz (`name`, `targets`, `target` em `:75`). O hash resultante recebe o prefixo `dg1:sha256:` (`cli/scanners/fingerprint.mjs:117-119`).
   - **Serialização AST canônica em TypeScript/JavaScript (`cli/scanners/fingerprint.mjs:36-37, 103-114`):** `jsFingerprintV1` serializa o nó `@babel/parser` removendo `AST_METADATA` (`start`, `end`, `loc`, `range`, `extra`, `comments`, `leadingComments`, `trailingComments`, `innerComments`, `tokens`, `errors`) e o `id`/`key` raiz, retendo apenas comentários de diretiva que alteram compilação/tipagem (`DIRECTIVE_RE` em `:40`, como `@ts-ignore` ou `type: ignore`).
   - **Política de bloqueio determinístico (`cli/scanners/anchors.mjs:65, 81-87`):** `isFailingProblem` só eleva `ANC001` (mudança de código) ou `ANC003` (remoção de âncora) para severidade `error` (`exit 1` no `guard`) quando quatro condições simultâneas ocorrem: `policy === 'reviewed-exact'`, escopo preciso (`symbol`, `statement` ou `route`), extrator exato (`babel@`, `python-ast@` ou `treesitter@`) e `reviewedState === 'reviewed'` em `.docguard-anchor-lock.jsonl`.
   - **Armadilha de escopo na linha 1 (`ANC006`):** Comentários `@implements` colocados no bloco inicial do arquivo (linha 1) sem cabeçalho anterior são interpretados como `scope: "file"` a menos que explicitem `{scope=symbol}` — e âncoras de escopo `file` não bloqueiam o `guard` sob a política padrão `reviewed-exact`.
   - **Causa-raiz do bug de UTF-8 BOM em Python (`cli/scanners/anchors.mjs:256` + `cli/scanners/py-anchors.mjs:171`):** Em Node.js, `Buffer.toString('utf8')` preserva o caractere `U+FEFF` no início da string JSON enviada ao subprocesso Python. Como `ast.parse()` em Python aceita BOM em `bytes`, mas rejeita `U+FEFF` em objetos `str` com `SyntaxError: invalid non-printable character U+FEFF`, o extrator falha, cai para `pattern@1` (`ANC010 warn`) e desativa a condição `isExactTier(problem.tier)`, rebaixando `ANC001` de `error` (`exit 1`) para `warn` (`exit 2`).

2. **`ubgo/docsync` (`ds/v0.1.10`, commit `7e15abf65813`):**
   - **Tratamento nativo de UTF-8 BOM e CRLF (`internal/textnorm/textnorm.go:28-57` e `bom_test.go:39-165`):** `TrimBOM` remove marcas `0xEF 0xBB 0xBF` antes da análise sintática e da normalização de hash, enquanto `Edit.Apply` recoloca o BOM exatamente no byte 0 ao editar arquivos com `ds def`.
   - **Camada `tree-sitter` restrita a 6 gramáticas (`ext/treesitter/treesitter.go:1-9, 170-172`):** Apenas `sql`, `python`, `javascript`, `tsx`, `typescript` e `go` possuem gramáticas C compiladas via CGO e hash sobre fluxo de tokens (`t.tokens(d.node, src, frozen)`).
   - **Limitações de Rust na camada heurística `code` (`extract/code.go:29-45, 92, 139-144`):** Sem gramática `tree-sitter`, `.rs` usa contagem de chaves e expressões regulares. Na linha `extract/code.go:92`, o padrão `^\s*(?:export\s+)?(?:local\s+)?(?:async\s+)?(?:pub(?:\([^)]*\))?\s+)?(?:func|fn|...)` exige `async` antes de `pub`, falhando na sintaxe válida do Rust (`pub async fn`), além de não qualificar métodos dentro de blocos `impl Struct` (`Quota.check`) e calcular o hash sobre o texto bruto normalizado (`textnorm.Hash`), gerando falsos positivos em quebras de linha do `rustfmt`.
   - **Ausência total de PowerShell 7 (`extract/comment.go:60-138` e `extract/text.go:33-35`):** A tabela `Styles` inclui `.sh`, `.bash`, `.zsh`, `.pl`, `.r`, `.ex` e `.nix`, mas omite `.ps1`, `.psm1` e `.psd1`. Sem entrada em `Styles`, `ds def` recusa gravar diretivas (`ErrNoCarrier`) e `Text.Extract` não varre comentários `#`, ignorando diretivas `# ds:def` escritas à mão.

---

## 3. Medições Diretas da Bateria Automatizada (`test_suite.py`)

Estatuto epistêmico de todas as linhas da tabela abaixo: **Medição direta** obtida na execução real de `pytest suites/s02_ast_anchor_docguard_docsync/test_suite.py` (`metrics/02-docguard-vs-docsync.json`).

| Caso de teste (`case_id`) | Ferramenta | Cenário executado no Windows 11 (NTFS) | Código de saída | Tempo (`ms`) | Evidência objetiva observada |
|---|---|---|---:|---:|---|
| `dg_01_positive_formatting_crlf_invariance` | `docguard v0.51.0` | Baseline limpo + adição de comentários, docstring, parênteses, espaços, vírgula final e conversão `LF -> CRLF` em `.py` e `.ts` | `0` | `850,31` (limpo: `998,65`) | `outcome: "pass"`, `findings: []`; hashes `dg1:sha256:7b7aa3...` (Python) e `dg1:sha256:f86333...` (TS) 100% inalterados. |
| `dg_02_negative_logic_mutation` | `docguard v0.51.0` | Mutação semântica (`>` para `>=` em Python e `100` para `101` em TypeScript) sem atualizar `.docguard-anchor-lock.jsonl` | `1` | `936,50` | `outcome: "errors"`; 2 achados `ANC001` com `effectiveSeverity: "error"` (`py-ast` e `js-ast`). |
| `dg_03_windows_utf8_bom_trap` | `docguard v0.51.0` | Gravação com **UTF-8 BOM** + `CRLF` em Python (com mutação `>` para `>=`) e TypeScript (sem mutação) | `2` | `1005,28` | `outcome: "warnings"`; Python cai de `python-ast@3.14` para `pattern@1` (`U+FEFF` na linha 1), emitindo `ANC010` (`warn`) e rebaixando `ANC001` para `warn` (`exit 2` em vez de `exit 1`). TypeScript permanece em `babel@7`. |
| `ds_01_utf8_bom_python_typescript` | `ds v0.1.10` | Arquivos `.py`, `.ts` e `.md` com **UTF-8 BOM** + `CRLF`: (1) limpo, (2) adição de comentários/quebras, (3) mutação lógica | `0` / `0` / `1` | `101,31` / `106,59` | BOM preservado no byte 0 após `ds def`; hashes de tokens inalterados com comentários (`exit 0`); mutação lógica bloqueada com `exit 1` (`states: {"unacked": 2}`). |
| `ds_02_rust_heuristic_limitations` | `ds v0.1.10` | Tentativa de ancorar `Quota.check`, `pub async fn check_async` e reformatação pura de quebra de linha em `pub fn check` (`.rs`) | `2` / `2` / `1` | `97,28` | `Quota.check` -> `exit 2` (`symbol not found`); `pub async fn` -> `exit 2` (`symbol not found`); quebra de linha sem mudança semântica em `pub fn check` -> **falso positivo `exit 1`** (`unacked`, `class: ["body"]`). |
| `ds_03_powershell7_unsupported` | `ds v0.1.10` | Tentativa de ancorar função e linha em `src/deploy.ps1` + diretiva `# ds:def` manual citada em `docs/ps1.md` | `2` / `2` / `1` | `101,93` | `ds def ...#Test-Quota` -> `exit 2`; `ds def ...:1` -> `exit 2` (`no comment carrier for this file type: .ps1`); `# ds:def` manual ignorado (`0 defs` no `scan`), gerando `exit 1` (`state: "broken"`). |

---

## 4. Comparativo Técnico Direto para Decisão Arquitetural (ADR)

1. **Desempenho de execução (Medição direta):**
   - `ubgo/docsync` (`ds.exe` em Go nativo com `tree-sitter` embutido) executou `ds check --json` em média em **`100,17 ms`** (~9,3x mais rápido).
   - `raccioly/docguard` (`node` + subprocesso único em lote do interpretador `python`) executou `docguard guard --format json` em média em **`930,70 ms`** (e `docguard anchors` em `611,14 ms`). Ambos atendem com folga a execução local em hooks de commit e integração contínua, mas `docsync` tem latência quase imperceptível.
2. **Rigor semântico da âncora AST e modelo de vínculo:**
   - `docguard` vincula **código diretamente a IDs de requisitos** (`@implements spec#FR-001` -> `.docguard-anchor-lock.jsonl` com triplo hash: código AST `v1`, piso léxico e texto do requisito `FR-001`), sendo insensível inclusive a renomeação da função quando o corpo permanece igual e à adição de docstrings. Contudo, exige `{scope=symbol}` se o comentário estiver no topo do arquivo (linha 1) e **sofre degradação silenciosa de severidade em arquivos Python com UTF-8 BOM** até que `anchors.mjs:256` ou `py-anchors.mjs:171` removam `\uFEFF`.
   - `docsync` vincula **sentenças de documentação a blocos de código** (`ds:def` no código <-> `<!-- ds:block id=... -->` no Markdown), suportando **UTF-8 BOM + CRLF de forma exemplar**, mas sua invariância sintática real termina nas 6 linguagens com `tree-sitter` (`go`, `ts`, `tsx`, `js`, `py`, `sql`): **Rust cai em heurística frágil** (sem `Type.method`, sem `pub async fn` e com falso positivo em quebras de linha) e **PowerShell 7 (`.ps1`) não possui suporte nativo de comentários**.

---

## 5. Trilha de Auditoria Epistêmica

- **Premissa crítica avaliada:** Se `raccioly/docguard` (sem `--semantic`) sustenta invariância de formatação/`CRLF` por hash AST canônico bloqueando desvios lógicos reais, e se `ubgo/docsync` sustenta `UTF-8 BOM`, Rust (`.rs`) e PowerShell 7 (`.ps1`) em Windows 11.
- **Fontes primárias recuperáveis:** Código-fonte auditado localmente em `.bench-tools/s02/docguard-src` (`v0.51.0`, `cli/scanners/anchors.mjs`, `py-anchors.mjs`, `fingerprint.mjs`, `cli/validators/requirement-anchors.mjs`), `.bench-tools/s02/docsync-src` (`ds/v0.1.10`, `internal/textnorm/textnorm.go`, `ext/treesitter/treesitter.go`, `extract/code.go`, `extract/comment.go`, `extract/text.go`), suíte `suites/s02_ast_anchor_docguard_docsync/test_suite.py` e telemetria `metrics/02-docguard-vs-docsync.json`.
- **Estatuto das declarações:** **Medição direta** para códigos de saída, hashes e tempos em milissegundos; **Observação direta de conteúdo documentado** para a inspeção `arquivo:linha` dos extratores; **Dedução corroborada em execução local** para a relação causal entre cada regra de parser e o resultado observado.
- **Autoridade da fonte e força de suporte:** Fonte primária direta (execução real dos binários oficiais + código-fonte nas tags exatas); força de suporte **muito alta**.
- **Tentativas de refutação executadas:**
  1. Tentativa de quebrar a invariância AST do `docguard` injetando `CRLF`, comentários de linha/bloco, docstrings, parênteses extras e vírgulas finais em Python e TypeScript (não quebrou: `exit 0`, hashes `dg1:sha256` idênticos).
  2. Tentativa de contornar o `docguard` e o `docsync` com arquivos **UTF-8 BOM** no Windows — revelou com sucesso o bug real `U+FEFF` no extrator Python do `docguard v0.51.0` (`ANC010` + rebaixamento de `ANC001` para `warn` / `exit 2`), enquanto `docsync` manteve comportamento íntegro em `.py` e `.ts`.
  3. Tentativa de ancorar Rust idiomático (`Quota.check`, `pub async fn`, quebra de linha `rustfmt`) e PowerShell 7 (`.ps1` por símbolo, por linha e por comentário manual `# ds:def`) no `docsync` — refutou a suposição de suporte pleno a `.rs` e `.ps1`.
- **Anomalias e limites declarados:** Os tempos de execução foram medidos em repositórios sintéticos pequenos (2 a 4 arquivos) com cache frio/desativado em NTFS local; em monorepos com milhares de arquivos, o custo fixo de inicialização do Node/Python no `docguard` tende a diluir-se pelo processamento em lote (`pythonBatch`), mas precisaria de medição própria em escala caso seja adotado em todo o repositório. Caso a casa adote `docguard` em projetos Windows onde scripts possam gravar UTF-8 BOM em `.py`, é obrigatório garantir UTF-8 sem BOM nos arquivos `.py` (via `.editorconfig` / hook) ou aplicar strip de `\uFEFF` na entrada.
- **Veredito:** Hipótese de invariância AST determinística do `docguard` **Corroborada em execução local** para arquivos UTF-8 sem BOM (e **Refutada em execução local** para Python com UTF-8 BOM devido ao rebaixamento `ANC010`); hipótese de suporte nativo do `docsync` **Corroborada em execução local** para Python/TypeScript com UTF-8 BOM + `CRLF`, **Refutada em execução local** para ancoragem sintática plena em Rust (`.rs`) e **Refutada em execução local** para suporte a PowerShell 7 (`.ps1`).

`nmem-skill-used: epistemic-marking`
