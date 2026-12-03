# Laudo de Auditoria em Tempo Real — Revisor Leader A (Esquadrão A: Suítes 01, 02 e 03)

- **Revisor responsável:** Revisor Leader A (supervisão empírica 3:1 em tempo real)
- **Data/hora da auditoria (Natal, UTC-03:00):** `2026-12-03 09:39 BRT`
- **Validador automatizado transversal:** `benchmarks/lulaby-adr-tests/shared/verify_squad_a.py`
- **Escopo auditado:**
  1. `s01_doc_traceability` (`suites/s01_doc_traceability/test_suite.py`, `suites/s01_doc_traceability/README.md`, `14` arquivos de fixtures em `suites/s01_doc_traceability/fixtures/baseline/`, `reports/01-tracey-and-doc-lattice.md`, `metrics/01-tracey-and-doc-lattice.json`)
  2. `s02_ast_anchor_docguard_docsync` (`suites/s02_ast_anchor_docguard_docsync/test_suite.py`, `suites/s02_ast_anchor_docguard_docsync/README.md`, `reports/02-docguard-vs-docsync.md`, `metrics/02-docguard-vs-docsync.json`)
  3. `s03_git_attestation_gittuf_witness` (`suites/s03_git_attestation_gittuf_witness/test_suite.py`, `reports/03-gittuf-and-witness.md`, `metrics/03-gittuf-and-witness.json`)

---

## 1. Trilha Epistêmica do Laudo

- **Premissa crítica auditada:** As três suítes empíricas do Esquadrão A (`s01`, `s02` e `s03`) invocam binários reais sem simulações artificiais, são 100% autocontidas na worktree (zero caminhos absolutos externos ou chumbados em arquivos visíveis ao Git, zero arquivos `.txt`, zero vazamento de binários, `node_modules` ou `.bench-tools` fora de `.gitignore`), mantêm comportamento determinístico sob dupla reexecução independente via `pytest` e separam rigorosamente medições diretas, versões exatas testadas, latências em milissegundos e casos positivos versus negativos.
- **Fonte recuperável:** Saída JSON estruturada de `benchmarks/lulaby-adr-tests/shared/verify_squad_a.py`, código-fonte das suítes em `benchmarks/lulaby-adr-tests/suites/`, relatórios em `benchmarks/lulaby-adr-tests/reports/` e telemetria JSON em `benchmarks/lulaby-adr-tests/metrics/`.
- **Estatuto das declarações:** **Medição direta** para códigos de saída, contagens `pytest`, tempos de parede em milissegundos e varreduras `git ls-files`; **Observação direta de conteúdo documentado** para o confronto cruzado entre `test_suite.py`, métricas `.json` e relatórios `.md`.
- **Autoridade da fonte:** Primária direta — reexecução independente conduzida pelo Revisor Leader A sobre `benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe` (`CPython 3.14.7`, `pytest 9.2.0`) em Windows 11 (`10.0.26300`, NTFS).
- **Modo inferencial e força de suporte:** Dedutivo quanto à ausência de desvios de higiene Git/caminhos nos arquivos rastreados e quanto à reprodutibilidade determinística das duas baterias consecutivas; força de suporte **muito alta** no escopo auditado.
- **Corroboração independente e tentativa de refutação:**
  1. Reexecução dupla consecutiva sem intervenção manual (`60/60` execuções individuais de teste aprovadas com código `0` e contagens idênticas por suíte), capturando `stdout`/`stderr` em arquivos temporários (`tempfile.TemporaryFile`) para impedir bloqueio por herança de handles Win32 do `tracey daemon`.
  2. Reexecução da varredura de caminhos e higiene Git **após** o término das baterias `pytest`, refutando o risco de regeneração de caminhos temporários externos nos arquivos `metrics/*.json` gravados em encerramento de sessão (`autouse=True`).
- **Anomalias detectadas e corrigidas durante a auditoria:** Sete ocorrências de caminhos absolutos de máquina/diretório temporário foram detectadas na primeira varredura de `verify_squad_a.py` (em `reports/01-tracey-and-doc-lattice.md`, `reports/03-gittuf-and-witness.md` e `metrics/03-gittuf-and-witness.json` + gerador `run_timed` de `s03/test_suite.py`) e corrigidas imediatamente antes da dupla bateria final (detalhadas na Seção 3).
- **Veredito:** **Reproduzido e corroborado em execução independente** pelo Revisor Leader A nas três suítes (`s01`, `s02` e `s03`). *(O estado "confirmado/homologado" permanece prerrogativa exclusiva do operador.)*

---

## 2. Veredito Consolidado por Suíte

| Suíte | Artefatos Verificados (`suites/` · `reports/` · `metrics/`) | Rodada 1 (`pytest`) | Rodada 2 (`pytest`) | Determinismo (`rc` + contagem) | Autocontenção & Higiene Git | Auditoria de Relatório & Métricas | Veredito do Revisor Leader A |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`s01_doc_traceability`** | Completos (`test_suite.py` + `README.md` + 14 fixtures + `.md` + `.json`) | `exit 0` · `13 passed` (`37529.33 ms`) | `exit 0` · `13 passed` (`41343.48 ms`) | **Determinístico (`13/13` idênticos)** | `0` desvios | Completo e fiel ao JSON | **APROVADA (Corroborada)** |
| **`s02_ast_anchor_docguard_docsync`** | Completos (`test_suite.py` + `README.md` + `.md` + `.json`) | `exit 0` · `6 passed` (`10628.99 ms`) | `exit 0` · `6 passed` (`10800.50 ms`) | **Determinístico (`6/6` idênticos)** | `0` desvios | Completo e fiel ao JSON | **APROVADA (Corroborada)** |
| **`s03_git_attestation_gittuf_witness`** | Completos (`test_suite.py` + `.md` + `.json`) | `exit 0` · `11 passed` (`65559.32 ms`) | `exit 0` · `11 passed` (`73059.87 ms`) | **Determinístico (`11/11` idênticos)** | `0` desvios | Completo e fiel ao JSON | **APROVADA (Corroborada)** |

**Total reexecutado independentemente pelo Revisor Leader A:** `30 passed, 0 failed, 0 skipped, 0 errors` na Rodada 1 (`113717.64 ms`) e `30 passed, 0 failed, 0 skipped, 0 errors` na Rodada 2 (`125203.85 ms`) — **`60/60` execuções individuais de teste aprovadas sem oscilação**.

---

## 3. Auditoria de Autocontenção (100% Self-Contained Worktree) e Higiene Git

Medição direta realizada via `git ls-files --cached --others --exclude-standard` combinada com inspeção linha a linha por expressões regulares em `shared/verify_squad_a.py` sobre todos os **27 arquivos visíveis ao Git** pertencentes ao Esquadrão A (incluindo este laudo):

1. **Caminhos absolutos externos fora da worktree:** **`0` ocorrências** (`path_violations_squad_a: []`).
2. **Caminhos absolutos da própria worktree chumbados em código, JSON ou Markdown:** **`0` ocorrências** — todos os scripts Python resolvem rotas estritamente por `Path(__file__).resolve()`.
3. **Proibição absoluta de arquivos `.txt`:** **`0` arquivos `.txt`** em todo `benchmarks/lulaby-adr-tests/` (`hygiene_issues_bench_wide: []`).
4. **Isolamento de binários e pastas de ferramentas fora de `.gitignore`:** **`0` vazamentos** (`hygiene_issues_squad_a: []`). Todos os executáveis e ambientes pesados (`tracey.exe` compilado localmente, venv `doc-lattice`, `node_modules/docguard-cli`, `ds.exe`, `gittuf.exe` de `46,9 MB`, `witness.exe` de `75,1 MB`) permanecem confinados em `.bench-tools/s01`, `.bench-tools/s02` e `.bench-tools/s03`, e arquivos efêmeros de telemetria em `.tmp_runs/`, ambos ignorados por `benchmarks/lulaby-adr-tests/.gitignore`.

### Desvios Detectados e Corrigidos Imediatamente pelo Revisor Leader A
1. **`suites/s03_git_attestation_gittuf_witness/test_suite.py` + `metrics/03-gittuf-and-witness.json`:** Na saída bruta de `witness verify` (cenário `B1`), o logger Go gravava em `stderr_excerpt` o caminho curto 8.3 do diretório temporário do usuário no Windows (`AppData\Local\Temp\...\workspace\ci-receipt.intoto.jsonl`), e a fixture `persist_metrics_on_exit` regravava `metrics/03-gittuf-and-witness.json` a cada rodada `pytest`. Foi adicionada a função `_sanitize_stream(text, cwd)` em `run_timed` (`s03/test_suite.py:55-68`), sanitizando automaticamente `cwd`, `BENCH_ROOT` e prefixos de unidade Windows para marcadores portáteis (`<workspace>`, `<bench_root>`, `<temp_path>`). A regeneração automática durante as duas rodadas `pytest` confirmou `0` vazamentos subsequentes.
2. **`reports/01-tracey-and-doc-lattice.md` (linhas 4–6 e 27):** Substituídos os links `file:///` e caminho de máquina local por links relativos portáteis (`../suites/s01_doc_traceability/test_suite.py`, `../metrics/01-tracey-and-doc-lattice.json`) e substituída a menção ao caminho de instalação global do `node.exe` por referência ao executável no `PATH` do sistema.
3. **`reports/03-gittuf-and-witness.md` (linha 76):** Substituído o comando PowerShell com caminho absoluto da máquina por caminho relativo à raiz da worktree (`.\benchmarks\lulaby-adr-tests\.venv\Scripts\pytest.exe -v .\benchmarks\lulaby-adr-tests\suites\s03_git_attestation_gittuf_witness\test_suite.py`).
4. **`shared/verify_squad_a.py`:** Ajustado o mapeamento para cobrir simultaneamente os prefixos `s01`/`s02`/`s03` e `01-`/`02-`/`03-`, substituído `capture_output=True` por `tempfile.TemporaryFile` na execução do `pytest` e movida a varredura de higiene/caminhos para **depois** da dupla bateria `pytest`.

---

## 4. Verificação Detalhada de Conteúdo Empírico por Suíte

### 4.1. Suíte 01 — `s01_doc_traceability` (`Guardantix/doc-lattice` + `bearcove/tracey`)
- **Versões exatas medidas e verificadas:** `doc-lattice 7.4.1` (`CPython 3.14.7`) e `bearcove/tracey 1.4.0` (compilado localmente com `rustc 1.97.1` `x86_64-pc-windows-gnu` + WinLibs MinGW-w64 GCC `16.2.0` MSVCRT + `Vite 7.3.0`, após comprovar ausência de binário Windows oficial nas releases `v1.1.5`–`v1.4.0`).
- **Latências reais em milissegundos:** `doc-lattice` entre `488.783 ms` e `616.429 ms` por subcomando; `tracey` em `131.410 ms`–`207.014 ms` (daemon frio / `bump`) e `17.695 ms`–`20.729 ms` (daemon quente), conferindo com `metrics/01-tracey-and-doc-lattice.json`.
- **Separação casos positivos vs negativos e anomalias Windows 11:**
  - *Positivos (`test_01`, `test_02`, `test_12`):* Cadeia documental de 3 níveis (`REQUIREMENT-ZERO -> ADR-001 -> SPEC-001`) e 4 superfícies poliglotas (`.py`, `.ts`, `.rs`, `.ps1`) aprovadas (`exit 0`) tanto em `CRLF` sem BOM quanto em `UTF-8 BOM + CRLF` (com cerca `---` e inclusive `# r[impl ...]` colado ao BOM na linha 1).
  - *Negativos e refutações (`test_03` a `test_11`, `test_13`):* Bloqueio determinístico de deriva de ADR sem atualização de SPEC (`exit 1`), violação de escada de autoridade (`exit 1`), âncora quebrada (`exit 1`), edição de requisito sem bump (`tracey pre-commit` `exit 1`) e código defasado após `+2` (`StaleRequirement`, `exit 1`); além da comprovação empírica de 4 armadilhas críticas: (a) `doc-lattice reconcile` bloqueado em `win32` inclusive com `--dry-run` (`exit 2`, `_LOCKING_SUPPORTED = os.name != "nt"`), (b) falha `FRONTMATTER_ERROR` (`exit 2`) quando BOM precede `<!-- doc-lattice`, (c) rejeição de `.yml` pelo `tracey 1.4.0` (`IncludeUnparseableFile`, `exit 1`) e saída `0` para requisitos sem `impl`/`verify` (`--min-coverage` inexistente), e (d) deadlock de pipe Win32 no auto-start do `tracey daemon` (`bInheritHandles=TRUE`).

### 4.2. Suíte 02 — `s02_ast_anchor_docguard_docsync` (`raccioly/docguard` vs `ubgo/docsync`)
- **Versões exatas medidas e verificadas:** `docguard v0.51.0` (`docguard-cli@0.51.0`, commit `d766702b6650`, `Node.js v26.12.1` + `CPython 3.14.7`) e `ubgo/docsync ds v0.1.10` (commit `7e15abf65813`, `go1.27.1`).
- **Latências reais em milissegundos:** `ds check --json` em `97.28 ms`–`106.59 ms` (média `100.17 ms`) versus `docguard guard --format json` em `850.31 ms`–`1005.28 ms` (média `930.70 ms`), alinhadas a `metrics/02-docguard-vs-docsync.json`.
- **Separação casos positivos vs negativos e anomalias Windows 11:**
  - *Positivos:* Invariância byte a byte dos hashes AST `dg1:sha256:...` do `docguard` sob injeção de comentários, docstrings, vírgulas finais e `LF -> CRLF` em `.py` e `.ts` (`exit 0`), e invariância + preservação de `UTF-8 BOM + CRLF` pelo `docsync` em `.py` e `.ts` (`exit 0`).
  - *Negativos e refutações:* Bloqueio de mutação lógica (`>` -> `>=`, `100` -> `101`) com `exit 1` em ambos; descoberta do rebaixamento silencioso de severidade do `docguard v0.51.0` em arquivos Python com `UTF-8 BOM` (`U+FEFF` derruba `ast.parse(str)` para `pattern@1` / `ANC010 warn`, convertendo `exit 1` em `exit 2`); e refutação de suporte sintático pleno do `docsync v0.1.10` para Rust (camada heurística falha em `Quota.check` e `pub async fn` com `exit 2` e gera falso positivo `exit 1` em quebra de linha `rustfmt`) e PowerShell 7 (`.ps1` ausente em `Styles`, `exit 2` / `broken`).

### 4.3. Suíte 03 — `s03_git_attestation_gittuf_witness` (`gittuf` + `in-toto/witness`)
- **Versões exatas medidas e verificadas:** `gittuf version 0.18.0` (`SHA-256: de1e53c2...`) e `witness v0.12.0-afeb5a1` (`SHA-256: af9e2880...`), com `git 2.55.0.windows.4` e `OpenSSH_for_Windows_9.5p2`.
- **Latências reais em milissegundos:** `gittuf verify-ref` entre `1215.67 ms` e `2976.21 ms` (`rsl record` entre `398.70 ms` e `705.32 ms`); `witness run` entre `116.23 ms` e `135.75 ms` e `witness verify` entre `48.86 ms` e `55.48 ms`, conferindo com `metrics/03-gittuf-and-witness.json`.
- **Separação casos positivos vs negativos e anomalias Windows 11 NTFS:**
  - *Positivos (`A1`, `B1`):* Alteração autorizada em `src/app.py` com CRLF aprovada por `gittuf verify-ref` (`exit 0`); recibo legítimo `.intoto.jsonl` assinado pela chave de CI + política Rego aprovado por `witness verify` (`exit 0`).
  - *Negativos, vulnerabilidade NTFS e mitigação (`A2`–`A6`, `B2`–`B5`):* Bloqueio determinístico (`exit 1`) de edição direta em `.github/workflows/ci.yml` (`A2`), tentativa de autoaprovação de política (`A3`), recibo forjado por chave local do agente (`B2`), adulteração de SHA-256 no envelope DSSE (`B3`), deriva de bytes por `UTF-8 BOM + CRLF` no artefato atestado (`B4`) e comando não autorizado pela política Rego (`B5`). Comprovada ainda em `A5` a evasão crítica em NTFS quando `core.ignorecase=false` indexa `.GITHUB/WORKFLOWS/agent_bypass.yml` contra regra apenas de bloqueio em minúsculas (`fnmatch.Match(..., 0)` sensível a caixa aprova com `exit 0`), e comprovada em `A6` sua mitigação determinística (`exit 1`) via allowlist explícita `file:src/*` + regra residual `file:*` restrita ao mantenedor.

---

## 5. Comando de Reprodução do Validador Transversal

A partir da raiz da worktree:

```powershell
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe .\benchmarks\lulaby-adr-tests\shared\verify_squad_a.py
```

`nmem-skill-used: epistemic-marking`
