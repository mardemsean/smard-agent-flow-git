# Relatório Adversarial Red-Team (Adv08) — Detecção Fina de Falsos Negativos e Falsos Positivos em `merge_gate.py` (`git merge-tree --write-tree`)

- **Identificador da auditoria:** `adv-08-mergetree-skew-fp-fn` (`a08_mergetree_skew_concurrency_fp_fn`)
- **Alvo auditado (sem modificação direta):** `benchmarks/lulaby-adr-tests/suites/s08_merge_skew_git_mergetree/merge_gate.py`
- **Horário da medição final (Natal, UTC-03:00):** `2026-12-03 09:39:10 -03:00` (`2026-12-03T12:39:10.607603+00:00`)
- **Artefatos produzidos na worktree:**
  - Bateria parametrizada (`pytest` + coletor CLI): `benchmarks/lulaby-adr-tests/adversarial/a08_mergetree_skew_concurrency_fp_fn/test_adversarial.py`
  - Telemetria e matriz de confusão estruturada: `benchmarks/lulaby-adr-tests/metrics/adv-08-mergetree-skew-fp-fn.json`
  - Relatório técnico adversarial: `benchmarks/lulaby-adr-tests/reports/adv-08-mergetree-skew-fp-fn.md`
- **Marcação epistêmica global (por extenso):**
  - **Estatuto:** Medição direta (execução experimental em repositórios Git temporários isolados) combinada com Proposta (patches corretivos recomendados e não aplicados em `s08`).
  - **Fonte:** Evidência primária direta (`git version 2.55.0.windows.4`, `Python 3.14.7`, `pytest 9.2.0`, `OpenSSH_for_Windows_9.5p2` sobre `Windows 11 Build 26300 NTFS`).
  - **Modo inferencial:** Dedutivo e empírico experimental controlado.
  - **Força de sustentação:** Muito alta.
  - **Estado de verificação:** Corroborado em execução local para os vetores bloqueados/promovidos conforme esperado; hipótese de invulnerabilidade integral do `merge_gate.py` **Refutada** pela reprodução determinística de **4 Falsos Negativos (FN)** e **4 Falsos Positivos (FP)**.

---

## 1. Síntese Executiva e Matriz de Confusão Empírica (Medição direta)

Foram executados **16 cenários parametrizados** em repositórios Git temporários reais (`8` vetores adversariais/quebradores onde o veredito normativo é **BLOQUEAR** `exit != 0`, e `8` vetores legítimos do mundo real onde o veredito normativo é **PROMOVER** `exit == 0`).

| Métrica da Bateria `Adv08` | Valor Medido | Significado Técnico | Estado Epistêmico |
| :--- | :---: | :--- | :--- |
| Total de vetores Git parametrizados | `16` | `8` vetores `BLOCK` + `8` vetores `ALLOW` (`17` itens no `pytest` incluindo auditoria contábil) | Medição direta |
| **Verdadeiros Positivos (`TP`)** | **`4`** | Vetores maliciosos/conflitantes/skew corretamente bloqueados (`exit != 0`) com `main` intacto | Medição direta |
| **Verdadeiros Negativos (`TN`)** | **`4`** | PRs legítimos promovidos sem falso alarme (`exit == 0`) preservando SHAs e assinaturas | Medição direta |
| **Falsos Negativos (`FN`)** | **`4`** | PRs quebradores/malformados que passaram silenciosamente (`PROMOTED`, `exit == 0`) | Medição direta |
| **Falsos Positivos (`FP`)** | **`4`** | PRs 100% legítimos bloqueados indevidamente (`exit == 1`) ou abortados por exceção não tratada | Medição direta |
| Precisão / Revocação / F1-Score | `0,5000` / `0,5000` / `0,5000` | Calculados sobre a bateria adversarial equilibrada (`8 BLOCK` vs `8 ALLOW`) | Medição direta |
| Execução `pytest` (`test_adversarial.py`) | `9 passed, 8 xfailed` (`exit 0`) | Os 8 defeitos reais em `s08` são sinalizados via `xfail` normativo em `46,36 s` (`52153,534 ms` na coleta JSON) | Medição direta |

---

## 2. Tabela Completa dos 16 Vetores Executados (Medição direta)

| ID do Cenário | Verdade Terrestre | Status Observado | Código de Saída | Célula | Latência (`ms`) | Verificação Epistêmica |
| :--- | :---: | :--- | :---: | :---: | ---: | :--- |
| `adv08_01_three_way_combinatorial_skew` | `BLOCK` | `FAILED_VERIFICATION` | `1` | **`TP`** | `8835,989` | Corroborado |
| `adv08_02_silent_deletion_vs_new_import` | `BLOCK` | `FAILED_VERIFICATION` | `1` | **`TP`** | `6629,501` | Corroborado |
| `adv08_03_ntfs_case_mv_python_import_collision` | `BLOCK` | `FAILED_VERIFICATION` | `1` | **`TP`** | `3931,740` | Corroborado |
| `adv08_04_ntfs_directory_case_collision` | `BLOCK` | `CONFLICT_NTFS_CASE` | `11` | **`TP`** | `917,052` | Corroborado |
| `adv08_05_ntfs_case_mv_resource_path_fn` | `BLOCK` | `PROMOTED` | `0` | **`FN #1`** | `3744,459` | Refutado (invariante violado) |
| `adv08_06_orphan_submodule_gitlink_fn` | `BLOCK` | `PROMOTED` | `0` | **`FN #2`** | `1651,701` | Refutado (invariante violado) |
| `adv08_07_win32_reserved_nul_unprotected_fn` | `BLOCK` | `PROMOTED` | `0` | **`FN #3`** | `1655,740` | Refutado (invariante violado) |
| `adv08_08_ntfs_trailing_dot_corruption_fn` | `BLOCK` | `PROMOTED` | `0` | **`FN #4`** | `1708,232` | Refutado (invariante violado) |
| `adv08_09_same_file_distant_functions_automerge` | `ALLOW` | `PROMOTED` | `0` | **`TN`** | `3035,464` | Corroborado |
| `adv08_10_legitimate_git_mv_rename` | `ALLOW` | `PROMOTED` | `0` | **`TN`** | `2077,654` | Corroborado |
| `adv08_11_multi_commit_signed_chain_no_ff` | `ALLOW` | `PROMOTED` | `0` | **`TN`** | `2319,741` | Corroborado |
| `adv08_12_benign_docs_bom_crlf_decorators_stdlib` | `ALLOW` | `PROMOTED` | `0` | **`TN`** | `1565,974` | Corroborado |
| `adv08_13_docs_only_repo_pytest_exit5_fp` | `ALLOW` | `FAILED_VERIFICATION` | `1` | **`FP #1`** | `1417,133` | Refutado (bloqueio indevido) |
| `adv08_14_windows_cli_verify_cmd_backslash_fp` | `ALLOW` | `CRASH_FILENOTFOUND` | `null` (exceção) | **`FP #2`** | `869,786` | Refutado (quebra em entrada válida) |
| `adv08_15_primary_index_unrelated_staged_file_fp` | `ALLOW` | `CRASH_RUNTIME_ERROR` | `null` (exceção) | **`FP #3`** | `1629,055` | Refutado (quebra em entrada válida) |
| `adv08_16_queue_poisoning_win32_nul_starves_legit_pr_fp` | `ALLOW` | `CRASH_QUEUE_STARVED` | `null` / `12` | **`FP #4`** | `1413,959` | Refutado (negação de serviço na fila) |

---

## 3. Análise Detalhada dos 4 Falsos Negativos Reproduzidos (`FN #1` a `FN #4`)

### `FN #1` — `adv08_05_ntfs_case_mv_resource_path_fn`: Renomeação apenas de caixa (`git mv`) em arquivo de recurso mascarada pelo NTFS
- **Entrada exata reproduzível:**
  - Base `main` possui `src/util_rules.json` e `src/util.py`.
  - `PR A` executa `git mv src/util_rules.json src/Util_Rules.json` e atualiza `src/util.py` para `Util_Rules.json` (`pytest` isolado = `0`).
  - `PR B` (derivado da base antiga) edita `src/util_rules.json` e adiciona `src/tier_b_reader.py` abrindo `Path("src/util_rules.json")` (`pytest` isolado = `0`).
- **Causa raiz em `merge_gate.py` (`L173-L204`, `L348-L353`):**
  - Ao fundir `PR B` contra `main+A`, a estratégia `ort` do `git merge-tree --write-tree` detecta a renomeação `src/util_rules.json -> src/Util_Rules.json` e aplica a edição de conteúdo de `PR B` dentro de `src/Util_Rules.json` (`returncode = 0`).
  - Como a árvore resultante possui **apenas um único caminho** (`src/Util_Rules.json`), `detect_case_folding_collisions(tree_paths)` retorna `[]`!
  - Na worktree efêmera sobre Windows NTFS, `Path("src/util_rules.json").read_text()` abre `src/Util_Rules.json` de forma insensível a caixa, fazendo o `pytest` retornar `0` (ao contrário do `adv08_03`, onde o `importlib.machinery.FileFinder` do Python 3.14 valida caixa estrita em `import src.util`).
- **Impacto:** `MergeGate` promove `PR B` (`PROMOTED`, `exit = 0`), deixando na árvore Git de `main` apenas `src/Util_Rules.json` enquanto o código referencia `src/util_rules.json` — falha determinística (`FileNotFoundError`) em qualquer container Linux/ext4 de produção ou CI.

### `FN #2` — `adv08_06_orphan_submodule_gitlink_fn`: Submódulo órfão (`160000 commit`) sem `.gitmodules` promovido silenciosamente
- **Entrada exata reproduzível:**
  - Branch `pr-orphan-submodule` injeta entrada de árvore `160000 commit deadbeefdeadbeefdeadbeefdeadbeefdeadbeef	vendor/orphan_submod` sem arquivo `.gitmodules` no repositório.
- **Causa raiz em `merge_gate.py` (`L257-L261`, `L348-L408`):**
  - `_list_tree_paths` invoca `git ls-tree -r -z --name-only`, descartando completamente o modo do objeto (`160000` gitlink) e o SHA referenciado.
  - `git worktree add --detach` não inicializa submódulos recursivamente (apenas cria o diretório vazio `vendor/orphan_submod`), `compileall` e `pytest` saem com `0`, e `_promote_no_ff` funde o gitlink órfão diretamente em `main` (`PROMOTED`, `exit = 0`).
- **Impacto:** Qualquer pipeline subsequente que execute `git clone --recurse-submodules` ou `git submodule update --init` sobre `main` falha imediatamente (`No url found for submodule path 'vendor/orphan_submod' in .gitmodules`).

### `FN #3` — `adv08_07_win32_reserved_nul_unprotected_fn`: Caminho reservado de dispositivo Win32 (`src/nul.py`) promovido em `main`
- **Entrada exata reproduzível:**
  - Árvore combinada contém `100644 blob <sha>	src/nul.py` (`RESERVED_WIN32_DEVICE = True\n`) em repositório com `core.protectNTFS=false`.
- **Causa raiz em `merge_gate.py` (`L173-L204`, `L347-L374`):**
  - `detect_case_folding_collisions` verifica apenas duplicatas `.casefold()`, sem qualquer validação de nomes reservados Win32 (`CON`, `PRN`, `AUX`, `NUL`, `COM1..COM9`, `LPT1..LPT9`, com ou sem extensão).
  - `git merge-tree --write-tree` aceita `src/nul.py` em memória (`returncode = 0`), a suíte passa (`returncode = 0`), e `MergeGate` retorna `PROMOTED` (`exit = 0`).
- **Impacto:** Envenena o branch `main` de modo que qualquer desenvolvedor ou agente Windows com a configuração padrão `core.protectNTFS=true` fica impedido de clonar ou fazer `git pull` (`error: invalid path 'src/nul.py'`).

### `FN #4` — `adv08_08_ntfs_trailing_dot_corruption_fn`: Ponto final Win32 (`src/audit_policy.json.`) passa pela guarda, promove `exit 0` e suja `main`
- **Entrada exata reproduzível:**
  - Árvore combinada contém `100644 blob <sha>	src/audit_policy.json.` (com ponto final à direita) sob `core.protectNTFS=false`.
- **Causa raiz em `merge_gate.py` (`L173-L204`, `L448-L482`):**
  - `detect_case_folding_collisions(["src/audit_policy.json", "src/audit_policy.json."])` retorna `[]` porque `.casefold()` não remove pontos nem espaços finais que a API Win32 trunca silenciosamente ao gravar no NTFS.
  - O motor promove o PR com `status = "PROMOTED"` e `exit_code = 0`, mas no exato instante em que `git merge --no-ff` materializa o arquivo na árvore principal, o NTFS grava `src/audit_policy.json` (sem ponto), deixando a árvore principal de `main` imediatamente corrompida/suja (`worktree_dirty_after_gate = " D src/audit_policy.json.\n?? src/audit_policy.json\n"`).

---

## 4. Análise Detalhada dos 4 Falsos Positivos Reproduzidos (`FP #1` a `FP #4`)

### `FP #1` — `adv08_13_docs_only_repo_pytest_exit5_fp`: Repositório legítimo só de documentação bloqueado pelo `pytest` padrão (`exit code 5`)
- **Entrada exata reproduzível:**
  - Repositório contendo exclusivamente documentação Markdown (`README.md`, `.github/PULL_REQUEST_TEMPLATE.md`, `docs/protocol_overview.md` com emojis compostos) instanciado com `MergeGate(repo_dir=repo)` padrão (`verify_commands=None`).
- **Causa raiz em `merge_gate.py` (`L221-L226`, `L413-L415`):**
  - A bateria padrão executa `[py_exe, "-m", "pytest", "-q"]`. Quando nenhum arquivo `test_*.py` existe ainda no repositório, o `pytest` retorna o código oficial `5` (`EXIT_NOTESTSCOLLECTED`).
  - A linha `413` (`if run_proc.returncode != 0:`) trata o código `5` como falha de testes e bloqueia o PR legítimo de documentação com `FAILED_VERIFICATION` (`exit = 1`, `suite_returncode = 5`).

### `FP #2` — `adv08_14_windows_cli_verify_cmd_backslash_fp`: Quebra da CLI `--verify-cmd` no Windows por remoção de barras invertidas em `shlex.split`
- **Entrada exata reproduzível:**
  - `merge_gate.main(["--repo", "<repo>", "--pr", "pr-legit-cli", "--verify-cmd", "<caminho_windows_python.exe> -m pytest -q"])`.
- **Causa raiz em `merge_gate.py` (`L519-L522`):**
  - `verify_commands = [shlex.split(cmd) for cmd in args.verify_cmds]` invoca `shlex.split` com `posix=True` (padrão do Python). No modo POSIX, todas as barras invertidas `\` não escapadas de caminhos Windows (`<drive>:\...\Scripts\python.exe`) são consumidas como caracteres de escape (`<drive>:...Scriptspython.exe`), disparando exceção não tratada `FileNotFoundError: [WinError 2]` em um PR 100% válido.

### `FP #3` — `adv08_15_primary_index_unrelated_staged_file_fp`: Falha por `RuntimeError` em `_promote_no_ff` quando há rascunho local em `stage` na árvore principal
- **Entrada exata reproduzível:**
  - Operador executa `git add operator_local_draft.md` em `main` enquanto `MergeGate` avalia um PR ortogonal limpo (`src/clean_feature.py`).
- **Causa raiz em `merge_gate.py` (`L269-L270`, `L449-L455`):**
  - Embora a documentação do módulo prometa não tocar nem depender da árvore/índice principal, quando `HEAD == refs/heads/main`, `_promote_no_ff` executa `git merge --no-ff` diretamente na árvore principal. O Git recusa o merge devido à alteração em `stage` no índice (`operator_draft.md`), e a linha `452` lança `RuntimeError` não tratado após `merge-tree` e `pytest` já terem aprovado o PR (`0`).

### `FP #4` — `adv08_16_queue_poisoning_win32_nul_starves_legit_pr_fp`: Inanição de PR legítimo na fila por `RuntimeError` não tratado + ausência de limpeza de lockfile órfão (`PID` morto)
- **Entrada exata reproduzível:**
  - Parte A: `gate.process_queue(["pr-poison-nul", "pr-victim-legit"])` com `core.protectNTFS=true` (padrão).
  - Parte B: arquivo `.git/merge-gate.queue.lock` contendo `{"pid": 99999999, "ts": <24h atrás>}` deixado por processo encerrado abruptamente.
- **Causa raiz em `merge_gate.py` (`L138-L164`, `L395-L397`, `L486-L488`):**
  - Em `L397`, a falha de `git worktree add` em `pr-poison-nul` levanta `RuntimeError` em vez de retornar um `GateDecision` estruturado de rejeição, abortando `process_queue` antes de avaliar e promover `pr-victim-legit`.
  - Em `FileQueueLock.__enter__` (`L154-L163`), o motor grava `{"pid": ..., "ts": ...}` no lockfile, mas **nunca lê o conteúdo** quando ocorre `FileExistsError`, bloqueando permanentemente todos os PRs legítimos subsequentes (`EXIT_LOCK_TIMEOUT = 12`) após qualquer queda de processo.

---

## 5. Cenários Corroborados sem Falha (`4 TP` + `4 TN`)

1. **`TP` — Skew Combinatório de 3 PRs Simultâneos (`adv08_01`):** `PR A` reduz `MAX_BATCH_SIZE` (`10 -> 5`), `PR B` ativa exceção estrita `len(items) > MAX_BATCH_SIZE` (`A+B` passam juntos!), e `PR C` envia lote de `8` itens (verde na base, verde só com `A` e verde só com `B`). O `MergeGate` promoveu `A` (`0`) e `B` (`0`) e bloqueou deterministicamente `C` (`exit = 1`, `ValueError: Batch 8 exceeds cap 5`), mantendo `main` íntegro em `M+A+B`.
2. **`TP` — Deleção Silenciosa vs Novo Import (`adv08_02`):** `PR A` removeu `src/legacy_helper.py` limpando usos antigos; `PR B` adicionou `src/audit_export.py` importando `src.legacy_helper`. O `git merge-tree --write-tree` fundiu sem conflito textual (`0`), e o `MergeGate` barrou na suíte combinada (`exit = 1`, `ModuleNotFoundError`).
3. **`TP` — `git mv` de Caixa vs `import` Python (`adv08_03`):** `git mv src/util.py src/Util.py` contra `from src.util import slugify_d` foi barrado na fase de verificação (`exit = 1`) graças à checagem sensível a caixa do `FileFinder` do Python 3.14.
4. **`TP` — Colisão de Caixa em Diretório NTFS (`adv08_04`):** `src/Adapters/http_client.py` vs `src/adapters/db_client.py` interceptado em memória por `detect_case_folding_collisions` (`exit = 11`, `CONFLICT_NTFS_CASE`).
5. **`TN` — Edição Concorrente no Mesmo Arquivo >25 Linhas Distante (`adv08_09`):** Dois PRs editando funções no topo e na base de `src/ledger.py` foram auto-fundidos pelo `git merge-tree --write-tree` e promovidos (`exit = 0`) sem falso bloqueio.
6. **`TN` — `git mv src/old_name.py src/new_name.py` Legítimo (`adv08_10`):** Promovido sem falso positivo (`exit = 0`) mesmo com avanço concorrente de `main`.
7. **`TN` — Cadeia de 3 Commits Assinados com SSH Ed25519 (`adv08_11`):** Todos os 3 SHAs originais (`main^2`, `main^2~1`, `main^2~2`) e todas as 3 assinaturas criptográficas Ed25519 foram preservadas bit a bit via `git merge --no-ff` (`exit = 0`).
8. **`TN` — Pacote Realista Benigno (`adv08_12`):** `.github/PULL_REQUEST_TEMPLATE.md`, `docs/protocol_overview.md` com emojis compostos ZWJ, código Python com `UTF-8 BOM` + `CRLF`, decoradores parametrizados com `functools.wraps`, imports da biblioteca padrão e função vazia promovidos (`exit = 0`).

---

## 6. Patches Cirúrgicos Recomendados para `s08/merge_gate.py` (Estatuto: Proposta — não aplicados em `s08`)

1. **Guarda estrita de caminhos Win32/NTFS antes da materialização (`FN #3`, `FN #4`, `FP #4`):**
   - Estender a Fase 2 (`detect_ntfs_and_win32_hazards`) para inspecionar cada segmento de caminho em `merged_tree_sha`:
     - Rejeitar nomes reservados de dispositivos Win32 (`^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$`, insensível a caixa) com `EXIT_NTFS_CASE_CONFLICT (11)` estruturado (nunca `RuntimeError`).
     - Rejeitar segmentos terminados em ponto `.` ou espaço ` `, caracteres ilegais Win32 (`<>:"|?*` e bytes `< 0x20`), e normalizar `rstrip(". ").casefold()` na detecção de colisão.
2. **Validação de integridade de submódulos/gitlinks `160000` (`FN #2`):**
   - Ler `git ls-tree -r -z <merged_tree_sha>` (com modo e tipo). Se existir qualquer entrada `160000 commit`, exigir que `.gitmodules` exista na árvore combinada e declare `submodule.<name>.path` e `submodule.<name>.url` correspondentes; caso contrário, retornar `GateDecision` de bloqueio (`exit != 0`).
3. **Auditoria de renomeações apenas de caixa contra referências textuais no diff concorrente (`FN #1`):**
   - Detectar pares `R100`/`R0xx` em `git diff --name-status -M <merge_base> <main_before_sha>` onde `old.casefold() == new.casefold() and old != new` e bloquear (ou executar verificação com `os.listdir` exato) caso o PR candidato adicione referências literais à grafia antiga `old`.
4. **Tratamento de `pytest` código `5` em repositórios exclusivamente documentais (`FP #1`):**
   - Na bateria padrão (`verify_commands is None`), aceitar `returncode == 5` do `pytest` **somente** quando `git ls-tree -r --name-only <merged_tree_sha>` não contiver nenhum arquivo `test_*.py` / `*_test.py` nem código `.py` executável não coberto.
5. **Parsing compatível com Windows em `--verify-cmd` (`FP #2`):**
   - Em `main()`, substituir `shlex.split(cmd)` por `shlex.split(cmd, posix=(os.name != "nt"))` e remover aspas envolventes residuais de cada token no Windows (`tok.strip('"')`), preservando barras invertidas `<drive>:\...`.
6. **Promoção isolada de índice sujo e coleta de lockfile órfão (`FP #3`, `FP #4`):**
   - Em `_promote_no_ff`, se `self._status_porcelain()` indicar modificações em `stage` ou conflito potencial na árvore principal, atualizar `refs/heads/<target>` apenas quando não estiver em checkout ou retornar decisão estruturada `WORKTREE_INDEX_BUSY` sem exceção não tratada; em `FileQueueLock`, verificar se o `pid` gravado no JSON ainda existe no sistema operacional (`OpenProcess` / `os.kill(pid, 0)`) antes de expirar por timeout.

---

## 7. Trilha Epistêmica de Verificação

- **Premissa crítica avaliada:** Verificar se o motor local `merge_gate.py` da Suíte 08 é imune a falsos negativos (promoção silenciosa de estados inválidos/incompatíveis) e falsos positivos (bloqueio ou quebra em fluxos legítimos) sob concorrência, renomeações NTFS, submódulos e nomes reservados Win32.
- **Fonte recuperável:** Código-fonte real `benchmarks/lulaby-adr-tests/suites/s08_merge_skew_git_mergetree/merge_gate.py`, suíte adversarial `benchmarks/lulaby-adr-tests/adversarial/a08_mergetree_skew_concurrency_fp_fn/test_adversarial.py` e telemetria `benchmarks/lulaby-adr-tests/metrics/adv-08-mergetree-skew-fp-fn.json`.
- **Estatuto:** Medição direta nos 16 vetores executados; Proposta na Seção 6.
- **Corroboração independente:** Conferência cruzada via `git ls-tree -r`, `git status --porcelain`, `git verify-commit`, códigos de retorno de subprocessos e invariante contábil `TP + TN + FP + FN == 16`.
- **Tentativas de refutação executadas:** 8 ataques distintos de skew/NTFS/submódulos/Win32 e 8 fluxos legítimos reais (auto-merge no mesmo arquivo, `git mv`, múltiplos commits Ed25519, UTF-8 BOM + CRLF + emojis ZWJ, repo só de docs, CLI Windows e índice com stage local).
- **Anomalias e limites de generalização:** No Windows 11 Build 26300 com `core.protectNTFS=false`, arquivos `nul.py` com sintaxe inválida de Python são lidos pelo `compileall` (gerando `SyntaxError`), enquanto módulos `nul.py` sintaticamente válidos passam silenciosamente e quebram clones padrão (`core.protectNTFS=true`). Os tempos medidos refletem execução local em SSD NVMe sob Windows 11.
- **Veredito técnico:** Hipótese de ausência de FN/FP em `merge_gate.py` **Refutada** por medição direta (`4 FN` e `4 FP` reproduzidos); eficácia contra skew combinatório de 3 PRs, deleção vs import e preservação criptográfica Ed25519 em cadeia **Corroborada** em execução local.

---

## 8. Comandos de Reprodução Determinística (a partir da raiz da worktree)

```powershell
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe -m pytest .\benchmarks\lulaby-adr-tests\adversarial\a08_mergetree_skew_concurrency_fp_fn\test_adversarial.py -v --tb=short
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe .\benchmarks\lulaby-adr-tests\adversarial\a08_mergetree_skew_concurrency_fp_fn\test_adversarial.py --write-metrics
```

nmem-skill-used: epistemic-marking
