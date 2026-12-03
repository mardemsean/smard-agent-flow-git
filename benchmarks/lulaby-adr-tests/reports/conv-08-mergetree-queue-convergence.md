# Relatório de Convergência (Conv08) — Fila Especulativa de Merge Semântico com Bisseção Binária sobre `git merge-tree --write-tree --messages`

- **Identificador da suíte:** `c08_mergetree_semantic_queue_fresh_params` (`conv-08-mergetree-queue-convergence`)
- **Onda:** Wave 3B — Convergência com Parâmetros Novos e Caça a Falsos Positivos/Falsos Negativos
- **Horário da medição final (Natal, UTC-03:00):** `2026-12-03 16:44:45 -03:00` (`2026-12-03T19:44:45.147546+00:00`)
- **Artefatos produzidos na worktree (somente na pasta `c08`, relatório e métrica):**
  - Motor especulativo convergido: `benchmarks/lulaby-adr-tests/convergence/c08_mergetree_semantic_queue_fresh_params/smard_semantic_merge_queue.py`
  - Bateria parametrizada de convergência (`91` vetores reais + auditoria contábil = `92` itens `pytest`): `benchmarks/lulaby-adr-tests/convergence/c08_mergetree_semantic_queue_fresh_params/test_convergence.py`
  - Telemetria estruturada JSON: `benchmarks/lulaby-adr-tests/metrics/conv-08-mergetree-queue-convergence.json`
  - Relatório técnico: `benchmarks/lulaby-adr-tests/reports/conv-08-mergetree-queue-convergence.md`
- **Alvos mantidos intactos (somente leitura):** `protocol/*`, `benchmarks/lulaby-adr-tests/suites/s08_merge_skew_git_mergetree/*`, `benchmarks/lulaby-adr-tests/adversarial/a08_mergetree_skew_concurrency_fp_fn/*` e `.gitattributes`.

---

## 1. Marcação Epistêmica e Inventário de Versões / Licenças SPDX

- **Estatuto epistêmico:** Medição direta (execução experimental real em repositórios Git isolados sobre NTFS sob dupla execução independente de `pytest`) combinada com Observação direta (leitura do código-fonte de referência de `s08` e `a08`), Dedução (equivalência de prioridade FIFO da bisseção binária) e Proposta (recomendação de promoção do motor ao protocolo determinístico SMard).
- **Autoridade da fonte:** Primária direta (subprocessos reais de `git`, `python`, `pytest` e `ssh-keygen`, sem uso de `unittest.mock` ou simulações falsas).
- **Modo inferencial:** Dedutivo e empírico experimental controlado.
- **Força de sustentação:** Muito alta.
- **Estado de verificação:** Corroborado em execução local com paridade determinística de `100%` item a item em dupla rodada independente (`92 passed, 0 failed` nas duas rodadas).

| Componente Executado | Versão Exata Observada | Licença SPDX | Papel na Convergência |
| :--- | :--- | :---: | :--- |
| `smard_semantic_merge_queue.py` | `1.0.0` | `MIT` | Fila especulativa com bisseção binária, auditoria NTFS/Win32/submódulo e AST Python 3.14 em memória |
| Git for Windows (`git merge-tree`, `ls-tree`, `cat-file`, `update-ref`, `fast-import`) | `git version 2.55.0.windows.4` | `GPL-2.0-only` | Fusão especulativa `ort` em memória (`--write-tree --messages`), inspeção de árvores e promoção atômica |
| CPython (`ast`, `configparser`, `subprocess`, `ctypes`) | `3.14.7` | `PSF-2.0` | Parser AST nativo 3.14 (incluindo `match`, `type`, `async`, `@dataclass`), detecção de PID morto no Win32 |
| `pytest` | `9.2.0` | `MIT` | Execução da bateria parametrizada (`92` itens) e verificação de comportamento em worktree efêmera |
| OpenSSH for Windows (`ssh-keygen` / `git verify-commit`) | `OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2` | `SSH-OpenSSH` | Geração e verificação criptográfica de assinaturas Ed25519 preservadas em `--no-ff` |

---

## 2. Síntese Executiva e Matriz de Confusão (`FP = 0`, `FN = 0`, Paridade `100%`)

O motor `SmardSemanticMergeQueue` fecha integralmente os **4 Falsos Negativos (`FN #1` a `FN #4`)** e os **4 Falsos Positivos (`FP #1` a `FP #4`)** reproduzidos sobre o `merge_gate.py` legado na auditoria adversarial `Adv08`, mantendo `100%` dos cenários saudáveis e comprovando **`FP = 0` e `FN = 0`** em **75 novos lotes concorrentes inéditos de 2 a 8 PRs simultâneos** (total de `91` vetores distintos e `92` itens executados no `pytest`).

### 2.1 Comparativo de Evolução (Baseline Wave 2 `Adv08` vs Convergência Wave 3B `Conv08`)

| Recorte Avaliado | Total de Vetores | `TP` | `TN` | `FP` | `FN` | Precisão | Revocação | F1-Score | Acurácia | Latência Média (`ms`) | Mediana (`ms`) | P95 (`ms`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: |
| Baseline Wave 2 (`s08/merge_gate.py` em `Adv08`) | `16` | `4` | `4` | `4` | `4` | `0,5000` | `0,5000` | `0,5000` | `50,00%` | `3259,596 ms` | — | — |
| **Convergência Regressão `Adv08` (`R01..R16`)** | **`16`** | **`8`** | **`8`** | **`0`** | **`0`** | **`1,0000`** | **`1,0000`** | **`1,0000`** | **`100,00%`** | **`1995,520 ms`** | **`1807,327 ms`** | **`2608,896 ms`** |
| **Convergência 75 Lotes Inéditos (`F01..F75`, 2–8 PRs)** | **`75`** | **`50`** | **`25`** | **`0`** | **`0`** | **`1,0000`** | **`1,0000`** | **`1,0000`** | **`100,00%`** | **`3806,528 ms`** | **`3410,274 ms`** | **`7010,342 ms`** |
| **Total Combinado `Conv08` (`R01..R16` + `F01..F75`)** | **`91`** | **`58`** | **`33`** | **`0`** | **`0`** | **`1,0000`** | **`1,0000`** | **`1,0000`** | **`100,00%`** | **`3488,109 ms`** | **`3022,859 ms`** | **`7010,342 ms`** |

### 2.2 Dupla Execução Independente de `pytest` (Medição direta)

| Rodada `pytest` | Código de Saída | Itens Aprovados | Itens Falhos | Paridade Item a Item | Tempo de Parede (`ms`) |
| :--- | :---: | :---: | :---: | :---: | ---: |
| Tentativa 1 | `0` | `92` | `0` | `100%` idêntica à Tentativa 2 (`92/92`) | `360270,36 ms` |
| Tentativa 2 | `0` | `92` | `0` | `100%` idêntica à Tentativa 1 (`92/92`) | `355830,81 ms` |

---

## 3. Arquitetura do Motor `smard_semantic_merge_queue.py` (Observação direta e Dedução)

O novo motor opera em **4 camadas determinísticas encadeadas**, projetadas para eliminar falsos negativos silenciosos sem sacrificar throughput nem gerar falsos alarmes:

1. **Fila Especulativa com Bisseção Binária sobre `git merge-tree --write-tree --messages`:**
   - Para uma fila ordenada FIFO `[PR_1, PR_2, ..., PR_N]`, constrói em memória a cadeia especulativa de árvores combinadas (`git merge-tree --write-tree --messages` + `git commit-tree`) sem tocar a árvore principal nem o índice.
   - Em lotes limpos (`25/25` lotes positivos `F01..F25`), o lote inteiro de 2 a 8 PRs é validado em **exatamente 1 verificação especulativa (`speculative_checks == 1`, `bisection_splits == 0`)** e promovido em bloco preservando 100% da topologia `--no-ff`, SHAs originais e assinaturas Ed25519.
   - Em lotes contendo 1 ou 2 PRs defeituosos/conflitantes, a recursão binária (`mid = len // 2`) divide o lote preservando a prioridade FIFO exata, isola e **expele estritamente o(s) PR(s) culpado(s)** e promove todos os demais PRs saudáveis sem inanição.
2. **Auditoria de Árvore NTFS, Win32 e Submódulos em Memória (`git ls-tree -r -z`):**
   - **Colisões de caixa NTFS (`EXIT_NTFS_CASE_CONFLICT = 11`):** detecta colisões de arquivos e prefixos de diretório após normalização canônica NTFS (`segment.rstrip(". ").casefold()`).
   - **Perigos Win32/NTFS (`EXIT_WIN32_PATH_HAZARD = 14`):** bloqueia antes de qualquer checkout nomes reservados de dispositivos (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`, com ou sem extensão, em qualquer segmento), segmentos terminados em ponto `.` ou espaço ` ` e caracteres ilegais (`<>:"|?*`, `< 0x20`), mesmo sob `core.protectNTFS=false`.
   - **Submódulos/gitlinks `160000` (`EXIT_ORPHAN_SUBMODULE = 13`):** exige presença de `.gitmodules` na árvore fundida com declaração correspondente de `path` e `url` não vazia e válida para todo objeto `160000 commit`.
3. **Verificador Estático AST Python 3.14 sobre a Árvore Fundida (`git cat-file --batch` + `ast.parse`):**
   - Lê todos os arquivos `.py` da árvore fundida em uma única chamada em lote `git cat-file --batch` (tolerando `UTF-8 BOM` conforme PEP 263).
   - Valida: erros de sintaxe (`AST_SYNTAX_ERROR`), módulos internos deletados ou com caixa divergente (`AST_MISSING_MODULE`, `AST_CASE_MISMATCH_MODULE`), símbolos/atributos/métodos removidos (`AST_MISSING_SYMBOL`, `AST_MISSING_METHOD`), e divergência exata de aridade e assinatura em chamadas diretas, por módulo, por subpacote, em construtores `@dataclass`/`__init__`, métodos `async def`, `@classmethod` e `@staticmethod` (`AST_UNEXPECTED_KEYWORD`, `AST_MISSING_REQUIRED_ARG`, `AST_ARITY_TOO_MANY_POS`, `AST_POSONLY_AS_KEYWORD`, `AST_MISSING_REQUIRED_KWONLY`, `AST_MULTIPLE_VALUES_FOR_ARG`).
   - Verifica sensibilidade à caixa de caminhos de recursos não-Python (`Path(...)`, `Path / "arquivo"`, `open(...)`, `os.path.join(...)`) contra os caminhos reais de `git ls-tree`, bloqueando com `CONFLICT_CASE_SENSITIVE_RESOURCE` (`exit = 16`) qualquer referência que seria mascarada pelo NTFS no Windows e causaria `FileNotFoundError` no Linux.
   - Evita falsos positivos respeitando `try/except ImportError`, blocos `with pytest.raises(...)`, stubs `@overload`, variáveis locais que sombreiam nomes importados, `*args`/`**kwargs` e bases externas.
4. **Endurecimento Operacional (Zero FP) e Promoção Segura:**
   - Aceita `pytest` saída `5` (`EXIT_NOTESTSCOLLECTED`) na bateria padrão **exclusivamente** quando nem a árvore base nem a árvore fundida contêm arquivos de teste (impedindo bypass por deleção da pasta `tests/`).
   - Parsing de `--verify-cmd` compatível com barras invertidas do Windows (`shlex.split(..., posix=False)`).
   - Promoção atômica disjunta (`git update-ref` com compare-and-swap + `git rm` de deletados **antes** de `git checkout` de adicionados/modificados): preserva arquivos não relacionados em `stage` na árvore principal (`FP #3`) e impede perda de arquivo em renomeações apenas de caixa no NTFS.
   - `FileQueueLock` com sondagem real de processo vivo no SO (`OpenProcess` + `GetExitCodeProcess` no Windows) para remover automaticamente lockfiles órfãos de PID morto sem nunca violar contenção legítima de PID ativo (`EXIT_LOCK_TIMEOUT = 12`).

---

## 4. Desempenho por Família de Vetores (Medição direta)

| Família de Testes | Vetores | `TP` | `TN` | `FP` | `FN` | Acurácia | Média (`ms`) | Mediana (`ms`) | P95 (`ms`) | Soma (`ms`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: |
| `clean_concurrent_batch` (`F01..F25`, 2–8 PRs positivos) | `25` | `0` | `25` | `0` | `0` | `100%` | `2469,228 ms` | `2261,071 ms` | `3865,483 ms` | `61730,708 ms` |
| `ast_arity_signature_skew` (`F26..F40`, 2–8 PRs) | `15` | `15` | `0` | `0` | `0` | `100%` | `4293,778 ms` | `4628,823 ms` | `6030,700 ms` | `64406,668 ms` |
| `ast_symbol_module_skew` (`F41..F50`, 2–8 PRs) | `10` | `10` | `0` | `0` | `0` | `100%` | `4168,247 ms` | `4024,477 ms` | `6717,705 ms` | `41682,470 ms` |
| `ntfs_win32_submodule_hazard` (`F51..F62`, 2–8 PRs) | `12` | `12` | `0` | `0` | `0` | `100%` | `3950,751 ms` | `3707,861 ms` | `5728,769 ms` | `47409,011 ms` |
| `structural_conflict_bisection` (`F63..F67`, 2–8 PRs) | `5` | `5` | `0` | `0` | `0` | `100%` | `3615,709 ms` | `3731,412 ms` | `5575,870 ms` | `18078,544 ms` |
| `combinatorial_runtime_skew` (`R01` + `F68..F75`, 3–8 PRs) | `9` | `9` | `0` | `0` | `0` | `100%` | `6519,106 ms` | `6489,756 ms` | `8809,666 ms` | `58671,958 ms` |
| `adv08_fn_closure` (`R05..R08`) | `4` | `4` | `0` | `0` | `0` | `100%` | `1333,877 ms` | `1231,159 ms` | `1862,337 ms` | `5335,507 ms` |
| `adv08_fp_closure` (`R13..R16`) | `4` | `0` | `4` | `0` | `0` | `100%` | `1785,605 ms` | `1785,850 ms` | `2213,418 ms` | `7142,421 ms` |
| Regressões individuais `Adv08` (`R02`, `R03`, `R04`, `R09`, `R10`, `R11`, `R12`) | `7` | `3` | `4` | `0` | `0` | `100%` | `1851,519 ms` | `1873,471 ms` | `2608,896 ms` | `12960,634 ms` |

---

## 5. Fechamento dos 8 Defeitos Históricos de `Adv08` e Achados Empíricos Inéditos no Windows 11 NTFS

### 5.1 Fechamento Comprovado dos 4 FN e 4 FP de `Adv08` (Medição direta)

- **`FN #1` (`R05`) — Renomeação apenas de caixa em recurso JSON (`util_rules.json` → `Util_Rules.json`):** bloqueado em memória por `CONFLICT_CASE_SENSITIVE_RESOURCE` (`exit = 16`), expulsando `pr-lower-json-reader` e promovendo `pr-case-mv-json`.
- **`FN #2` (`R06`) — Submódulo gitlink órfão `160000` sem `.gitmodules`:** bloqueado em memória por `CONFLICT_ORPHAN_SUBMODULE` (`exit = 13`) mantendo `main` intacto.
- **`FN #3` (`R07`) — Nome reservado Win32 `src/nul.py` sob `core.protectNTFS=false`:** bloqueado em memória por `CONFLICT_WIN32_PATH` (`exit = 14`) antes de qualquer checkout.
- **`FN #4` (`R08`) — Ponto final NTFS `src/audit_policy.json.`:** bloqueado em memória por `CONFLICT_WIN32_PATH` (`exit = 14`), com `git status --porcelain == ""` preservado em `main`.
- **`FP #1` (`R13`) — Repositório somente de documentação (`pytest` exit `5`):** promovido (`PROMOTED`, `exit = 0`) pela fila padrão.
- **`FP #2` (`R14`) — CLI Windows `--verify-cmd` com barras invertidas:** promovido (`exit = 0`) via `parse_verify_command` (`posix=False`).
- **`FP #3` (`R15`) — Arquivo não relacionado em `stage` no índice principal (`operator_local_draft.md`):** PR promovido sem exceção, mantendo `A  operator_local_draft.md` 100% intacto no índice do operador.
- **`FP #4` (`R16`) — Envenenamento de fila (`src/nul.py`) + lockfile de PID morto (`99999999`):** lockfile órfão removido automaticamente, PR malformado expulso com `exit = 14`, PR legítimo promovido (`exit = 0`) e lock de PID vivo ainda respeitado (`exit = 12`).

### 5.2 Três Armadilhas Reais do Windows 11 NTFS Descobertas e Sanadas Durante a Convergência (Medição direta)

1. **Ordem `git rm` vs `git checkout` em renomeações apenas de caixa (`F57`):** ao promover em bloco uma renomeação `templates/email.md → templates/Email.md`, executar `git checkout` antes de `git rm` fazia o `git rm` apagar `templates/Email.md` no NTFS insensível à caixa. A inversão determinística (`git rm` dos removidos **antes** de `git checkout` dos adicionados/modificados) zerou a sujeira em `git status`.
2. **Dobra silenciosa de caixa no `git fast-import` no Windows (`R03`, `R05`):** sob `core.ignorecase=true`, `git fast-import` dobrava `M 100644 <sha> src/Util.py` de volta para `src/util.py`. O uso explícito de `git -c core.ignorecase=false fast-import` preservou a caixa exata no banco de objetos.
3. **Instabilidade de `fork()` do `ssh-keygen` MSYS2 sob alta concorrência (`R11`, `F25`):** sob carga paralela intensa da swarm, o `ssh-keygen` MSYS2 interno do Git falhava esporadicamente em `git commit -S`. Configurar `gpg.ssh.program` para o binário nativo Win32 do OpenSSH (`OpenSSH_for_Windows_9.5p2`) com backoff limitado produziu `100%` de paridade nas duas rodadas completas (`92/92` x 2).

---

## 6. Trilha Epistêmica de Verificação e Veredito Objetivo

- **Premissa crítica avaliada:** Verificar se a fila especulativa com bisseção binária, auditoria NTFS/Win32/submódulo em memória e verificação estática AST Python 3.14 atinge `FP = 0`, `FN = 0` e paridade determinística de `100%` sobre todas as regressões `Adv08` e `75` novos lotes concorrentes (2–8 PRs).
- **Fonte recuperável:** `smard_semantic_merge_queue.py`, `test_convergence.py` e `metrics/conv-08-mergetree-queue-convergence.json`.
- **Corroboração independente:** Dupla execução completa de `pytest` (`92 passed, 0 failed` em `360270,36 ms` e `355830,81 ms`, paridade item a item `100%`), verificação direta de ancestralidade `git merge-base --is-ancestor`, `git status --porcelain`, `git worktree list` (zero worktrees vazadas) e `git verify-commit` sobre cadeias assinadas Ed25519.
- **Tentativas de refutação executadas:** 58 cenários adversariais/conflitantes/skew (incluindo lotes de 8 PRs com 2 culpados simultâneos, skew combinatório de 3 e 4 PRs, renomeações de caixa em código e recursos, nomes reservados Win32, pontos/espaços finais e submódulos órfãos) e 33 cenários legítimos difíceis (auto-merge no mesmo arquivo em até 8 PRs, evoluções retrocompatíveis, `@overload`, `pytest.raises`, BOM+CRLF+emojis ZWJ, submódulo válido, repositório só de docs, índice com `stage` local e assinaturas Ed25519).
- **Limites de generalização declarados:** A verificação estática AST cobre código Python 3.14 (sem execução dinâmica de código arbitrário, delegando invariantes comportamentais de valores em tempo de execução à fase opcional de worktree efêmera com `unittest`/`pytest`); para repositórios poliglotas (Rust/TypeScript), a camada estática deve ser composta com os verificadores de contrato específicos (`Conv09`).
- **Veredito técnico objetivo (Proposta para o protocolo SMard):** **APROVADO PARA PROMOÇÃO** — substituir `suites/s08_merge_skew_git_mergetree/merge_gate.py` pelo motor convergido `smard_semantic_merge_queue.py` como portão padrão de fila especulativa local no protocolo SMard (mediante ratificação humana em PR dedicado), dado o ganho comprovado de `50,00% → 100,00%` de acurácia (`4 FN + 4 FP → 0 FN + 0 FP`), execução em `1` check especulativo para lotes saudáveis de até 8 PRs e `100%` de paridade determinística em Windows 11 NTFS.

---

## 7. Comandos de Reprodução Determinística (a partir da raiz da worktree)

```powershell
.\benchmarks\lulaby-adr-tests\.venv\Scripts\pytest.exe .\benchmarks\lulaby-adr-tests\convergence\c08_mergetree_semantic_queue_fresh_params\test_convergence.py -v --tb=short
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe .\benchmarks\lulaby-adr-tests\convergence\c08_mergetree_semantic_queue_fresh_params\test_convergence.py --write-metrics --run-double-pytest
```

nmem-skill-used: epistemic-marking
