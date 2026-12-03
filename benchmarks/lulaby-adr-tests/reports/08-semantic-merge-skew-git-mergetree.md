# Relatório Empírico e Adversarial — Suíte 08: Fila Anti-Skew Local com `git merge-tree --write-tree`

- **Identificador da suíte:** `s08_merge_skew_git_mergetree`
- **Horário da medição final (Natal, UTC-03:00):** `2026-12-03 09:01:18 -03:00` (`2026-12-03T12:01:18.599092+00:00`)
- **Artefatos versionados na worktree:**
  - Motor determinístico da fila: `benchmarks/lulaby-adr-tests/suites/s08_merge_skew_git_mergetree/merge_gate.py`
  - Bateria reproduzível (`pytest` e CLI): `benchmarks/lulaby-adr-tests/suites/s08_merge_skew_git_mergetree/test_suite.py`
  - Métricas estruturadas: `benchmarks/lulaby-adr-tests/metrics/08-semantic-merge-skew-git-mergetree.json`
- **Estado epistêmico global:** **Corroborado em execução local** (com **Medição direta** de latências, códigos de saída, hashes criptográficos e anomalias do sistema de arquivos NTFS).

---

## 1. Ambiente de Execução Real (Medição direta)

| Componente | Versão / Especificação Medida | Estado Epistêmico |
| :--- | :--- | :--- |
| Sistema Operacional | `Windows 11 (10.0.26300) AMD64` sobre volume `NTFS` | Medição direta |
| Git Nativo | `git version 2.55.0.windows.4` | Medição direta |
| Runtime Python | `Python 3.14.7` (venv local da bateria) | Medição direta |
| Executor de Testes | `pytest 9.2.0` (`pluggy 1.7.0`) | Medição direta |
| Criptografia SSH | `OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2` (`ssh-keygen.exe 9.5.6.4`) | Medição direta |
| Tempo total da bateria (8 cenários) | `27248,892 ms` (`27,25 s` em coleta completa; `8 passed` no `pytest`) | Medição direta |

---

## 2. Arquitetura do Motor `merge_gate.py`

O motor `merge_gate.py` implementa uma fila serializada local de integração contínua sem depender de GitHub Enterprise Merge Queue nem de banco PostgreSQL externo, operando em cinco estágios atômicos:

1. **Trava exclusiva serializada (`FileQueueLock`):** cria atomicamente `.git/merge-gate.queue.lock` via `os.O_CREAT | os.O_EXCL` e relê o SHA vivo do branch alvo (`main`) **dentro da seção crítica**. Isso garante que o segundo PR da fila seja sempre avaliado contra o estado já atualizado pelo primeiro PR promovido, eliminando a janela de *merge skew*.
2. **Fusão estrutural pura em memória (`git merge-tree --write-tree <main_tip> <pr_tip>`):** calcula o OID da árvore combinada diretamente no banco de objetos do Git em **31 ms a 59 ms**, sem tocar no índice (`.git/index`) nem sujar arquivos rastreados ou não rastreados da árvore de trabalho principal. Conflitos textuais abortam imediatamente (`exit 10`, `CONFLICT_STRUCTURAL`) sem instanciar worktree nem rodar `pytest`.
3. **Guarda de colisão de caixa para Windows NTFS (`detect_case_folding_collisions`):** varre `git ls-tree -r -z --name-only <merged_tree_sha>` com `.casefold()` em **~30 ms a 37 ms**, bloqueando caminhos distintos apenas por maiúsculas/minúsculas (`Tax_Rules.py` vs `tax_rules.py`) com `exit 11` (`CONFLICT_NTFS_CASE`) antes que o checkout no NTFS corrompa silenciosamente um dos arquivos.
4. **Materialização efêmera destacada + suíte combinada:** sintetiza um objeto commit não referenciado (`git commit-tree <merged_tree_sha> -p <main_tip> -p <pr_tip>`), abre uma `git worktree add --detach` temporária fora da árvore principal (~120 ms a 308 ms), executa compilação de bytecode (`python -m compileall -q .`) e `pytest` sobre o estado combinado (~509 ms a 687 ms), e remove incondicionalmente a worktree efêmera (`git worktree remove --force` + `git worktree prune`).
5. **Promoção sem perda de histórico nem assinatura (`git merge --no-ff`):** executada exclusivamente quando todos os estágios anteriores retornam `0`. Preserva bit a bit os SHAs originais dos commits do autor e suas assinaturas criptográficas SSH Ed25519 (sem `rebase` destrutivo).

---

## 3. Resultados Empíricos dos 8 Cenários (4 Mandatórios + 4 Casos-Limite Windows/NTFS)

### Tabela Consolidada de Medições Reais

| Cenário | Tipo | Código `merge_gate` | Status | `merge-tree` (ms) | Worktree (ms) | Suíte Combinada (ms) | Total Gate (ms) | Estado Epistêmico |
| :--- | :--- | :---: | :--- | ---: | ---: | ---: | ---: | :--- |
| **1A. PR Ortogonal A** (`pr-a`, 2 commits) | Positivo | `0` | `PROMOTED` | `35,772` | `169,801` | `687,285` | `1425,999` | Corroborado em execução local |
| **1B. PR Ortogonal B** (`pr-b`, contra `main+A`) | Positivo | `0` | `PROMOTED` | `36,169` | `131,288` | `573,681` | `1193,379` | Corroborado em execução local |
| **2. Conflito Textual Direto** (`pr-eur` vs `pr-usd`) | Negativo | `10` | `CONFLICT_STRUCTURAL` | `58,857` | `0,000` | `0,000` | `184,042` | Corroborado em execução local |
| **3. Semantic Merge Skew** (`rate` -> `tax_rate`) | Negativo (Mortal) | `1` | `FAILED_VERIFICATION` | `37,302` | `135,664` | `538,792` | `936,959` | Corroborado em execução local |
| **4. Assinatura SSH Ed25519 + SHA Intacto** | Positivo Cripto | `0` | `PROMOTED` | `46,395` | `308,319` | `516,271` | `1315,501` | Corroborado em execução local |
| **5A. Armadilha Windows CRLF vs LF** | Negativo Windows | `10` | `CONFLICT_STRUCTURAL` | `49,532` | `0,000` | `0,000` | `219,803` | Corroborado em execução local |
| **5B. Armadilha Windows UTF-8 BOM (`EF BB BF`)** | Negativo Windows | `1` | `FAILED_VERIFICATION` | `34,467` | `120,603` | `547,753` | `1022,652` | Corroborado em execução local |
| **5C. Colisão de Caixa NTFS (`Tax_Rules.py`)** | Negativo NTFS | `11` | `CONFLICT_NTFS_CASE` | `33,278` | `0,000` | `0,000` | `196,429` | Medição direta |
| **5D. Isolamento de Árvore Suja + Lock Busy** | Negativo / Limite | `1` / `12` | `FAILED` / `LOCK_CONTENTION` | `38,013` / `0,0` | `130,527` / `0,0` | `586,041` / `0,0` | `1013,718` / `199,229` | Corroborado em execução local |

---

### Detalhamento por Cenário

#### Cenário 1 — Dois PRs Ortogonais Compatíveis (`exit 0`)
- **Execução:** A partir da base `5778e3949ba2`, o `pr-a` adicionou `discounts.py` + `test_discounts.py` em 2 commits (`ddafee34230a` e `d29d3c9abc84`) e o `pr-b` adicionou `receipts.py` + `test_receipts.py` (`1546ae8b0750`).
- **Prova de serialização e integridade:** O `pr-a` avançou `main` para `f9cc58b35558` (`1425,999 ms`). Imediatamente na sequência, o `pr-b` foi avaliado contra o novo `main` (`f9cc58b35558`, e não contra a base antiga `5778e3949ba2`), executando os **3 testes combinados** (`3 passed in 0.02s`) e promovendo `main` para `17182b4c63d6` (`1193,379 ms`).
- **Preservação de SHAs:** `git rev-parse main~1^2` retornou exatamente `d29d3c9abc84817b93ba790f06ef961e4519e5fb` e `git rev-parse main^2` retornou `1546ae8b0750bba992bafc450bb2536ef2731773`, preservando 100% dos commits originais.
- **Estado epistêmico:** **Corroborado em execução local**.

#### Cenário 2 — Conflito Textual Direto Barrado em Memória (`exit 10`)
- **Execução:** `pr-usd` e `pr-eur` alteraram `DEFAULT_CURRENCY` na mesma linha de `billing.py`. Após promoção de `pr-usd` (`c666b026a634`), o `git merge-tree --write-tree` avaliou `pr-eur` em **58,857 ms** e retornou código diferente de zero com `CONFLICT (content): Merge conflict in billing.py`.
- **Economia e isolamento:** Nenhuma worktree foi criada (`0,0 ms`), o `pytest` não foi disparado (`suite_returncode = null`), a árvore principal permaneceu limpa (`git status --porcelain == ""`) e `main` permaneceu intacta em `c666b026a634`.
- **Estado epistêmico:** **Corroborado em execução local**.

#### Cenário 3 — Semantic Merge Skew Clássico: O Teste Mortal (`exit 1`)
- **Configuração real:**
  - Base `main` (`efbb11e681f1`): `def calculate_fee(amount: int, rate: float = 0.05) -> float`.
  - **PR A (`pr-rename-tax-rate`):** renomeou `rate` para `tax_rate` em `billing.py` e atualizou `test_billing.py`. **Isoladamente passou no `pytest` (`returncode = 0` em `425,257 ms`)**.
  - **PR B (`pr-checkout-caller`):** criado da mesma base `efbb11e681f1`, tocando exclusivamente `checkout.py` e `test_checkout.py` com chamada `calculate_fee(100, rate=0.10)`. **Isoladamente também passou no `pytest` (`returncode = 0` em `390,082 ms`)**.
- **O que aconteceu na fila serializada:**
  1. PR A entrou em `main` (`c445953474dc`, `exit 0`).
  2. Quando PR B entrou em avaliação contra `c445953474dc`, `git merge-tree --write-tree` fundiu as duas árvores em **37,302 ms com ZERO conflitos Git**, gerando o SHA de árvore combinada `318fb96dbffc92514de405d007d738c6f8ff1ca0`. Qualquer pipeline que exija apenas testes isolados por branch mais ausência de conflito Git quebraria `main` silenciosamente aqui.
  3. O `merge_gate.py` materializou a árvore `318fb96dbffc...` em worktree efêmera (`135,664 ms`) e executou a suíte combinada (`538,792 ms`), que falhou deterministicamente com `returncode = 1` e erro exato:
     `TypeError: calculate_fee() got an unexpected keyword argument 'rate'`.
  4. A promoção foi bloqueada (`exit 1`, `FAILED_VERIFICATION`), a worktree efêmera foi removida em `67,984 ms`, e `main` permaneceu 100% íntegra em `c445953474dc` (`pytest` pós-rejeição em `main` retornou `0` em `423,483 ms`).
- **Estado epistêmico:** **Corroborado em execução local**.

#### Cenário 4 — Preservação de Assinatura Criptográfica SSH Ed25519 e Commit SHA (`exit 0`)
- **Execução:** Par de chaves temporário `Ed25519` gerado via `ssh-keygen.exe` (`18,487 ms`), configurado com `gpg.format=ssh` e `gpg.ssh.allowedSignersFile`. O commit assinado `d949b62e534a91da5fadaaf75a67a0012799d335` foi criado em `pr-signed` enquanto `main` divergia independentemente (`cb774df5c4b5`), impedindo *fast-forward* e tornando qualquer *rebase* destrutivo para a assinatura.
- **Verificação pós-merge (`git merge --no-ff`):**
  - `main` avançou para `10ef29474dfee959c1db5c4f07b0131b7c347f56`.
  - O segundo pai (`main^2`) permaneceu bit a bit idêntico ao SHA original `d949b62e534a91da5fadaaf75a67a0012799d335`.
  - Tanto `git verify-commit d949b62e534a...` quanto `git --no-pager log --show-signature -n 1 d949b62e534a...` retornaram **código `0`** (`204,310 ms`) com saída real:
    `Good "git" signature for signer@smardlabs.local with ED25519 key SHA256:h2WsFt9ZlG8N0DaD1ZcOLKN/IO5bUpW5pVK8nKvZtPg`.
- **Estado epistêmico:** **Corroborado em execução local**.

---

## 4. Descobertas Adversariais e Anomalias Reais no Windows 11 / NTFS

1. **Rejeição de OID de árvore puro por `git worktree add --detach` (Refutado em execução local):**
   - A hipótese ingênua de passar diretamente o SHA de árvore retornado por `git merge-tree --write-tree` para `git worktree add --detach <dir> <tree_sha>` foi testada no `git 2.55.0.windows.4` e **falha com código de saída `128`**: `error: object <sha> is a tree, not a commit`.
   - Solução implementada em `merge_gate.py`: criação de um objeto commit efêmero sem referência de branch via `git commit-tree <merged_tree_sha> -p <main_sha> -p <pr_sha>`, permitindo materialização limpa e instantânea sem mover `refs/heads/main`.

2. **Ponto cego crítico do `git merge-tree --write-tree` em colisões de caixa no NTFS (Medição direta):**
   - No Cenário 5C, `main` adicionou `tax_rules.py` e o PR concorrente adicionou `Tax_Rules.py`. O comando nativo `git merge-tree --write-tree` retornou **código de saída `0`** (`33,278 ms`, árvore `8b245dfa58dc246b73b73f3eda869f03ee7c2f64`), pois o modelo interno de árvores do Git diferencia maiúsculas de minúsculas em memória sem consultar o sistema de arquivos NTFS. Na sondagem direta sem guarda, materializar essa árvore no NTFS sobrescreveu silenciosamente um arquivo pelo outro e deixou a worktree recém-criada imediatamente suja (` M Helper.py` / ` M Tax_Rules.py`).
   - O estágio `detect_case_folding_collisions` do `merge_gate.py` interceptou a colisão `Tax_Rules.py <-> tax_rules.py` em `30,801 ms` e bloqueou com código `11` (`CONFLICT_NTFS_CASE`).

3. **Armadilhas Windows de BOM UTF-8 (`EF BB BF`) e quebra de linha `CRLF` (Corroborado em execução local):**
   - **UTF-8 BOM (Cenário 5B):** quando um PR endurece `config_loader.py` para `encoding="utf-8"` estrito (RFC 8259) e outro PR originado de base antiga grava `settings.json` com BOM UTF-8 (`\xef\xbb\xbf`), ambos passam isoladamente (`exit 0`) e `git merge-tree --write-tree` funde sem conflitos (`exit 0` em `34,467 ms`). A suíte combinada na worktree efêmera barra a corrupção com `json.decoder.JSONDecodeError: Unexpected UTF-8 BOM` (`exit 1`).
   - **CRLF integral (Cenário 5A):** a regravação acidental de um arquivo `LF` com `CRLF` no PR transforma todas as linhas em um único bloco alterado e colide com qualquer edição ortogonal `LF` em `main`, sendo barrada imediatamente em memória pelo `git merge-tree --write-tree` em `49,532 ms` (`exit 10`).

---

## 5. Trilha Epistêmica de Verificação

- **Premissa crítica avaliada:** É possível eliminar *semantic merge skew* localmente no Windows 11 sem GitHub Enterprise nem PostgreSQL usando `git merge-tree --write-tree` + worktree efêmera destacada + `git merge --no-ff`, mantendo a árvore principal limpa e preservando SHAs e assinaturas SSH originais.
- **Fonte recuperável:** Execução real auditável de `benchmarks/lulaby-adr-tests/suites/s08_merge_skew_git_mergetree/merge_gate.py` e `benchmarks/lulaby-adr-tests/suites/s08_merge_skew_git_mergetree/test_suite.py`, com telemetria persistida em `benchmarks/lulaby-adr-tests/metrics/08-semantic-merge-skew-git-mergetree.json`.
- **Estatuto das afirmações:** Medição direta de tempos, códigos de retorno e hashes Git; relato operacional reproduzível via `pytest`.
- **Corroboração independente:** Validação cruzada com `git verify-commit`, `git --no-pager log --show-signature`, `git rev-parse main^2`, `git status --porcelain` e `git worktree list --porcelain`.
- **Tentativas de refutação executadas:** Injeção de `TypeError` cruzado entre arquivos distintos sem conflito de linhas (Cenário 3), colisão direta de linha (Cenário 2), colisão de nomes apenas por maiúsculas/minúsculas no NTFS (Cenário 5C), injeção de BOM UTF-8 entre módulos distintos (Cenário 5B), regravação `CRLF` (Cenário 5A) e contenção simultânea de lockfile com arquivo local não rastreado na worktree principal (Cenário 5D).
- **Anomalias registradas e limites de generalização:** (a) `git merge-tree` nativo não detecta colisões de caixa do NTFS sozinho — exige a guarda explícita `casefold()` incluída no `merge_gate.py`; (b) objetos commit efêmeros criados por `git commit-tree` sem referência ficam inofensivos no banco de objetos até coleta periódica (`git gc`); (c) o lockfile `.git/merge-gate.queue.lock` serializa agentes na mesma máquina/volume NTFS local, não substituindo coordenação distribuída multi-servidor em rede sem armazenamento compartilhado coerente.
- **Veredito técnico:** **Corroborado em execução local** (aguardando avaliação soberana do operador para eventual ratificação).

---

## 6. Reexecução Determinística

A partir da raiz da bateria (`benchmarks/lulaby-adr-tests`), execute com o interpretador local `.venv`:

```powershell
.\.venv\Scripts\python.exe -m pytest suites/s08_merge_skew_git_mergetree/test_suite.py -v --tb=short
.\.venv\Scripts\python.exe suites/s08_merge_skew_git_mergetree/test_suite.py --write-metrics
```
