# Laudo de Auditoria Independente — Revisor Leader O (Wave 3B: `Conv07`, `Conv08`, `Conv09`)

- **Escopo supervisionado (proporção 3:1):**
  - `Conv07`: `benchmarks/lulaby-adr-tests/convergence/c07_git_allparent_attestation_fresh_params/`
  - `Conv08`: `benchmarks/lulaby-adr-tests/convergence/c08_mergetree_semantic_queue_fresh_params/`
  - `Conv09`: `benchmarks/lulaby-adr-tests/convergence/c09_crosslang_ffi_contracts_fresh_params/`
- **Validador oficial executado:** `benchmarks/lulaby-adr-tests/shared/verify_squad_o.py` (Python `3.14.7`, `pytest 9.2.0`, ambiente isolado `benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe`)
- **Data da auditoria final (Natal, UTC-03:00):** `2026-12-03 17:08 -03:00`
- **Veredito consolidado do Esquadrão O:** **APROVADO (`overall_ok = true`, `exit 0`) — `3/3` suítes convergidas com `FP = 0`, `FN = 0`, `100,0%` de paridade determinística em dupla execução independente (`668/668` testes aprovados), `0` desvios de higiene Git/autocontenção e `100%` de integridade criptográfica de `protocol/*`, `suites/*`, `adversarial/*` e `.gitattributes`.**

---

## 1. Bloco de Marcação Epistêmica

| Dimensão | Classificação |
|---|---|
| **Tipo de enunciado** | **Medição direta** (dupla execução independente de `pytest` sobre as 3 suítes via `shared/verify_squad_o.py`, verificação criptográfica SHA-256 pré e pós-execução e validação `Sign-SmardDeterministicProtocol.ps1 -VerifyOnly`), **observação direta** (leitura dos relatórios, métricas JSON, `git status` e inspeção estática anti-mock e anti-caminhos externos), **dedução** (conformidade plena de convergência `FP = 0 / FN = 0` e determinismo) e **proposta** (promoção condicional dos 3 guardiões ao protocolo principal). |
| **Autoridade da fonte** | **Primária direta** — reexecução independente conduzida pelo Revisor Leader O sem reutilizar resultados em cache dos executores, invocando binários e compiladores reais (`git`, `gittuf`, `witness`, `ssh-keygen`, `openssl`, `oasdiff`, `osv-scanner`, `opa`, `rustc`, `tsc`, `pyright`). |
| **Modo inferencial** | Experimental controlado (duas rodadas completas consecutivas por suíte) + auditoria determinística de hashes e invariantes Git. |
| **Força do suporte** | **Muito alta** — `100%` das verificações automatizadas e manuais passaram (`overall_ok = true`, `668/668` itens `pytest` aprovados em dupla rodada, `0` violações). |
| **Estado de verificação** | **Corroborado independentemente em execução local** na worktree `smard-agent-flow-lulaby-adr-tests`; promoção a `protocol/*` permanece pendente de ratificação humana em PR dedicado. |

---

## 2. Reexecução Independente de `pytest` (Dupla Rodada) e Matriz Consolidada `TP / TN / FP / FN`

Todas as três suítes foram reexecutadas duas vezes consecutivas de forma independente pelo validador `benchmarks/lulaby-adr-tests/shared/verify_squad_o.py`.

| Suíte | Itens `pytest` | Rodada 1 Leader O (`exit` / tempo) | Rodada 2 Leader O (`exit` / tempo) | Paridade Item a Item | Vetores (`Regressão + Inéditos`) | `TP` | `TN` | `FP` | `FN` | Veredito |
|---|---:|---|---|---:|---:|---:|---:|---:|---:|---|
| **`Conv07`** (`c07_git_allparent_attestation_fresh_params`) | `103` | `0` / `198 349,24 ms` (`103 passed`) | `0` / `194 887,65 ms` (`103 passed`) | `103/103` (`100,0%`) | `102` (`27 a07 + 75`) | `63` | `39` | **`0`** | **`0`** | **APROVADO** |
| **`Conv08`** (`c08_mergetree_semantic_queue_fresh_params`) | `92` | `0` / `359 906,13 ms` (`92 passed`) | `0` / `359 783,59 ms` (`92 passed`) | `92/92` (`100,0%`) | `91` (`16 a08 + 75`) | `58` | `33` | **`0`** | **`0`** | **APROVADO** |
| **`Conv09`** (`c09_crosslang_ffi_contracts_fresh_params`) | `139` | `0` / `38 022,91 ms` (`139 passed`) | `0` / `34 761,69 ms` (`139 passed`) | `139/139` (`100,0%`) | `138` (`48 a09 + 90`) | `79` | `59` | **`0`** | **`0`** | **APROVADO** |
| **Total Esquadrão O** | **`334`** (`668` exec.) | **`0` / `596 278,28 ms`** | **`0` / `589 432,93 ms`** | **`334/334` (`100,0%`)** | **`331` (`91 + 240`)** | **`200`** | **`131`** | **`0`** | **`0`** | **APROVADO (`3/3`)** |

*Telemetria de convergência auditada nos JSONs:*
- **`Conv07` (`metrics/conv-07-git-attestation-convergence.json`):** `12/12` campos convergidos de FP = `0` e `12/12` de FN = `0`; `368` campos positivos de latência em `ms`; `5` menções em `ms` no relatório; fechou os `8 FN + 4 FP` do baseline `Adv07` e revelou/corrigiu dois defeitos reais sob parâmetros inéditos (`CONV07-FIX-01`: dominância de `N` pais em octopus merge; `CONV07-FIX-02`: OpenSSL MinGW64 nativo Win32 + normalização CRLF→LF no `keyid`).
- **`Conv08` (`metrics/conv-08-mergetree-queue-convergence.json`):** `32/32` campos convergidos de FP = `0` e `32/32` de FN = `0`; `166` campos positivos de latência em `ms`; `50` menções em `ms` no relatório; fechou os `4 FN + 4 FP` do baseline `Adv08` (`50,00% → 100,00%` de acurácia) e comprovou bisseção FIFO com `1` check especulativo em `25/25` lotes limpos de 2–8 PRs.
- **`Conv09` (`metrics/conv-09-crosslang-contracts-convergence.json`):** `8/8` campos convergidos de FP = `0` e `8/8` de FN = `0`; `332` campos positivos de latência em `ms`; `7` menções em `ms` no relatório; fechou o FN de `enum` em respostas `2xx` atrás de `$ref` local, corrigiu roteamento UTF-16BE em OpenAPI 3.1 e comprovou `100%` sobre PyO3, NAPI-RS, C-ABI, OpenAPI 3.0/3.1, pré-normalização BOM pré-`osv-scanner` e paridade Rego/OPA.

---

## 3. Auditoria de Execução Real (Zero Mocks Falsos), Versões e Licenças SPDX

| Suíte | Arquivos Python Auditados | Sinais de Execução Real Detectados | Hits de Mocks (`unittest.mock` / `MagicMock`) | Motores Reais, Versões e Licenças SPDX Verificados nos Relatórios |
|---|---|---|---:|---|
| **`Conv07`** | `smard_git_attestation_guard.py`, `test_convergence.py` | `git`, `gittuf`, `witness`, `subprocess.run`, `subprocess.check_output` | **`0`** | `gittuf 0.18.0` (`Apache-2.0`), `witness v0.12.0-afeb5a1` (`Apache-2.0`), `git 2.55.0.windows.4` (`GPL-2.0-only`), `OpenSSH 9.5p2` (`BSD-2-Clause`), `OpenSSL 3.5.7` (`Apache-2.0`), `CPython 3.14.7` (`PSF-2.0`), `pytest 9.2.0` (`MIT`). |
| **`Conv08`** | `smard_semantic_merge_queue.py`, `test_convergence.py` | `git`, `subprocess.run` | **`0`** | `smard_semantic_merge_queue.py 1.0.0` (`MIT`), `git 2.55.0.windows.4` (`GPL-2.0-only`), `CPython 3.14.7` (`PSF-2.0`), `pytest 9.2.0` (`MIT`), `OpenSSH 9.5p2` (`SSH-OpenSSH`). |
| **`Conv09`** | `smard_contract_guard.py`, `test_convergence.py` | `git`, `oasdiff`, `opa`, `osv-scanner`, `pyright`, `rustc`, `tsc`, `subprocess.run` | **`0`** | `oasdiff 1.41.0` (`Apache-2.0`), `osv-scanner 2.7.1` / `osv-scalibr 0.5.3` (`Apache-2.0`), `opa 1.23.0` (`Apache-2.0`), `rustc 1.97.1` (`MIT OR Apache-2.0`), `tsc 7.0.2` (`Apache-2.0`), `pyright 1.1.414` (`MIT`), `Node.js 26.12.1` (`MIT`), `CPython 3.14.7` (`PSF-2.0`), `pytest 9.2.0` (`MIT`). |

---

## 4. Auditoria de Integridade de Ativos Protegidos, Higiene Git e Autocontenção (Lei 07)

| Controle Auditado | Resultado Medido | Evidência Direta |
|---|---|---|
| **`protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` (pré e pós-pytest)** | **PASS (`exit 0`)** | `OK_PROTOCOL_DIGESTS_VERIFIED: Todos os 4 alvos, codificacoes/EOL e invariantes da maquina de estados conferem exatamente com RATIFICATION-RECEIPT-PROTOCOL-v1.0.md.` |
| **Integridade SHA-256 de `protocol/*` (pré e pós-pytest)** | **PASS (`5/5` intactos)** | `protocol_mismatches = []` (`pre_run_ok = true`, `post_run_ok = true`). |
| **Integridade SHA-256 combinada de `suites/*` (pré e pós-pytest)** | **PASS (`113/113` intactos)** | `suites_combined_sha256 = 724021bb453c8e1307e86e4f1ca9e1bf4c23e665fef23731f99f3a4d698e9afe`, `suites_mismatches = []`. |
| **Integridade Git de `adversarial/*` e `.gitattributes`** | **PASS (`0` alterações)** | `git status --porcelain -- protocol benchmarks/lulaby-adr-tests/suites benchmarks/lulaby-adr-tests/adversarial .gitattributes` retornou saída vazia. |
| **Zero `.txt` fora de `.gitignore` (regra estrita `.md`)** | **PASS (`0` arquivos `.txt`)** | `git ls-files --cached --others --exclude-standard -- benchmarks/lulaby-adr-tests` retornou `0` ocorrências `*.txt`. |
| **Zero binários/caches fora de `.gitignore`** | **PASS (`0` ocorrências)** | `hygiene_issues_squad_o = []`, `hygiene_issues_bench_wide = []` (`0` executáveis, `0` artefatos > 1 MiB, `0` diretórios proibidos vazados). |
| **Zero caminhos absolutos fixos / externos (Lei 07)** | **PASS (`0` violações)** | `path_violations_squad_o = []` em todos os arquivos do Esquadrão O; único literal sintético verificado foi `Z:/sensitive/target.ini` (`c07/test_convergence.py:1445`), vetor sintético de ataque de symlink absoluto em unidade inexistente. |
| **Qualidade dos relatórios (`ms`, versões, SPDX, positivos/negativos, marcação epistêmica)** | **PASS (`3/3` relatórios)** | `content_audit.ok = true` e `problems = []` em `conv-07`, `conv-08` e `conv-09` (mínimo de `7` marcadores epistêmicos distintos em cada relatório). |

---

## 5. Desvios Encontrados e Intervenções do Leader O

- **Desvios críticos encontrados:** **Nenhum (`0`).** Não foi necessária nenhuma correção emergencial em código, testes, métricas ou relatórios de `Conv07`, `Conv08` ou `Conv09`.
- **Observação menor sem impacto funcional:** o relatório `conv-08-mergetree-queue-convergence.md` contém um marcador de skill (`nmem-skill-used: epistemic-marking`) na linha final (135), inócuo e sem impacto sobre higiene, autocontenção ou clareza técnica.

---

## 6. Síntese para Promoção ao Protocolo (Proposta)

Com base na auditoria independente com `FP = 0`, `FN = 0` e `100,0%` de paridade determinística em dupla execução sobre `331` vetores reais (`91` regressões Wave 2 + `240` parâmetros inéditos Wave 3B), o Revisor Leader O recomenda **aprovar integralmente o Esquadrão O** e submeter os três módulos convergidos à ratificação humana em PR dedicado:

1. **`smard_git_attestation_guard.py` (`Conv07`):** guarda de atestação Git com verificação de todos os pais, dominância generalizada de `N` pais, canonização NTFS `.casefold()`, bloqueio estrito de modos `120000`/`160000`, precedência terminante `DENY`-vence/default-deny e recibos DSSE/Witness ligados ao commit com OpenSSH/OpenSSL Win32 nativos.
2. **`smard_semantic_merge_queue.py` (`Conv08`):** fila especulativa com bisseção binária FIFO sobre `git merge-tree --write-tree --messages`, auditoria NTFS/Win32/submódulo em memória, verificação estática AST Python 3.14 e promoção atômica disjunta resistente a renomeações apenas de caixa e lockfiles órfãos.
3. **`smard_contract_guard.py` (`Conv09`):** guardião unificado de contratos OpenAPI 3.0/3.1 (`oasdiff 1.41.0` + resolução de `$ref` local em respostas `2xx`), analisador semântico PyO3/NAPI-RS/C-ABI integrado a `rustc`/`pyright`/`tsc`, pré-normalização controlada de UTF-8 BOM pré-`osv-scanner 2.7.1` e paridade Rego/OPA.
