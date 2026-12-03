# Laudo de Auditoria do Revisor Leader M — Convergência Wave 3B (Conv01, Conv02, Conv03)

- **Papel:** Revisor Leader M (supervisão em proporção 3:1 sobre Conv01, Conv02 e Conv03)
- **Data da auditoria (Natal, UTC-03:00):** 2026-12-03 15:51 -03:00
- **Validador independente executado:** `benchmarks/lulaby-adr-tests/shared/verify_squad_m.py`
- **Branch / Worktree:** `smard-agent-flow-lulaby-adr-tests` (100% autocontida; `protocol/*` preservado byte a byte)
- **Veredito Global do Esquadrão M:** **APROVADO (`overall_ok = true`, `exit 0`)** — todas as 3 suítes (`685` testes × 2 rodadas = `1.370` execuções) passaram de forma 100% determinística, sem mocks enganosos, com higiene Git impecável e `protocol/*` intacto; **os 3 executores provaram que `protocol/*` v2 em disco possui brechas residuais reais sob parâmetros inéditos e forneceram patches cirúrgicos locais que alcançam `FP = 0`, `FN = 0` e `100,0%` de paridade.**

---

## 1. Bloco de Marcação Epistêmica

| Dimensão | Classificação | Fundamentação Verificável |
|---|---|---|
| **Tipo de afirmação** | **Medição direta** (dupla reexecução independente de `pytest` nas 3 suítes, latências em `ms`, digests SHA-256 de `protocol/*`, `Sign-SmardDeterministicProtocol.ps1 -VerifyOnly`, higiene Git) + **Observação direta** (leitura integral dos 3 relatórios `.md`, dos 3 JSONs em `metrics/` e de `shared/verify_squad_m.py`) + **Dedução** (síntese de interdependências e composição obrigatória dos patches Conv01 + Conv02 + Conv03) + **Proposta** (pacote atômico unificado `protocol/*` v3 para ratificação) | Nenhuma métrica foi inferida ou simulada; todos os vereditos de execução provêm do `verify_squad_m.py` rodado de forma independente pelo Revisor Leader M. |
| **Autoridade da fonte** | **Primária direta** | Reexecução ao vivo via `benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe` (`CPython 3.14.7`, `pytest 9.2.0`) contra os binários reais `opa.exe 1.23.0` e `gitleaks.exe 8.30.1` e a API NTFS do Windows 11. |
| **Modo inferencial** | **Experimental controlado e auditoria cruzada** | Duas rodadas consecutivas completas de `pytest` por suíte com comparação item a item (`outcomes[0] == outcomes[1]`), mais conferência cruzada entre relatórios Markdown e JSONs de métricas. |
| **Força do suporte** | **Muito alta** | `1.370/1.370` execuções de testes aprovadas (`0` falhas, `0` erros, `0` skips, `100,0%` de paridade entre rodadas), `5/5` digests SHA-256 de `protocol/*` confirmados e `0` violações de higiene ou caminho em toda a árvore `benchmarks/lulaby-adr-tests/`. |
| **Estado de verificação** | **Corroborado em execução independente pelo Revisor Leader M** | Auditoria encerrada sem necessidade de intervenção corretiva nas suítes do esquadrão; a promoção dos patches candidatos para `protocol/*` permanece sob ratificação soberana do operador/coordenador. |

---

## 2. Ferramentas Reais Auditadas, Versões e Licenças SPDX

| Componente | Versão Verificada | Licença SPDX | Papel na Auditoria |
|---|---|---|---|
| CPython (venv isolado da worktree) | `3.14.7` | `PSF-2.0` | Interpretador usado pelo validador e pelas 3 suítes |
| pytest | `9.2.0` | `MIT` | Executor da dupla rodada determinística |
| Open Policy Agent (`opa.exe`) | `1.23.0` (Go `1.27.4`, `BSD-3-Clause`) | `Apache-2.0` | Oráculo real de `opa check --strict` e `opa eval` / `--strict-builtin-errors` |
| gitleaks (`gitleaks.exe`) | `8.30.1` | `MIT` | Oráculo real de detecção de segredos e autovarredura em Conv03 |
| PowerShell (`pwsh`) | `7.x` (host) | `MIT` | Execução de `protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` |
| `protocol/smard_gatekeeper.py` & `protocol/policy/smard_pr_gate.rego` | `v2` (somente leitura) | `MIT` | Baseline do protocolo sob convergência empírica |

---

## 3. Reexecução Independente Dupla (`pytest`) pelo Revisor Leader M

**[Medição direta via `shared/verify_squad_m.py`]** Cada suíte do Esquadrão M foi reexecutada de forma independente duas vezes consecutivas (`pytest -v --tb=short`), verificando código de saída, contagens agregadas e igualdade exata de cada item de teste (`test_id + status`):

| Suíte | Arquivo de Teste | Rodada 1 (`exit` / itens / `ms`) | Rodada 2 (`exit` / itens / `ms`) | Falhas / Erros / Skips | Paridade Item a Item | Mocks Falsos | Veredito |
|---|---|---|---|---:|---:|---:|---|
| **Conv01** | `convergence/c01_ntfs_ads_unc_path_fresh_params/test_convergence.py` | `0` / `249 passed` / `7786.32 ms` | `0` / `249 passed` / `3847.88 ms` | `0 / 0 / 0` | **`249/249` (100,0%)** | `0` | **APROVADA** |
| **Conv02** | `convergence/c02_rego_opa_json_parity_fresh_params/test_convergence.py` | `0` / `140 passed` / `14217.22 ms` | `0` / `140 passed` / `11444.34 ms` | `0 / 0 / 0` | **`140/140` (100,0%)** | `0` | **APROVADA** |
| **Conv03** | `convergence/c03_unicode_bidi_secrets_fresh_params/test_convergence.py` | `0` / `296 passed` / `4402.89 ms` | `0` / `296 passed` / `4114.92 ms` | `0 / 0 / 0` | **`296/296` (100,0%)** | `0` | **APROVADA** |
| **Total Esquadrão M** | 3 suítes (`test_convergence.py`) | **`685 passed` (`26406.43 ms`)** | **`685 passed` (`19407.14 ms`)** | **`0 / 0 / 0`** | **`685/685` (100,0%)** | **`0`** | **100% DETERMINÍSTICO** |

---

## 4. Integridade de `protocol/*`, Higiene Git e Autocontenção (Lei 07)

### 4.1 Integridade Criptográfica de `protocol/*`

- **`Sign-SmardDeterministicProtocol.ps1 -VerifyOnly`:** `exit 0` (`OK_PROTOCOL_DIGESTS_VERIFIED: Todos os 4 alvos, codificacoes/EOL e invariantes da maquina de estados conferem exatamente com RATIFICATION-RECEIPT-PROTOCOL-v1.0.md.`).
- **Verificação SHA-256 byte a byte (`5/5` intactos, `0` arquivos inesperados):**
  - `protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md`: `02627ac21280e60a24eef8eeee87d52398c1b1d18af54a5ad067c34b20d9206e` (**MATCH**)
  - `protocol/policy/smard_pr_gate.rego`: `5acfd68c6be76200e14b1459a8ac563344c39abac264ca9ba426587ab50df4ac` (**MATCH**)
  - `protocol/smard_gatekeeper.py`: `fa0343989817635e31afc1625a5855f4e9b405d19ceff9a57e9194849c78f2a2` (**MATCH**)
  - `protocol/Sign-SmardDeterministicProtocol.ps1`: `b9648b86148ce9cf7ed0579760b2ba069b79b9ac7aedbe6763f71cebd4ecdd80` (**MATCH**)
  - `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`: `6847ede175100b07cff45c286a7e61478472a6bf3a81347d8d437e196ab8afe2` (**MATCH**)

### 4.2 Higiene Git e Autocontenção

| Critério Auditado | Escopo Esquadrão M (`13` arquivos) | Escopo Global `benchmarks/lulaby-adr-tests/` | Resultado |
|---|---:|---:|---|
| Arquivos `.txt` fora de `.gitignore` | `0` | `0` | **APROVADO** |
| Binários ou diretórios proibidos fora de `.gitignore` (`.exe`, `.venv`, `.bench-tools`, `.tmp_runs`, etc.) | `0` | `0` | **APROVADO** |
| Caminhos absolutos externos ou da máquina (`path_violations_squad_m`) | `0` | — | **APROVADO** |
| Presença de latência real em `ms`, versões exatas, SPDX, casos positivos/negativos e marcação epistêmica | `3/3` relatórios + `3/3` JSONs | — | **APROVADO** |
| Consistência numérica entre `.md` e `.json` | `3/3` consistentes* | — | **APROVADO** |

*\*Observação menor registrada sem impacto no veredito:* em `reports/conv-02-rego-opa-parity-convergence.md`, a tabela de ferramentas rotula os arquivos internos do repositório como `Interna do repositório` (em vez de `MIT`, como nos outros dois relatórios) e reporta a média OPA do Adv02 bruto como `245,25 ms` (valor do Adv02 alinhado) contra `243,93 ms` gravados no JSON; todas as matrizes `TP/TN/FP/FN`, paridades e diagnósticos de brechas batem 100% com o JSON.

---

## 5. Consolidação Transversal de `TP / TN / FP / FN` (Baseline v2 vs. Candidatos Locais)

| Suíte | Corpus | Motor / Versão | Total | TP | TN | FP | FN | Paridade Py × OPA | Latência Média Real (`ms`) | Situação |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| **Conv01** | Adv01 (regressão) | Python v2 / OPA v2 | 272 | 178 | 94 | **0** | **0** | `272/272` (`100,0%`) | `0.0251 ms` Py / `15.6633 ms` OPA | Convergido |
| **Conv01** | Fresh Conv01 (inéditos) | Python v2 / OPA v2 | 120 | 75 | 38 | **0** | **7** (Py) / **7** (OPA) | `114/120` (`95,0%`) | `0.0226 ms` Py / `28.8948 ms` OPA | 4 brechas (`M1`–`M4`) |
| **Conv01** | **Combinado (Adv01 + Fresh)** | **Patch v3 candidato (Py / OPA)** | **392** | **260** | **132** | **0** | **0** | **`392/392` (`100,0%`)** | **`0.0233 ms` Py (fresh)** | **Convergido (`FP=0, FN=0`)** |
| **Conv02** | Adv02 (alinhado contrato v2) | Python v2 / OPA v2 | 240 | 206 / 204 | 32 / 32 | **1** | **1** (Py) / **3** (OPA) | `238/240` (`99,17%`) | `0.130 ms` Py / `245.25 ms` OPA | 3 brechas (`R1`, `R3`, `R5`) |
| **Conv02** | Fresh Conv02 CF01–CF05 | Python v2 / OPA v2 | 134 | 110 | 24 | **0** | **0** | `134/134` (`100,0%`) | `0.118 ms` Py / `299.28 ms` OPA | Convergido |
| **Conv02** | Fresh Conv02 completo CF01–CF06 | Python v2 / OPA v2 | 150 | 118 / 110 | 25 / 24 | **1** / **2** | **6** (Py) / **14** (OPA) | `141/150` (`94,0%`) | `0.117 ms` Py / `291.32 ms` OPA | 6 brechas (`R1`–`R6`) |
| **Conv02** | **Fechamento `R1`–`R6` + `MAX_SAFE_INT`** | **Proposta v2.1 (`--strict-builtin-errors`)** | **27** | **22** | **5** | **0** | **0** | **`27/27` (`100,0%`)** | **`0.183 ms` Py / `209.16 ms` OPA** | **Convergido (`FP=0, FN=0`, `0` crashes)** |
| **Conv03** | Adv03 (regressão parametrizada) | Gatekeeper v2 / v2.1 | 79 | 56 | 23 | **0** | **0** | — | `0.0541 ms` v2 / `0.0697 ms` v2.1 | Convergido |
| **Conv03** | Fresh Conv03 (140 ataques + 70 legítimos) | Gatekeeper v2 (composto) | 210 | 72 | 62 | **8** | **68** (`61/80` segredos) | — | `0.3261 ms` | 6 brechas (Unicode + segredos + RE2) |
| **Conv03** | **Combinado (Adv03 + Fresh)** | **Candidato v2.1 (composto)** | **289** | **196** | **93** | **0** | **0** | **`gitleaks` 0 leaks** | **`0.3263 ms` (fresh)** | **Convergido (`FP=0, FN=0`)** |

---

## 6. Síntese Transversal do Revisor Leader M e Pacote Unificado Recomendado para Promoção (`protocol/*` v3)

**[Dedução + Proposta a partir das medições convergentes das 3 suítes]**

A auditoria cruzada das 3 suítes revelou **corroborações independentes críticas** e **1 ponto de composição obrigatória** ao promover os patches para `protocol/*` (mediante cerimônia de assinatura humana):

1. **Corroboração tripla independente (Conv01 `M4` + Conv02 `R2` + Conv03 item 5 — PRIORIDADE P0):**
   - Todas as 3 suítes detectaram independentemente o defeito na linha 211 de `protocol/policy/smard_pr_gate.rego`: `regex.match(\`[\uff0e\uff0f\uff3c\u2024\u2025\u2026]\`, p)` usa `\uXXXX` em string *raw* (crase), que é escape inválido no motor Go RE2. Em `opa eval` padrão, produz `undefined` silencioso (FN em homóglifos fullwidth); em `opa eval --strict-builtin-errors`, aborta com `exit 2` até em PRs válidos.
   - **Ação obrigatória:** substituir por `` `[\x{ff0e}\x{ff0f}\x{ff3c}\x{2024}\x{2025}\x{2026}]` `` e tornar `--strict-builtin-errors` obrigatório no CI.

2. **Corroboração dupla + causa raiz exata de divergência numérica Python × OPA (Conv02 `R1` + `R6` + Conv03 item 6 — PRIORIDADE P0):**
   - `is_strict_int(x)` com 1 argumento sofre colisão no *virtual-cache* de memoização do OPA `1.23.0` (`0 == 0.0 == -0.0`, `18 == 18.0`), e `round(x) == x` perde precisão acima de `2^63 - 1` (`9223372036854775809`), divergindo do `int` arbitrário do Python.
   - **Ação obrigatória:** substituir por `is_strict_int_field(tag, x)` no Rego e aplicar a trava normativa **RFC 8259 §6** `MAX_SAFE_INT = 9007199254740991` (`2^53 - 1`) em Python e Rego (além de `parse_float` finito + bloqueio recursivo de surrogates `U+D800..U+DFFF` em `strict_loads_json_bytes` e regra fail-closed para `scanner_telemetry` ausente/`null` — `R3`, `R4`).

3. **Ponto de composição obrigatória entre Conv01 (`M2`) e Conv02 (`R5`) no regex de nome curto NTFS 8.3 (ATENÇÃO NA MERGE):**
   - **Conv01 (`M2`)** provou via `kernel32.GetShortPathNameW` que `{`, `}`, `%`, `~` precisam estar na classe de base do nome curto (`{GITHU~1`, `~GITHU~1`).
   - **Conv02 (`R5`)** provou que aceitar até 6 dígitos após o til (`~[1-9][0-9]{0,5}`) causa FP em nomes legítimos com ano (`docs/q1~2026.md`), recomendando `~[1-9][0-9]{0,2}`.
   - **Ação obrigatória ao promover:** compor **ambas** as alterações juntas em `NTFS_SHORTNAME_SEG_RE` (Python) e `is_true_ntfs_shortname_seg` (Rego) — classe base ampliada com `{}%~` **e** sufixo restrito a 1–3 dígitos (`~[1-9][0-9]{0,2}`) — e revalidar simultaneamente Conv01 + Conv02.

4. **Endurecimento complementar de caminhos e conteúdo (Conv01 `M1`/`M3` + Conv03 v2.1):**
   - **Conv01 (`M1`, `M3`):** paridade `fold_unicode` BMP 1:1 com Go/OPA (`\u0130 -> "i"`, `\ua7ce/\ua7d2/\ua7d4`) e bloqueio de BiDi/C1/NBSP diretamente em `changed_files` (Python + Rego).
   - **Conv03 (v2.1):** ancoragem de `U+FE0F` apenas após emoji válido em Markdown, inclusão de `U+2800` (Braille em branco) e faixas invisíveis Khmer/Taquigrafia/Musical, expansão das 13 famílias de credenciais modernas (GCP/OAuth, Azure, PyPI, npm, HuggingFace, Databricks, SendGrid, AGE, PuTTY PPK, `rediss://`, `amqps://`) com redação sem vazamento no envelope e allowlist segura `_is_marked_placeholder` (`FP = 0`, `FN = 0`).

---

## 7. Veredito Final do Revisor Leader M

| Suíte | Veredito da Auditoria | Determinismo (`pytest` 2x) | Protocolo Intacto | Higiene / Autocontenção | Ação para o Coordenador |
|---|---|---|---|---|---|
| **Conv01** (`c01_ntfs_ads_unc_path_fresh_params`) | **APROVADA** | `249/249` (`100%`) | `OK` | `0` violações | Promover patch v3 (`M1`–`M4`) compondo `M2` com `R5` de Conv02 |
| **Conv02** (`c02_rego_opa_json_parity_fresh_params`) | **APROVADA** | `140/140` (`100%`) | `OK` | `0` violações | Promover proposta v2.1 (`R1`–`R6` + `MAX_SAFE_INT`) |
| **Conv03** (`c03_unicode_bidi_secrets_fresh_params`) | **APROVADA** | `296/296` (`100%`) | `OK` | `0` violações | Promover candidato v2.1 (Unicode + 13 segredos + placeholder + RE2) |
