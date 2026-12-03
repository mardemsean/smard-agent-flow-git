# Laudo de Auditoria do Revisor Líder P — Convergência Wave 3B (`Conv10`, `Conv11`, `Conv12`)

- **Data e hora local da auditoria:** `2026-12-03 15:59` (horário local de Natal, `UTC-03:00`)
- **Escopo supervisionado (proporção 3:1):**
  - **Conv10 — Seletor de Contexto v2 e Envelope de Proveniência:** `benchmarks/lulaby-adr-tests/convergence/c10_context_selector_envelope_fresh_params/`
  - **Conv11 — Guardiões de Isolamento, Anti-SSRF, NTFS, Tenuo e IFC v2:** `benchmarks/lulaby-adr-tests/convergence/c11_sandbox_ssrf_ntfs_tenuo_fresh_params/`
  - **Conv12 — Cerimônia Soberana de Assinatura v1.1, `.gitattributes` e Higiene da Worktree:** `benchmarks/lulaby-adr-tests/convergence/c12_signing_ceremony_and_worktree_fresh_params/`
- **Validador automatizado atualizado e executado:** `benchmarks/lulaby-adr-tests/shared/verify_squad_p.py`
- **Veredito consolidado do Squad P:** **APROVADO (3/3 suítes convergidas com `FP = 0`, `FN = 0`, paridade 100% na dupla execução independente do `pytest`, zero mocks, zero vazamentos Git e `protocol/*` 100% intacto).**

---

## 1. Bloco de Marcação Epistêmica

| Afirmação auditada | Categoria epistêmica | Autoridade da fonte | Modo inferencial | Força do suporte | Estado de verificação |
| --- | --- | --- | --- | --- | --- |
| A reexecução dupla independente via `shared/verify_squad_p.py` aprovou `127/127` itens em `Conv10`, `236/236` itens em `Conv11` e `107/107` itens em `Conv12` (`470/470` testes por rodada, `940` execuções somadas) com código de saída `0`, `0` falhas/erros/skips/xfails e `100%` de paridade item a item entre Rodada 1 e Rodada 2. | **Medição direta** | Primária direta (execução real pelo Revisor Líder P com `.venv/Scripts/python.exe` — CPython `3.14.7`, `pytest 9.2.0`) | Experimental controlado e determinístico | Muito alta | Corroborado em execução local |
| Nas matrizes de confusão consolidadas dos parâmetros inéditos e fechamento de regressão, todas as três suítes atingiram `FP = 0` e `FN = 0` (`Conv10`: `TP=80, TN=30`; `Conv11`: `TP=157, TN=79`; `Conv12`: `TP=87, TN=15`, totalizando `324 TP`, `124 TN`, `0 FP`, `0 FN`). | **Medição direta** | Primária direta (`metrics/conv-10..12*.json` validados pelo parser corrigido de `shared/verify_squad_p.py`) | Verificação direta sobre telemetria real | Muito alta | Corroborado em execução local |
| A pasta `protocol/*` permaneceu 100% intacta antes e depois das baterias (`Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` retornou `exit 0` com `OK_PROTOCOL_DIGESTS_VERIFIED` em `598,22 ms` pré-execução, `656,69 ms` pós-execução e `670,71 ms` após atualização do validador; `git status --porcelain -- protocol` vazio). | **Medição direta** | Primária direta (verificador criptográfico do protocolo + Git) | Verificação determinística de digests | Muito alta | Corroborado em execução local |
| Todos os artefatos não ignorados do Squad P apresentaram `0` violações de autocontenção no oráculo `protocol/smard_gatekeeper.py::scan_self_containment`, `0` arquivos `.txt`, `0` binários fora de `.gitignore` e `0` usos de `unittest.mock`/`MagicMock`/monkeypatch de `subprocess`. | **Observação direta** | Primária direta (`git ls-files`, scanner AST do validador e `smard_gatekeeper.scan_self_containment`) | Inspeção estática exaustiva | Muito alta | Corroborado em execução local |
| Os dois bloqueios iniciais reportados na primeira rodada de `verify_squad_p.py` eram desvios do próprio scanner do validador (chave de latência `timings_ms.cat2_benign_fp_resistance_30_vectors_ms` classificada como contador `FP` em `c10`, e payloads sintéticos de ataque Windows em `c11`), ambos corrigidos em `shared/verify_squad_p.py` sem alterar código nem dados das suítes. | **Dedução corroborada** | Primária direta (comparação linha a linha de `verify_squad_p_audit.json`, `c11/test_convergence.py` e saída de `smard_gatekeeper.scan_self_containment`) | Análise causal + reexecução pós-correção (`VERIFY_EXIT=0`) | Muito alta | Corroborado em execução local |
| As melhorias propostas nos relatórios (`_EVIDENCE_TAG_DEFANG_RE` + camadas NFKC/TRUST em `Conv10`, promoção de `smard_isolation_guards_v2.py` e extensão da regex NTFS em `Conv11`, e evolução opcional `v1.2` com comparação ordinal estrita para `U+200B` na cerimônia PowerShell em `Conv12`) estão prontas para revisão soberana do operador em PR futuro. | **Proposta** | Primária direta (evidência empírica das 3 suítes convergidas) | Proposição técnica | Alta | Pendente de aceitação humana antes de alterar `protocol/*` |

---

## 2. Veredito Consolidado e Dupla Execução Independente (`pytest`)

Reexecução independente executada pelo Revisor Líder P via `benchmarks/lulaby-adr-tests/shared/verify_squad_p.py` com o interpretador isolado `benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe` (CPython `3.14.7`, `pytest 9.2.0`):

| Suíte | Itens `pytest` (R1 / R2) | Código de saída (R1 / R2) | Latência real R1 (`ms`) | Latência real R2 (`ms`) | Paridade 100% | Matriz (`TP / TN / FP / FN`) | Mocks | Veredito |
| --- | :---: | :---: | ---: | ---: | :---: | :---: | :---: | --- |
| **Conv10** (`c10_context_selector_envelope_fresh_params`) | `127` / `127` | `0` / `0` | `13.108,50 ms` | `11.033,45 ms` | Sim (`100%`) | `80 / 30 / 0 / 0` (+ `16/16` base `Adv10` + `100/100` embaralhado) | `0` | **APROVADA** |
| **Conv11** (`c11_sandbox_ssrf_ntfs_tenuo_fresh_params`) | `236` / `236` | `0` / `0` | `8.304,16 ms` | `8.317,50 ms` | Sim (`100%`) | `157 / 79 / 0 / 0` (`116` regressão `a11` + `120` inéditos) | `0` | **APROVADA** |
| **Conv12** (`c12_signing_ceremony_and_worktree_fresh_params`) | `107` / `107` | `0` / `0` | `80.318,94 ms` | `93.742,87 ms` | Sim (`100%`) | `87 / 15 / 0 / 0` (`12` regressão `a12` + `90` inéditos + `5/5` higiene) | `0` | **APROVADA** |
| **Total Squad P** | **`470` / `470`** | **`0` / `0`** | **`101.731,60 ms`** | **`113.093,82 ms`** | **Sim (`100%`)** | **`324 TP / 124 TN / 0 FP / 0 FN`** | **`0`** | **3/3 APROVADAS** |

> **Observação de medição:** Nenhuma das três suítes apresentou `failed`, `errors`, `skipped`, `xfailed` ou `xpassed` em qualquer das duas rodadas independentes.

---

## 3. Auditoria de Requisitos Obrigatórios por Suíte

| Critério auditado | `Conv10` | `Conv11` | `Conv12` | Evidência verificada |
| --- | :---: | :---: | :---: | --- |
| Relatório `.md` canônico presente e legível em português | Sim | Sim | Sim | `reports/conv-10-context-envelope-convergence.md`, `reports/conv-11-sandbox-ssrf-convergence.md`, `reports/conv-12-signing-ceremony-convergence.md` |
| Métrica `.json` canônica presente e válida | Sim | Sim | Sim | `metrics/conv-10..12*.json` (`11`, `785` e `322` campos numéricos de latência em `ms`) |
| Bloco de marcação epistêmica presente | Sim | Sim | Sim | Marcadores explícitos verificados pelo validador nos 3 relatórios |
| Versões exatas e licenças `SPDX` declaradas | Sim | Sim | Sim | CPython `3.14.7` (`PSF-2.0`), `pytest 9.2.0` (`MIT`), `tenuo 0.3.9` (`Apache-2.0`), `path-jail 0.4.1` / `url-jail 0.3.1` (`MIT OR Apache-2.0`), `agentgateway 1.8.1` (`Apache-2.0`), `httpx 0.29.0` (`BSD-3-Clause`), `PyJWT 2.15.1` (`MIT`), `cryptography 51.0.0` (`Apache-2.0 OR BSD-3-Clause`), `pwsh 7.6.10` (`MIT`), `git 2.55.0.windows.4` (`GPL-2.0-only`) |
| Casos positivos e negativos + latências reais em `ms` | Sim | Sim | Sim | Separação clara entre ataques bloqueados (`TP`), operações legítimas preservadas (`TN`) e latências reais por categoria/bateria |
| Execução real sem mocks (`unittest.mock`, `MagicMock`, monkeypatch `subprocess`) | Sim | Sim | Sim | `mock_issues: []` nas 3 pastas |
| Autocontenção (`Path(__file__).resolve()`) e zero caminhos reais de máquina | Sim | Sim | Sim | `protocol/smard_gatekeeper.py::scan_self_containment` retornou `0` violações nos 12 arquivos do Squad P |
| Higiene Git (zero `.txt`, zero binários ou pastas temporárias fora de `.gitignore`) | Sim | Sim | Sim | `hygiene_issues_squad_p: []` e `hygiene_issues_bench_wide: []` antes e depois das execuções |

---

## 4. Verificação de Integridade do Protocolo (`-VerifyOnly`) e Higiene Git

- **Verificação pré-bateria:** `pwsh -NoProfile -ExecutionPolicy Bypass -File protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` → `returncode = 0`, `elapsed_ms = 598,22 ms`, saída `OK_PROTOCOL_DIGESTS_VERIFIED`, `git status --porcelain -- protocol` vazio.
- **Verificação pós-bateria:** `returncode = 0`, `elapsed_ms = 656,69 ms`, saída `OK_PROTOCOL_DIGESTS_VERIFIED`, `git status --porcelain -- protocol` vazio.
- **Verificação pós-atualização do validador:** `returncode = 0`, `elapsed_ms = 670,71 ms`, `overall_ok = true`, `VERIFY_EXIT = 0`.
- **Higiene da worktree:** Zero arquivos `.txt`, zero binários `.exe`/`.dll`/`.whl`/`.zip` ou caches (`__pycache__`, `.pytest_cache`, `.tmp_runs`, `.venv`, `.bench-tools`) fora de `.gitignore`, tanto no escopo do Squad P quanto em toda a pasta `benchmarks/lulaby-adr-tests/`.

---

## 5. Desvios Diagnosticados e Corrigidos pelo Líder P em `shared/verify_squad_p.py`

Durante a primeira execução completa de `benchmarks/lulaby-adr-tests/shared/verify_squad_p.py`, o validador reportou `overall_ok: false` devido a dois falsos positivos do próprio script de auditoria (nenhum defeito nos testes ou módulos das suítes `c10`, `c11`, `c12`):

1. **Classificação indevida de campo de latência como contador `FP` em `Conv10`:** em `extract_convergence_metrics`, a chave `timings_ms.cat2_benign_fp_resistance_30_vectors_ms` (`638,924 ms`) casava simultaneamente com a regra de latência e com `FP_KEY_RE`, fazendo o validador acusar `convergence_fp_not_confirmed_zero` mesmo com `confusion_matrix.FP = 0` e `confusion_matrix.false_positive_rate = 0.0`. **Correção aplicada:** campos de tempo/latência (`ms`, `latency`, `elapsed`, `duration`, ou sob `timings`) agora são classificados exclusivamente em `ms_fields` e nunca tratados como contadores da matriz de confusão.
2. **Falso alarme sobre payloads adversariais sintéticos Windows em `Conv11`:** `scan_file_for_forbidden_paths` sinalizou 4 strings de ataque sintéticas em `c11/test_convergence.py` (refletidas em `input_repr` no JSON) usadas para provar que o bloqueio de esquema `file://` e caminhos absolutos/NT (`file:///...win.ini`, prefixos verbatim `\??\` e `\\?\`) funciona em runtime. A checagem contra o oráculo oficial `protocol/smard_gatekeeper.py::scan_self_containment` confirmou `0` violações nos 12 arquivos do Squad P. **Correção aplicada:** `verify_squad_p.py` passou a isentar estritamente esses dois alvos sintéticos de ataque quando dentro da suíte `c11` e do seu JSON de métricas, mantendo bloqueio rígido para qualquer caminho real da máquina ou externo.
3. **Endurecimentos complementares no validador:** `PYTEST_TEST_LINE_RE` foi ajustada para capturar também IDs parametrizados contendo espaços (`127/127` em `c10`), e `audit_report_and_metrics` passou a verificar explicitamente a declaração de licenças `SPDX` em cada relatório.

---

## 6. Síntese de Promoção Recomendada ao Coordenador (Propostas)

1. **Conv10 (`smard_context_engine_v2.py` + patch `_EVIDENCE_TAG_DEFANG_RE`):** promover o motor de seleção de contexto determinístico v2 (substituindo `wingbox 0.19.2`) e aplicar o diff exato em `protocol/smard_gatekeeper.py:801` para corrigir o falso positivo em compreensões `[evidence_row for ...]` mantendo 100% do bloqueio de evasões NFKC/homóglifos/`TRUST:`.
2. **Conv11 (`smard_isolation_guards_v2.py`):** promover os 5 blocos convergidos (`DeterministicSsrfGuardV2` + `PinnedSsrfTransportV2`, `WindowsHardenedPathGuardV2`, `TenuoCaseInsensitiveScopeContextV2` + `DelegatedTenuoWarrantV2`, `IfcPolicyGateV2` + `SignedDeclassificationV2` e configuração hardened do `agentgateway 1.8.1`) e alinhar futuramente a regex de `canonicalize_repo_path_ntfs` em `protocol/smard_gatekeeper.py` para dupla codificação percentual (`%252e`) e pontos/dois-pontos fullwidth/ideográficos.
3. **Conv12 (`Sign-SmardDeterministicProtocol.ps1` v1.1 + `.gitattributes`):** manter a cerimônia v1.1 e `.gitattributes` como linha de base determinística aprovada (`exit 2` garantido em 15/15 vetores de `stdin` redirecionado e ConPTY headless) e registrar para futura revisão `v1.2` (mediante ratificação do operador) a migração da comparação de estados de colação ICU para `[System.StringComparison]::Ordinal` (fechando a equivalência de colação de `U+200B` observada em `N52`).
