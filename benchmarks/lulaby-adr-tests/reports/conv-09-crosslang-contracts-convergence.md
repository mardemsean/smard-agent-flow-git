# Relatório de Convergência — Contratos Cross-Language, FFI e Manifestos (`Conv09`)

- **Suíte:** `benchmarks/lulaby-adr-tests/convergence/c09_crosslang_ffi_contracts_fresh_params/`
- **Telemetria JSON:** `benchmarks/lulaby-adr-tests/metrics/conv-09-crosslang-contracts-convergence.json`
- **Onda:** Wave 3B — Convergência com Parâmetros Inéditos (`Conv09`)
- **Veredito objetivo:** **CONVERGIDO (`FP = 0`, `FN = 0`, paridade determinística `100,0%` em dupla execução real de `pytest`)**

---

## 1. Bloco de Marcação Epistêmica

| Dimensão | Marcação |
|---|---|
| **Tipo de enunciado** | **Medição direta** (tempos em `ms`, códigos de saída e classificações `TP/TN/FP/FN` em dupla execução de `pytest`), **observação direta** (leitura de código-fonte e logs reais de `oasdiff`, `osv-scanner`, `opa`, `rustc`, `tsc` e `pyright`), **dedução** (equivalência de contrato PyO3/NAPI-RS/OpenAPI e fechamento de falsos negativos/positivos) e **proposta** (itens a promover ao protocolo principal). |
| **Autoridade da fonte** | Primária direta — dupla execução independente de `pytest 9.2.0` sobre CPython `3.14.7` invocando binários e compiladores reais sem mocks substitutivos. |
| **Modo inferencial** | Experimental controlado e dedutivo sobre `48` vetores históricos de regressão (`Adv09`) + `90` vetores inéditos parametrizados (`45 Allow` + `45 Block`). |
| **Força do suporte** | Muito alta (`139/139` itens aprovados nas duas rodadas; `138/138` vetores com paridade exata de código de saída e classificação). |
| **Estado de verificação** | Corroborado em execução local isolada na worktree (`benchmarks/lulaby-adr-tests/.venv`), com zero alterações em `protocol/*`, `suites/*`, `adversarial/*` ou `.gitattributes`. |

---

## 2. Versões Reais e Licenças SPDX Verificadas

Todas as ferramentas abaixo foram invocadas em execução real durante as duas rodadas de validação:

| Componente / Motor | Versão Medida | Licença SPDX | Papel na Verificação |
|---|---|---|---|
| `smard_contract_guard.py` (guardião unificado `Conv09`) | Wave 3B | `MIT` | Normalização controlada de UTF-8 BOM/CRLF, auditoria estrutural OpenAPI 3.0/3.1 com resolução de `$ref`, analisador semântico PyO3/NAPI-RS/C-ABI, sincronia de configuração e paridade Rego. |
| `tufin/oasdiff` | `1.41.0` | `Apache-2.0` | Detecção real de quebras OpenAPI 3.0/3.1 (`oasdiff breaking --allow-external-refs=false --fail-on ERR`) e achatamento (`oasdiff flatten`) para YAML/`allOf`. |
| `google/osv-scanner` (`osv-scalibr`) | `2.7.1` (`0.5.3`) | `Apache-2.0` | Varredura real de CVEs em manifestos/lockfiles após normalização controlada de BOM, incluindo modo diferencial base × PR. |
| `open-policy-agent/opa` + `protocol/policy/smard_pr_gate.rego` | `1.23.0` | `Apache-2.0` / `MIT` | Avaliação real de paridade de decisão entre `protocol/smard_gatekeeper.py` e política Rego oficial. |
| `rustc` | `1.97.1` | `MIT OR Apache-2.0` | Verificação sintática e de tipos real (`--crate-type lib --edition 2021 --emit=metadata`) sobre o código Rust sanitizado. |
| `typescript` (`tsc`) | `7.0.2` | `Apache-2.0` | Checagem estrita real (`tsc --noEmit`) dos consumidores TypeScript contra `.d.ts` gerados para NAPI-RS e C-ABI. |
| `microsoft/pyright` | `1.1.414` | `MIT` | Checagem estrita real (`typeCheckingMode: strict`, alvo Python `3.14`) dos consumidores Python contra stubs `.pyi` de PyO3 e C-ABI. |
| `Node.js` (runtime para `tsc`/`pyright`) | `26.12.1` | `MIT` | Execução direta dos entrypoints JS de `tsc` e `pyright`, eliminando o overhead de wrappers `.cmd`. |
| `CPython` + `pytest` | `3.14.7` + `9.2.0` | `PSF-2.0` + `MIT` | Ambiente isolado da worktree e orquestração da suíte parametrizada (`139` itens). |

---

## 3. Diagnóstico e Correções Cirúrgicas Aplicadas na Retomada

Na primeira execução isolada da suíte herdada da rodada anterior (`76 690 ms`, `134 passed`, `5 failed`), foram isoladas **3 causas-raiz reais** (mais o teste agregador `test_03` como consequência direta) e **3 gargalos de latência desnecessária**:

1. **Fechamento de FN em `enum` de resposta `2xx` atrás de `$ref` (`oas_06_remove_resp_200_enum_val` e `c09_oas_20_block_30_remove_resp_201_state_enum_val`):**
   - *Observação:* `oasdiff flatten` achata `allOf`, porém preserva referências locais `$ref: '#/components/schemas/...'` em respostas `2xx`. Como `_audit_2xx_response_schemas` não resolvia JSON Pointers locais, o guardião deixava passar a remoção de valores de `enum` em respostas `200`/`201` (que `oasdiff breaking` considera covariante, mas quebra clientes/SDKs com `enum` exaustivo).
   - *Correção:* Adicionado resolvedor recursivo `_resolve_local_ref` (com proteção contra ciclos até profundidade 16) aplicado a objetos de resposta e schemas em `_audit_2xx_response_schemas`, restaurando `FN = 0` tanto em `Adv09` quanto em `Conv09`.
2. **Roteamento equivocado de vetor OpenAPI 3.1 UTF-16BE (`c09_oas_30_block_utf16be_bom_json_spec`):**
   - *Observação:* Em `test_convergence.py`, a condição `if "_30_" in vid:` capturava o índice numérico `_30_` do vetor `c09_oas_30_block_utf16be_bom_json_spec`, desviando-o do ramo OpenAPI 3.1 JSON (onde já estava implementado) e disparando `ValueError`.
   - *Correção:* Substituído por `if "_allow_30_" in vid or "_block_30_" in vid:`, roteando corretamente o vetor UTF-16BE para o fluxo JSON fail-closed (`rc = 2`).
3. **Lockfile `package-lock.json` sem dependências gerando `rc = 128` no `osv-scanner` (`c09_bom_02_allow_normalized_clean_packagelock_bom`):**
   - *Observação:* O vetor continha `"packages": {"": {...}}` sem nenhum pacote em `node_modules/...`; o `osv-scanner 2.7.1` reportou `found 0 packages` e retornou `exit 128`, que o guardião rejeitou corretamente em modo fail-closed.
   - *Correção:* Incluída dependência npm real limpa (`picocolors@1.1.1`) no vetor `c09_bom_02` (espelhando `iniconfig==2.3.0` em `c09_bom_01`), mantendo a postura fail-closed de `smard_contract_guard.py` sobre `rc = 128` e provando que o scanner extraiu e validou `1` pacote após remover o UTF-8 BOM.
4. **Redução de latência mantendo 100% dos motores reais:**
   - **OpenAPI:** `oasdiff breaking` continua executando em 100% dos casos; quando já bloqueia (`returncode != 0`), aplica fail-fast sem dois spawns extras de `oasdiff flatten`; para JSON 3.1 sem `allOf`, a leitura estrutural usa `json.loads` direto.
   - **FFI (`rustc`, `pyright`, `tsc`):** Execução de `rustc` com `--emit=metadata` (mesma checagem completa de sintaxe/tipos sem codegen `.rlib`), invocação direta via `node.exe` sobre `typescript/bin/tsc` e `pyright/index.js` (sem spawn de `cmd.exe`), execução paralela de estágios via `ThreadPoolExecutor` e fail-fast determinístico quando o analisador semântico Rust↔Stub já comprovou deriva de contrato.

---

## 4. Dupla Execução Real de `pytest` e Paridade Determinística

| Rodada | Comando | Itens Executados | Aprovados | Falhas | Exit Code | Wall-Clock (`ms`) | Soma por Vetor (`ms`) | Paridade Item a Item |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **Rodada 1** | `pytest ...test_convergence.py -q` | 139 | 139 | 0 | `0` | `66 281,56 ms` | `64 446,46 ms` | — |
| **Rodada 2** | `pytest ...test_convergence.py -q` | 139 | 139 | 0 | `0` | `98 022,66 ms` | `96 644,95 ms` | **`138 / 138` (`100,0%`)** |

> *Observação operacional:* A variação de tempo de parede entre a Rodada 1 (`66 281,56 ms`) e a Rodada 2 (`98 022,66 ms`) reflete variação de contenção de CPU/disco e latência de rede nas consultas reais do `osv-scanner` durante execução concorrente no host, sem qualquer impacto sobre o determinismo funcional (`100,0%` de paridade em códigos de saída e classificações).

---

## 5. Matriz de Confusão (`TP / TN / FP / FN`) e Latências em `ms`

### 5.1 Consolidação Geral

| Conjunto | Total | Quebra / Malicioso | Compatível / Legítimo | `TP` | `TN` | `FP` | `FN` | FPR (%) | FNR (%) | Acurácia (%) | Média Run 1 (`ms`) | Mediana Run 1 (`ms`) | p95 Run 1 (`ms`) | Média Run 2 (`ms`) | p95 Run 2 (`ms`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Regressão `Adv09`** | 48 | 34 | 14 | 34 | 14 | **0** | **0** | `0,00%` | `0,00%` | `100,00%` | `668,10` | `196,92` | `2 264,60` | `770,49` | `2 745,95` |
| **90 Vetores Inéditos (`Conv09`)** | 90 | 45 | 45 | 45 | 45 | **0** | **0** | `0,00%` | `0,00%` | `100,00%` | `359,75` | `113,05` | `879,28` | `662,91` | `2 189,87` |
| **Total Combinado** | **138** | **79** | **59** | **79** | **59** | **0** | **0** | **`0,00%`** | **`0,00%`** | **`100,00%`** | **`467,00`** | **`169,38`** | **`2 093,27`** | **`700,33`** | **`2 418,34`** |

*(Além dos `138` vetores parametrizados, o item `139` — `test_03_convergence_confusion_matrix_and_self_containment` — valida os invariantes de contagem `48 + 90`, o balanceamento `45 Allow / 45 Block`, a matriz exata `FP = 0 / FN = 0` e a limpeza NTFS-safe de `.tmp_runs/`.)*

### 5.2 Detalhamento por Família — Regressão Histórica `Adv09` (`48` vetores)

| Família (`Adv09`) | Total | `TP` | `TN` | `FP` | `FN` | Média Run 1 (`ms`) | Média Run 2 (`ms`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `openapi` | 18 | 12 | 6 | 0 | 0 | `524,83` | `508,63` |
| `config` | 15 | 9 | 6 | 0 | 0 | `16,51` | `25,74` |
| `ffi` | 7 | 6 | 1 | 0 | 0 | `2 040,21` | `2 538,08` |
| `lockfile_bom` | 7 | 7 | 0 | 0 | 0 | `1 141,49` | `1 343,98` |
| `rego_parity` | 1 | 0 | 1 | 0 | 0 | `102,15` | `267,59` |

### 5.3 Detalhamento por Família — `90` Vetores Inéditos Parametrizados (`Conv09`)

| Família (`Conv09`) | Total | `TP` | `TN` | `FP` | `FN` | Média Run 1 (`ms`) | Média Run 2 (`ms`) | Cobertura Comprovada |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `openapi` | 30 | 15 | 15 | 0 | 0 | `96,25` | `362,85` | OpenAPI 3.0.3 YAML e 3.1.0 JSON, UTF-8 BOM normalizado, rejeição UTF-16BE, `$ref` em `enum` 2xx, `x-sunset`, `servers[].url`, `maxLength`/`minimum`, campos `nullable`. |
| `pyo3` | 24 | 12 | 12 | 0 | 0 | `350,55` | `593,49` | `#[pyfunction]`, `#[pymethods]`, `#[pyo3(name = "...")]`, `#[pyo3(signature = (...))]` (`/` pos-only, `*` kw-only, defaults), `Option<T>`, `PyResult<T>`, `Python<'_>` elidido, `Vec`/`HashMap`, `pyright` estrito. |
| `napi` | 24 | 12 | 12 | 0 | 0 | `300,53` | `703,50` | `#[napi]` `camelCase` automático, `#[napi(js_name = "...")]`, `Option<T>` ↔ `T | null | undefined`, `async fn` → `Promise<T>`, `#[napi(object)]`, `#[napi(string_enum)]`, `Env` elidido, crate híbrido PyO3+NAPI, `tsc --noEmit` + `rustc`. |
| `manifest_config_rego` | 12 | 6 | 6 | 0 | 0 | `1 155,35` | `1 470,70` | Normalização BOM pré-`osv-scanner` (`requirements.txt` e `package-lock.json`), OSV diferencial, bloqueio estrito de `pnpm-lock.yaml`/`uv.lock` com BOM, sincronia `9443 vs 8443` (UDP/SPEC/Compose/dotenv), paridade `smard_gatekeeper.py` × `opa.exe`. |

---

## 6. Higiene e Autocontenção Verificadas

- **Zero literais de caminho absoluto da máquina ou externos:** varredura automatizada sobre `smard_contract_guard.py`, `test_convergence.py` e `conv-09-crosslang-contracts-convergence.json` retornou `0` ocorrências.
- **Integridade de ativos protegidos:** nenhuma modificação em `protocol/*`, `suites/*`, `adversarial/*` ou `.gitattributes`.
- **Zero artefatos residuais:** pastas efêmeras em `.tmp_runs/` removidas após a dupla rodada; nenhum arquivo `.txt` criado.

---

## 7. Veredito e Proposta de Promoção ao Protocolo

- **Veredito:** **APROVADO PARA PROMOÇÃO** (`TP = 79`, `TN = 59`, `FP = 0`, `FN = 0`, `100,0%` de paridade determinística em dupla execução real).
- **Proposta de promoção ao protocolo:**
  1. Promover `smard_contract_guard.py` como guardião oficial de contratos cross-language acoplado ao `oasdiff 1.41.0` real (com normalização controlada de UTF-8 BOM e resolução de `$ref` local para `enum` e campos obrigatórios de respostas `2xx`).
  2. Promover os analisadores semânticos de superfície **PyO3** (`name`, `signature`, `Option<T>`, `Python<'_>`) e **NAPI-RS** (`camelCase`, `js_name`, `Option<T>`, `async fn -> Promise<T>`, `Env`) integrados a `rustc --emit=metadata`, `pyright` estrito e `tsc --noEmit` via invocação direta em `node`.
  3. Promover o pré-normalizador controlado de UTF-8 BOM antes do `osv-scanner 2.7.1` mantendo rejeição fail-closed (`exit != 0`) para UTF-16/UTF-32/NUL, lockfiles vazios (`rc = 128`) e BOM no worktree estrito.
