# Laudo de Auditoria do Revisor Leader L — Esquadrão de Substituições Wave 3A (`Rep10`, `Rep11`, `Rep12`)

- **Revisor Leader:** Leader L (proporção 3:1 sobre `Rep10`, `Rep11` e `Rep12`)
- **Worktree / Branch:** `smard-agent-flow-lulaby-adr-tests` (base `benchmarks/lulaby-adr-tests/`)
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 16:11 -03:00`
- **Validador automatizado atualizado:** `benchmarks/lulaby-adr-tests/shared/verify_squad_l.py`
- **Ambiente de verificação independente:** Windows 11 (`10.0.26300` NTFS), CPython `3.14.7`, `pytest 9.2.0` (`benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe`)
- **Veredito Global do Esquadrão L:** **`APROVADO (3/3 SUÍTES DETERMINÍSTICAS, AUTOCONTIDAS E SEM DESVIOS)`**

---

## 1. Bloco de Marcação Epistêmica

- **Medição direta:** resultados da dupla reexecução independente de `pytest` conduzida pelo Leader L via `shared/verify_squad_l.py` (`47/47` em `Rep10`, `121/121` em `Rep11` e `27/27` em `Rep12`, totalizando `195/195` testes aprovados em duas rodadas consecutivas com `100%` de paridade item a item), latências medidas em milissegundos (`ms`), varredura de mocks (`0` ocorrências), varredura de caminhos externos/hardcoded (`0` violações), auditoria de higiene Git (`0` `.txt`, `0` binários vazados fora do `.gitignore`) e verificação criptográfica de integridade de `protocol/*` (`OK_PROTOCOL_DIGESTS_VERIFIED`, código de saída `0`).
- **Observação direta:** leitura integral dos 3 relatórios (`rep-10-contracts-shootout.md`, `rep-11-sandbox-shootout.md`, `rep-12-merge-shootout.md`), inspeção estrutural dos 3 JSONs de métricas (`rep-10-contracts-shootout.json`, `rep-11-sandbox-shootout.json`, `rep-12-merge-shootout.json`) e revisão de `shared/verify_squad_l.py`.
- **Dedução:** todas as três suítes comprovam empiricamente em binários/bibliotecas reais no Windows 11 NTFS que o padrão vencedor em 2026 é **composição endurecida** (nunca substituir cegamente por uma única ferramenta isolada sem guardas Windows/NTFS e sem verificação pós-operação).
- **Proposta:** consolidar os vencedores recomendados na Seção 5 para promoção controlada ao protocolo determinístico na fase de integração.
- **Autoridade da fonte:** Primária direta (execução local independente pelo Revisor Leader L sem mocks).
- **Estado de verificação:** **Corroborado em execução local independente** (`verify_squad_l.py` exit `0`, `-VerifyOnly` exit `0`).

---

## 2. Veredito Individual e Dupla Reexecução Determinística (`pytest` 2x)

O Revisor Leader L reexecutou independentemente cada `test_replacement.py` duas vezes consecutivas (`pytest -v --tb=short`) através de `benchmarks/lulaby-adr-tests/shared/verify_squad_l.py`:

| ID | Pasta da Suíte (`replacements/`) | Rodada 1 (`pytest`) | Tempo R1 (`ms`) | Rodada 2 (`pytest`) | Tempo R2 (`ms`) | Paridade Item a Item | Mocks | Veredito Leader L |
| :--- | :--- | :---: | ---: | :---: | ---: | :---: | :---: | :---: |
| **Rep10** | `r10_contracts_openapichanges_buf_vs_oasdiff` | `47 passed` (`exit 0`) | `29.880,68 ms` | `47 passed` (`exit 0`) | `19.853,36 ms` | **`47/47` (`100%`)** | `0` | **APROVADA** |
| **Rep11** | `r11_sandbox_pathvalidate_ssrf_mcp` | `121 passed` (`exit 0`) | `21.445,76 ms` | `121 passed` (`exit 0`) | `21.107,83 ms` | **`121/121` (`100%`)** | `0` | **APROVADA** |
| **Rep12** | `r12_merge_mergiraf_jj_vs_mergetree` | `27 passed` (`exit 0`) | `95.537,73 ms` | `27 passed` (`exit 0`) | `73.967,79 ms` | **`27/27` (`100%`)** | `0` | **APROVADA** |
| **TOTAL** | **Esquadrão L (3 suítes)** | **`195 passed`** | `146.864,17 ms` | **`195 passed`** | `114.928,98 ms` | **`195/195` (`100%`)** | **`0`** | **APROVADO** |

---

## 3. Auditoria de Autocontenção, Higiene Git e Integridade do Protocolo

| Critério Auditado | Evidência Medida | Situação |
| :--- | :--- | :---: |
| **Integridade de `protocol/*`** | `pwsh -NoProfile -File protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` retornou `EXIT 0` (`OK_PROTOCOL_DIGESTS_VERIFIED`); `git diff --name-only -- protocol/` retornou vazio (`0` alterações). | **PASS** |
| **Caminhos absolutos externos / hardcoded em código e relatórios** | `path_violations_squad_l = []` (`0` violações nos arquivos do Esquadrão L rastreados ou visíveis ao Git). Os únicos `5` literais em `synthetic_sandbox_literals_review` são vetores sintéticos de ataque de sandbox em `metrics/rep-11-sandbox-shootout.json` (`C:/Windows/win.ini` e `C:\Temp\.env`). | **PASS** |
| **Proibição absoluta de `.txt` e vazamento de binários** | `hygiene_issues_squad_l = []` e `hygiene_issues_bench_wide = []`; `git ls-files --others --exclude-standard` confirmou `0` arquivos `.txt`, `0` binários (`.exe`, `.dll`, `.zip`, `.whl`, `.pyd`), `0` vazamentos de `.bench-tools/`, `.venv/`, `node_modules/` ou `.tmp_runs/`. | **PASS** |
| **Execução real sem mocks** | Varredura AST/regex por `unittest.mock`, `MagicMock`, `AsyncMock`, `mocker.patch` e `monkeypatch.setattr` retornou `0` ocorrências nas 3 suítes (`mock_scan_hits = []`). | **PASS** |
| **Ajustes aplicados pelo Leader L em tempo real** | (1) Ao auditar a primeira gravação de `rep-12-merge-shootout.md`, detectou-se menção literal ao diretório de instalação local do Git for Windows na linha 113 (já sanitizado para `<git-install>/mingw64/libexec/git-core` pelo próprio executor); (2) `shared/verify_squad_l.py` foi endurecido removendo o curinga permissivo de unidades externas em `SYNTHETIC_WIN_HEADS` (restringindo apenas a prefixos sintéticos `fake`/`sandbox`) e integrando a verificação automática de `protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` dentro de `run_audit()`. | **CONCLUÍDO** |

---

## 4. Auditoria de Qualidade dos Relatórios e Métricas

| Suíte | Relatório `.md` | Métrica `.json` | Versões Exatas | Licenças SPDX Auditadas | Campos de Latência (`ms`) | Casos Positivos + Negativos | Bloco Epistêmico |
| :--- | :--- | :--- | :---: | :--- | :---: | :---: | :---: |
| **Rep10** | `reports/rep-10-contracts-shootout.md` | `metrics/rep-10-contracts-shootout.json` | Sim (`oasdiff 1.41.0`, `openapi-changes 0.4.4`, `optic 1.0.9`, `buf 1.75.0`) | `Apache-2.0`, `MIT` | `165` campos `ms` | Sim (`32` OpenAPI: `21 BLOCK / 11 PASS` + `10` Protobuf: `6 BLOCK / 4 PASS`) | Sim (`4` marcadores) |
| **Rep11** | `reports/rep-11-sandbox-shootout.md` | `metrics/rep-11-sandbox-shootout.json` | Sim (`pathvalidate 3.3.1`, `werkzeug 3.1.9`, `dulwich 1.2.22`, `path-jail 0.4.1`, `ssrfguard 0.4.1`, `safe-outbound 0.1.0`, `httpx-secure 2.0.1`, `url-jail 0.3.1`, `tenuo 0.3.9`, `mcp-gateway 1.2.1`, `agentgateway v1.8.1`) | `Apache-2.0`, `BSD-3-Clause`, `GPL-2.0-or-later`, `MIT` | `189` campos `ms` | Sim (`116` vetores exatos de `Adv11`: `78 BLOCK / 38 ALLOW`) | Sim (`5` marcadores) |
| **Rep12** | `reports/rep-12-merge-shootout.md` | `metrics/rep-12-merge-shootout.json` | Sim (`git 2.55.0.windows.4`, `mergiraf 0.20.0`, `jj 0.47.1`, `weave-driver 0.7.1`, `rustc 1.97.1`, `node v26.12.1`) | `Apache-2.0`, `GPL-2.0-only`, `GPL-3.0-only` | `319` campos `ms` | Sim (`24` cenários × `6` motores = `144` execuções: `12 BLOCK / 12 ALLOW`) | Sim (`4` marcadores) |

---

## 5. Síntese dos Vencedores e Recomendações de Promoção ao Protocolo (Estatuto: Proposta)

| Missão | Decisão Objetiva | Vencedor Medido (`TP / TN / FP / FN`, F1, Latência) | Rejeitados / Limitações Comprovadas | O que Promover ao `protocol/` |
| :--- | :--- | :--- | :--- | :--- |
| **Rep10 — Contratos OpenAPI e Multi-Linguagem** | **MANTER + COMPOR** | **Portão OpenAPI Composto Endurecido** (`oasdiff v1.41.0` `Apache-2.0` + pré-voo Windows NTFS/ADS/`CON`/UTF-16/bloqueio `$ref` remoto + 4 guardas estruturais): **`21 TP / 11 TN / 0 FP / 0 FN`** (`F1 = 1,0000`, média **`52,10 ms`**) + **`bufbuild/buf v1.75.0`** (`Apache-2.0`) para `.proto`: **`6 TP / 4 TN / 0 FP / 0 FN`** (`F1 = 1,0000`, mediana `474,66 ms`). | `optic v1.0.9` **REJEITADO** (arquivado jan/2026, quebra no Node 26 sem patch de `ajv`, rejeita `jsonSchemaDialect`, `6637 ms`); `openapi-changes v0.4.4` apenas complementar visual (`2 FP` em nullability 3.1, `1 FN` em `anyOf` resposta, `report` dá `exit 0`); `buf` não substitui auditoria FFI in-process (`PyO3`/`NAPI`). | Substituir `--allow-external-refs=false` rígido de `s09` pelo pré-voo NTFS/UTF-16/SSRF + validação de caixa exata + guardas de `jsonSchemaDialect`, `servers[].url`, `x-sunset` e enum de resposta; compor `buf breaking` para repositórios com `.proto`. |
| **Rep11 — Sandbox Windows/NTFS, Anti-SSRF e MCP** | **SUBSTITUIR (SSRF) + COMPOR (Path/MCP)** | **Guardião Composto `R11`**: **`78 TP / 38 TN / 0 FP / 0 FN`** (`100%` nos `116` vetores de `Adv11`, vs `83,62%` baseline). Por frente: (A) `ssrfguard==0.4.1` (`Apache-2.0`) + pré-filtro TLD interno + `tenuo.UrlSafe` + pinning em `1` lookup (`22/10/0/0`, mediana **`0,0992 ms`**, eliminando stall NetBIOS de `5,45 s`); (B) `pathvalidate==3.3.1` (`MIT`) + gate `%2e`/NFKC/`8.3`/`isreserved` + `path-jail==0.4.1` + `realpath.casefold()` (`18/12/0/0`, mediana **`0,0564 ms`**); (C) `tenuo==0.3.9` (`Subpath case_sensitive=False, allow_equal=True`) + `AgentGateway v1.8.1` (`authorization` CEL + `mcpGuardrails`, mediana `18,10 ms`). | `httpx-secure 2.0.1` **REJEITADO** (vaza handshake `TCP SYN` em `127.0.0.1` antes de checar IP); `lasso-security/mcp-gateway 1.2.1` **REJEITADO** (`0 TP / 8 FN` offline + `AttributeError` com `mcp 2.3.0`); `werkzeug.safe_join` e `dulwich` isolados geram `FP` em `\` Windows e múltiplos `FN`. | Adotar `R11CompositePinnedSsrfGuard` (`ssrfguard 0.4.1`) no egress; incorporar `pathvalidate` + `%2e`/NFKC/`8.3`/`isreserved` em `canonicalize_repo_path_ntfs`; endurecer template YAML do AgentGateway (CEL em argumentos, portas `127.0.0.1:0`, JWKS UTF-8 sem BOM) e `SignedDeclassification` v2. |
| **Rep12 — Motores de Merge e Fila Concorrente** | **COMPOR** | **`composed_mergiraf_hardened_gate`** (`git merge-tree --write-tree` + `mergiraf.exe v0.20.0` via `.git/info/attributes` em fronteira CLI `GPL-3.0-only` + guardas NTFS/ADS/submódulo/case-rename + verificação pós-merge + promoção atômica `--no-ff`): **`12 TP / 12 TN / 0 FP / 0 FN`** (`F1 = 1,0000`, mediana merge **`237,721 ms`**). Vice-campeão permissivo (`Apache-2.0`): **`composed_weave_hardened_gate`** (`weave-driver v0.7.1`, `12 TP / 11 TN / 1 FP / 0 FN`, `F1 = 0,9600`, mediana merge `193,628 ms`). | `jj v0.47.1` **NÃO SUBSTITUI** (`F1 = 0,2609`, `8 FP / 9 FN`, diff3 por linhas, erro Win32 `MAX_PATH` 260 chars em segmentos SHA-512 e perda de assinatura SSH Ed25519 em `jj rebase`); `mergiraf` isolado (`9 FN`, `F1 = 0,4000`) cego a *semantic skew* e NTFS; `merge-tree` endurecido sem AST mantém `7 FP` e `1 FN`. | Promover `HardenedComposedMergeGate` com driver AST transitório em `.git/info/attributes` (`mergiraf` padrão / `weave` opcional `Apache-2.0`), lock com verificação `OpenProcess` de PID morto, `gpg.ssh.program` fixado no OpenSSH nativo do Windows e 1 retry idempotente de `50 ms` no Windows para drivers externos. |

---

## 6. Reexecução da Auditoria do Esquadrão L

A partir da raiz da worktree:

```powershell
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe .\benchmarks\lulaby-adr-tests\shared\verify_squad_l.py
```
