# Laudo de Auditoria em Tempo Real — Esquadrão I (Substitutos Rep01, Rep02 e Rep03)

- **Papel:** Revisor Leader I (supervisão 3:1 sobre os executores `Rep01`, `Rep02` e `Rep03` — Wave 3A)
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 15:58:00 -03:00`
- **Branch auditada:** `smard-agent-flow-lulaby-adr-tests`
- **Validador autocontido executado:** `benchmarks/lulaby-adr-tests/shared/verify_squad_i.py`
- **Ambiente de verificação independente:** Windows 11 NTFS (`amd64`), CPython `3.14.7`, `pytest 9.2.0` (`benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe`)
- **Veredito Global do Esquadrão I:** **APROVADO (`overall_ok = true`, `3/3` suítes aprovadas com paridade determinística de `100%`, `0` desvios de higiene Git, `0` vazamentos de caminho externo e `protocol/*` intacto com `exit 0`).**

---

## 1. Bloco de Marcação Epistêmica

| Campo | Classificação |
|---|---|
| **Tipo de afirmação** | **Medição direta** (dupla reexecução independente de `pytest` via `shared/verify_squad_i.py`, tempos em `ms`, códigos de saída, contagem de arquivos rastreados/não-ignorados e verificação criptográfica `Sign-SmardDeterministicProtocol.ps1 -VerifyOnly`) + **Observação direta** (leitura integral dos 3 relatórios `.md`, dos 3 JSONs de métricas, do validador e da correção `_sanitize_worktree_paths` em `r02`) + **Dedução** (verificação de conformidade de autocontenção, licenças SPDX e ausência de mocks simuladores) + **Proposta** (síntese dos itens recomendados para promoção ao protocolo). |
| **Autoridade da fonte** | Primária direta: execução independente realizada pelo Revisor Leader I sobre os artefatos reais gravados em `benchmarks/lulaby-adr-tests/replacements/r01..r03/`, `reports/rep-01..03*.md` e `metrics/rep-01..03*.json`. |
| **Modo inferencial** | Verificação experimental independente em duas rodadas consecutivas + auditoria estática de higiene Git, autocontenção de caminhos e integridade de protocolo. |
| **Força do suporte** | Muito alta (`269/269`, `5/5` e `8/8` testes aprovados com paridade item a item de `100%` entre Rodada 1 e Rodada 2; zero falhas, zero pulos, zero mocks). |
| **Estado de verificação** | **Verificado e corroborado localmente pelo Revisor Leader I** (aprovação final de promoção ao protocolo reservada exclusivamente ao operador). |

---

## 2. Evidência da Dupla Execução Independente (`shared/verify_squad_i.py`)

O validador `benchmarks/lulaby-adr-tests/shared/verify_squad_i.py` executou cada `test_replacement.py` duas vezes consecutivas de forma totalmente independente (`exit 0` global, `overall_ok = true`):

| Suíte / Pasta | Arquivo de Teste | Rodada 1 (`pytest -v`) | Rodada 2 (`pytest -v`) | Paridade Item a Item | Mocks Falsos | Execução Real Confirmada | Veredito |
|---|---|---:|---:|:---:|:---:|---|:---:|
| **Rep01** (`r01_policy_cedar_vs_opa`) | `replacements/r01_policy_cedar_vs_opa/test_replacement.py` | `269 passed`, `0 failed` (`34046.32 ms`) | `269 passed`, `0 failed` (`19815.26 ms`) | **100%** (`269/269`) | `0` | `opa.exe` (`1.23.0`), `cedar.exe` (`4.15.0`), `cedarpy` (`4.12.2`), `jsonschema` (`4.26.0`), `cel-python` (`0.5.0`) | **APROVADA** |
| **Rep02** (`r02_cve_trivy_grype_vs_osv`) | `replacements/r02_cve_trivy_grype_vs_osv/test_replacement.py` | `5 passed`, `0 failed` (`87355.68 ms`) | `5 passed`, `0 failed` (`113183.96 ms`) | **100%** (`5/5`) | `0` | `trivy` (`0.77.0`), `grype` (`0.122.1`), `osv-scanner` (`2.7.1`), `pip-audit` (`2.10.1`), `cargo-audit` (`0.23.0`), `cargo-deny` (`0.22.3`) | **APROVADA** |
| **Rep03** (`r03_secrets_trufflehog_gitleaks_ripsecrets`) | `replacements/r03_secrets_trufflehog_gitleaks_ripsecrets/test_replacement.py` | `8 passed`, `0 failed` (`39924.27 ms`) | `8 passed`, `0 failed` (`20620.77 ms`) | **100%** (`8/8`) | `0` | `betterleaks` (`1.10.1`), `gitleaks` (`8.30.1`), `trufflehog` (`3.100.1`), `detect-secrets` (`1.5.0`), `ripsecrets` (`0.1.11` c/ patch), `secretlint` (`14.1.0`), `smard_gatekeeper` | **APROVADA** |

---

## 3. Auditoria de Autocontenção, Higiene Git e Integridade do Protocolo

1. **Integridade de `protocol/*` e `.gitattributes` (Medição direta):**
   - Comando executado: `pwsh -NoProfile -NonInteractive -File protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly`.
   - Resultado: **`exit 0`** em **`530.90 ms`** (`OK_PROTOCOL_DIGESTS_VERIFIED: Todos os 4 alvos, codificacoes/EOL e invariantes da maquina de estados conferem exatamente com RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`).
   - Arquivos modificados em caminhos protegidos (`protocol`, `.gitattributes`): **`0`** (`git_dirty_protected_paths = []`).
2. **Higiene Git (`git ls-files --cached --others --exclude-standard`):**
   - Arquivos visíveis ao Git no escopo do Esquadrão I: `13` (passando a `14` com este laudo).
   - Extensões `.txt` fora de `.gitignore`: **`0`** (tanto no Esquadrão I quanto em toda a pasta `benchmarks/lulaby-adr-tests/`).
   - Binários, caches ou pastas proibidas (`node_modules`, `.bench-tools`, `.venv`, `.tmp_runs`, `.exe`, `.db`) fora de `.gitignore`: **`0`**.
3. **Autocontenção de caminhos (`Path(__file__).resolve()`):**
   - **Incidente detectado em tempo real e resolvido durante a supervisão:** na checagem intermediária às `15:38:30`, `verify_squad_i.py` flagrou um vazamento de caminho absoluto do Windows na linha `229` de `metrics/rep-02-cve-trivy-grype-vs-osv.json` (`osv_offline_unseeded_err_excerpt` continha a raiz da unidade e o caminho completo da worktree capturados do `stderr` do `osv-scanner`). O executor `Rep02` aplicou `_sanitize_worktree_paths(...)` na linha `1288` de `r02_cve_trivy_grype_vs_osv/test_replacement.py` (substituindo por `<drive>/` e `<worktree>\...`), reexecutou os testes e eliminou o desvio.
   - Verificação final após dupla execução independente: **`0` violações de caminho externo ou absoluto fixo** em todos os arquivos do Esquadrão I (`path_violations_squad_i = []`).
4. **Completude documental dos 3 relatórios e 3 JSONs:**
   - Todos os 3 relatórios possuem bloco explícito de marcação epistêmica, versões exatas medidas, identificadores SPDX corretos (incluindo alerta jurídico explícito sobre `AGPL-3.0` do `trufflehog` em `Rep03`), matrizes `TP/TN/FP/FN` com casos positivos e negativos e latências reais em `ms` (confirmadas também como valores positivos nos 3 JSONs: `118` campos em `Rep01`, `160` campos em `Rep02` e `30` campos em `Rep03`).

---

## 4. Resumo Comparativo dos Vencedores e Recomendações de Promoção (Esquadrão I)

| Missão | Relatório / Métrica | Vencedor Empírico Medido | Placar (`TP / TN / FP / FN`) | Latência Real (`ms`) | Licenças SPDX | Veredito Objetivo |
|---|---|---|---:|---:|---|---|
| **Rep01** (Política de PR) | `reports/rep-01-policy-cedar-vs-opa.md` / `metrics/rep-01-policy-cedar-vs-opa.json` | **Pipeline em memória de 3 estágios:** Guarda de fio RFC-8259 + `jsonschema 4.26.0` (`strict-int`) + Canonicalizador NTFS + `cedar-policy` (`cedarpy 4.12.2` + `.cedarschema` validado por `cedar.exe 4.15.0`) | **`227 / 37 / 0 / 0`** *(264 vetores: 240 `a02` + 24 Win11)* | **`0.99 ms`** média / `0.62 ms` mediana (`300.5x` mais rápido que `opa.exe` `296.98 ms`) | `Apache-2.0` + `MIT` | **COMPOR / SUBSTITUIR** subprocesso `opa.exe`; fechar 3 brechas reais em `smard_gatekeeper.py` (`1e309`, `q1~2026.md`, `scanner_telemetry` nulo/omisso) e evitar `smard_pr_gate.rego:211` (`\uff0e` quebra `--strict-builtin-errors`). |
| **Rep02** (CVEs em Manifestos) | `reports/rep-02-cve-trivy-grype-vs-osv.md` / `metrics/rep-02-cve-trivy-grype-vs-osv.json` | **`trivy_hardened`** (`trivy 0.77.0 --offline-scan` + pré-normalizador/guarda NTFS/BOM) no portão local hermético + **`osv_prenormalized_hardened`** (`osv-scanner 2.7.1 --no-ignore`) em CI (+ `cargo-audit 0.23.0` / `cargo-deny 0.22.3` offline para Rust) | **`13 / 8 / 0 / 0`** *(21 vetores poliglotas + NTFS)* | **`189.63 ms`** média offline (`10.8x` mais rápido que `osv` online `2045.52 ms` e `18.2x` que `grype` `3460.69 ms`) | `Apache-2.0` (`Apache-2.0 OR MIT` nos especialistas Rust) | **SUBSTITUIR** scanner primário local por `trivy_hardened` e **COMPOR** com `osv-scanner` pré-normalizado em CI; promover pré-normalizador BOM (`UTF-8`/`UTF-16`), guarda de dispositivos `NUL`/`CON` e filtragem ADS (permitindo apenas `:Zone.Identifier`). |
| **Rep03** (Segredos e Unicode) | `reports/rep-03-secrets-shootout.md` / `metrics/rep-03-secrets-shootout.json` | **Arquitetura em 2 camadas (`composed_gk_hardened_plus_betterleaks`):** `smard_gatekeeper` endurecido (`v2.1` em processo) + `betterleaks 1.10.1` (`MIT`) no pré-commit/CI | **`90 / 60 / 0 / 0`** *(150 vetores: 90 pos / 60 neg; 65/45/0/0 no recorte de segredos)* | **`0.14 ms`** p50 frio (Camada 1) / **`138.18 ms`** p50 frio (`betterleaks` Camada 2); `1194.61 ms` composto em 150 arqs | **`MIT`** *(limpa; rejeitado `trufflehog` `AGPL-3.0`)* | **COMPOR** (nunca substituir o gatekeeper por CLI externo, pois todos os 6 CLIs tiveram `0/25` em Trojan Unicode BiDi e `0/12` em largura zero); rejeitar `trufflehog` (`AGPL-3.0`), `detect-secrets` (bypass `8.3` e `51.11%` FP), `ripsecrets` (não compila no Windows) e `secretlint`. |

---

## 5. Assinatura de Fechamento da Auditoria

- **Artefatos de auditoria verificados:**
  - `benchmarks/lulaby-adr-tests/reports/rep-01-policy-cedar-vs-opa.md` e `benchmarks/lulaby-adr-tests/metrics/rep-01-policy-cedar-vs-opa.json`
  - `benchmarks/lulaby-adr-tests/reports/rep-02-cve-trivy-grype-vs-osv.md` e `benchmarks/lulaby-adr-tests/metrics/rep-02-cve-trivy-grype-vs-osv.json`
  - `benchmarks/lulaby-adr-tests/reports/rep-03-secrets-shootout.md` e `benchmarks/lulaby-adr-tests/metrics/rep-03-secrets-shootout.json`
  - `benchmarks/lulaby-adr-tests/shared/verify_squad_i.py`
  - `benchmarks/lulaby-adr-tests/reports/leader-I-replacements-audit.md` *(este laudo)*
- **Status final:** **PRONTO PARA CONSOLIDAÇÃO DA WAVE 3A.**
