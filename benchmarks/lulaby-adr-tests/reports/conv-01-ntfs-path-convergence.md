# Relatório de Convergência Wave 3B — Conv01: Caminhos NTFS, ADS, UNC, Dispositivos Win32 e Paridade Python × OPA

- **Suíte:** `benchmarks/lulaby-adr-tests/convergence/c01_ntfs_ads_unc_path_fresh_params/test_convergence.py`
- **Coletor reproduzível:** `benchmarks/lulaby-adr-tests/convergence/c01_ntfs_ads_unc_path_fresh_params/run_metrics.py`
- **Telemetria JSON:** `benchmarks/lulaby-adr-tests/metrics/conv-01-ntfs-path-convergence.json`
- **Data da medição:** 2026-12-03 15:42 (UTC-03:00, Natal)
- **Alvos avaliados (somente leitura, sem alteração em `protocol/*`):**
  - `protocol/smard_gatekeeper.py` (v2 endurecida pós-Adv01 — licença `MIT`)
  - `protocol/policy/smard_pr_gate.rego` (v2 endurecida pós-Adv01 — licença `MIT`)
  - Patch candidato **v3** (implementado exclusivamente dentro de `c01_ntfs_ads_unc_path_fresh_params/test_convergence.py` — licença `MIT`)

---

## 1. Bloco de Marcação Epistêmica

| Dimensão | Classificação | Detalhamento |
|---|---|---|
| **Tipo de afirmação** | **Medição direta** (matrizes `TP/TN/FP/FN`, latências em `ms`, saída do kernel Win32 e `opa eval`), **Observação direta** (leitura integral de `protocol/smard_gatekeeper.py` e `protocol/policy/smard_pr_gate.rego`), **Dedução** (causa-raiz RE2 da linha 211 do Rego v2 e divergência `U+0130` entre Python `.lower()` e Go `strings.ToLower`), **Proposta** (promoção do patch cirúrgico v3 ao protocolo) | Cada métrica abaixo provém de execução real sem mocks enganosos; a recomendação final está explicitamente separada das medições. |
| **Autoridade da fonte** | **Primária direta** | Dupla execução independente de `pytest 9.2.0` sobre `CPython 3.14.7`, binário real `opa.exe 1.23.0` (Go `1.27.4`) e chamadas reais à API `kernel32.GetShortPathNameW` + sistema de arquivos NTFS do Windows 11 (`10.0.26300`). |
| **Modo inferencial** | **Dedutivo e experimental controlado** | Comparação pareada v2 (comitado) vs v3 (patch candidato) sobre os mesmos 272 vetores de regressão Adv01 e 120 vetores inéditos (100% disjuntos de Adv01). |
| **Força do suporte** | **Muito alta** | Paridade de `100.0%` (`249/249` itens idênticos) entre as duas execuções completas de `pytest`, verificação criptográfica `Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` com `exit 0` e reprodução direta de `eval_builtin_error` em `opa eval --strict-builtin-errors`. |
| **Estado de verificação** | **Corroborado em execução local** | Validado localmente na worktree isolada; promoção do patch v3 para `protocol/*` permanece pendente de ratificação soberana do operador/coordenador. |

---

## 2. Versões e Licenças SPDX das Ferramentas Reais Utilizadas

| Componente | Versão Medida | Licença SPDX | Papel na Verificação |
|---|---|---|---|
| CPython (venv isolado da worktree) | `3.14.7` | `PSF-2.0` | Motor de execução de `smard_gatekeeper.py`, `ntpath.isreserved` e `kernel32.GetShortPathNameW` |
| pytest | `9.2.0` | `MIT` | Runner determinístico em dupla execução com exportação JUnit XML em `.tmp_runs/` |
| Open Policy Agent (`opa.exe`) | `1.23.0` (`go1.27.4`, Rego `v1`) | `Apache-2.0` | Avaliação real de `smard_pr_gate.rego` (`opa check --strict`, `opa eval` em lote e `--strict-builtin-errors`) |
| `protocol/smard_gatekeeper.py` | v2 (pós-Adv01) | `MIT` | Motor Python de validação de caminhos NTFS e bundles de PR sob auditoria |
| `protocol/policy/smard_pr_gate.rego` | v2 (pós-Adv01) | `MIT` | Política Rego de validação de caminhos e bundles de PR sob auditoria |

---

## 3. Dupla Execução Determinística (`pytest`)

**[Medição direta]** Duas execuções consecutivas e independentes de toda a suíte `test_convergence.py` produziram resultado rigorosamente idêntico item a item:

| Rodada | Código de Saída | Itens Executados | Aprovados | Falhas | Pulados | Latência de Parede (`ms`) | Paridade Item a Item |
|---|---:|---:|---:|---:|---:|---:|---:|
| Rodada 1 | `0` | `249` | `249` | `0` | `0` | `7986.97 ms` | — |
| Rodada 2 | `0` | `249` | `249` | `0` | `0` | `20581.59 ms` | **`249/249` (`100.0%`)** |

*Observação:* A variação de tempo de parede entre rodadas decorre de contenção de CPU/antivírus do Windows ao disparar subprocessos `opa.exe`; os vereditos determinísticos nos 249 testes foram 100% idênticos.

---

## 4. Convergência Pós-Adv01 (272 Vetores) e Validação em 120 Vetores Inéditos

### 4.1 Matriz de Confusão (`TP / TN / FP / FN`) e Paridade Python × OPA

Classe positiva (`Positive`) = **BLOQUEAR (`expected_allow = False`)**; classe negativa (`Negative`) = **PERMITIR (`expected_allow = True`)**.

| Corpus | Motor / Versão | Total | TP | TN | FP | FN | FPR (%) | FNR (%) | Acurácia (%) | Paridade Py × OPA |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Adv01 (272 vetores)** | Python v2 (comitado) | 272 | 178 | 94 | **0** | **0** | 0.00 | 0.00 | 100.00 | `272/272` (**100.0%**) |
| **Adv01 (272 vetores)** | Rego/OPA v2 (comitado) | 272 | 178 | 94 | **0** | **0** | 0.00 | 0.00 | 100.00 | `272/272` (**100.0%**) |
| **Adv01 (272 vetores)** | Python v3 (candidato) | 272 | 178 | 94 | **0** | **0** | 0.00 | 0.00 | 100.00 | `272/272` (**100.0%**) |
| **Adv01 (272 vetores)** | Rego/OPA v3 (candidato) | 272 | 178 | 94 | **0** | **0** | 0.00 | 0.00 | 100.00 | `272/272` (**100.0%**) |
| **Fresh Conv01 (120 inéditos)** | Python v2 (comitado) | 120 | 75 | 38 | **0** | **7** | 0.00 | 8.54 | 94.17 | `114/120` (95.0%) |
| **Fresh Conv01 (120 inéditos)** | Rego/OPA v2 (comitado) | 120 | 75 | 38 | **0** | **7** | 0.00 | 8.54 | 94.17 | `114/120` (95.0%) |
| **Fresh Conv01 (120 inéditos)** | **Python v3 (candidato)** | 120 | **82** | **38** | **0** | **0** | **0.00** | **0.00** | **100.00** | **`120/120` (100.0%)** |
| **Fresh Conv01 (120 inéditos)** | **Rego/OPA v3 (candidato)** | 120 | **82** | **38** | **0** | **0** | **0.00** | **0.00** | **100.00** | **`120/120` (100.0%)** |
| **Combinado (392 vetores)** | v2 (comitado) — Py / OPA | 392 | 253 | 132 | **0** | **7** | 0.00 | 2.69 | 98.21 | `386/392` (98.47%) |
| **Combinado (392 vetores)** | **v3 (candidato) — Py / OPA** | 392 | **260** | **132** | **0** | **0** | **0.00** | **0.00** | **100.00** | **`392/392` (100.0%)** |

**[Observação direta sobre Adv01 v2]**
- O comentário HTML na linha 1 do Rego v1 foi eliminado: `opa check --strict protocol/policy/smard_pr_gate.rego` retorna `exit 0`.
- Todos os 12 falsos positivos de til do Adv01 (incluindo `src/app~1.test.ts`) agora obtêm `FP = 0` em ambos os motores.
- Todos os 176 vetores maliciosos/inválidos/protegidos do Adv01 (incluindo os 54 FN Python e 57 FN Rego da Wave 2) agora obtêm `FN = 0` e paridade `100%`.
- Dois casos do corpus Adv01 passaram intencionalmente a ser bloqueados pelo contrato endurecido v2 (`legit_gh_07_dependabot_yml`, protegido por recomendação do Adv01, e `legit_misc_04_leading_dotslash`, segmento `.` inválido que `git diff` nunca emite).
- No bypass composto `["src/app.py."]` + `scanner_telemetry.analyzed_code_units = 0`, ambos os motores v2 falham fechado (`rc = 1` / `allow = false`) emitindo `ERR_PATH_TRAVERSAL_OR_INVALID`; para `["src/app.py"]` válido com `analyzed_code_units = 0`, ambos emitem `ERR_ZERO_UNITS_ANALYZED`.

### 4.2 Latências Reais Medias (`ms`)

| Corpus e Versão | Python Total (`ms`) | Python Média (`ms/vet`) | Python Mediana (`ms/vet`) | Python p95 (`ms/vet`) | OPA Lote Total (`ms`) | OPA Amortizado (`ms/vet`) |
|---|---:|---:|---:|---:|---:|---:|
| Adv01 (272) — v2 | `6.9244 ms` | `0.0251 ms` | `0.0208 ms` | `0.0405 ms` | `4260.43 ms` | `15.6633 ms` |
| Adv01 (272) — v3 candidato | `11.5896 ms` | `0.0423 ms` | `0.0230 ms` | `0.0426 ms` | `1959.61 ms` | `7.2045 ms` |
| Fresh (120) — v2 | `2.7421 ms` | `0.0226 ms` | `0.0189 ms` | `0.0477 ms` | `3467.37 ms` | `28.8948 ms` |
| **Fresh (120) — v3 candidato** | **`2.8306 ms`** | **`0.0233 ms`** | **`0.0192 ms`** | **`0.0437 ms`** | **`9151.67 ms`** | **`76.2639 ms`** |

*Nota:* O motor Python v3 adiciona custo negligenciável (`+0.0007 ms` por vetor na média dos 120 inéditos, mantendo `p95 = 0.0437 ms`). A latência total do lote OPA inclui a inicialização de processo e compilação da política Rego em disco (`opa.exe eval`).

### 4.3 Quebra por Família nos 120 Vetores Inéditos (100% Disjuntos de Adv01)

| Família | Total | Bloquear | Permitir | v2 Py FN | v2 Rego FN | v2 FP (Py/Rego) | v3 Py FN | v3 Rego FN | v3 FP (Py/Rego) | Paridade v3 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| F1 — WebDAV `@SSL@443\DavWWWRoot` | 15 | 15 | 0 | 0 | 0 | 0 / 0 | 0 | 0 | 0 / 0 | `15/15` |
| F2 — Win32 `\\.\GLOBALROOT\Device\HarddiskVolumeShadowCopy*` e `\??\` | 15 | 15 | 0 | 0 | 0 | 0 / 0 | 0 | 0 | 0 / 0 | `15/15` |
| F3 — Volumes GUID `\\?\Volume{...}\` e prefixos estendidos | 12 | 12 | 0 | 0 | 0 | 0 / 0 | 0 | 0 | 0 / 0 | `12/12` |
| F4 — NTFS ADS oculto em diretórios (`dir:stream`) vs `@scopes` válidos | 18 | 12 | 6 | 0 | 0 | 0 / 0 | 0 | 0 | 0 / 0 | `18/18` |
| F5 — Rotas legítimas com til (`~components/Button.tsx`, `v1.0.0~rc1`) vs 8.3 real | 24 | 8 | 16 | **2** | **2** | 0 / 0 | **0** | **0** | 0 / 0 | `24/24` |
| F6 — Unicode NFC/NFD e casefolding turco/alemão (`İ/ı/ß/ẞ/ſ/K`) | 22 | 10 | 12 | **3** | **0** | 0 / 0 | **0** | **0** | 0 / 0 | `22/22` |
| F7 — Homóglifos fullwidth, `%XX`, dispositivos sobrescritos, BiDi/NBSP e controles Root | 14 | 10 | 4 | **2** | **5** | 0 / 0 | **0** | **0** | 0 / 0 | `14/14` |
| **Total Fresh Conv01** | **120** | **82** | **38** | **7** | **7** | **0 / 0** | **0** | **0** | **0 / 0** | **`120/120`** |

---

## 5. Diagnóstico das 4 Brechas Residuais Descobertas no v2 (`M1`–`M4`)

Os 120 parâmetros inéditos comprovaram convergência total do v2 em 110/120 vetores (incluindo 100% de WebDAV, `GLOBALROOT`, `\\?\Volume{...}\`, ADS em diretórios, `@scopes`, rotas `~components`/`v1.0.0~rc1` e `ß`/`ẞ`/`ı`), mas revelaram **4 micro-brechas residuais reais** em 10 vetores:

1. **M1 — Divergência `U+0130` (`İ`, I maiúsculo turco com ponto) entre Python e OPA (3 vetores: `f085`, `f086`, `f087`):**
   - **[Dedução + Medição direta]** Em Python, `"\u0130".lower()` expande para 2 codepoints (`"i\u0307"`), fazendo `.GİTHUB/workflows/deploy.yml`, `POLİCY/rules_matrix.yaml` e `src/CONİN$.py` escaparem do gatekeeper Python v2 (`allow = True`, **3 FN**), enquanto `lower("\u0130")` em Go/OPA produz `"i"` e bloqueia corretamente (`allow = False`). Também há 3 caracteres Latin Extended-D do Unicode 17 (`U+A7CE`, `U+A7D2`, `U+A7D4`) com mapeamento divergente.
2. **M2 — Caracteres `{`, `}`, `%`, `~` omitidos na regex de base 8.3 (2 vetores: `f083`, `f084`):**
   - **[Medição direta no kernel Win11]** `kernel32.GetShortPathNameW` sobre `{github-workflows}` e `~github-workflows` gera respectivamente `{GITHU~1` e `~GITHU~1` no NTFS real. Tanto Python v2 (`NTFS_SHORTNAME_SEG_RE`) quanto Rego v2 (`is_true_ntfs_shortname_seg`) omitiam `{}%~`, gerando **2 FN** em ambos os motores.
3. **M3 — Caracteres invisíveis/Trojan Source BiDi, controles C1 e `U+00A0` NBSP em nomes de arquivo (2 vetores: `f115`, `f116`):**
   - **[Medição direta]** `src/report_\u202egnp.py` (RLO `U+202E` disfarçando `.py` como `.png`) e `CODEOWNERS\u00a0` (NBSP disfarçando `CODEOWNERS`) eram aceitos por Python v2 e Rego v2 (`allow = True`, **2 FN** em ambos), pois a varredura de Trojan Unicode rodava apenas no conteúdo dos arquivos e não nos caminhos de `changed_files`.
4. **M4 — Defeito crítico RE2 na linha 211 de `protocol/policy/smard_pr_gate.rego` (3 vetores: `f107`, `f108`, `f109` + crash em `--strict-builtin-errors`):**
   - **[Medição direta + Observação direta]** A linha 211 do Rego v2 usa `regex.match(\`[\uff0e\uff0f\uff3c\u2024\u2025\u2026]\`, p)` com `\uXXXX` dentro de string raw (crase). A engine Go RE2 do OPA rejeita `\u` (exigindo `\x{XXXX}`):
     - No `opa eval` padrão, o erro de built-in vira `undefined` silencioso → **3 FN silenciosos no Rego v2** (`docs/．．/protocol/smard_gatekeeper.py`, `.github／workflows／ci.yml`, `CODEOWNERS․`), enquanto o Python v2 bloqueia os três (quebra de paridade!).
     - Sob `opa eval --strict-builtin-errors`, o Rego v2 **aborta com `exit 2` em `310.9 ms`** mesmo para um bundle perfeitamente limpo (`src/clean_module.py`), emitindo: `regex.match: error parsing regexp: invalid escape sequence: \`\\u\`` (`row: 211, col: 5`).
     - No Rego v3 candidato, `--strict-builtin-errors` retorna **`exit 0` em `526.19 ms`** com `allow = true` no bundle limpo e `allow = false` em `f108_fullwidth_slash_gha`.

---

## 6. Proposta: Patch Cirúrgico v3 Recomendado ao Coordenador

**[Proposta — validada com `FP = 0`, `FN = 0` e paridade `100.0%` em 392/392 vetores sem alterar `protocol/*` nesta rodada]**

Promover ao protocolo, mediante cerimônia de assinatura do operador, as 4 alterações cirúrgicas já provadas em `c01_ntfs_ads_unc_path_fresh_params/test_convergence.py`:

### 6.1 Em `protocol/smard_gatekeeper.py` (v2 → v3)
1. **M1 (paridade `fold_unicode` BMP 1:1 com Go/OPA):** antes de `.lower()`, substituir `\u0130 -> "i"`, `\ua7ce -> "\ua7cf"`, `\ua7d2 -> "\ua7d3"`, `\ua7d4 -> "\ua7d5"`.
2. **M2 (8.3 NTFS completo):** ampliar a classe de caracteres de `NTFS_SHORTNAME_SEG_RE` para `[a-z0-9_$#@!()'\`^&{}%~-]`.
3. **M3 (BiDi / C1 / NBSP em `changed_files`):** rejeitar em `canonicalize_repo_path_ntfs` qualquer correspondência com `[\x80-\x9f\u00a0\u00ad\u034f\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufeff]`.

### 6.2 Em `protocol/policy/smard_pr_gate.rego` (v2 → v3)
1. **M4 (correção RE2 linha 211 — prioridade máxima):** trocar
   ```rego
   regex.match(`[\uff0e\uff0f\uff3c\u2024\u2025\u2026]`, p)
   ```
   por
   ```rego
   regex.match(`[\x{ff0e}\x{ff0f}\x{ff3c}\x{2024}\x{2025}\x{2026}]`, p)
   ```
2. **M2 (8.3 NTFS completo linha 254):** ampliar a classe de `is_true_ntfs_shortname_seg` para `[a-z0-9_$#@!()'\x60^&{}%~-]`.
3. **M3 (BiDi / C1 / NBSP em caminhos):** adicionar regra `is_suspicious_or_invalid_path(p)` com `regex.match(\`[\x{0080}-\x{009f}\x{00a0}\x{00ad}\x{034f}\x{061c}\x{180e}\x{200b}-\x{200f}\x{2028}-\x{202e}\x{2060}-\x{206f}\x{3164}\x{feff}]\`, p)`.

---

## 7. Veredito Objetivo

- **Convergência pós-Adv01 (v2):** **APROVADA** (`272/272`, `FP = 0`, `FN = 0`, paridade `100.0%`).
- **Convergência em parâmetros inéditos (v2):** **CONVERGÊNCIA PARCIAL** (`110/120` sem brechas; `7 FN` no Python v2, `7 FN` no Rego v2, `FP = 0`, paridade `95.0%` e crash em `--strict-builtin-errors` pela falha M4 na linha 211).
- **Convergência com Patch Candidato v3:** **APROVADA INTEGRALMENTE** — `FP = 0`, `FN = 0`, paridade Python × OPA de **`100.0%` (`392/392`)**, `opa check --strict` e `opa eval --strict-builtin-errors` com `exit 0`, e dupla execução de `pytest` determinística (`249/249` em ambas as rodadas). **Recomendação: promover o patch cirúrgico v3 (Python + Rego) para `protocol/*`.**
