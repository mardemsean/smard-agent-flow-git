# Laudo de Auditoria Adversarial em Tempo Real — Revisor Leader E (`AdvLeader E`: `Adv01`, `Adv02` e `Adv03`)

- **Auditor responsável:** Revisor Leader E (`AdvLeader E`, supervisão empírica em tempo real na proporção 3:1)
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 09:39:00 -03:00`
- **Escopo auditado na worktree:** `benchmarks/lulaby-adr-tests/`
  - `Adv01` — `adversarial/a01_path_ntfs_ads_device_fuzzer` (`272` vetores parametrizados -> `823` itens `pytest`)
  - `Adv02` — `adversarial/a02_json_coercion_nan_opa_parity` (`240` pacotes JSON + `10` provas forenses -> `250` itens `pytest`)
  - `Adv03` — `adversarial/a03_unicode_secret_desktop_fp_fn` (`104` vetores distintos + `1` agregador -> `105` itens `pytest`)
- **Validador transversal autocontido:** `benchmarks/lulaby-adr-tests/shared/verify_squad_e.py` (resolução estritamente relativa via `Path(__file__).resolve()`)
- **Veredito consolidado do Esquadrão E:** **CORROBORADO EM EXECUÇÃO LOCAL (`overall_ok = true`, código de saída `0`, `1178/1178` itens `pytest` determinísticos por rodada em dupla reexecução independente, `0` violações de higiene Git ou autocontenção)**

---

## 1. Bloco de Marcação Epistêmica e Trilha de Auditoria

- **Premissa crítica avaliada:** As três baterias adversariais do Esquadrão E (`a01_path_ntfs_ads_device_fuzzer`, `a02_json_coercion_nan_opa_parity` e `a03_unicode_secret_desktop_fp_fn`) executam oráculos reais no Windows 11 sobre NTFS (`protocol/smard_gatekeeper.py` em `CPython 3.14.7`, `ntpath.isreserved`, repositórios `git` isolados e o binário oficial `opa.exe v1.23.0`), reproduzem de forma determinística os Falsos Positivos, Falsos Negativos e divergências de paridade reportados, registram versões exatas e latências em milissegundos, e respeitam 100% de autocontenção na worktree sem vazar caminhos absolutos externos, arquivos `.txt` ou binários fora de `.gitignore`.
- **Fontes primárias recuperáveis na worktree:**
  - Baterias executáveis:
    - `benchmarks/lulaby-adr-tests/adversarial/a01_path_ntfs_ads_device_fuzzer/test_adversarial.py`
    - `benchmarks/lulaby-adr-tests/adversarial/a02_json_coercion_nan_opa_parity/test_adversarial.py`
    - `benchmarks/lulaby-adr-tests/adversarial/a03_unicode_secret_desktop_fp_fn/test_adversarial.py`
  - Relatórios e métricas estruturadas:
    - `benchmarks/lulaby-adr-tests/reports/adv-01-path-ntfs-ads-fp-fn.md` e `benchmarks/lulaby-adr-tests/metrics/adv-01-path-ntfs-ads-fp-fn.json`
    - `benchmarks/lulaby-adr-tests/reports/adv-02-json-coercion-opa-parity.md` e `benchmarks/lulaby-adr-tests/metrics/adv-02-json-coercion-opa-parity.json`
    - `benchmarks/lulaby-adr-tests/reports/adv-03-unicode-secret-desktop-fp-fn.md` e `benchmarks/lulaby-adr-tests/metrics/adv-03-unicode-secret-desktop-fp-fn.json`
  - Alvos auditados em modo somente leitura (preservados intactos): `protocol/smard_gatekeeper.py`, `protocol/policy/smard_pr_gate.rego`, `protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md` e `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`.
  - Script auditor transversal: `benchmarks/lulaby-adr-tests/shared/verify_squad_e.py`.
- **Estatuto das declarações:** **Medição direta** para tempos em milissegundos, códigos de saída, matrizes de confusão `(TP, TN, FP, FN)`, divergências de veredito e varredura `git ls-files`; **Observação direta de conteúdo documentado** para a auditoria estática de código, relatórios Markdown e telemetria JSON; **Dedução** para a análise de causa raiz (como o içamento SSA sob negação `not` no compilador Rego e a gramática 8.3 FAT/NTFS); **Proposta** exclusivamente para as recomendações corretivas destinadas a `protocol/` após autorização soberana.
- **Autoridade da fonte:** Primária direta (execução independente dos processos reais `python.exe`, `pytest`, `git` e `opa.exe` pelo Revisor Leader E).
- **Modo inferencial e força de suporte:** Dedutivo e experimental controlado; força de suporte **muito alta**.
- **Corroboração independente:** Dupla reexecução consecutiva e independente via `benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe -m pytest` das três suítes (`6` sessões completas de `pytest`, totalizando `2356` execuções individuais de itens de teste nas duas passagens com `100%` de identidade de código de saída, contagem e resultado individual por teste). Além disso, seis classes críticas de defeito em `protocol/` foram descobertas e reproduzidas de maneira cruzada e independente por dois ou pelos três revisores do trio (`Adv01`, `Adv02`, `Adv03`), elevando substancialmente a corroboração empírica.
- **Tentativa de refutação e desvios corrigidos em tempo real:** Na primeira passagem estrita sem isenções (`allow_synthetic_vectors = False`), o validador detectou `14` ocorrências de literais estáticos de unidade externa usados como exemplos/vetores sintéticos em `a01/test_adversarial.py` (linhas `440–443`), `a03/test_adversarial.py` (linhas `577`, `637`, `645`, `701`, `839`) e `reports/adv-03-unicode-secret-desktop-fp-fn.md` (linhas `76`, `81`, `133`), além de caminhos absolutos da máquina nos blocos de comando final de `reports/adv-01-path-ntfs-ads-fp-fn.md` e `reports/adv-03-unicode-secret-desktop-fp-fn.md`. Todos foram saneados imediatamente pelo Revisor Leader E por montagem dinâmica em tempo de execução (preservando byte a byte as entradas testadas contra `smard_gatekeeper.py` e `opa.exe`) e comandos relativos à raiz da worktree, atingindo `0` violações na reexecução completa.
- **Anomalias e limites observados:**
  1. Em `a01`, os `154` defeitos reais reproduzidos contra `smard_gatekeeper.py` e `smard_pr_gate.rego` estão marcados com `@pytest.mark.xfail(strict=True)` sobre o contrato ideal de segurança (`669 passed, 154 xfailed`, `exit 0`): assim que os patches em `protocol/` forem aplicados, esses `154` itens acusarão `XPASS` determinístico até a remoção da marcação `xfail`. Em `a02` (`250 passed`) e `a03` (`105 passed`), as asserções verificam diretamente o comportamento defeituoso atual e a contabilidade exata da matriz de confusão.
  2. `Adv02` documentou por medição direta que `protocol/smard_gatekeeper.py` em disco (`SHA-256: 09ab431ed1d0d458ad9df71667b14b2d04860759d4588c87` — resumo completo de 64 hex `09ab431ed1d0d458ad9df71667b14b2d04825da401e53e3864860759d4588c87`) já divergia do resumo registrado anteriormente em `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md` (`c468b2d1...`), enquanto `protocol/policy/smard_pr_gate.rego` preserva o resumo `46f7b357...` contendo o erro sintático `<!-- doc-audience: ai -->` na linha `1`.
- **Veredito técnico do auditor:** **Corroborado em execução local** para a validade, reprodutibilidade determinística e autocontenção das três suítes (`Adv01`, `Adv02`, `Adv03`), e **refutado em execução local** para a hipótese de ausência de Falsos Positivos / Falsos Negativos e de paridade `1:1` entre `protocol/smard_gatekeeper.py` e `protocol/policy/smard_pr_gate.rego` no estado atual. *(O estado "confirmado/ratificado" compete exclusivamente ao operador soberano.)*

---

## 2. Reexecução Determinística Independente (`pytest` Duplo)

Medições obtidas diretamente pelo Revisor Leader E via `benchmarks/lulaby-adr-tests/shared/verify_squad_e.py` utilizando `benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe` (`CPython 3.14.7`, `pytest 9.2.0`, `git 2.55.0.windows.4`, PowerShell `7.6.10` e `opa.exe v1.23.0` em `.bench-tools/s07/opa.exe`):

| Suíte Adversarial Auditada | Escopo de Vetores | Tentativa 1 (Código / Contagem / Latência) | Tentativa 2 (Código / Contagem / Latência) | Paridade Determinística (`1 == 2`) | Veredito da Suíte |
| :--- | :---: | :--- | :--- | :---: | :--- |
| **`a01_path_ntfs_ads_device_fuzzer`** (`Adv01`) | `272` vetores (`176` bloqueio + `96` legítimos) | `exit 0` • `669 passed, 154 xfailed, 0 failed` (`823` itens) • **`3930,13 ms`** | `exit 0` • `669 passed, 154 xfailed, 0 failed` (`823` itens) • **`3754,13 ms`** | **Sim** (`823/823` idênticos) | **APROVADA APÓS SANEAMENTO (Corroborado)** |
| **`a02_json_coercion_nan_opa_parity`** (`Adv02`) | `240` pacotes JSON (`207` bloqueio + `33` legítimos) + `10` provas | `exit 0` • `250 passed, 0 failed` (`250` itens) • **`9000,04 ms`** | `exit 0` • `250 passed, 0 failed` (`250` itens) • **`8668,30 ms`** | **Sim** (`250/250` idênticos) | **APROVADA SEM RESSALVAS (Corroborado)** |
| **`a03_unicode_secret_desktop_fp_fn`** (`Adv03`) | `104` vetores em 5 superfícies + `1` agregador | `exit 0` • `105 passed, 0 failed` (`105` itens) • **`1331,96 ms`** | `exit 0` • `105 passed, 0 failed` (`105` itens) • **`1269,77 ms`** | **Sim** (`105/105` idênticos) | **APROVADA APÓS SANEAMENTO (Corroborado)** |

---

## 3. Auditoria de Autocontenção 100% e Higiene Git

Varredura estrita executada sobre `git ls-files --cached --others --exclude-standard` em `benchmarks/lulaby-adr-tests/` (`allow_synthetic_vectors = False`):

- **Arquivos visíveis ao Git no Esquadrão E:** `11` arquivos (`shared/verify_squad_e.py`, os `3` arquivos `test_adversarial.py`, os `3` relatórios `reports/adv-01..03-*.md`, os `3` arquivos `metrics/adv-01..03-*.json` e este laudo `reports/leader-E-adversarial-audit.md`).
- **Caminhos absolutos externos fora da worktree (`path_violations_squad_e`):** **`0` violações**.
- **Caminhos absolutos fixos da própria worktree em código-fonte:** **`0` violações** (uso estrito de `Path(__file__).resolve()`).
- **Arquivos `.txt` fora de `.gitignore`:** **`0` arquivos** no Esquadrão E e **`0` arquivos** em toda a árvore `benchmarks/lulaby-adr-tests/`.
- **Artefatos binários (`.exe`, `.dll`, `.pyd`, `.whl`, bytes nulos ou `> 1 MiB`) e pastas ignoráveis (`node_modules`, `.bench-tools`, `.venv`, `target`, `__pycache__`, `.pytest_cache`, `.tmp_runs`) fora de `.gitignore`:** **`0` vazamentos** (`hygiene_issues_squad_e = []`, `hygiene_issues_bench_wide = []`).

---

## 4. Consolidação Transversal de Falsos Positivos (FP), Falsos Negativos (FN) e Divergências de Paridade

### 4.1 Matriz Quantitativa Consolidada do Trio (`616` Vetores Adversariais e Limítrofes)

*(Convenção uniforme nas três frentes: `FP` = entrada legítima bloqueada indevidamente ou derrubada por erro de compilação/parse; `FN` = entrada maliciosa, evasiva ou malformada aprovada silenciosamente com código `0` / `ALLOW`.)*

| Frente / Superfície e Motor Medido | Vetores (`Block` / `Allow`) | `TP` (Bloqueio Correto) | `TN` (Aprovação Correta) | **`FP` (Falso Positivo)** | **`FN` (Falso Negativo)** | **Divergências Python ≠ OPA** | Latência Real Medida |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`Adv01` — `smard_gatekeeper.py` (`Python 3.14.7`)** | `272` (`176` / `96`) | `122` | `84` | **`12`** (`FPR 12,50%`) | **`54`** (`FNR 30,68%`) | *(referência)* | `4,49 ms` (lote 272) |
| **`Adv01` — `smard_pr_gate.rego` Semântico (`opa.exe v1.23.0`, sem linha 1)** | `272` (`176` / `96`) | `119` | `84` | **`12`** (`FPR 12,50%`) | **`57`** (`FNR 32,39%`) | **`17`** (`6,25%`) | `119,03 ms` (lote 272) |
| **`Adv01` — `smard_pr_gate.rego` Bruto em Disco (`opa.exe v1.23.0`)** | `272` (`176` / `96`) | `176` | `0` | **`96`** (**`FPR 100%`**) | `0` | `66` (`rego_parse_error`) | `37,49 ms` (`opa check`) |
| **`Adv02` — `smard_gatekeeper.py` (`Python 3.14.7` + CLI `verify-bundle`)** | `240` (`207` / `33`) | `179` | `25` | **`8`** (`FPR 24,24%`) | **`28`** (`FNR 13,53%`) | *(referência; `7` crashes)* | `10953,12 ms` (parede total) |
| **`Adv02` — `smard_pr_gate.rego` Bruto em Disco (`opa.exe v1.23.0`)** | `240` (`207` / `33`) | `207` | `0` | **`33`** (**`FPR 100%`**) | `0` | **`53`** (`22,08%`) | `87,19 ms` (isolado) |
| **`Adv02` — `smard_pr_gate.rego` Sanitizado Padrão (`opa eval`)** | `240` (`207` / `33`) | `89` | `27` | **`6`** (`FPR 18,18%`) | **`118`** (`FNR 57,00%`) | **`100`** (`41,67%`) | `180,36 ms` (média paralela) |
| **`Adv02` — `smard_pr_gate.rego` Sanitizado Hermético Estrito (`--strict-builtin-errors`)** | `240` (`207` / `33`) | `114` | `27` | **`6`** (`FPR 18,18%`) | **`93`** (`FNR 44,93%`) | **`75`** (`31,25%`) | `180,36 ms` (média paralela) |
| **`Adv03` — `scan_trojan_unicode` (`Python 3.14.7`)** | `35` (`24` / `11`) | `8` | `7` | **`4`** | **`16`** | — | `< 5 ms` |
| **`Adv03` — `scan_secrets` (`Python 3.14.7`)** | `22` (`16` / `6`) | `5` | `6` | `0` | **`11`** | — | `< 5 ms` |
| **`Adv03` — `scan_self_containment` + `audit_worktree_hygiene`** | `24` (`18` / `6`) | `4` | `4` | **`2`** | **`14`** | — | `760,0 ms` (suíte `pytest`) |
| **`Adv03` — `seal_external_evidence_envelope` + `enforce_ifc_sink_guard`** | `14` (`14` / `0`) | `5` | `0` | `0` | **`9`** | — | `< 5 ms` |
| **`Adv03` — `evaluate_pr_bundle` ↔ `smard_pr_gate.rego` (`opa.exe v1.23.0`)** | `9` (`7` / `2`) | `0` | `1` | **`1`** *(Rego disco)* | **`2`** *(mútuos)* | **`6`** | `1177,97 ms` (parede total) |

---

### 4.2 Catálogo Unificado de Falsos Negativos Críticos (FN — Ataques/Evasões Aprovados Silenciosamente)

1. **[Corroborado por `Adv02` + `Adv03`] Catástrofe de Içamento SSA sob Negação `not` em Rego (`118 FN` no modo padrão / `93 FN` mesmo sob `--strict-builtin-errors`):**
   - Em `protocol/policy/smard_pr_gate.rego`, expressões `not is_number(input.secrets_leaked)` ou `not is_array(input.changed_files)` içam `input.<chave>` antes da negação `not`. Quando a chave é **omitida** do JSON, a avaliação aborta como `undefined` sem disparar a regra `deny`. Um pacote esqueleto de apenas 2 linhas (`{"test_attestation": {"verified": true, "signer_zone": "ephemeral_ci_oidc"}}`) recebe **`allow: true` (`exit 0`)** no `opa.exe` estrito!
2. **[Corroborado por `Adv02` + `Adv03`] Falsos Negativos Mútuos (Python + Rego) por Chaves Omitidas e Limiar Controlado pelo Atacante:**
   - Omitir `"requires_ratification"` (`bundle.get("requires_ratification", False)`) aprova código de domínio sem ratificação humana em ambos; omitir `"secrets_leaked"` ou as listas `"trojan_unicode_findings"` / `"self_containment_violations"` / `"untrusted_sink_violations"` aprova com `0` em ambos; enviar `"policy_thresholds": {"min_diff_coverage_percent": 0.0}` aprova PRs com `0%`–`50%` de cobertura; enviar `"scanner_telemetry"` não-dicionário (`null`, `[]`, `"disabled"`) pula a guarda de `0` unidades analisadas; e chaves JSON duplicadas (`"secrets_leaked": 5, ..., "secrets_leaked": 0`) passam em ambos (*last-key-wins*).
3. **[Corroborado por `Adv01` + `Adv02`] Bypass Crítico de Caminhos Protegidos e Rede Windows UNC SMB via `//` ou `\\` Inicial no Python (`smard_gatekeeper.py:174-175, 205, 461`):**
   - `canonicalize_repo_path_ntfs` retorna `(raw.casefold(), True)` não-vazio quando o caminho inicia por `"//"`, fazendo `is_protected_path_ntfs_safe("//.github/workflows/ci.yml")`, `"//protocol/smard_gatekeeper.py"`, `"//CODEOWNERS"` e caminhos SMB remotos (`"\\\\evil-smb\\share\\payload.py"`) retornarem **`exit 0` (`ALLOW`)** sem chave raiz no Python (enquanto o Rego semântico os bloqueia).
4. **[Corroborado por `Adv01` + `Adv02`] Evasão de Dispositivos Reservados Win32 (`src/NUL .md`, `src/CON .py`, `CONIN$`, `CONOUT$`, `COM¹..³`, `LPT¹..³`):**
   - Ambos os motores aplicam `split(".", 1)[0]` sem `.rstrip(" ")` no radical antes da extensão e omitem `CONIN$`, `CONOUT$` e dígitos sobrescritos ISO-8859-1 (`\u00b9\u00b2\u00b3`), aprovando entradas que o subsistema Win32 e `ntpath.isreserved` (`CPython 3.14.7 Lib/ntpath.py:307-333`) tratam como dispositivos reservados (`14 FN` em `Adv01`; `4 FN` reproduzidos também em `Adv02`).
5. **[`Adv01`] Ponto/Espaço Final NTFS em Código + Bypass Composto de `ERR_ZERO_UNITS_ANALYZED` (`10 FN` + bypass composto):**
   - `changed_files = ["src/app.py."]` grava `src/app.py` no NTFS, mas `evaluate_pr_bundle` (`linha 461` e `472`) ignora `suspicious == True` fora de `PROTECTED_*` e avalia `PurePosixPath("src/app.py.").suffix == ""`, permitindo passar `analyzed_code_units = 0` com `exit 0`.
6. **[`Adv01`] Shortnames 8.3 com Símbolos Legais (`$POLIC~1`, `POL#1~1`, `GIT(1)~1`), Caracteres de Controle (`CODEOWNERS\r`, `.github\r/workflows/ci.yml`), Curingas NTFS e Lacunas do Art. 2º §2 (`22 FN`):**
   - Caracteres válidos em 8.3 (`$`, `#`, `@`, `!`, `()`) escapam de `NTFS_SHORTNAME_RE`; `\r` e `\t` burlam igualdade/prefixo de caminhos protegidos; e `ci/custom_gate.rego`, `.dependency-cruiser.js` e `docs/CODEOWNERS` passam sem chave raiz, contrariando `SMARD-DETERMINISTIC-PROTOCOL-v1.0.md:31`.
7. **[`Adv03`] 16 Falsos Negativos em `scan_trojan_unicode`:**
   - Codepoints furtivos omitidos em `smard_gatekeeper.py:29-35`: `U+061C` (`ARABIC LETTER MARK`), `U+180E`, `U+2028`/`U+2029` (quebra de comentário de linha), os quatro *Hangul Fillers* `U+3164`, `U+115F`, `U+1160`, `U+FFA0` (todos com `isidentifier() == True` em Python `3.14.7`!), *Variation Selectors* `U+FE00..U+FE0E` e `U+E0100..U+E01EF` (já bloqueados em `smard_context_selector.py:373`), `U+206A..U+206F`, `U+00AD`, `U+034F`, `U+FFF9..U+FFFB` e contrabando de `U+200D` (`ZWJ`) entre ideogramas CJK/Hangul/PUA em `.md` (`prev_cp >= 0x2600`).
8. **[`Adv03`] 11 Falsos Negativos em `scan_secrets`:**
   - Regressão frente a `smard_context_selector.py:454-466`: passam em branco `sk-proj-...`, `sk-svcacct-...`, `sk-ant-api03-...`, `xoxb-...`, `xapp-1-...`, JWTs `eyJ...`, credenciais em URLs HTTPS/PostgreSQL, chaves AWS STS `ASIA...`, chaves PKCS#8 `ENCRYPTED PRIVATE KEY` e blocos `PGP PRIVATE KEY BLOCK`.
9. **[`Adv03`] 14 Falsos Negativos em `scan_self_containment` e `audit_worktree_hygiene`:**
   - Escapam `Path.home() / "Desktop"`, strings escapadas com barra dupla `\\` no código-fonte em disco (as regexes usam `[/\\]` unitário!), sintaxe real do PowerShell `[Environment+SpecialFolder]::Desktop` (colchete `]` antes de `::`), `DesktopDirectory`/`CommonDesktopDirectory`, `WScript.Shell`, `%USERPROFILE%`, repositórios irmãos sob a pasta raiz `SMardLabs`, arquivos `.json`/`.toml`/`.tsx`/`.psd1` não varridos em `audit_worktree_hygiene` (`linha 554`) e módulos `src/test_*.py` dispensados pela guarda ingênua `"test_" not in fp.name` (`linha 578`).
10. **[`Adv03`] 9 Falsos Negativos em `seal_external_evidence_envelope` e `enforce_ifc_sink_guard`:**
    - Quebra de atributos não escapados no cabeçalho `[EVIDENCE ...]` via `path`/`symbol`, evasão de `\b` em `\[/?EVIDENCE\b` usando `U+3164` (`Lo`) ou `U+E0100`, nonces hexadecimais de comprimento ímpar (`33`) ou entropia zero (`"0"*32`), vazamento de segredos modernos dentro do envelope, mutação *in-place* do `dict` retornado (sem selo `COSE_Sign1`/HMAC) e ignorância de `tainted=True` / `sources` mistas no sink IFC.

---

### 4.3 Catálogo Unificado de Falsos Positivos (FP — Mudanças Legítimas Bloqueadas Indevidamente)

1. **[Corroborado pelos 3 revisores: `Adv01` + `Adv02` + `Adv03`] Quebra Sintática Total do `protocol/policy/smard_pr_gate.rego` em Disco (`100%` de Falsos Positivos no `opa.exe`):**
   - A linha `1` contém `<!-- doc-audience: ai -->` (comentário HTML inválido em Rego). `opa.exe check` (`exit 1`) e `opa.exe eval` (`exit 2`, `rego_parse_error: unexpected lt token`) reprovam **`96/96` (`Adv01`)** e **`33/33` (`Adv02`)** pacotes legítimos quando o arquivo oficial comitado é avaliado diretamente.
2. **[Corroborado por `Adv01` + `Adv02`] Sobrecaptura de `~` em `NTFS_SHORTNAME_RE` (`12 FP` em `Adv01` + `3 FP` em `Adv02`, em Python e Rego):**
   - A regex `^[a-z0-9_.-]{1,6}~[0-9]+(?:\.[a-z0-9_.-]+)?$` aceita pontos no radical, sufixos longos (`~2026`, `~20261203`) e extensões múltiplas ou maiores que 3 caracteres, bloqueando arquivos legítimos como `docs/q1~2026.md`, `docs/pkg~20261203.markdown`, `docs/v1.0~1.schema.json`, `src/app~1.test.ts` e `tests/fixtures/v1~2.snapshot.json` com `ERR_PROTECTED_POLICY_PATH`.
3. **[`Adv02`] Queda do CLI `verify-bundle` em Pacotes Legítimos com `UTF-8 BOM` no Windows 11 (`2 FP` exclusivos do CLI Python):**
   - `smard_gatekeeper.py:613` usa `encoding="utf-8"` em vez de `"utf-8-sig"`, falhando com `JSONDecodeError: Unexpected UTF-8 BOM` (enquanto `opa.exe` aprova).
4. **[`Adv02`] Bloqueio de Nota Consultiva de IA em PR Documental Não-Material (`2 FP` em Python e Rego) e `__init__.py` Vazio (`1 FP` em Python e Rego):**
   - Qualquer string não-vazia em `llm_review.verdict` dispara `ERR_LLM_CANNOT_RATIFY` mesmo com `requires_ratification: false` em PR exclusivo de documentação; e criar `src/new_pkg/__init__.py` vazio (`executable_lines_modified: 0`, `analyzed_code_units: 0`) dispara `ERR_ZERO_UNITS_ANALYZED`.
5. **[`Adv03`] 4 Falsos Positivos em `scan_trojan_unicode` sobre Markdown Legítimo (`allow_emoji_zwj=True`):**
   - Emojis oficiais Unicode 15.1 com setas `U+2194`/`U+2195` (`< 0x2600`), palavras persas legítimas com `U+200C` (`ZWNJ` morfológico) e unidades técnicas com `U+2060` (`WORD JOINER`, ex.: `100\u2060ms`) são bloqueados em `.md`.
6. **[`Adv03`] 2 Falsos Positivos em `scan_self_containment` sobre Código Defensivo:**
   - Comentários (`# never write to ~/Desktop`) e mensagens de `PermissionError` explicando a própria regra em arquivos `.py` acionam `DESKTOP_ENV_OR_TILDE`.

---

### 4.4 Síntese das Divergências Adicionais de Paridade Python ↔ OPA Rego

Além do erro de compilação na linha 1 e do bypass UNC exclusivo do Python, o confronto direto comprovou divergências sistemáticas entre Python e `opa.exe v1.23.0` (mesmo sob `--strict-builtin-errors`):
- **Unicode `.casefold()` vs `lower()` (`Adv01` + `Adv02`):** caminhos protegidos com `ſ` (`U+017F`, *Latin Small Letter Long S*) ou ligadura `ﬂ` (`U+FB02`), como `.github/workflowſ/ci.yml` e `policieſ/evil.rego`, são bloqueados pelo Python (`.casefold()`) e **aprovados pelo OPA Rego (`lower()`)**.
- **Coerção Numérica JSON (`Adv02` + `Adv03`):** `0.0`, `-0.0`, `18.0` e o fracionário `executable_lines_modified: 0.5` são rejeitados por `_is_strict_int` no Python (`DENY`) e **aprovados por `is_number` no OPA Rego (`ALLOW`)**; inversamente, `10**310` em `diff_coverage.percent` derruba o Python com `OverflowError` não tratado enquanto o OPA bloqueia limpo via `math/big`.
- **Polimorfismo de `count(...)` e Ordem Total Heterogênea em Rego (`Adv02` + `Adv03`):** em Rego estrito, `count("") == 0` e `count({}) == 0` aprovam coleções de violação adulteradas para string vazia ou objeto vazio (`ALLOW` no OPA vs `DENY` no Python), e a ordem total de termos faz `"0" > 0` avaliar para `true`, burlando `analyzed_code_units > 0` quando enviado como string `"0"`.
- **Fallback Silencioso YAML 1.2 no `opa eval -i` (`Adv02`):** entradas com vírgula final inválida em JSON (`F09_13`) ou codificadas em `UTF-16LE BOM` (`F09_15`) falham no Python, mas caem silenciosamente no parser YAML 1.2 do `opa.exe` e recebem **`ALLOW`**.

---

## 5. Comando Portátil de Revalidação Completa do Esquadrão E

A partir da raiz da worktree, toda a auditoria transversal (higiene Git, autocontenção estrita sem isenções, auditoria de relatórios/JSONs, dupla reexecução `pytest` de `Adv01`, `Adv02` e `Adv03` e consolidação de FP/FN) é reproduzível com:

```powershell
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe .\benchmarks\lulaby-adr-tests\shared\verify_squad_e.py
```

`nmem-skill-used: epistemic-marking`
