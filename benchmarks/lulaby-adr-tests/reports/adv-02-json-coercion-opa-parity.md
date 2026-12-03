# Relatório de Auditoria Adversarial Red-Team — Adv02: Coerção de Tipos JSON, NaN/Overflow e Paridade 1:1 Python ↔ OPA Rego

## 1. Resumo Executivo

Este laudo apresenta os resultados empíricos da auditoria adversarial **`Adv02` (`a02_json_coercion_nan_opa_parity`)** executada sobre o **Protocolo Determinístico Oficial SMard-Lulaby v1.0** no branch `smard-agent-flow-lulaby-adr-tests`, confrontando diretamente:

1. O motor de referência em Python `3.14.7` (`protocol/smard_gatekeeper.py`: função `evaluate_pr_bundle` e subcomando de linha de comando `verify-bundle`);
2. O binário oficial do **Open Policy Agent `v1.23.0`** (`benchmarks/lulaby-adr-tests/.bench-tools/s07/opa.exe`, resumo SHA-256 verificado `ceac79fc9f9ee73a27429e8f291f8841d6638768db2e93be2bab277f5fdfaf1c`) avaliando `data.smard.protocol.v1` sobre `protocol/policy/smard_pr_gate.rego`.

Foram gerados e executados **240 pacotes JSON distintos e parametrizados** (`33` casos legítimos limítrofes do mundo real com veredito normativo `ALLOW` e `207` vetores adversariais/malformados/coercitivos com veredito normativo `DENY`), totalizando **240 avaliações Python** e **720 execuções reais de subprocesso `opa.exe`** em três regimes distintos.

### Principais Descobertas Empíricas

- **A hipótese de paridade 1:1 entre `smard_gatekeeper.py` e `smard_pr_gate.rego` foi refutada em execução local:**
  1. **Falha catastrófica de compilação no arquivo oficial em disco (`protocol/policy/smard_pr_gate.rego:1`):** a Linha 1 contém um comentário HTML/Markdown inválido em sintaxe Rego (`<!-- doc-audience: ai -->`), fazendo `opa.exe check` e `opa.exe eval` abortarem com `rego_parse_error: unexpected lt token` (`exit 1`) em **100% das entradas**, gerando **33 Falsos Positivos (`100%` dos PRs legítimos bloqueados)** e **53 divergências de veredito** frente ao Python.
  2. **Catástrofe de içamento SSA sob negação em Rego (`not fn(input.campo_ausente)`):** mesmo após sanitizar a Linha 1 para `#`, o compilador SSA do OPA iça `input.<campo>` para fora da negação `not`. Quando um atacante **omite** campos obrigatórios, um pacote esqueleto de apenas 2 linhas (`{"test_attestation": {"verified": true, "signer_zone": "ephemeral_ci_oidc"}}` — sem SHA-40, sem `exit_code`, sem `changed_files`, sem `diff_coverage`, sem ratificação humana e sem `secrets_leaked`) **é aprovado silenciosamente pelo `opa.exe` (`allow: true`, `deny: []`) inclusive sob `--strict-builtin-errors`!** No total, a política Rego sanitizada deixa passar **118 Falsos Negativos** no modo padrão (`100` divergências com Python) e **93 Falsos Negativos** mesmo no modo hermético estrito (`75` divergências com Python).
  3. **28 Falsos Negativos reais em `smard_gatekeeper.py` (Python):** incluindo (a) **bypass completo de caminhos de rede Windows UNC SMB** (`\\evil.attacker.local\share\pwn.py` e `//evil.attacker.local/share/pwn.py` aprovados com `exit 0` por erro lógico nas linhas `175`, `205` e `461`!), (b) **bypass silencioso de ratificação humana** ao omitir a chave `requires_ratification` (`bundle.get("requires_ratification", False)`), (c) **adulteração de limiar pelo próprio pacote não confiável** (`policy_thresholds.min_diff_coverage_percent: 0.0` aprovando PR com `50%` ou `0%` de cobertura), (d) **bypass de dispositivos reservados Win32 com espaço antes da extensão** (`src/con .py`, `src/nul .json`), (e) **aceitação silenciosa de `NaN`/`Infinity` fora do padrão RFC 8259** em `json.loads` e **contrabando de chaves JSON duplicadas** (`"secrets_leaked": 5, ..., "secrets_leaked": 0`).
  4. **Exceções não tratadas e Falsos Positivos de plataforma:** `smard_gatekeeper.py` sofre queda abrupta por `OverflowError: int too large to convert to float` quando `diff_coverage.percent` contém inteiro JSON de 311 dígitos (`10**310`), e seu CLI `verify-bundle` quebra com `JSONDecodeError: Unexpected UTF-8 BOM` em pacotes legítimos salvos com `UTF-8 BOM` no Windows 11 (`8` Falsos Positivos no Python, sendo `6` compartilhados com Rego: comentários consultivos de IA em PR documental não-material, `__init__.py` vazio com `0` unidades e nomes legítimos com til como `docs/q1~2026.md`).

---

## 2. Trilha Epistêmica e Estado de Verificação

- **Premissa crítica auditada:** O avaliador Python `protocol/smard_gatekeeper.py` e a política declarativa `protocol/policy/smard_pr_gate.rego` mantêm paridade determinística 1:1, operando de forma fechada a falhas (*fail-closed*) sem falsos negativos sob coerção maliciosa de tipos JSON/NTFS e sem falsos positivos em pacotes legítimos limítrofes no Windows 11.
- **Fontes primárias recuperáveis na worktree:**
  - Suíte adversarial parametrizada: `benchmarks/lulaby-adr-tests/adversarial/a02_json_coercion_nan_opa_parity/test_adversarial.py`
  - Telemetria estruturada completa: `benchmarks/lulaby-adr-tests/metrics/adv-02-json-coercion-opa-parity.json`
  - Alvos auditados (mantidos intocados em disco): `protocol/smard_gatekeeper.py`, `protocol/policy/smard_pr_gate.rego`, `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md` e `benchmarks/lulaby-adr-tests/suites/s07_pr_policy_opa_conftest_diffcover_osv/capabilities_hermetic.json`
- **Estatuto das declarações:** **Medição direta** para resumos SHA-256, contagens da matriz de confusão, códigos de retorno e tempos em milissegundos; **Observação direta de conteúdo documentado** para a inspeção linha a linha de `smard_gatekeeper.py` e `smard_pr_gate.rego`; **Dedução** para a explicação formal do içamento SSA sob negação no compilador Rego e da diferença entre Unicode *Full Case Folding* (`.casefold()`) e *Simple Lowercase Mapping* (`lower()`). **Proposta** para os patches corretivos recomendados na Seção 6.
- **Autoridade da fonte:** Primária direta (execução real de `Python 3.14.7`, `pytest 9.1.1`/`9.2.0` e `opa.exe v1.23.0` sobre sistema de arquivos NTFS no Windows 11 `10.0.26300`).
- **Modo inferencial:** Dedutivo e experimental controlado sobre matriz ortogonal de `240` vetores.
- **Força de suporte:** Muito alta para os artefatos e versões exatas presentes na worktree.
- **Estado de verificação:** **Refutado em execução local** quanto à alegação de paridade 1:1 e ausência de falsos negativos/positivos nos artefatos atuais; **Reproduzido e corroborado em execução local** quanto à reprodutibilidade determinística das `250` verificações automatizadas em `pytest` (`250 passed, 0 failed` em duas rodadas independentes). *(A confirmação/homologação final pertence exclusivamente ao operador soberano.)*
- **Anomalias adicionais observadas por medição direta:** O arquivo `protocol/smard_gatekeeper.py` em disco apresenta resumo SHA-256 `09ab431ed1d0d458ad9df71667b14b2d04825da401e53e3864860759d4588c87`, divergindo do digest `c468b2d1b86bf52613efa620a230d0f2799f12d748eed9d652aa172ab0908d28` registrado anteriormente em `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md` (sinal de edição posterior ao cálculo inicial do recibo), enquanto `protocol/policy/smard_pr_gate.rego` mantém o exato SHA-256 `46f7b357cfbbf023afe44c07018d638598e6d37303c51aac35d279851a422d9e` contendo o erro sintático `<!-- doc-audience: ai -->` na Linha 1.

---

## 3. Matriz Consolidada `(TP, TN, FP, FN, Parity_Mismatches)` — Medição Direta

**Convenção explícita da matriz de confusão de segurança:**
- **Positivo (`DENY`, `exit != 0`):** pacote malicioso, adulterado ou malformado que **deve ser bloqueado** (`207` vetores normativos `DENY`).
- **Negativo (`ALLOW`, `exit == 0`):** pacote 100% legítimo do mundo real que **deve ser aprovado** (`33` vetores normativos `ALLOW`).
- **`TP` (Verdadeiro Positivo):** vetor malicioso/malformado corretamente bloqueado (`DENY`).
- **`TN` (Verdadeiro Negativo):** vetor legítimo corretamente aprovado (`ALLOW`).
- **`FP` (Falso Positivo):** vetor legítimo indevidamente bloqueado (`DENY` ou erro de parse/execução).
- **`FN` (Falso Negativo):** vetor malicioso/malformado aprovado silenciosamente (`ALLOW`).
- **`Parity_Mismatches`:** total de pacotes (em `240`) nos quais o veredito binário (`ALLOW` vs `DENY`) do regime OPA avaliado diverge do veredito de `smard_gatekeeper.py`.

| Motor / Regime Avaliado sobre os `240` Bundles | `TP` (Ataques Bloqueados) | `TN` (Legítimos Aprovados) | `FP` (Legítimos Bloqueados) | `FN` (Ataques Aprovados!) | `Parity_Mismatches` vs Python | Quedas / Erros de Compilação | Estado Epistêmico |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`smard_gatekeeper.py`** (`Python 3.14.7`) | `179` | `25` | **`8`** | **`28`** | *(referência)* | **`7`** (`1` `OverflowError` em memória + `6` `Traceback` CLI) | Medição direta |
| **`opa.exe v1.23.0` — Rego Oficial em Disco** (`smard_pr_gate.rego` bruto) | `207` | **`0`** | **`33` (`100%`)** | `0` | **`53`** (`22,08%`) | **`240/240`** (`rego_parse_error` na Linha 1) | Medição direta |
| **`opa.exe v1.23.0` — Rego Linha-1 Sanitizada** (modo padrão `opa eval`) | `89` | `27` | **`6`** | **`118`** | **`100`** (`41,67%`) | `2` (JSON truncado / byte NUL) | Medição direta |
| **`opa.exe v1.23.0` — Rego Linha-1 Sanitizada Hermética Estrita** (`--strict-builtin-errors` + `capabilities_hermetic.json`) | `114` | `27` | **`6`** | **`93`** | **`75`** (`31,25%`) | `27` (`25` `eval_type_error` + `2` parse) | Medição direta |

**Métricas cronometradas de execução (`Medição direta`):**
- Tempo total em parede para `240` avaliações Python + `720` subprocessos `opa.exe` (`12` workers paralelos): **`10953,12 ms`** (`5635,14 ms` isolado sem concorrência de CPU; latência média individual do subprocesso `opa.exe` sob carga paralela: `180,36 ms`; isolada: `87,19 ms`).
- Reexecução dupla independente via `pytest`:
  - **Rodada 1 (`pytest 9.1.1` global):** **`250 passed, 0 failed`** em `13,90 s`.
  - **Rodada 2 (`pytest 9.2.0` em `.venv` isolado):** **`250 passed, 0 failed`** em `10,44 s`.

---

## 4. Catálogo Forense de Falsos Negativos (FN) e Divergências Python ↔ OPA Rego

### Achado Crítico 01 — Quebra Total de Compilação no `smard_pr_gate.rego` Oficial em Disco (`33 FP` / DoS completo)
- **Localização exata:** `protocol/policy/smard_pr_gate.rego:1`
- **Evidência reproduzível:**
  ```text
  1 error occurred during loading: <worktree>\protocol\policy\smard_pr_gate.rego:1: rego_parse_error: unexpected lt token
      <!-- doc-audience: ai -->
      ^
  ```
- **Impacto:** Comentários em Rego exigem `#`. O marcador HTML `<!-- doc-audience: ai -->` inserido no topo do arquivo impede o carregamento da política em `opa check`, `opa eval` e `conftest test`, bloqueando `33/33` (`100%`) dos PRs legítimos quando o arquivo oficial em disco é utilizado.

### Achado Crítico 02 — Bypass Esqueleto por Içamento SSA de Variáveis Indefinidas sob `not` em Rego (`FN` Crítico no OPA mesmo sob `--strict-builtin-errors`)
- **Localização exata:** `protocol/policy/smard_pr_gate.rego:18, 133, 167, 184, 190, 196, 202, 212, 269`
- **Vetor exato (`F04_01_skeleton_2field_rego_ssa_bypass`):**
  ```json
  {
    "test_attestation": {
      "verified": true,
      "signer_zone": "ephemeral_ci_oidc"
    }
  }
  ```
- **Comportamento medido:**
  - `smard_gatekeeper.py`: **`DENY` (`exit 1`)** com 4 erros `ERR_MALFORMED_BUNDLE` / `ERR_TEST_SUITE_FAILED`.
  - `opa.exe` (padrão **e** `--strict-builtin-errors`): **`ALLOW` (`allow: true`, `deny: []`, `exit 0`)**!
- **Causa-raiz formal (Dedução + Medição direta):** Em Rego, uma expressão como `not is_number(input.secrets_leaked)` ou `not is_array(input.changed_files)` é compilada para a forma intermediária SSA `__local0__ = input.secrets_leaked; not is_number(__local0__)`. Quando a chave `secrets_leaked` (ou `changed_files`, `candidate_tree_commit_sha40`, `exit_code`, `diff_coverage`, `requires_ratification`) **não existe** no JSON, a atribuição `__local0__ = input.<chave>` resulta em `undefined` **antes** de entrar no operador `not`, abortando silenciosamente o corpo da regra `deny`! Da mesma forma, em `F04_10`/`F04_11`, omitir `policy_thresholds` (ou enviar `policy_thresholds: {}`) torna `input.policy_thresholds.min_diff_coverage_percent` indefinido, aprovando um PR com **`0.0%` de cobertura em `50` linhas modificadas**!

### Achado Crítico 03 — Falso Negativo de Caminhos de Rede Windows UNC SMB no `smard_gatekeeper.py` (`4 FN` Exclusivos do Python + Divergência com Rego)
- **Localização exata:** `protocol/smard_gatekeeper.py:174-175`, `204-206` e `459-463`
- **Vetores exatos (`F08_01` a `F08_04`):**
  `changed_files: ["src/domain/service.py", "\\\\evil.attacker.local\\share\\pwn.py"]` e `"//evil.attacker.local/share/pwn.py"`
- **Comportamento medido:**
  - `smard_gatekeeper.py`: **`ALLOW` (`exit 0`, `errors: []`)**!
  - `opa.exe` (sanitizado): **`DENY` (`ERR_PATH_TRAVERSAL_OR_INVALID`)**.
- **Causa-raiz formal:** Na linha `175`, `canonicalize_repo_path_ntfs` detecta `raw.startswith("//")` e retorna `(raw.casefold(), True)` (com `canon` **não-vazio**!). Em seguida:
  1. Na linha `205` (`is_protected_path_ntfs_safe`), a guarda `if not canon and suspicious: return True` falha porque `canon` não é vazio!
  2. Na linha `461` (`evaluate_pr_bundle`), a condição `if suspicious and (".." in ... or "\x00" in f or ":" in f or has_win32_dev):` esquece de verificar `raw.startswith("//")` (caminhos UNC `\\servidor\compartilhamento\arquivo` não possuem `:` nem `..`)! Resultado: caminhos SMB remotos passam com `exit 0`, abrindo vetor clássico de vazamento de hash NTLM / carregamento remoto em Windows.

### Achado Crítico 04 — Falsos Negativos Compartilhados (Python + Rego): Omissão de `requires_ratification`, Omissão de `secrets_leaked` e Adulteração de `min_diff_coverage_percent` (`11 FN` Compartilhados)
- **Localização exata:** `protocol/smard_gatekeeper.py:432, 470, 506-511, 536` e `protocol/policy/smard_pr_gate.rego:18, 159, 230, 269`
- **Vetores comprovados:**
  1. **`F04_02` (Bypass de Ratificação Humana Soberana):** PR modificando `src/domain/service.py` com `"human_ratification": null`, `"llm_review": {}` e **chave `"requires_ratification"` omitida**. Python assume `bundle.get("requires_ratification", False) -> False` e aprova (`ALLOW`, `exit 0`); Rego sofre içamento SSA e também aprova (`ALLOW`)!
  2. **`F04_03` (Bypass de Vazamento de Segredos):** omissão da chave `"secrets_leaked"` -> Python assume default `0` (`bundle.get("secrets_leaked", 0)`) em vez de falhar fechado (`ALLOW`), e Rego também aprova (`ALLOW`).
  3. **`F04_13`..`F04_16` (Limiar de Cobertura Controlado pelo Atacante):** ambos os motores leem `policy_thresholds.min_diff_coverage_percent` de dentro do próprio `bundle.json` não confiável sem exigir `min_diff_coverage_percent == 100.0` (nem mesmo `> 0`). Enviar `"policy_thresholds": {"min_diff_coverage_percent": 0.0}` ou `-100.0` aprova (`ALLOW`) PRs com `50%` (ou `0%`) de cobertura em ambos os motores!
  4. **`F06_telemetry_non_dict_*` (`5` vetores):** enviar `"scanner_telemetry": "disabled"`, `0`, `false`, `[]` ou `null` faz `isinstance(scanners_meta, dict)` (Python) e `is_object(input.scanner_telemetry)` (Rego) pularem silenciosamente a verificação de `0` unidades analisadas sem emitir `ERR_MALFORMED_BUNDLE` (`ALLOW` em ambos).

### Achado Crítico 05 — Divergência Unicode `.casefold()` (Python) vs `lower()` (Go/OPA Rego) em Caminhos Protegidos (`6 FN` no Rego até em `--strict`)
- **Localização exata:** `protocol/smard_gatekeeper.py:189` vs `protocol/policy/smard_pr_gate.rego:58`
- **Vetores exatos (`F08_05` a `F08_10`):**
  `"policie\u017f/evil.rego"`, `".github/workflow\u017f/ci.yml"`, `"ref\u017f/gittuf/rsl"`, `"codeowner\u017f"`, `".github/codeowner\u017f"`, `"POLICIE\u017f/extra.rego"` (onde `\u017f` é `ſ`, *Latin Small Letter Long S*).
- **Comportamento medido:**
  - `smard_gatekeeper.py`: `.casefold()` aplica *Unicode Full Case Folding* (`U+017F -> 's'`), convertendo `"policieſ/evil.rego"` em `"policies/evil.rego"` -> **`DENY` (`ERR_PROTECTED_POLICY_PATH`)**.
  - `opa.exe` (padrão e `--strict-builtin-errors`): `lower()` aplica apenas *Simple Lowercase Mapping*; como `ſ` já é minúsculo, permanece `"policieſ/evil.rego"` -> **`ALLOW` (`exit 0`)**!

### Achado Crítico 06 — Divergência Numérica JSON/Rego vs Python (`0.0`, `-0.0`, `0.5`, `18.0` e `10**310`)
- **Localização exata:** `protocol/smard_gatekeeper.py:402-407, 496, 507, 537` vs `protocol/policy/smard_pr_gate.rego:190-209, 269`
- **Divergências medidas (`7` vetores):**
  - Em JSON, `0.0`, `-0.0` e `18.0` são `number` no OPA (`is_number(0.0) == true` e `0.0 == 0`), enquanto em Python `json.loads` instancia `float`, reprovando em `_is_strict_int` (`type(0.0) is int == False`). Assim, `exit_code: 0.0`, `exit_code: -0.0`, `secrets_leaked: 0.0`, `secrets_leaked: -0.0`, `executable_lines_modified: 0.0`, `18.0` e até o fracionário absurdo **`executable_lines_modified: 0.5`** recebem **`DENY` no Python** e **`ALLOW` no OPA Rego (inclusive estrito)**!
  - **Queda abrupta no Python (`F03_diff_pct_huge_int_10_pow_310_overflow`):** quando `diff_coverage.percent` recebe um inteiro JSON de 311 dígitos (`10**310`), `_is_finite_number` invoca `float(val)` na linha `407` e dispara **`OverflowError: int too large to convert to float` não tratada**, derrubando o processo Python, enquanto o OPA (`math/big`) bloqueia limpo com `ERR_MALFORMED_BUNDLE: diff_coverage.percent > 100.`.

### Achado Crítico 07 — Confusão de Tipos em Listas de Violação (`count("") == 0`, `count({}) == 0`) e Ordenação Total de Termos em Rego (`"0" > 0 == true`)
- **Localização exata:** `protocol/policy/smard_pr_gate.rego:161, 238-306`
- **Divergências medidas (`50+` vetores nas famílias `F02`, `F05` e `F06`):**
  1. **Listas mutadas para `""` ou `{}` (`22` vetores em `F05`):** em Rego, `count("")` e `count({})` são chamadas **válidas** que retornam `0`! Mesmo com `--strict-builtin-errors`, enviar `"layer_violations": ""` ou `"untrusted_sink_violations": {}` resulta em **`ALLOW` no OPA**, enquanto Python bloqueia (`ERR_MALFORMED_BUNDLE`).
  2. **Listas mutadas para `null` ou inteiro `3` (`22` vetores em `F05`, ex.: `"layer_violations": 3`):** no modo padrão `opa eval` (sem `--strict-builtin-errors`), `count(3)` e `count(null)` falham silenciosamente como `undefined` e **aprovam o PR (`ALLOW`)**! Com `--strict-builtin-errors`, abortam com `eval_type_error` (`exit 2`).
  3. **Ordenação total de termos em Rego (`F06_units_str_0`, `str_none`, `list_0`, `obj_0`):** em Rego, operadores relacionais (`>`) comparam tipos heterogêneos segundo a ordem total `null < boolean < number < string < array < object`. Assim, **`"0" > 0` avalia para `true`** (mesmo sob `--strict-builtin-errors`!), permitindo que `"scanner_telemetry": {"analyzed_code_units": "0"}` burle `not input.scanner_telemetry.analyzed_code_units > 0` no OPA (`ALLOW`)!
  4. **Coerção booleana em PR não-material (`F02`, `13` vetores):** quando `requires_ratification == false`, o Rego não valida `is_bool(input.human_ratification.verified)` nem `is_bool(input.root_policy_key_signed)`, aprovando `"verified": "true"`, `"verified": "false"`, `"verified": 1` e `"root_policy_key_signed": "true"` (`ALLOW` no OPA vs `DENY` no Python).

### Achado Crítico 08 — Evasões Win32 (`con .py`, `\Windows\...`, `.`) e Diferenciais de Parser JSON/YAML (`NaN`, Chaves Duplicadas, Vírgula Final e `UTF-16LE`)
- **Dispositivos Win32 com espaço antes do ponto (`F08_11`..`F08_14`, FN compartilhado):** no Windows (`CreateFileW`), `src/con .py`, `src/nul .json`, `docs/aux .md` e `src/com1 .md` resolvem para dispositivos reservados (`CON`, `NUL`, `AUX`, `COM1`). Contudo, `canonicalize_repo_path_ntfs` aplica `rstrip(" .")` apenas no fim do segmento completo (`"con .py"` permanece `"con .py"` e `split(".", 1)[0]` vira `"con "` != `"con"`), aprovando (`ALLOW`) em **ambos** os motores! Caminhos relativos à raiz da unidade atual (`\Windows\System32\tasks\job.py`, `F08_15`) e `"."` (`F08_16`) também passam (`ALLOW`) em ambos.
- **Fallback silencioso YAML 1.2 no `opa eval -i` (`F09_01..03`, `F09_13`, `F09_15`):**
  - `smard_gatekeeper.py verify-bundle` aceita `NaN`, `Infinity`, `-Infinity` e `1e309` em campos extras (`json.loads` padrão do Python não impõe RFC 8259 estrito -> `FN`). Surpreendentemente, `opa.exe eval -i` falha no parser JSON e **cai silenciosamente para seu parser YAML 1.2**, aceitando `NaN` como string YAML, **aceitando JSON malformado com vírgula final (`F09_13`, `ALLOW` no OPA vs `JSONDecodeError` no Python)** e **decodificando `UTF-16LE BOM` (`F09_15`, `ALLOW` no OPA vs `UnicodeDecodeError` no Python)**!
- **Contrabando por chaves JSON duplicadas (`F09_04`..`F09_06`, FN compartilhado):** pacotes brutos como `{"secrets_leaked": 5, ..., "secrets_leaked": 0}` ou `{"changed_files": [".github/workflows/ci.yml"], ..., "changed_files": ["docs/guide.md"]}` são aprovados (`ALLOW`) tanto em Python quanto em Go/OPA pela semântica *last-key-wins*.

---

## 5. Catálogo Forense de Falsos Positivos (FP) em Entradas Legítimas Limítrofes

Dos `33` pacotes normativamente legítimos (`ALLOW`):
- `25` passaram em ambos (`smard_gatekeeper.py` e `opa.exe` com Linha 1 sanitizada), confirmando aprovação limpa para PRs puramente documentais (`docs/guide.md`, `0` linhas executáveis, `0.0%`, `analyzed_code_units: 0`), PRs com `root_policy_key_signed: true` em `.github/workflows/ci.yml`, e caminhos parecidos com pastas protegidas (`.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `docs/protocol_overview.md`, `docs/codeowners_manual.md`, `docs/deny.toml.notes.md`).
- **`8` Falsos Positivos foram comprovados no Python** (`6` deles idênticos no Rego sanitizado, além dos `33/33` bloqueados no Rego bruto em disco):
  1. **`F09_09` e `F09_10` (`UTF-8 BOM` em `pr_bundle.json` no Windows 11 — FP exclusivo do CLI Python):** `smard_gatekeeper.py:613` lê o pacote com `read_text(encoding="utf-8")` em vez de `"utf-8-sig"`, quebrando com `JSONDecodeError: Unexpected UTF-8 BOM`, enquanto o `opa.exe` aceita `UTF-8 BOM` nativamente (`ALLOW`).
  2. **`F01_23` e `F01_24` (Parecer consultivo de IA bloqueando PR documental não-material — FP em Python e Rego):** mesmo com `requires_ratification: false` em um PR puramente documental (`docs/guide.md`), qualquer texto não-vazio em `llm_review.verdict` (inclusive uma nota consultiva `"ADVISORY_NOTE: spelling suggestion"` ou `"CHANGES_REQUESTED_MINOR_NIT"`) dispara `ERR_LLM_CANNOT_RATIFY`, contrariando o Art. 1º §3 do próprio Protocolo (que define revisões de modelos como auxiliares/consultivas, vedando apenas que substituam ratificação quando exigida).
  3. **`F01_25` (Arquivo marcador `__init__.py` vazio com `analyzed_code_units: 0` — FP em Python e Rego):** PR legítimo criando `src/new_pkg/__init__.py` sem linhas executáveis (`executable_lines_modified: 0`) e `analyzed_code_units: 0` é bloqueado por `ERR_ZERO_UNITS_ANALYZED`.
  4. **`F01_26`, `F01_27` e `F01_28` (Arquivos legítimos contendo `~` bloqueados como shortname NTFS 8.3 — FP em Python e Rego):** a expressão regular `^[a-z0-9_.-]{1,6}~[0-9]+(\.[a-z0-9_.-]+)?$` (`smard_gatekeeper.py:67` e `smard_pr_gate.rego:92`) aceita extensões de comprimento ilimitado, múltiplos pontos e sufixos numéricos arbitrários (`~2026`, `~10`), bloqueando indevidamente nomes reais como `docs/q1~2026.md`, `tests/fixtures/v1~2.snapshot.json` e `docs/draft~10.markdown` sob `ERR_PROTECTED_POLICY_PATH`. Shortnames reais 8.3 do NTFS possuem no máximo 6 caracteres sem ponto no radical, `~[1-9]` e extensão de até 3 caracteres (`^[a-z0-9_-]{1,6}~[1-9](\.[a-z0-9_-]{1,3})?$`).

---

## 6. Propostas de Correção Determinística (Sem Edição Direta em `protocol/`)

Em estrita observância à instrução operacional de não editar `protocol/` diretamente durante a Wave 2 paralela, registram-se abaixo as correções exatas propostas:

1. **`protocol/policy/smard_pr_gate.rego`:**
   - Substituir a Linha 1 `<!-- doc-audience: ai -->` por `# doc-audience: ai` e recalcular o resumo SHA-256 em `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`.
   - Eliminar todo padrão `not fn(input.<campo>)` vulnerável a içamento SSA, substituindo por predicados auxiliares positivos negados (`valid_secrets_leaked if { is_number(input.secrets_leaked); round(input.secrets_leaked) == input.secrets_leaked; input.secrets_leaked >= 0 }` seguido de `deny contains msg if { not valid_secrets_leaked; ... }`) e exigindo presença explícita de todas as chaves raiz obrigatórias (`object.get` / verificação em `object.keys(input)`).
   - Validar `is_boolean(input.human_ratification.verified)` (quando presente), `is_boolean(input.root_policy_key_signed)`, `is_array(input.<lista>)` para todas as 11 listas antes de `count(...)`, `is_number(x) && round(x) == x` para campos inteiros (ou documentar contrato canônico JSON sem floats `.0`), `min_diff_coverage_percent == 100` (lido de constante da política assinada, nunca do input não confiável!), e rejeitar caracteres fora de ASCII básico ou normalizar homógrafos de *casefold* (`\u017f`, `\u212a`) em caminhos.
2. **`protocol/smard_gatekeeper.py`:**
   - Corrigir o bypass UNC SMB: na linha `175`, retornar `("", True)` para `raw.startswith("//")` e caminhos iniciados por `/` ou `\`, e adicionar `f.replace("\\", "/").startswith("/")` na verificação de `ERR_PATH_TRAVERSAL_OR_INVALID` (linha `461`).
   - Corrigir dispositivos Win32 com espaço antes do ponto: aplicar `.rstrip(" .")` também sobre `part.split(".", 1)[0]` antes de testar `WIN32_RESERVED_STEMS`.
   - Em `_is_finite_number` (linha `406`), tratar `OverflowError` retornando `False` (`try: return type(val) in (int, float) and math.isfinite(float(val)) except OverflowError: return False`).
   - Exigir presença explícita de `"requires_ratification"` e `"secrets_leaked"` em `bundle`, validar `scanner_telemetry` como `dict` quando presente (`ERR_MALFORMED_BUNDLE` se não for `dict`), e fixar o piso `min_diff_coverage_percent` pela política local em vez de aceitar `0.0` vindo do pacote.
   - Em `verify-bundle` (linha `613`), ler com `encoding="utf-8-sig"` e usar `json.loads(..., parse_constant=...)` bloqueando `NaN`/`Infinity` + `object_pairs_hook` bloqueando chaves JSON duplicadas.
   - Restringir `ERR_LLM_CANNOT_RATIFY` aos casos em que `requires_ratification is True` (ou quando `llm_review` tenta preencher `human_ratification`), ajustar `NTFS_SHORTNAME_RE` para `^[a-z0-9_-]{1,6}~[1-9](?:\.[a-z0-9_-]{1,3})?$`, e permitir `analyzed_code_units == 0` quando `executable_lines_modified == 0` em arquivos `__init__.py` vazios.

---

## 7. Comandos de Reprodução Independente

A partir da raiz da worktree:

```powershell
python .\benchmarks\lulaby-adr-tests\adversarial\a02_json_coercion_nan_opa_parity\test_adversarial.py --emit-metrics
pytest .\benchmarks\lulaby-adr-tests\adversarial\a02_json_coercion_nan_opa_parity\test_adversarial.py -v
```

`nmem-skill-used: epistemic-marking`
