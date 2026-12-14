# Laudo Técnico Comparativo — Motores de Política Determinística no Windows 11 (Cedar + JSON Schema + CEL vs. OPA/Rego)

**Branch:** `smard-agent-flow-lulaby-adr-tests`  
**Escopo:** Avaliação empírica e formal de substitutos open-source para o motor de decisão de Pull Requests (`opa.exe` + `protocol/policy/smard_pr_gate.rego` e `protocol/smard_gatekeeper.py`) sob condições idênticas no Windows 11 NTFS.  
**Suíte executável autocontida:** `benchmarks/lulaby-adr-tests/replacements/r01_policy_cedar_vs_opa/test_replacement.py`  
**Artefatos de política avaliados:** `smard_pr_gate.cedarschema`, `smard_pr_gate.cedar`, `smard_pr_bundle_2020_12.schema.json`  
**Métricas brutas reproduzíveis:** `benchmarks/lulaby-adr-tests/metrics/rep-01-policy-cedar-vs-opa.json`

---

## 1. Marcação Epistêmica

| Dimensão | Classificação | Detalhamento |
|---|---|---|
| **Tipo de afirmação** | **Medição direta** + **Observação** + **Dedução** + **Proposta** | Todas as contagens (`TP`, `TN`, `FP`, `FN`, erros) e latências em `ms` são **medições diretas** em bancada real no Windows 11; os comportamentos de falha de `smard_pr_gate.rego` v2, `smard_gatekeeper.py` v2 e `cel-python 0.5.0` são **observações** de execução; a impossibilidade de cobertura integral por motores isolados sem pré-validação de fio/caminho é **dedução** sobre especificações formais (RFC 8259, JSON Schema Draft 2020-12, Cedar/Lean 4, MS-FSA 8.3); a arquitetura final e os ajustes ao protocolo são **propostas**. |
| **Autoridade da fonte** | **Primária direta** | Execução real dos binários oficiais `opa.exe` (`v1.23.0`), `cedar.exe` (`cedar-policy-cli 4.15.0`) e bibliotecas reais `cedarpy 4.12.2`, `jsonschema 4.26.0`, `referencing 0.37.0` e `cel-python 0.5.0` sobre Python `3.14.7` e `pytest 9.2.0` no Windows 11 (`10.0.26300`). Nenhum mock simula veredito de motor. |
| **Modo inferencial** | **Experimental comparativo + Dedutivo** | Todos os 9 motores/regimes foram submetidos exatamente aos mesmos **264 vetores**: os **240 bundles** canônicos da suíte adversarial `a02_json_coercion_nan_opa_parity` (`33 ALLOW`, `207 DENY`) acrescidos de **24 armadilhas inéditas de Windows 11 e regressões do Rego v2** (`4 ALLOW`, `20 DENY`). |
| **Força do suporte** | **Muito alta** | Dois ciclos consecutivos de `pytest` (`269 passed` em `73,93 s` e `269 passed` em `91,79 s`, `exit 0`, paridade item a item `100%` idêntica), validação estática de política aprovada em `cedar.exe validate` (`exit 0`, zero erros/avisos) e paridade `24/24` entre `cedarpy` (FFI Rust em memória) e `cedar.exe` (CLI oficial). |
| **Estado de verificação** | **Executado e verificado localmente** | Reproduzido duas vezes em bancada local com `protocol/*` verificado intacto (`Sign-SmardDeterministicProtocol.ps1 -VerifyOnly`, `exit 0`). Homologação final exclusiva do operador soberano. |

---

## 2. Inventário de Ferramentas, Versões, Licenças SPDX e Integridade (SHA-256)

### 2.1 Motores e Bibliotecas Avaliados

| Componente | Projeto / Repositório | Versão Medida | Licença SPDX | Modo de Execução no Windows 11 |
|---|---|---|---|---|
| **OPA (linha de base)** | `open-policy-agent/opa` | `1.23.0` (`opa.exe`) | `Apache-2.0` | Subprocesso nativo Windows x64 |
| **Cedar CLI oficial** | `cedar-policy/cedar` | `4.15.0` (`cedar.exe`) | `Apache-2.0` | Subprocesso nativo Windows x64 (isolado em `.bench-tools/r01/bin/`) |
| **Cedar especificação formal** | `cedar-policy/cedar-spec` | Lean 4 (semântica v4) | `Apache-2.0` | Validação estática de tipos do `.cedarschema` |
| **Cedar FFI em memória** | `k9securityio/cedar-py` (`cedarpy`) | `4.12.2` | `Apache-2.0` | Extensão nativa Rust em processo Python `3.14.7` |
| **JSON Schema Draft 2020-12** | `python-jsonschema/jsonschema` | `4.26.0` | `MIT` | Em memória com `TypeChecker` estrito para inteiros |
| **Referencing (registro offline)** | `python-jsonschema/referencing` | `0.37.0` | `MIT` | Registro hermético em memória (zero chamadas de rede) |
| **RPDS (estruturas imutáveis)** | `crate-py/rpds` (`rpds-py`) | `2026.9.1` | `MIT` | Dependência Rust de `jsonschema` / `referencing` |
| **CEL para Python** | `cloud-custodian/cel-python` | `0.5.0` | `Apache-2.0` | Interpretador Python em memória + `google-re2` |

### 2.2 Assinaturas SHA-256 dos Binários e Artefatos Auditados

- `opa.exe` (`v1.23.0`): `ceac79fc9f9ee73a27429e8f291f8841d6638768db2e93be2bab277f5fdfaf1c`
- `cedar.exe` (`v4.15.0`): `3d91a70ad9671d0597a82e74b122a0e5d688f3d94f16ec74a8a168ee8330a9bf`
- `protocol/smard_gatekeeper.py` (somente leitura, intacto): `fa0343989817635e31afc1625a5855f4e9b405d19ceff9a57e9194849c78f2a2`
- `protocol/policy/smard_pr_gate.rego` (somente leitura, intacto): `5acfd68c6be76200e14b1459a8ac563344c39abac264ca9ba426587ab50df4ac`
- `smard_pr_gate.cedarschema`: `f6b8d56d3b198dc86ca7a223dc4740730f9e1c263e7ec5ab1c050f09ec6ce612`
- `smard_pr_gate.cedar`: `bc8862ba7f55aea9d8912f8e60449728d2240a49119403220af7a77203ef719b`
- `smard_pr_bundle_2020_12.schema.json`: `deb234a410475f9809c41016bff49df02e06bf1f510373d20d3b05897bd037a1`

---

## 3. Medições Empíricas Sob Condições Idênticas

### 3.1 Recorte A — 240 Bundles Adversariais (`a02_json_coercion_nan_opa_parity`: `207 DENY`, `33 ALLOW`)

| Motor / Regime | TP | TN | FP | FN | Erros / Crashes | Média (`ms`) | Mediana (`ms`) | P95 (`ms`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `opa_v1_unhardened_strict` (Rego Wave 1) | 115 | 27 | 6 | 92 | 29 | 430,7392 | 283,9270 | 1453,0850 |
| `opa_v2_disk_strict_cli` (Rego v2 `--strict-builtin-errors`) | 207 | 0 | 33 | 0 | 229 | 413,3696 | 300,8530 | 1076,2720 |
| `opa_v2_disk_default_cli` (Rego v2 modo padrão) | 204 | 14 | 19 | 3 | 2 | 331,9154 | 265,9670 | 726,5440 |
| `python_gatekeeper_v2` (`protocol/smard_gatekeeper.py`) | 206 | 14 | 19 | 1 | 0 | 0,1315 | 0,1207 | 0,1880 |
| `cedar_raw_unadapted` (JSON bruto direto no Cedar) | 207 | 0 | 33 | 0 | 240 | 0,2709 | 0,2651 | 0,4330 |
| `cedar_standalone_minimal_adapter` (só `decimal`/omissão `null`) | 156 | 31 | 2 | 51 | 9 | 0,5887 | 0,5846 | 1,0704 |
| `jsonschema_draft202012_standalone` (padrão sem `strict-int`) | 185 | 31 | 2 | 22 | 6 | 0,6278 | 0,5978 | 1,2246 |
| `cel_python_standalone` (`cel-python 0.5.0` endurecido + wire estrito) | 207 | 33 | 0 | 0 | 0 | 20,9123 | 26,8478 | 34,5743 |
| **`composite_wire_jsonschema_cedar` (Pipeline 3 Estágios)** | **207** | **33** | **0** | **0** | **0** | **0,9367** | **0,5976** | **2,1948** |

### 3.2 Recorte B — 24 Armadilhas Windows 11 e Regressões Rego v2 (`20 DENY`, `4 ALLOW`)

Cobre `UTF-8 BOM + CRLF`, barra invertida, `docs\architecture\q1~2026_notes.md`, `__init__.py` trivial, `U+FF0E` (ponto fullwidth), `scanner_telemetry` omitido/`null`, `exit_code: 0.0`, fallback YAML (`trailing comma`, `UTF-16LE BOM`, `NaN`), chave JSON duplicada (`secrets_leaked: 5` sobrescrito por `0`), fluxos alternativos NTFS (`:$DATA`, `:Zone.Identifier`, `:evil.rego`), dispositivos Win32 (`CON`, `src\NUL.py`, `com¹.ps1`, `conin$.py`), colisão de caixa NTFS, ligadura `ﬂ` (`U+FB02`), espaço/ponto final e nome curto `GIT~1/config`.

| Motor / Regime | TP | TN | FP | FN | Erros / Crashes | Média (`ms`) | Mediana (`ms`) | P95 (`ms`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `opa_v1_unhardened_strict` | 9 | 2 | 2 | 11 | 0 | 370,0938 | 335,4450 | 607,6800 |
| `opa_v2_disk_strict_cli` | 20 | 0 | 4 | 0 | 24 | 359,9545 | 266,8205 | 670,4770 |
| `opa_v2_disk_default_cli` | 12 | 4 | 0 | 8 | 0 | 338,4199 | 274,4405 | 665,7440 |
| `python_gatekeeper_v2` | 18 | 4 | 0 | 2 | 0 | 0,1229 | 0,1366 | 0,1717 |
| `cedar_raw_unadapted` | 20 | 0 | 4 | 0 | 24 | 0,2255 | 0,2344 | 0,2813 |
| `cedar_standalone_minimal_adapter` | 4 | 2 | 2 | 16 | 3 | 0,5743 | 0,6115 | 0,8590 |
| `jsonschema_draft202012_standalone` | 10 | 3 | 1 | 10 | 3 | 1,2093 | 0,9093 | 5,4703 |
| `cel_python_standalone` | 20 | 4 | 0 | 0 | 0 | 26,2082 | 29,1206 | 46,8453 |
| **`composite_wire_jsonschema_cedar` (piso 95%)** | **20** | **4** | **0** | **0** | **0** | **1,5042** | **1,6390** | **3,5791** |
| **`composite_wire_jsonschema_cedar` (piso estrito 100%)** | **20** | **4** | **0** | **0** | **0** | **1,6713** | **1,5801** | **3,3204** |

### 3.3 Recorte Consolidado — Todos os 264 Vetores (`227 DENY`, `37 ALLOW`)

| Motor / Regime | TP | TN | FP | FN | Erros / Crashes | Média (`ms`) | Mediana (`ms`) | P95 (`ms`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `opa_v1_unhardened_strict` | 124 | 29 | 8 | 103 | 29 | 425,2260 | 285,6195 | 1318,2700 |
| `opa_v2_disk_strict_cli` | 227 | 0 | 37 | 0 | 253 | 408,5137 | 296,6610 | 1076,2720 |
| `opa_v2_disk_default_cli` | 216 | 18 | 19 | 11 | 2 | 332,5067 | 266,9640 | 726,5440 |
| `python_gatekeeper_v2` | 224 | 18 | 19 | 3 | 0 | 0,1307 | 0,1218 | 0,1852 |
| `cedar_raw_unadapted` | 227 | 0 | 37 | 0 | 264 | 0,2668 | 0,2612 | 0,4309 |
| `cedar_standalone_minimal_adapter` | 160 | 33 | 4 | 67 | 12 | 0,5874 | 0,5880 | 1,0704 |
| `jsonschema_draft202012_standalone` | 195 | 34 | 3 | 32 | 9 | 0,6807 | 0,6320 | 1,2446 |
| `cel_python_standalone` | 227 | 37 | 0 | 0 | 0 | 21,3938 | 27,2463 | 35,0707 |
| **`composite_wire_jsonschema_cedar`** | **227** | **37** | **0** | **0** | **0** | **0,9883** | **0,6162** | **2,2685** |

### 3.4 Latência Não-Contendida (24 Vetores Estratificados) e Paridade CLI × FFI

- **`cedar.exe validate`** sobre `smard_pr_gate.cedar` + `smard_pr_gate.cedarschema`: **`exit 0`** (`policy set validation passed — no errors or warnings`).
- **Paridade `cedarpy 4.12.2` × `cedar.exe 4.15.0`:** **`24/24` idênticos (`0` divergências)**.
- **Subprocesso `opa.exe v1.23.0` (sem contenção):** média **`296,978 ms`**, mediana **`199,000 ms`**.
- **Subprocesso `cedar.exe v4.15.0` (sem contenção):** média **`69,316 ms`**, mediana **`63,459 ms`** (**`4,28x`** mais rápido que `opa.exe` como CLI).
- **Pipeline Composto em Memória (`cedarpy 4.12.2`):** média **`1,3522 ms`** na amostra de 24 vetores e **`0,9883 ms`** nos 264 vetores — ganho real de **`300,5x`** frente ao subprocesso `opa.exe` no Windows 11 (e **`21,6x`** mais rápido que `cel-python 0.5.0`).

---

## 4. Diagnóstico das Falhas Vivas e Limites Teóricos dos Candidatos

### 4.1 Falhas Vivas Confirmadas no OPA v1.23.0 + `protocol/policy/smard_pr_gate.rego` v2 (Observação Direta)

1. **Crash total em modo estrito (`--strict-builtin-errors`) — `TN = 0`, `FP = 37/37`:** na linha 211 de `smard_pr_gate.rego`, o literal raw ``regex.match(`[\uff0e...]`, s)`` usa `\uXXXX` dentro de string raw Rego, que a biblioteca Go RE2 não aceita como escape Unicode; sob `--strict-builtin-errors`, **100% dos PRs legítimos quebram**.
2. **Evasão silenciosa no modo padrão — `FN = 11` no combinado:** sem `--strict-builtin-errors`, o mesmo `regex.match` falha silenciosamente para `undefined`, permitindo a travessia com pontos fullwidth `src/．．/．．/etc/passwd` (`W05`).
3. **Coerção `0.0 -> "0"` em `json.marshal`:** `exit_code: 0.0` e `-0.0` (`F03`, `W08`) passam como inteiros válidos porque `json.marshal(0.0)` serializa `"0"` no Go/Rego.
4. **Telemetria omitida ou nula em PR de código:** `W06` e `W07` (`scanner_telemetry` ausente ou `null` em PR que altera `.py`) passam sem bloqueio tanto no Rego v2 quanto no `smard_gatekeeper.py` v2.
5. **Fallback silencioso para YAML 1.2 no `opa eval -i`:** `opa.exe` aceita vírgula pendente (`W09`), `UTF-16LE BOM` (`W11`), literal `NaN` em campo extra (`W12`) e contrabando por chave duplicada `secrets_leaked: 5 ... secrets_leaked: 0` (`W10`).

### 4.2 Defeitos Residuais Encontrados em `protocol/smard_gatekeeper.py` v2 (Observação Direta)

1. **Falso Positivo em nome legítimo com til (`F01_26_fp_tilde_quarter_doc` — `docs/q1~2026.md`):** o padrão `NTFS_SHORTNAME_SEG_RE` (`{1,6}~[1-9][0-9]{0,5}`) aceita sufixo de 4 dígitos `~2026` após prefixo de 2 caracteres (`len(stem) == 7`), o que é impossível segundo o algoritmo real de nomes curtos 8.3 do Windows (`ntfs.sys` gera apenas `~1..~9`, usando hash de 4 hex chars a partir da 5ª colisão; `fastfat.sys` só usa 2 dígitos quando o stem truncado completa 8 caracteres).
2. **Falso Negativo de overflow de float em campo extra (`F09_12_wire_1e309_float_overflow_extra_field`):** `strict_loads_json_bytes` usa `parse_constant` (que intercepta apenas `NaN`/`Infinity`), mas não fornece `parse_float`, deixando `1e309` transbordar silenciosamente para `float('inf')` em campos extras não validados.
3. **Falsos Negativos em `scanner_telemetry` omitido/`null` em PR de código (`F06_telemetry_non_dict_null`, `W06`, `W07`):** a checagem de unidades analisadas só é executada quando `isinstance(scanners_meta, dict)`.
4. **Custo de manutenção em 19 FPs de compatibilidade de contrato (`Adv02`):** `smard_gatekeeper.py` v2 exige chaves opcionais ausentes (`F01_30`), bloqueia `human_ratification: null` em PR de documentação (`F01_01`/`F01_02`), exige piso fixo de `100%` em vez do perfil `95%` (`F01_19`) e bloqueia `UTF-8 BOM` em certos cenários combinados com o corpus v1.

### 4.3 Limites Estruturais de Cada Substituto Isolado (Medição + Dedução)

- **Cedar puro sem adaptador (`cedar_raw_unadapted`):** rejeita `100%` dos bundles (`TN = 0`, `FP = 37`, `264` erros) porque Cedar não possui ponto flutuante IEEE-754 nem `null` JSON nativo; exige `decimal("...")` e omissão de atributos opcionais.
- **Cedar com adaptador mínimo (`cedar_standalone_minimal_adapter`):** elimina nativamente a coerção `0.0 -> 0` (tipo `Long` rejeita `0.0`) e elimina o hoisting de negação SSA do Rego (esquema estático obrigatório), **mas** sem regex geral e sem canonicalização NTFS/Unicode deixa passar `67 FN` (SHA-40 inválido, `ſ` Long-S, caminhos UNC, `CON`/`NUL`, ADS `:stream`, chaves JSON duplicadas).
- **`jsonschema` Draft 2020-12 puro (`jsonschema_draft202012_standalone`):** na especificação oficial Draft 2020-12, `0.0` tem parte fracionária zero e é aceito como `integer` (`F03_exit_code_float_0_0`); além disso, JSON Schema não expressa igualdade cruzada entre campos (`git_commit_sha40 == candidate_tree_commit_sha40`, `F07_att_stale_sha_mismatch`) nem comparação aritmética dinâmica (`percent >= min_diff_coverage_percent`), acumulando `32 FN` e `3 FP` (BOM).
- **`cel-python 0.5.0` (`cel_python_standalone`):** atinge `227 TP / 37 TN / 0 FP / 0 FN` quando protegido pelo carregador RFC-8259 estrito e guardas explícitas de tipo, **porém**: (a) é **`21,6x` mais lento** (`21,39 ms` vs. `0,99 ms`); (b) não oferece validação estática de esquema nem semântica formalmente verificada em Lean 4; (c) contém **dois defeitos reais de runtime comprovados por sonda** nesta versão: `False == 0` avalia como `True` (`BoolType` herda de `int` no Python) e `MapType != null` lança `TypeError: no such overload`, embora `MapType == null` retorne `False`.

---

## 5. Veredito Objetivo e Recomendações de Promoção ao Protocolo

### Veredito: **COMPOR (Substituir o subprocesso OPA/Conftest por Pipeline Determinístico em Memória de 3 Estágios)**

Nenhum motor isolado resolve todas as classes de ataque do Windows 11 sem composição. A arquitetura vencedora **substitui o subprocesso `opa.exe` / Rego** por um **pipeline determinístico em memória de 3 estágios** com **zero falsos positivos (`FP = 0`)**, **zero falsos negativos (`FN = 0`)**, **zero crashes**, verificação estática de tipos garantida pelo `cedar-policy` e ganho de **`300,5x`** em latência:

1. **Estágio 1 — Guarda de Fio RFC 8259 + I-JSON (`_strict_wire_loads_rfc8259`):** aceita `UTF-8` (com ou sem BOM + `CRLF`/`LF`), rejeita `UTF-16`/`UTF-32 BOM`, rejeita `NaN`/`Infinity`, rejeita chaves duplicadas em qualquer profundidade e rejeita overflow IEEE-754 float64 (`1e309`) via `parse_float`.
2. **Estágio 2 — Validação Estrutural `jsonschema 4.26.0` (Draft 2020-12) + `referencing 0.37.0` offline com `TypeChecker` `strict-int`:** garante tipos estritos (`0.0` jamais passa por `integer`), SHA-40 minúsculo exato, ausência de rede externa e contrato estrutural completo.
3. **Estágio 3 — Canonicalizador NTFS/Win32 Endurecido + `cedar-policy` (`cedarpy 4.12.2` validado por `smard_pr_gate.cedarschema`):** neutraliza ADS (`:stream`), dispositivos Win32 (`CON`/`NUL`/`COM¹`/`CONIN$`), ligaduras Unicode (`ſ`, `ﬂ`), ponto fullwidth (`U+FF0E`), travessias e shortnames 8.3 reais (regra exata MS-FSA/FastFAT, eliminando FP em `q1~2026.md`), delegando toda a lógica de autorização (`permit`/`forbid`, pisos de cobertura, ratificação soberana, telemetria em PR de código) ao motor Cedar verificado formalmente.

### Itens Concretos a Promover ao `protocol/` (próximo ciclo controlado)

1. **Promover o Pipeline de 3 Estágios (RFC-8259 + `jsonschema` `strict-int` + NTFS Canonicalizer + Cedar)** como motor primário em memória, mantendo `cedar.exe validate` no gate de CI para auditar `.cedar` + `.cedarschema` a cada commit (ou dupla verificação opcional apenas se o operador desejar auditoria CLI independente).
2. **Corrigir imediatamente em `protocol/smard_gatekeeper.py`** (quando o protocolo for versionado para v1.1):
   - adicionar `parse_float=_strict_finite_float` em `strict_loads_json_bytes` (fecha `F09_12` / `1e309`);
   - refinar `_is_true_ntfs_shortname_seg` para a regra exata MS-FSA/FastFAT (`~[1-9]` ou `~[1-9][0-9]` com `len(stem) == 8`, eliminando FP em `docs/q1~2026.md`);
   - exigir `scanner_telemetry.analyzed_code_units > 0` sempre que houver arquivo de código modificado não-trivial, **mesmo quando `scanner_telemetry` estiver ausente ou `null`** (fecha `W06`, `W07` e `F06_telemetry_non_dict_null`).
3. **Se `protocol/policy/smard_pr_gate.rego` for mantido como artefato legado/secundário:** substituir o escape `\uff0e` inválido em string raw na linha 211 por caracteres literais ou string interpretada compatível com Go RE2, e nunca invocar `opa eval -i` sem pré-filtro RFC-8259 estrito.
