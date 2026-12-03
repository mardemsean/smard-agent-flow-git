# Relatório Adversarial Red-Team (Adv09) — Detecção Fina de Falsos Negativos e Falsos Positivos em Contratos OpenAPI, Fronteiras FFI, Sincronia Config-Spec-Docker, Lockfiles com UTF-8 BOM e Paridade Rego

- **Identificador da auditoria adversarial:** `adv-09-contracts-openapi-ffi-config-fp-fn`
- **Suíte parametrizada executável:** `benchmarks/lulaby-adr-tests/adversarial/a09_contracts_openapi_ffi_config_fp_fn/test_adversarial.py` (`97 passed` em `30601.62 ms`, `48` vetores de base + `48` vetores endurecidos + `1` verificador de invariantes da matriz de confusão)
- **Métricas estruturadas em JSON:** `benchmarks/lulaby-adr-tests/metrics/adv-09-contracts-openapi-ffi-config-fp-fn.json`
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 09:28 BRT`
- **Ambiente medido:** Windows 11 NTFS (`10.0.26300`), Python `3.14.7`, `pytest 9.2.0`, `tufin/oasdiff 1.41.0`, `opa 1.23.0`, `osv-scanner 2.7.1` (`osv-scalibr 0.5.3`), `rustc 1.97.1`, `tsc 7.0.2` e `pyright 1.1.414`

---

## 1. Trilha Epistêmica e Estado de Verificação

- **Premissa crítica avaliada:** Os validadores determinísticos atuais do repositório (`protocol/smard_gatekeeper.py`, `protocol/policy/smard_pr_gate.rego`, `suites/s07_pr_policy_opa_conftest_diffcover_osv/gate_helpers.py` e `suites/s09_cross_lang_contracts_ffi_config/verify_{openapi,ffi,config}_contract.py`) bloqueiam 100% das mutações quebradoras de contrato, dessincronizações `8080 vs 8888` e lockfiles com `UTF-8 BOM` sem bloquear evoluções retrocompatíveis ou formatações legítimas do mundo real.
- **Fontes primárias recuperáveis na worktree:**
  - `benchmarks/lulaby-adr-tests/adversarial/a09_contracts_openapi_ffi_config_fp_fn/test_adversarial.py`
  - `benchmarks/lulaby-adr-tests/metrics/adv-09-contracts-openapi-ffi-config-fp-fn.json`
  - `benchmarks/lulaby-adr-tests/.bench-tools/s09/oasdiff.exe` (`SHA-256: 51c08378ab6c37f0fc6299c55d94091261a491b4083a6c8e921ce2733d5bf97a`)
  - `benchmarks/lulaby-adr-tests/.bench-tools/s07/opa.exe` (`SHA-256: ceac79fc9f9ee73a27429e8f291f8841d6638768db2e93be2bab277f5fdfaf1c`)
  - `benchmarks/lulaby-adr-tests/.bench-tools/s07/osv-scanner.exe` (`SHA-256: 7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800`)
- **Estatuto das declarações:** **Medição direta** para os códigos de saída, latências em milissegundos, resumos `SHA-256` e contagens `(TP, TN, FP, FN)`; **Observação direta de conteúdo documentado** para a inspeção linha a linha das expressões regulares e árvores sintáticas nos validadores de base; **Proposta** para os patches cirúrgicos de correção demonstrados pelo verificador de referência endurecido.
- **Autoridade da fonte:** Primária direta (execução real dos binários oficiais e compiladores locais sem simulação).
- **Modo inferencial:** Dedutivo e experimental por falsificação adversarial controlada.
- **Força de suporte:** Muito alta.
- **Estado de verificação:** **Refutado em execução local** para a premissa de ausência de Falsos Negativos e Falsos Positivos na linha de base (`13 FN` e `5 FP` reproduzidos deterministicamente); **Corroborado em execução local** para a eliminação integral dessas `18` falhas (`FP = 0`, `FN = 0` nos `48` vetores) pelo verificador de referência endurecido embutido em `test_adversarial.py`.
- **Corroboração independente:** Confronto simultâneo entre `opa.exe` e `smard_gatekeeper.py`, entre `osv-scanner.exe` puro, `scan_lockfile_hermetic` (`s07`) e `audit_worktree_hygiene` (`smard_gatekeeper.py`), e entre `rustc`, `git diff --no-index`, `tsc` e `pyright`.
- **Anomalias críticas observadas:**
  1. **Divergência bloqueante `opa.exe` vs `smard_gatekeeper.py` (`FP`):** a Linha 1 de `protocol/policy/smard_pr_gate.rego` contém o comentário HTML `<!-- doc-audience: ai -->` em vez de `#`, fazendo `opa.exe` abortar com `rego_parse_error: unexpected lt token` (`exit 1`) em qualquer pacote de Pull Request 100% legítimo aprovado pelo `smard_gatekeeper.py` (`exit 0`).
  2. **Evasão dupla de `UTF-8 BOM` em `requirements.txt` (`FN`):** `protocol/smard_gatekeeper.py` (`audit_worktree_hygiene`) ignora extensões `.txt`, `.toml`, `.json` e `.lock` e permite `U+FEFF` no byte zero; na sequência, o `osv-scanner v2.7.1` descarta silenciosamente a Linha 1 (`\xef\xbb\xbfrequests==2.19.0`) e retorna `exit 0` com `0` vulnerabilidades.

---

## 2. Matriz de Confusão Empírica Consolidada (`48` Vetores Parametrizados)

Cada vetor possui verdade-terreno explícita: **`MUST_BLOCK`** (violação real de contrato, deriva ou contaminação de manifesto: esperado `exit != 0`) ou **`MUST_PASS`** (evolução retrocompatível ou formatação equivalente legítima: esperado `exit == 0`).

| Métrica | Validadores Atuais (Linha de Base Sem Patch) | Verificador Endurecido de Referência (`test_adversarial.py`) | Estado Epistêmico |
| --- | :---: | :---: | --- |
| **Total de vetores parametrizados (`N`)** | `48` | `48` | Medição direta |
| **Casos `MUST_BLOCK` (positivos de violação)** | `34` | `34` | Medição direta |
| **Casos `MUST_PASS` (negativos / legítimos)** | `14` | `14` | Medição direta |
| **Verdadeiros Positivos (`TP`)** | **`21`** | **`34`** | Medição direta — Corroborado em execução local |
| **Verdadeiros Negativos (`TN`)** | **`9`** | **`14`** | Medição direta — Corroborado em execução local |
| **Falsos Positivos (`FP` — bloqueio indevido)** | **`5`** | **`0`** | Medição direta — Corroborado em execução local |
| **Falsos Negativos (`FN` — passagem silenciosa)** | **`13`** | **`0`** | Medição direta — Corroborado em execução local |
| **Precisão (`TP / (TP + FP)`)** | `80,77%` (`0.8077`) | `100,00%` (`1.0000`) | Medição direta |
| **Sensibilidade / Recall (`TP / (TP + FN)`)** | `61,76%` (`0.6176`) | `100,00%` (`1.0000`) | Medição direta |
| **Taxa de Falsos Positivos (`FPR = FP / (TN + FP)`)** | `35,71%` (`0.3571`) | `0,00%` (`0.0000`) | Medição direta |
| **Taxa de Falsos Negativos (`FNR = FN / (TP + FN)`)** | `38,24%` (`0.3824`) | `0,00%` (`0.0000`) | Medição direta |

### Distribuição por Superfície na Linha de Base

| Superfície Auditada | Total | `TP` | `TN` | `FP` | `FN` | Resumo Operacional |
| --- | :---: | :---: | :---: | :---: | :---: | --- |
| **OpenAPI (`oasdiff v1.41.0` / `verify_openapi_contract.py`)** | `18` | `9` | `6` | `0` | `3` | Zero FP nas evoluções compatíveis; `3 FN` em `servers.url`, remoção de endpoint `deprecated` sem sunset e remoção de valor de enum em resposta `200`. |
| **FFI Rust ↔ TS/Python (`verify_ffi_contract.py`)** | `7` | `3` | `0` | `1` | `3` | `3 FN` (`pub extern "C" fn`, `pub unsafe fn`, `pub enum` ignorados); `1 FP` (`mut packet` local em parâmetro Rust). |
| **Config ↔ Spec ↔ Docker (`verify_config_contract.py`)** | `15` | `4` | `3` | `3` | `5` | `5 FN` (`ports: ["127.0.0.1:8080:8888"]`, `- "127.0.0.1:8080:8888"`, `/tcp`, `${SEARXNG_PORT:-8080}` e BOM em `SPEC.md`); `3 FP` (comentários após aspas e lista `- KEY=VAL`). |
| **Lockfiles & Manifestos `UTF-8 BOM` (`s07` + `smard_gatekeeper.py`)** | `7` | `5` | `0` | `0` | `2` | `s07/scan_lockfile_hermetic` barra os 4 formatos (`TP`), mas `smard_gatekeeper.audit_worktree_hygiene` deixa escapar `UTF-8 BOM` em todos os lockfiles (`2 FN`). |
| **Paridade `opa.exe` (`smard_pr_gate.rego`) vs `smard_gatekeeper.py`** | `1` | `0` | `0` | `1` | `0` | `smard_gatekeeper.py` aprova (`exit 0`), mas `opa.exe` reprova (`exit 1`) por erro sintático `<!-- doc-audience: ai -->` na Linha 1 (`1 FP`). |

---

## 3. Catálogo Reproduzível dos 13 Falsos Negativos (`FN`) Descobertos

Todos os `13` casos abaixo possuem verdade-terreno `MUST_BLOCK`, mas retornaram **`exit 0`** nos validadores atuais:

1. **`oas_06_remove_resp_200_enum_val` (`verify_openapi_contract.py` -> `exit 0` em `123.48 ms`):**
   - **Entrada exata:** remoção de `- cancelled` do `enum: [pending, paid, cancelled]` em `components.schemas.OrderResponse.properties.status` (`200 OK`).
   - **Causa raiz:** `oasdiff breaking` modela estreitamento de resposta como covariante, mas clientes TypeScript/Python/Rust gerados por OpenAPI Codegen referenciam `OrderStatus.CANCELLED` estaticamente e quebram em compilação.
2. **`oas_09_remove_deprecated_endpoint_no_sunset` (`verify_openapi_contract.py` -> `exit 0` em `111.61 ms`):**
   - **Entrada exata:** endpoint `GET /v1/orders/{orderId}` marcado com `deprecated: true` na base (sem `x-sunset`) e apagado integralmente na revisão.
   - **Causa raiz:** a regra `api-path-removed-without-deprecation` só dispara como `ERR` quando `deprecated: true` está ausente; um agente pode marcar `deprecated: true` e apagar a rota sem período de transição.
3. **`oas_10_server_url_port_8888_to_8080` (`verify_openapi_contract.py` -> `exit 0` em `139.14 ms`):**
   - **Entrada exata:** alteração de `servers: [{url: "http://localhost:8888"}]` para `servers: [{url: "http://localhost:8080"}]` dentro do próprio contrato OpenAPI.
   - **Causa raiz:** `oasdiff breaking` compara apenas `paths` e `components`, ignorando completamente mudanças de porta/host no bloco `servers`.
4. **`ffi_15_pub_extern_c_fn_untracked` (`verify_ffi_contract.py` -> `exit 0` em `2033.59 ms`):**
   - **Entrada exata:** adição de `#[no_mangle] pub extern "C" fn raw_port() -> u32 { 8080 }` em `rust_core/src/lib.rs` sem regenerar `bindings/rust_core.pyi` nem `bindings/rust_core.d.ts`.
   - **Causa raiz:** `FN_RE` (`verify_ffi_contract.py:40`) exige `pub\s+fn\s+`, ignorando funções ABI C (`pub extern "C" fn`).
5. **`ffi_16_pub_unsafe_fn_untracked` (`verify_ffi_contract.py` -> `exit 0` em `2284.82 ms`):**
   - **Entrada exata:** adição de `pub unsafe fn unchecked_decode(val: u32) -> u32 { val }` em `lib.rs` sem atualizar stubs `.pyi` / `.d.ts`.
   - **Causa raiz:** `FN_RE` não casa o modificador `unsafe` entre `pub` e `fn`.
6. **`ffi_17_pub_enum_untracked` (`verify_ffi_contract.py` -> `exit 0` em `1695.27 ms`):**
   - **Entrada exata:** exportação de `#[repr(C)] pub enum WireStatus { Pending = 0, Paid = 1 }` em `lib.rs` omitida dos stubs.
   - **Causa raiz:** `parse_rust_ffi_contract` extrai apenas `STRUCT_RE` e `FN_RE`, ignorando completamente `pub enum`.
7. **`cfg_20_compose_searxng_port_8080_interp` (`verify_config_contract.py` -> `exit 0` em `4.76 ms`):**
   - **Entrada exata:** `docker-compose.yml` expõe `- "${SEARXNG_PORT:-8080}:8080"` em `ports:` enquanto `config.py`, `SPEC.md` e `config.schema.json` definem `APP_PORT = 8888`.
   - **Causa raiz:** `verify_config_contract.py:351` itera apenas sobre chaves presentes em `schema_defaults`; como `SEARXNG_PORT` não existe no schema e `8080 == 8080` na linha de porta, o mapeamento divergente passa sem alerta.
8. **`cfg_21_compose_inline_flow_ip_127_8080_8888` (`verify_config_contract.py` -> `exit 0` em `5.28 ms`):**
   - **Entrada exata:** `ports: ["127.0.0.1:8080:8888", "9090:9090"]` em `docker-compose.yml` (porta do host `8080` invertida contra porta do container `8888`).
   - **Causa raiz:** `parse_docker_compose` (`verify_config_contract.py:213`) compara `if stripped == "ports:":`, ignorando listas YAML inline `ports: [...]`.
9. **`cfg_22_compose_block_ip_127_8080_8888` (`verify_config_contract.py` -> `exit 0` em `5.40 ms`):**
   - **Entrada exata:** `- "127.0.0.1:8080:8888"` em `ports:` de `docker-compose.yml`.
   - **Causa raiz:** `COMPOSE_PORT_PAIR_RE` (`verify_config_contract.py:27`) aceita apenas dois campos separados por `:`, falhando quando há endereço IP de bind (`127.0.0.1:host:container`).
10. **`cfg_23_compose_proto_suffix_8080_8888_tcp` (`verify_config_contract.py` -> `exit 0` em `4.97 ms`):**
    - **Entrada exata:** `- "8080:8888/tcp"` em `ports:` de `docker-compose.yml`.
    - **Causa raiz:** `COMPOSE_PORT_PAIR_RE` exige `(\d+)["']?\s*$` sem aceitar sufixo de protocolo `/tcp` ou `/udp`.
11. **`cfg_27_spec_md_utf8_bom_unflagged` (`verify_config_contract.py` -> `exit 0` em `4.47 ms`):**
    - **Entrada exata:** `SPEC.md` gravado com prefixo `EF BB BF` (`UTF-8 BOM`).
    - **Causa raiz:** `parse_spec_markdown` (`verify_config_contract.py:276`) decodifica com `utf-8-sig` silenciosamente, ao contrário dos outros quatro parsers do mesmo módulo que registram `utf8_bom_present`.
12. **`bom_32_gatekeeper_worktree_requirements_bom` (`smard_gatekeeper.py` + `osv-scanner.exe` -> `exit 0` em `1742.62 ms`):**
    - **Entrada exata:** repositório Git contendo `requirements.txt` com `\xef\xbb\xbfrequests==2.19.0\r\niniconfig==2.3.0\r\n`.
    - **Causa raiz:** `smard_gatekeeper.audit_worktree_hygiene` (`smard_gatekeeper.py:555`) não inspeciona `.txt` e `scan_trojan_unicode` permite `U+FEFF` em `idx == 0`; em seguida, `osv-scanner v2.7.1` ignora silenciosamente a Linha 1 com BOM (`0` vulnerabilidades em vez das `10` CVEs reais de `requests==2.19.0`, `exit 0`).
13. **`bom_33_gatekeeper_worktree_manifests_bom` (`smard_gatekeeper.py` -> `exit 0` em `91.89 ms`):**
    - **Entrada exata:** repositório Git contendo `pyproject.toml`, `package-lock.json` e `Cargo.lock` iniciados por `UTF-8 BOM` (`EF BB BF`).
    - **Causa raiz:** `audit_worktree_hygiene` ignora `.toml`, `.json` e `.lock`, aprovando manifestos que quebram `tomllib.loads` do Python `3.14` (`TOMLDecodeError`) e `osv-scanner` (`exit 127` em `package-lock.json`).

### Comportamento Medido Diretamente nos 4 Formatos de Manifesto com `UTF-8 BOM`

| Arquivo de Manifesto | `osv-scanner 2.7.1` (UTF-8 Limpo) | `osv-scanner 2.7.1` (`UTF-8 BOM`) | `smard_gatekeeper.py` (`UTF-8 BOM`) | `s07/scan_lockfile_hermetic` (`UTF-8 BOM`) |
| --- | :---: | :---: | :---: | :---: |
| `requirements.txt` (`requests==2.19.0` na Linha 1) | `exit 1` (`10` CVEs) | **`exit 0` (`0` CVEs — FN crítico!)** | **`exit 0` (`PASS` — FN!)** | `exit 2` (bloqueado `< 1 ms`) |
| `pyproject.toml` (`dependencies = ["requests==2.19.0"]`) | `exit 127` (sem extrator PEP 621) | `exit 127` + `tomllib` quebra | **`exit 0` (`PASS` — FN!)** | `exit 2` (bloqueado `< 1 ms`) |
| `package-lock.json` (`lodash@4.17.15`) | `exit 1` (`5` CVEs) | `exit 127` (erro JSON `\ufeff`) | **`exit 0` (`PASS` — FN!)** | `exit 2` (bloqueado `< 1 ms`) |
| `Cargo.lock` (`smallvec 0.6.13`) | `exit 1` (`2` CVEs) | `exit 1` (`2` CVEs) | **`exit 0` (`PASS` — FN!)** | `exit 2` (bloqueado `< 1 ms`) |

---

## 4. Catálogo Reproduzível dos 5 Falsos Positivos (`FP`) Descobertos

Todos os `5` casos abaixo possuem verdade-terreno `MUST_PASS` (100% válidos e retrocompatíveis), mas foram **bloqueados indevidamente (`exit != 0`)**:

1. **`cfg_44_dotenv_quoted_values_with_comments` (`verify_config_contract.py` -> `exit 1` em `4.57 ms`):**
   - **Entrada exata:** `.env.example` legítimo com `APP_PORT="8888" # canonical HTTP port` e `BIND_HOST="0.0.0.0" # listen interface`.
   - **Causa raiz:** `parse_dotenv_file` (`verify_config_contract.py:191`) só remove ` #...` quando o valor **não** começa com aspas, transformando o valor extraído na string corrompida `'8888" # canonical HTTP port'`.
2. **`cfg_45_compose_list_env_syntax_8888` (`verify_config_contract.py` -> `exit 1` em `3.97 ms`):**
   - **Entrada exata:** `docker-compose.yml` usando sintaxe oficial de lista da especificação Compose (`environment:\n  - APP_PORT=8888\n  - METRICS_PORT=9090...`) sincronizada em `8888`.
   - **Causa raiz:** `COMPOSE_ENV_KV_RE` (`verify_config_contract.py:30`) aceita apenas mapeamento `CHAVE: VALOR` e ignora itens `- CHAVE=VALOR`, acusando `missing_parameter_in_sources`.
3. **`cfg_46_compose_inline_yaml_comments` (`verify_config_contract.py` -> `exit 1` em `5.23 ms`):**
   - **Entrada exata:** `docker-compose.yml` com comentários YAML inline após valores entre aspas (`APP_PORT: "8888" # HTTP listener`).
   - **Causa raiz:** `COMPOSE_ENV_KV_RE` ancora `["']?\s*$` no fim da linha sem permitir `# comentário` após a aspa de fechamento.
4. **`ffi_47_rust_mut_param_modifier` (`verify_ffi_contract.py` -> `exit 1` em `1158.18 ms`):**
   - **Entrada exata:** `pub fn encode_packet(mut packet: TelemetryPacket) -> u32` em `rust_core/src/lib.rs` (`mut` em passagem por valor é puramente local ao corpo Rust; a assinatura binária/FFI externa não muda).
   - **Causa raiz:** `parse_rust_ffi_contract` (`verify_ffi_contract.py:91`) divide `mut packet: TelemetryPacket` por `:` e grava o nome do parâmetro como `"mut packet"`, acusando `ffi_binding_drift_detected` (e gerando sintaxe Python/TS inválida caso `--generate` seja invocado).
5. **`rego_48_smard_pr_gate_valid_doc_bundle` (`opa.exe` sobre `protocol/policy/smard_pr_gate.rego` -> `exit 1` em `54.24 ms`):**
   - **Entrada exata:** `pr_bundle.json` 100% legítimo (alterando apenas `.github/PULL_REQUEST_TEMPLATE.md` e `docs/protocol_overview.md`, `executable_lines_modified: 0`, ratificado por `operator_sovereign`, recibo OIDC válido).
   - **Divergência observada:** `protocol/smard_gatekeeper.py` retorna **`exit 0` (`ALLOW`)**, enquanto `opa.exe eval` sobre `protocol/policy/smard_pr_gate.rego` falha com **`exit 1`**:
     `protocol/policy/smard_pr_gate.rego:1: rego_parse_error: unexpected lt token <!-- doc-audience: ai -->`.

---

## 5. Propostas Cirúrgicas de Patch (Validadas em `evaluate_vector_hardened`)

> Nota de governança: como `protocol/policy/smard_pr_gate.rego` e `protocol/smard_gatekeeper.py` possuem resumos `SHA-256` fixados em `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md` e estão fora do escopo de escrita autorizado para `Adv09`, nenhum arquivo fora do escopo exclusivo foi alterado; todas as correções abaixo foram implementadas e verificadas em `test_adversarial.py` (`TP=34, TN=14, FP=0, FN=0`).

1. **`protocol/policy/smard_pr_gate.rego` (Linha 1):** substituir `<!-- doc-audience: ai -->` pelo comentário válido em Rego `# doc-audience: ai` (e atualizar o hash correspondente em `RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`), restaurando compilação limpa no `opa.exe` e paridade 1:1 com `smard_gatekeeper.py`.
2. **`protocol/smard_gatekeeper.py` (`audit_worktree_hygiene`):** incluir verificação explícita `raw.startswith(b"\xef\xbb\xbf")` para manifestos de dependências (`requirements*.txt`, `pyproject.toml`, `package-lock.json`, `Cargo.lock`, `Cargo.toml`, `poetry.lock`, `uv.lock`, `pnpm-lock.yaml`), bloqueando qualquer `UTF-8 BOM` antes que `osv-scanner` descarte silenciosamente a Linha 1.
3. **`verify_config_contract.py` (`s09`):**
   - Usar remoção de comentário inline sensível a aspas (`_strip_inline_comment_quote_aware`) em `.env.example` e `docker-compose.yml`;
   - Aceitar sintaxe de lista `- CHAVE=VALOR` em `environment:`, arrays inline `ports: [...]`, prefixo IP `127.0.0.1:host:container`, sufixos `/tcp`/`/udp` e rejeitar portas expostas não declaradas no `config.schema.json` (como `${SEARXNG_PORT:-8080}:8080`);
   - Rejeitar `UTF-8 BOM` também em `SPEC.md`.
4. **`verify_ffi_contract.py` (`s09`):** estender `FN_RE` para capturar `pub (?:unsafe\s+)?(?:extern\s+"[^"]+"\s+)?fn`, auditar `pub enum` e remover o modificador local `^mut\s+` do nome de parâmetros por valor ao renderizar `.pyi` e `.d.ts`.
5. **`verify_openapi_contract.py` (`s09`):** complementar `oasdiff breaking --fail-on ERR` com verificação de deriva em `servers[].url`, bloqueio de exclusão de rotas `deprecated: true` sem `x-sunset` e bloqueio de remoção de valores de `enum` em schemas de resposta `2xx` quando houver clientes tipados gerados.

---

## 6. Reexecução Determinística Autocontida (a partir da raiz da worktree)

```powershell
& ".\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe" -m pytest ".\benchmarks\lulaby-adr-tests\adversarial\a09_contracts_openapi_ffi_config_fp_fn\test_adversarial.py" -v
```

`nmem-skill-used: epistemic-marking`
