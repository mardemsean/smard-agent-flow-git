# Relatório Empírico de Substituição (Rep10) — Comparativo de Portões de Contratos OpenAPI e Contratos Tipados Multi-Linguagem (`openapi-changes`, `optic` e `buf` vs `oasdiff v1.41.0`)

- **Identificador da rodada:** `rep-10-contracts-shootout`
- **Pasta autocontida da bateria:** `benchmarks/lulaby-adr-tests/replacements/r10_contracts_openapichanges_buf_vs_oasdiff/test_replacement.py`
- **Métricas estruturadas (JSON):** `benchmarks/lulaby-adr-tests/metrics/rep-10-contracts-shootout.json`
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 15:39 BRT`
- **Ambiente medido:** Windows 11 NTFS (`10.0.26300`), Python `3.14.7`, `pytest 9.2.0`, Node.js `v26.12.1`
- **Execução dupla de determinismo (`pytest`):**
  - **Rodada 1 (com exportação de métricas JSON):** `47 passed` em `24480 ms` (`25072.17 ms` no ciclo do wrapper `--write-metrics`)
  - **Rodada 2 (verificação independente de paridade):** `47 passed` em `52300 ms` — **paridade 47/47 item a item (100%)**
- **Integridade do protocolo canônico:** `OK_PROTOCOL_DIGESTS_VERIFIED` (`protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly`, código de saída `0`)

---

## 1. Bloco de Marcação Epistêmica e Proveniência

- **Estatuto das declarações:**
  - **Medição direta:** códigos de saída, classificações `(TP, TN, FP, FN)`, precisões, sensibilidades (`recall`), pontuações `F1`, latências em milissegundos (`ms`), tamanhos de binário e resumos `SHA-256` obtidos em execução real dos executáveis oficiais no Windows 11 NTFS.
  - **Observação:** análise do comportamento de linha de comando (`openapi-changes report` retornando código `0` mesmo com quebras; `oasdiff` travando ao abrir o dispositivo reservado `CON`; `optic` falhando na inicialização em Node 26 por conflito `ajv@8.20.0` vs `ajv-errors@3.0.0`; `verify_openapi_contract.py` da Suíte 09 bloqueando `$ref` local válido devido a `--allow-external-refs=false`).
  - **Dedução:** demonstração de que nenhum substituto OpenAPI isolado supera o motor direcional `oasdiff v1.41.0` em OpenAPI 3.1 sem introduzir falsos positivos ou falsos negativos, e de que `buf breaking` resolve contratos RPC/IPC Protobuf mas não substitui auditoria de FFI em processo (`Rust PyO3/NAPI`).
  - **Proposta:** adoção do **Portão OpenAPI Composto Endurecido** (mantendo `oasdiff v1.41.0` como motor primário + pré-voo Windows NTFS/UTF-16/SSRF + 4 guardas estruturais de documento/SDK) e composição opcional de `bufbuild/buf v1.75.0` exclusivamente para fronteiras Protobuf/gRPC.
- **Autoridade da fonte:** Primária direta (binários oficiais executados em `.bench-tools/r10/` sem simulação ou mocks).
- **Modo inferencial:** Dedutivo e experimental comparativo sob condições idênticas (mesmos arquivos temporários, mesma verdade-terreno e mesmas armadilhas Windows 11).
- **Força de suporte:** Muito alta.
- **Estado de verificação:** **Corroborado em execução local** (duas rodadas completas de `pytest` com paridade integral 47/47).
- **Corroboração independente:** confronto direto entre `oasdiff.exe v1.41.0` (bruto e encapsulado em `s09`), `openapi-changes.exe v0.4.4`, `@useoptic/optic v1.0.9` (não pinado e pinado), `buf.exe v1.75.0` e `verify_ffi_contract.py` (`s09`).
- **Anomalias críticas registradas:**
  1. `s09_baseline_oasdiff_wrapper` (`verify_openapi_contract.py`) impõe `--allow-external-refs=false` de forma fixa: isso gera **1 Falso Positivo (`FP`)** em `win_04_oas31_exact_case_local_ref_compatible` (rejeita `$ref: "./schemas/Order.yaml"` com caixa exata e válido, código `123`) e produz apenas um `TP` incidental em `win_01` (bloqueia por proibir qualquer `$ref` externo, não por inspecionar caixa NTFS).
  2. `pb33f/openapi-changes v0.4.4` (`summary -b -n -p`) apresenta **2 Falsos Positivos (`FP`)** em anulabilidade direcional do OpenAPI 3.1 (`type: ["string", "null"]`) e **1 Falso Negativo (`FN`)** em ampliação de `anyOf` em resposta `200`, além de `openapi-changes report` retornar `exit 0` mesmo com `breakingChanges: 1`.
  3. `opticdev/optic v1.0.9` foi arquivado somente-leitura em janeiro de 2026, quebra no boot padrão no Node `v26.12.1` (`SyntaxError` em `ajv`) e, mesmo com `ajv@8.12.0` pinado, rejeita o campo padrão `jsonSchemaDialect` do OpenAPI 3.1 (`4 FP` e `2 FN` em 8 vetores amostrados, latência média `6637.12 ms`).

---

## 2. Inventário Verificado dos Candidatos Open-Source (2025–2026, Windows 11)

| Candidato | Versão Executada | Último Release / Status | Licença SPDX | Binário Nativo Windows x64 | Caminho Isolado / Tamanho / SHA-256 | Papel no Shootout |
| --- | --- | --- | --- | :---: | --- | --- |
| **`oasdiff/oasdiff`** | `oasdiff version 1.41.0` | `v1.41.0` (`2026-11-25`, ativo) | `Apache-2.0` | Sim (Go) | `.bench-tools/r10/oasdiff.exe` (`20.204.032 B`, `51c08378ab6c37f0fc6299c55d94091261a491b4083a6c8e921ce2733d5bf97a`) | Linha de base (`s09`/`Adv09`) e motor primário do Portão Composto |
| **`pb33f/openapi-changes`** | `0.4.4` (`libopenapi v0.43.1`) | `v0.4.4` (`2026-11-19`, ativo) | `Apache-2.0` (CLI) / `MIT` (`libopenapi`) | Sim (Go) | `.bench-tools/r10/openapi-changes.exe` (`59.531.264 B`, `13d855f92ceb4e8f78e18554b6c3f27c4dd2afba00d7c70cbcc03f5b6f729129`) | Principal candidato substituto para diff OpenAPI 3.0 / 3.1 |
| **`opticdev/optic`** | `1.0.9` (`@useoptic/optic`) | `v1.0.9` (`2025-08-10`, **arquivado em jan/2026**) | `MIT` | Não (Node.js + 629 pacotes npm) | `.bench-tools/r10/optic/` e `.bench-tools/r10/optic_pinned/` | Candidato substituto OpenAPI avaliado em modo padrão e pinado (`ajv@8.12.0`) |
| **`bufbuild/buf`** | `1.75.0` (`buf breaking`) | `v1.75.0` (`2026-10-22`, ativo) | `Apache-2.0` | Sim (Go) | `.bench-tools/r10/buf.exe` (`47.835.648 B`, `de35b288e7962ac72aefee5048aff80551a4f0e6ac865a21f838693461ac8b8d`) | Candidato para contratos tipados multi-linguagem (Protobuf/RPC) vs fronteira FFI `s09` |
| **`schemathesis/schemathesis`** | `v4.34.4` (referência de catálogo) | `v4.34.4` (`2026-11-27`, ativo) | `MIT` | Python CLI | Não substitui diff estático spec-para-spec | Ortogonal: fuzzing HTTP/ASGI baseado em propriedades em tempo de execução |

---

## 3. Confronto OpenAPI Sob Condições Idênticas (32 Vetores: OpenAPI 3.0, OpenAPI 3.1 e Windows 11 NTFS)

A bateria testa **32 vetores parametrizados** com verdade-terreno explícita (`21 MUST_BLOCK` e `11 MUST_PASS`):
- **18 vetores OpenAPI 3.0** derivados de `s09` e `Adv09` (`oas_01` a `oas_12` bloqueantes + `oas_35` a `oas_40` compatíveis, incluindo `UTF-16LE BOM`, `UTF-8 BOM + CRLF`, emoji ZWJ, `servers[0].url` porta `8888 -> 8080`, remoção de endpoint `deprecated` sem `x-sunset` e remoção de valor de enum em resposta `200`).
- **10 vetores OpenAPI 3.1 sutis** (`oas31_01` a `oas31_10`): mutação de `jsonSchemaDialect`, matrizes de tipo `type: ["string", "null"]` em requisição, parâmetro e resposta (direcionalidade covariante vs contravariante), `$ref` aninhado em `oneOf`, ampliação de `anyOf` em resposta e adições compatíveis de ramo `null`.
- **4 armadilhas específicas do Windows 11 / NTFS** (`win_01` a `win_04`): divergência de caixa em `$ref` local (`./schemas/order.yaml` vs `./schemas/Order.yaml` no disco), fluxo alternativo de dados NTFS (`host_spec.yaml:hidden_contract.yaml`), OpenAPI 3.1 com `UTF-8 BOM + CRLF` e `$ref` local modular com caixa exata (`./schemas/Order.yaml`).

### 3.1. Matriz Comparativa Consolidada (`32` Vetores OpenAPI + Amostra de `8` Vetores do Optic)

| Ferramenta / Arquitetura | Vetores (`N`) | `TP` | `TN` | `FP` | `FN` | Precisão | Recall | F1 | Latência Média (`ms`) | Latência Mediana (`ms`) | Latência Total (`ms`) | Custo Operacional no Windows 11 |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| **`oasdiff v1.41.0` bruto** (`--fail-on ERR`, padrões de CLI) | `32` | `14` | `11` | `0` | `7` | `1.0000` | `0.6667` | `0.8000` | `56.48 ms` | `55.45 ms` | `1807.30 ms` | Baixo (1 executável Go `20 MB`), porém vulnerável a UTF-16LE, NTFS case-folding, ADS `:stream` e travamento em `CON` |
| **`s09` linha de base** (`verify_openapi_contract.py`, `--allow-external-refs=false`) | `32` | `16` | `10` | `1` | `5` | `0.9412` | `0.7619` | `0.8421` | `53.30 ms` | `54.17 ms` | `1705.52 ms` | Baixo; barra UTF-16LE (`0.28 ms`), mas bloqueia `$ref` local legítimo (`win_04` -> `FP`) e perde `oas_06/09/10`, `oas31_01` e ADS (`win_02`) |
| **`pb33f/openapi-changes v0.4.4`** (`summary -b -n -p`) | `32` | `17` | `9` | `2` | `4` | `0.8947` | `0.8095` | `0.8500` | `79.41 ms` | `76.15 ms` | `2541.26 ms` | Baixo-médio (1 executável Go `59.5 MB`); cobre `servers`, `jsonSchemaDialect`, `deprecated` e enum de resposta, mas gera `2 FP` em nullability direcional 3.1 e `4 FN` (`oas_11`, `oas31_07`, `win_01`, `win_02`) |
| **`opticdev/optic v1.0.9` pinado** (`ajv@8.12.0`, amostra de `8` vetores) | `8` | `2` | `0` | `4` | `2` | `0.3333` | `0.5000` | `0.4000` | `6637.12 ms` | `6289.44 ms` | `53096.94 ms` | **Inviável:** projeto arquivado, exige Node.js + 629 pacotes + patch manual de `ajv`, ~120x mais lento que Go e rejeita OpenAPI 3.1 (`jsonSchemaDialect`) |
| **Portão OpenAPI Composto Endurecido** (`oasdiff v1.41.0` + pré-voo Windows + guardas) | `32` | **`21`** | **`11`** | **`0`** | **`0`** | **`1.0000`** | **`1.0000`** | **`1.0000`** | **`52.10 ms`** | **`54.29 ms`** | **`1667.15 ms`** | **Ótimo:** 1 executável Go (`20 MB`) + ~90 linhas Python stdlib; 0 FP, 0 FN e mais rápido no agregado por rejeitar `UTF-16LE`, `NTFS case` e `ADS` em `<= 1.02 ms` antes do subprocesso |

### 3.2. Análise Cirúrgica das Divergências (Onde Cada Motor Venceu ou Falhou)

| Vetor (`case_id`) | Verdade | `oasdiff` bruto | `s09` base | `openapi-changes` | Composto Endurecido | Causa Raiz Medida |
| --- | :---: | :---: | :---: | :---: | :---: | --- |
| `oas_06_remove_resp_200_enum_val` | `MUST_BLOCK` | `FN` (`57.29 ms`) | `FN` (`53.29 ms`) | `TP` (`76.14 ms`) | `TP` (`61.74 ms`) | `oasdiff` trata remoção de valor em enum de resposta como covariante; SDKs gerados quebram em compilação. Guarda estrutural fecha a brecha. |
| `oas_09_remove_deprecated_endpoint_no_sunset` | `MUST_BLOCK` | `FN` (`57.92 ms`) | `FN` (`58.14 ms`) | `TP` (`80.95 ms`) | `TP` (`67.61 ms`) | `oasdiff` exige ausência de `deprecated: true` para emitir `ERR`. Guarda exige `x-sunset:` antes de apagar rota. |
| `oas_10_server_url_port_8888_to_8080` | `MUST_BLOCK` | `FN` (`58.91 ms`) | `FN` (`57.50 ms`) | `TP` (`87.64 ms`) | `TP` (`71.81 ms`) | `oasdiff` ignora o bloco raiz `servers[].url` (exatamente a classe do incidente `8080 vs 8888`). |
| `oas_11_utf16le_bom_spec` | `MUST_BLOCK` | `FN` (`68.64 ms`) | `TP` (`0.28 ms`) | `FN` (`100.06 ms`) | `TP` (`0.28 ms`) | Ambos os CLIs Go decodificam silenciosamente `UTF-16LE BOM` (`FF FE`), mascarando arquivo que quebra consumidores Python/Node/Rust. |
| `oas31_01_dialect_changed` | `MUST_BLOCK` | `FN` (`58.18 ms`) | `FN` (`52.31 ms`) | `TP` (`73.17 ms`) | `TP` (`52.50 ms`) | `oasdiff` não compara o campo raiz `jsonSchemaDialect` do OpenAPI 3.1. |
| `oas31_07_resp_anyof_widen_type` | `MUST_BLOCK` | `TP` (`53.71 ms`) | `TP` (`55.40 ms`) | **`FN`** (`70.37 ms`) | `TP` (`57.40 ms`) | Adicionar `boolean` ao `anyOf` de resposta `200` quebra desserializadores existentes; `openapi-changes` classifica como não-quebrador (`exit 0`). |
| `oas31_08_compat_req_type_arr_add_null` | `MUST_PASS` | `TN` (`51.20 ms`) | `TN` (`50.39 ms`) | **`FP`** (`71.77 ms`) | `TN` (`64.36 ms`) | Ampliar requisição `string -> ["string", "null"]` é retrocompatível; `openapi-changes` dispara bloqueio indevido (`exit 1`). |
| `oas31_10_compat_resp_type_arr_remove_null` | `MUST_PASS` | `TN` (`60.86 ms`) | `TN` (`57.39 ms`) | **`FP`** (`76.84 ms`) | `TN` (`53.10 ms`) | Restringir resposta `["string", "null"] -> string` é retrocompatível; `openapi-changes` dispara bloqueio indevido (`exit 1`). |
| `win_01_ntfs_case_mismatch_local_ref` | `MUST_BLOCK` | `FN` (`53.45 ms`) | `TP*` (`44.93 ms`) | `FN` (`66.17 ms`) | `TP` (`1.02 ms`) | No Windows NTFS, `./schemas/order.yaml` abre `./schemas/Order.yaml` silenciosamente (quebra no Linux CI). `s09` só bloqueia incidentalmente (`rc=123`) por banir todo `$ref` externo; o Composto audita caixa exata via `os.listdir` em `1.02 ms`. |
| `win_02_ntfs_ads_alternate_stream_path` | `MUST_BLOCK` | `FN` (`50.39 ms`) | `FN` (`53.72 ms`) | `FN` (`75.70 ms`) | `TP` (`0.03 ms`) | Todos os CLIs leem `host_spec.yaml:hidden_contract.yaml` como arquivo normal; pré-voo de higiene de caminho bloqueia ADS (`:` fora da letra de unidade) em `0.03 ms`. |
| `win_04_oas31_exact_case_local_ref_compatible` | `MUST_PASS` | `TN` (`50.39 ms`) | **`FP`** (`61.89 ms`) | `TN` (`98.44 ms`) | `TN` (`58.55 ms`) | `s09` falha com `rc=123` (`disallowed external reference`) em especificação modular válida. O Composto bloqueia `$ref` remoto (`http/https/file://` contra SSRF), valida caixa exata local no NTFS e habilita `--allow-external-refs=true` somente após verificação. |

### 3.3. Armadilhas Adicionais Comprovadas Empiricamente (`test_02`, `test_03`, `test_04`)

1. **Armadilha de CLI no `pb33f/openapi-changes report` (`test_02`):** executar `openapi-changes report -b -n --reproducible` sobre `oas31_01_dialect_changed` produz JSON com `"breakingChanges": 1`, mas retorna **`exit 0`** (equivalente à armadilha do `oasdiff` sem `--fail-on ERR`). Apenas o subcomando `summary -b` retorna `exit 1`.
2. **Travamento por dispositivo reservado Win32 `CON` (`test_03`):** passar o caminho `CON` para `oasdiff.exe breaking` trava o processo aguardando leitura de console (`subprocess.TimeoutExpired` confirmado em `1200 ms`). O Portão Composto intercepta nomes reservados Win32 (`CON`, `PRN`, `AUX`, `NUL`, `COM1–9`, `LPT1–9`) em `< 25 ms` com `exit 2` (`win32_reserved_device_forbidden:CON`) sem tocar no kernel.
3. **Colapso operacional do `opticdev/optic v1.0.9` (`test_04`):**
   - Instalação padrão (`npm install @useoptic/optic@1.0.9`) sem pinagem falha no próprio `optic --version` (`exit 1`, `SyntaxError: Unexpected token ':'` em `ajv/dist/compile/index.js:120` no Node `v26.12.1`).
   - Mesmo com `overrides` manual (`ajv@8.12.0`), o binário rejeita OpenAPI 3.1 válido com `jsonSchemaDialect` (`must NOT have additional properties`, `FP` em `oas31_08`, `oas31_09`, `win_03` e `oas_38`), deixa passar `oas_06` e `oas_10` (`2 FN`), e consome de `4532.24 ms` a `9887.57 ms` por execução.

---

## 4. Avaliação Empírica de `bufbuild/buf v1.75.0` (`buf breaking`) para Contratos Tipados Multi-Linguagem

Para investigar se `buf breaking` substitui ou complementa a fronteira multi-linguagem da Suíte 09 (`Rust <-> TypeScript .d.ts / Python .pyi`), executamos `buf.exe v1.75.0` (`breaking --against --error-format json`, regra `FILE`) em **10 vetores Protobuf (`6 MUST_BLOCK` e `4 MUST_PASS`)** mais um teste de fronteira direta sobre o projeto Rust FFI da Suíte 09 (`test_06`):

| Vetor (`buf_01`–`buf_10`) | Verdade | Código de Saída | Classe | Latência (`ms`) | Cenário Auditado |
| --- | :---: | :---: | :---: | :---: | --- |
| `buf_01_u32_to_string` | `MUST_BLOCK` | `100` | `TP` | `474.66 ms` | Mutação de tipo `uint32 -> string` em `TelemetryPacket.sequence_id` |
| `buf_02_remove_enum_value` | `MUST_BLOCK` | `100` | `TP` | `815.38 ms` | Remoção de `ORDER_STATUS_CANCELLED` (`ENUM_VALUE_NO_DELETE`) |
| `buf_03_remove_rpc_method` | `MUST_BLOCK` | `100` | `TP` | `256.48 ms` | Remoção do método `rpc GetOrder` em `OrderService` |
| `buf_04_rename_field_json_source_break` | `MUST_BLOCK` | `100` | `TP` | `589.55 ms` | Renomeação `sequence_id -> seq_num` (quebra JSON/código-fonte) |
| `buf_05_change_field_wire_number` | `MUST_BLOCK` | `100` | `TP` | `265.06 ms` | Troca de número de fio `1 -> 9` (corrupção de serialização) |
| `buf_06_utf16le_bom_proto` | `MUST_BLOCK` | `100` | `TP` | `203.36 ms` | Contrato `.proto` salvo com `UTF-16LE BOM` rejeitado nativamente pelo lexer |
| `buf_07_add_optional_field` | `MUST_PASS` | `0` | `TN` | `280.71 ms` | Adição retrocompatível de campo `receipt_url = 4` |
| `buf_08_add_enum_value` | `MUST_PASS` | `0` | `TN` | `407.65 ms` | Adição retrocompatível de valor de enum `ORDER_STATUS_REFUNDED = 4` |
| `buf_09_utf8_bom_and_crlf` | `MUST_PASS` | `0` | `TN` | `783.14 ms` | Contrato `.proto` idêntico salvo com `UTF-8 BOM + CRLF` |
| `buf_10_comments_and_whitespace` | `MUST_PASS` | `0` | `TN` | `1093.09 ms` | Adição de comentários e linhas em branco |

- **Consolidado `buf breaking` (`10` vetores):** **`TP=6, TN=4, FP=0, FN=0`** (Precisão `1.0000`, Recall `1.0000`, F1 `1.0000`), latência média **`516.91 ms`**, mediana **`474.66 ms`**, total `5169.08 ms`.
- **Fronteira estrutural provada (`test_06_buf_cannot_audit_inprocess_rust_pyo3_napi_ffi_boundary`):** ao aplicar mutação destrutiva `sequence_id: u32 -> String` diretamente no projeto Rust FFI da Suíte 09 (sem arquivos `.proto`), `buf breaking` não possui alvos Protobuf para auditar, enquanto `verify_ffi_contract.py` bloqueia deterministicamente com `returncode = 1` (`ffi_binding_drift_detected`). Logo, **`buf` compõe para fronteiras RPC/IPC Protobuf, mas não substitui o verificador FFI em processo (`PyO3`/`NAPI`)**.

---

## 5. Veredito Arquitetural Objetivo e Recomendações de Promoção ao Protocolo

| Superfície de Contrato | Decisão | Justificativa Empírica |
| --- | --- | --- |
| **Contratos HTTP / OpenAPI 3.0 e 3.1** | **MANTER `oasdiff v1.41.0` COM GUARDA ENDURECIDA (COMPOR)** — *não substituir por `openapi-changes` nem `optic`* | `oasdiff v1.41.0` possui a melhor semântica direcional de tipos/anulabilidade em OpenAPI 3.1 (`0 FP` nos 32 vetores) e menor latência (`~52–56 ms`). Envolvido pelo Portão Composto Endurecido (pré-voo Windows NTFS/ADS/`CON`/UTF-16/bloqueio de `$ref` remoto `http(s)/file://` + guardas de `jsonSchemaDialect`, `servers[].url`, `x-sunset` e enum de resposta), atinge **`32/32` (`TP=21, TN=11, FP=0, FN=0`) em `52.10 ms` médios**, superando tanto `s09` puro (`1 FP, 5 FN`) quanto `pb33f/openapi-changes v0.4.4` (`2 FP, 4 FN`, `79.41 ms`). |
| **`pb33f/openapi-changes v0.4.4`** | **COMPLEMENTO OPCIONAL (RELATÓRIO VISUAL / HISTÓRICO GIT)** | Excelente para resumos visuais HTML/terminal de mudanças documentais, mas **não recomendado como portão bloqueante único** em OpenAPI 3.1 pelos `2 FP` em `type: ["string", "null"]` e `1 FN` em `anyOf` de resposta, além da armadilha `report -> exit 0`. |
| **`opticdev/optic v1.0.9`** | **REJEITAR / DESQUALIFICAR** | Arquivado em janeiro de 2026, quebra no boot em Node 26 sem patch de `ajv`, rejeita `jsonSchemaDialect` (4 FP em 8 vetores) e tem latência `> 6000 ms` (~120x mais lento que os binários Go). |
| **Contratos RPC / IPC Multi-Linguagem (`.proto`)** | **COMPOR COM `bufbuild/buf v1.75.0` (`buf breaking`)** | Resultado perfeito nos 10 vetores Protobuf (`TP=6, TN=4, FP=0, FN=0`, rejeição nativa de `UTF-16LE` e tolerância a `UTF-8 BOM + CRLF`), cobrindo serviços gRPC/Protobuf em `Apache-2.0`. |
| **Fronteira FFI In-Process (`Rust <-> PyO3/NAPI`)** | **MANTER `verify_ffi_contract.py` ENDURECIDO (`Adv09`/`Conv09`)** | `buf` não inspeciona ABI Rust nem stubs `.pyi`/`.d.ts`; a validação determinística de frescor de bindings permanece obrigatória para bibliotecas nativas em processo. |

### O que promover ao protocolo em fase de integração
1. **Promover o Portão OpenAPI Composto Endurecido** substituindo o wrapper rígido `--allow-external-refs=false` de `s09` por: (a) rejeição de ADS `:stream` e dispositivos reservados Win32 (`CON`/`NUL`), (b) bloqueio de `UTF-16` / byte `NUL`, (c) bloqueio de `$ref` remoto (`http://`, `https://`, `file://`), (d) verificação de caixa exata no NTFS para `$ref` local com ativação segura de `--allow-external-refs=true` somente quando validado, (e) `oasdiff v1.41.0 --fail-on ERR`, e (f) guardas estruturais de `jsonSchemaDialect`, `servers[].url`, remoção de rota `deprecated` sem `x-sunset` e remoção de valor de enum em resposta.
2. **Adotar `bufbuild/buf v1.75.0` (`buf breaking --against`)** como portão obrigatório sempre que o repositório declarar contratos `.proto`, mantendo `verify_ffi_contract.py` (com os patches de `pub extern "C" fn`, `pub unsafe fn` e `pub enum`) para FFI em processo.

---

## 6. Reexecução Determinística

A partir da raiz `benchmarks/lulaby-adr-tests`:

```powershell
.\.venv\Scripts\python.exe -m pytest replacements/r10_contracts_openapichanges_buf_vs_oasdiff/test_replacement.py -v
```

Para executar a bateria e regenerar `metrics/rep-10-contracts-shootout.json`:

```powershell
.\.venv\Scripts\python.exe replacements/r10_contracts_openapichanges_buf_vs_oasdiff/test_replacement.py --write-metrics metrics/rep-10-contracts-shootout.json
```
