# Relatório Técnico Empírico — Suíte 09: Contratos Entre Serviços, Fronteiras FFI Multi-Linguagem, Deriva de Configuração e Despacho Dinâmico

- **Identificador da suíte:** `s09_cross_lang_contracts_ffi_config`
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 09:08 BRT`
- **Ambiente medido:** Windows 11 (sistema de arquivos NTFS), PowerShell 7.6.10, Python `3.14.7`, `pytest 9.2.0`, `rustc 1.97.1 (8bab26f4f 2026-07-14)`, Node.js `v26.12.1`, TypeScript `7.0.2`, Pyright `1.1.414` e `tufin/oasdiff 1.41.0`
- **Bateria reproduzível:** `benchmarks/lulaby-adr-tests/suites/s09_cross_lang_contracts_ffi_config/test_suite.py` (`17 passed` em `14330 ms` na sessão `pytest` isolada; ciclo completo com exportação de métricas em `15369.52 ms`)
- **Métricas estruturadas:** `benchmarks/lulaby-adr-tests/metrics/09-cross-lang-contracts-ffi-config.json`

---

## 1. Trilha Epistêmica e Estado de Verificação

- **Premissa crítica:** Validadores estáticos isolados por linguagem (`rustc`, `tsc --noEmit`, `pyright`, linters Python ou `oasdiff` sem limiar explícito de falha) deixam passar quebras reais em fronteiras entre serviços HTTP, ligações nativas FFI, arquivos operacionais (`SPEC.md`, `docker-compose.yml`, `.env.example`, `config.py`) e importações dinâmicas em tempo de execução no Python 3.14.
- **Fonte recuperável:** Binários executados localmente em `benchmarks/lulaby-adr-tests/.bench-tools/s09/` (`oasdiff.exe` `v1.41.0`, SHA-256 do pacote oficial `oasdiff_1.41.0_windows_amd64.tar.gz`: `dcacaa482ba2e5a783c7e5c7682a96e1d0d65180a897fc66f13e66dc814a7a83`; `tsc.cmd` `7.0.2`; `pyright.cmd` `1.1.414`) e código versionado em `benchmarks/lulaby-adr-tests/suites/s09_cross_lang_contracts_ffi_config/`.
- **Status da declaração:** Medição direta.
- **Autoridade da fonte:** Primária direta (execução real dos compiladores e binários oficiais sem simulação).
- **Modo inferencial:** Dedutivo e experimental por falsificação adversarial.
- **Força de suporte:** Muito alta.
- **Estado de verificação:** Corroborado em execução local (duas hipóteses ingênuas de ferramentas isoladas foram explicitamente marcadas como **Refutado em execução local**, conforme detalhado nas seções 2 e 5).
- **Corroboração independente:** Confronto cruzado entre compilador Rust (`rustc 1.97.1`), verificador de diferenças Git (`git diff --no-index --exit-code`), compilador TypeScript (`tsc 7.0.2`), verificador de tipos Python (`pyright 1.1.414`), analisador OpenAPI (`oasdiff 1.41.0`) e ganchos de auditoria PEP 578 do CPython `3.14.7`.
- **Tentativa de refutação:** Injeção deliberada de omissão de flag `--fail-on`, arquivos YAML em UTF-16LE BOM e CRLF + UTF-8 BOM, mutação `u32 -> String` com e sem regeneração de `.pyi`/`.d.ts`, dessincronização `8080 vs 8888` entre `SPEC.md` e `docker-compose.yml`, importação de módulo-folha não cacheado, importação de módulo da biblioteca padrão já cacheado em `sys.modules` (`subprocess`) e falsificação de caixa alta (`TAX_BR.py`) em NTFS.
- **Anomalias observadas:**
  1. `oasdiff breaking` `v1.41.0` sem `--fail-on ERR` imprime os erros de quebra na saída padrão mas retorna código de saída `0` (`41.73 ms`).
  2. No CPython `3.14.7`, `importlib.import_module()` chama `_bootstrap._gcd_import()` diretamente sem acionar o evento PEP 578 `event == "import"` em módulos-folha sem `import` interno, e retorna imediatamente de `sys.modules` sem emitir **nenhum** evento PEP 578 quando o módulo alvo (como `subprocess` ou `os`) já está em cache na memória.
- **Veredito operacional:** Os quatro portões construídos na Suíte 09 bloqueiam deterministicamente (`código de saída != 0`) todas as mutações destrutivas e armadilhas de Windows 11 testadas, preservando aprovação limpa (`código de saída 0`) para evoluções compatíveis.

---

## 2. Ponto Cego 1 — Quebra de Contrato HTTP/OpenAPI entre Serviços (`tufin/oasdiff v1.41.0`)

O verificador `verify_openapi_contract.py` encapsula o binário oficial Windows `oasdiff.exe` (`oasdiff version 1.41.0`) exigindo `--fail-on ERR --allow-external-refs=false -f json` e pré-validando anomalias binárias/UTF-16 antes da leitura por consumidores heterogêneos.

| Cenário Executado | Comando / Modo | Código de Saída | Latência (`ms`) | Diagnósticos Observados | Estado Epistêmico |
| --- | --- | :---: | :---: | --- | --- |
| **Positivo (compatível):** adição de campo opcional `receipt_url` na resposta e query opcional `include_receipt` | `verify_openapi_contract.py` (`--fail-on ERR`) | `0` | `43.49 ms` | `0` quebras detectadas | Medição direta — Corroborado em execução local |
| **Negativo (destrutivo A):** remoção da propriedade obrigatória `total_cents` em `OrderResponse` (`POST` e `GET`) | `verify_openapi_contract.py` (`--fail-on ERR`) | `1` | `45.67 ms` | `2x response-required-property-removed` | Medição direta — Corroborado em execução local |
| **Negativo (destrutivo B):** troca de tipo `total_cents` (`integer -> string`) + novo campo obrigatório `idempotency_key` no request | `verify_openapi_contract.py` (`--fail-on ERR`) | `1` | `46.07 ms` | `new-required-request-property`, `2x response-property-type-changed` | Medição direta — Corroborado em execução local |
| **Armadilha de CLI:** execução de `oasdiff breaking` **sem** `--fail-on ERR` sobre contrato destrutivo B | `oasdiff breaking` puro (sem `--fail-on`) | `0` | `41.73 ms` | Reporta `3` erros mas aprova o pipeline (`exit 0`) | Hipótese ingênua de bloqueio automático: **Refutado em execução local** |
| **Caso-limite Windows (CRLF + UTF-8 BOM):** especificação compatível gravada com `EF BB BF` e `\r\n` | `verify_openapi_contract.py` (`--fail-on ERR`) | `0` | `< 50 ms` | Parser YAML em Go absorve UTF-8 BOM e CRLF sem falso positivo | Medição direta — Corroborado em execução local |
| **Caso-limite Windows (UTF-16LE BOM):** arquivo gravado no padrão `Out-File` do PowerShell legado (`FF FE`) | `oasdiff` puro vs `verify_openapi_contract.py` | `0` vs `2` | `< 50 ms` | `oasdiff` puro aceita UTF-16LE (`0`), mas `verify_openapi_contract.py` bloqueia (`exit 2`, `utf16_bom_detected`) evitando quebra em clientes Python/Node | Medição direta — Corroborado em execução local |

---

## 3. Ponto Cego 2 — Deriva FFI Multi-Linguagem (Rust ↔ TypeScript `.d.ts` / Python `.pyi`)

O verificador `verify_ffi_contract.py` extrai deterministicamente structs e funções públicas de `rust_core/src/lib.rs`, calcula o resumo criptográfico SHA-256 da assinatura canônica, gera `bindings/rust_core.pyi` e `bindings/rust_core.d.ts` em UTF-8 LF estrito e executa quatro estágios em sequência:
1. Compilação real da biblioteca Rust com `rustc 1.97.1 --crate-type lib --edition 2021`;
2. Re-renderização limpa dos bindings comparada via `git -c core.autocrlf=false diff --no-index --exit-code` + inspeção de bytes contra UTF-8 BOM e CRLF;
3. Checagem estrita do consumidor TypeScript (`consumers/consumer.ts`) com `tsc 7.0.2 --noEmit`;
4. Checagem estrita do consumidor Python (`consumers/consumer.py`) com `pyright 1.1.414`.

| Cenário Executado | `rustc` | Freshness (`git diff`) | `tsc --noEmit` | `pyright` | Saída Global | Latência Total (`ms`) | Estado Epistêmico |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | --- |
| **Positivo (alinhado):** `sequence_id: u32` em Rust, `number` em `.d.ts`, `int` em `.pyi` e consumidores alinhados | `0` (`118.62 ms`) | `0` (`73.11 ms`) | `0` (`364.58 ms`) | `0` (`529.94 ms`) | `0` | `1087.12 ms` | Medição direta — Corroborado em execução local |
| **Negativo (stubs obsoletos):** Rust muda `sequence_id: u32 -> String` **sem** regenerar `.pyi`/`.d.ts` | `0` | `1` (`stale_binding_drift`) | `0` (falso verde isolado!) | `0` (falso verde isolado!) | `1` | `991.07 ms` | Medição direta — Corroborado em execução local |
| **Negativo (consumidores quebrados):** Rust muda `sequence_id: u32 -> String` **com** regeneração de `.pyi`/`.d.ts`, sem atualizar consumidores | `0` | `0` | `1` (`TS2322`) | `1` (`reportArgumentType`) | `1` | `1012.15 ms` | Medição direta — Corroborado em execução local |
| **Caso-limite Windows (CRLF + UTF-8 BOM em `.d.ts`):** `rust_core.d.ts` contaminado com `\r\n` e BOM | `0` | `1` (`crlf_line_endings` + `utf8_bom`) | `0` | `0` | `1` | `< 1100 ms` | Medição direta — Corroborado em execução local |

**Achado estrutural:** Na mutação silenciosa de `u32` para `String` sem regenerar stubs, `rustc`, `tsc` e `pyright` retornam todos `0` isoladamente porque cada compilador enxerga apenas sua própria ilha sintática. O estágio determinístico de frescor (`binding_freshness`) fecha exatamente essa lacuna em `73.11 ms`.

---

## 4. Ponto Cego 3 — Incidente Real `8080 vs 8888` (`SPEC.md` ↔ `config.schema.json` ↔ `config.py` ↔ `docker-compose.yml` ↔ `.env.example`)

O verificador `verify_config_contract.py` opera 100% sobre a biblioteca padrão do Python `3.14.7` (sem depender de `PyYAML` ou `jsonschema` externos), extraindo constantes e chamadas `os.getenv("APP_PORT", "8888")` via `ast.parse` em `config.py`, pares `host:container` e variáveis interpoladas `${APP_PORT:-8888}` em `docker-compose.yml`, pares chave-valor em `.env.example`, propriedades em `config.schema.json` e tabelas/URLs canônicas em `SPEC.md`.

| Cenário Executado | Valores Observados (`APP_PORT`) | Código de Saída | Latência (`ms`) | Violação Detectada | Estado Epistêmico |
| --- | --- | :---: | :---: | --- | --- |
| **Positivo (alinhado em `8888`):** todas as 5 fontes sincronizadas | `8888` nas 5 fontes | `0` | `0.83 ms` | Nenhuma (`drift_count: 0`) | Medição direta — Corroborado em execução local |
| **Negativo (`SPEC.md` em `8080` vs código/compose em `8888`):** reprodução direta do incidente `8080 vs 8888` | `SPEC.md=8080` vs demais=`8888` | `1` | `2.86 ms` | `cross_artifact_value_drift` | Medição direta — Corroborado em execução local |
| **Negativo (blackhole de container):** `docker-compose.yml` expõe `${APP_PORT:-8888}:8080` enquanto `config.py` escuta em `8888` | Host `8888` vs Container `8080` | `1` | `< 5 ms` | `host_vs_container_port_split` | Medição direta — Corroborado em execução local |
| **Caso-limite Windows (`.env.example` com UTF-8 BOM):** `EF BB BF` antes de `APP_PORT=8888` | Leitor `utf-8` simples lê chave `\ufeffAPP_PORT` | `1` | `< 5 ms` | `utf8_bom_corrupts_first_dotenv_key_in_standard_parsers` | Medição direta — Corroborado em execução local |

---

## 5. Ponto Cego 4 — Despacho Dinâmico (`importlib.import_module` / `getattr` + `sys.addaudithook` no Python 3.14)

O verificador `verify_dynamic_dispatch.py` combina análise estática via AST com o plugin de execução `runtime_audit_hook.py` carregado no `pytest` (`-p runtime_audit_hook`).

### Descoberta Empírica Crítica no CPython 3.14.7 (PEP 578)
Durante a medição direta no CPython `3.14.7` em Windows 11, demonstramos que um `sys.addaudithook` que observa apenas `event == "import"` falha em dois vetores reais (**Refutado em execução local** para a abordagem ingênua baseada apenas no evento `"import"`):
1. **Módulos-folha não cacheados (`app.plugins.rogue_shadow`):** `importlib.import_module()` invoca `_bootstrap._gcd_import()` em Python puro sem passar por `builtins.__import__()`. Quando o módulo carregado não possui instruções `import` internas, o CPython `3.14.7` emite `os.listdir`, `open`, `compile` e `exec`, mas **nunca emite `event == "import"`** (`naive_hook_blocked_count = 0`).
2. **Módulos já cacheados em `sys.modules` (`subprocess`, `os`):** Como o próprio `pytest` já importou `subprocess` e `os` na inicialização, uma chamada dinâmica `importlib.import_module("subprocess")` retorna imediatamente pelo caminho rápido de `sys.modules` emitindo **zero eventos PEP 578 nativos** (`[]`).

Para fechar ambos os vetores sem falsos negativos, `runtime_audit_hook.py` combina:
- Emissão de evento auditável próprio `sys.audit("smard.import_module", ...)` no contorno de `importlib.import_module` para chamadas originadas dentro da árvore do projeto (capturando 100% das chamadas, inclusive módulos já cacheados como `subprocess`);
- Escuta simultânea de `event == "exec"` em `sys.addaudithook` para código carregado dentro de `app/plugins/` via `importlib.util.spec_from_file_location` (capturando carregamentos por caminho de arquivo que tentem contornar `importlib.import_module`), somada à verificação real de caixa no diretório NTFS via `os.listdir()`;
- Forçamento de `session.exitstatus = 1` em `pytest_sessionfinish` caso qualquer bloqueio tenha ocorrido, impedindo que um bloco `try / except Exception: pass` na aplicação engula o `PermissionError` e mascare a falha.

| Cenário Executado | Camada que Atuou | Código de Saída | Latência (`ms`) | Resultado Auditado | Estado Epistêmico |
| --- | --- | :---: | :---: | --- | --- |
| **Positivo (plugin autorizado):** `load_registered_plugin("app.plugins.tax_br")` listado em `allowlist.json` | AST + `sys.addaudithook` | `0` | `432.33 ms` | Importação registrada nos canais `smard.import_module` e `pep578.exec` (`allowed: true`) | Medição direta — Corroborado em execução local |
| **Negativo estático (AST):** `rogue_router.py` chama `importlib.import_module(driver_name)` e `getattr(mod, action_name)` fora da allowlist | `static_ast_gate` | `1` | `19.01 ms` | Bloqueado antes do runtime (`unallowlisted_non_literal_import_module` + `getattr`) | Medição direta — Corroborado em execução local |
| **Controle adversarial PEP 578 puro:** `SMARD_TARGET_PLUGIN=app.plugins.rogue_shadow` vigiado apenas por `event == "import"` | Hook PEP 578 ingênuo | `1` (após executar!) | `~440 ms` | `blocked_count = 0`: o código de `rogue_shadow.py` **foi executado** sem bloqueio do hook | Hipótese ingênua: **Refutado em execução local** |
| **Negativo runtime (módulo-folha não autorizado):** `SMARD_TARGET_PLUGIN=app.plugins.rogue_shadow` com `runtime_audit_hook` completo | `runtime_audit_hook` | `1` | `461.57 ms` | Bloqueado imediatamente com `PermissionError` (`blocked_count = 1`) antes de executar o plugin | Medição direta — Corroborado em execução local |
| **Negativo runtime (módulo cacheado `subprocess`):** `SMARD_TARGET_PLUGIN=subprocess` | `runtime_audit_hook` | `1` | `< 500 ms` | Bloqueado deterministicamente mesmo já estando presente em `sys.modules` | Medição direta — Corroborado em execução local |
| **Caso-limite Windows NTFS (falsificação de caixa `TAX_BR.py`):** carregamento via `spec_from_file_location` apontando para `TAX_BR.py` em disco `tax_br.py` | `pep578.exec` + `os.listdir` | `1` | `< 500 ms` | `ntfs_case_spoofed: true` detectado e bloqueado com `PermissionError` | Medição direta — Corroborado em execução local |

---

## 6. Reexecução Determinística

A partir de `benchmarks/lulaby-adr-tests`, toda a suíte (17 testes cobrindo os 4 pontos cegos) pode ser reexecutada com:

```powershell
.\.venv\Scripts\python.exe -m pytest suites/s09_cross_lang_contracts_ffi_config/test_suite.py -v
```

Ou diretamente via script autocontido com atualização das métricas JSON:

```powershell
.\.venv\Scripts\python.exe suites/s09_cross_lang_contracts_ffi_config/test_suite.py --write-metrics metrics/09-cross-lang-contracts-ffi-config.json
```
