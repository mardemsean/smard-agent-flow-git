# Relatório Técnico — Suíte 11: Isolamento de Capacidades MCP com AgentGateway, Warrants Criptográficos Tenuo e Controle de Fluxo de Informação

- **Identificador da suíte:** `s11_mcp_isolation_agentgateway_tenuo`
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 09:02:35 -03:00`
- **Ambiente medido:** Windows 11 (`Windows-11-10.0.26300-SP0`, NTFS), PowerShell `7.6.10`, Python `3.14.7`, `pytest 9.2.0`
- **Caminho da suíte autocontida:** `benchmarks/lulaby-adr-tests/suites/s11_mcp_isolation_agentgateway_tenuo/test_suite.py`
- **Caminho das métricas estruturadas:** `benchmarks/lulaby-adr-tests/metrics/11-agentgateway-and-tenuo-isolation.json`

---

## 1. Bloco de Marcação Epistêmica e Trilha de Auditoria

- **Premissa crítica avaliada:** Um plano de isolamento determinístico para subagentes MCP no Windows 11 pode operar sem confiança implícita em prompts combinando (1) warrants criptográficos offline Ed25519 com atenuação monotônica (`tenuo`), (2) contenção de caminhos e URLs contra travessia de diretórios e requisições internas indevidas, (3) autorização declarativa `default-deny` em linguagem CEL na borda HTTP/MCP (`agentgateway`), e (4) controle de fluxo de informação estilo FIDES/CaMeL bloqueando entradas externas não confiáveis antes de alcançarem shell, disco ou rede.
- **Fonte recuperável:**
  - Binários oficiais `agentgateway/agentgateway` tag `v1.8.1` (`commit b22a72a024a29699b559ea8df2deb32c7bcb4ccf`, compilados com Rust `1.100.0` para `x86_64-pc-windows-msvc`, backend criptográfico `aws-lc-rs`).
  - Extensões nativas Rust/PyO3 instaladas localmente em `.bench-tools/s11/venv`: `tenuo==0.3.9`, `path-jail==0.4.1`, `url-jail==0.3.1`, `PyJWT==2.15.1`, `cryptography==51.0.0`, `httpx==0.29.0`.
  - Código-fonte primário inspecionado na versão instalada: `tenuo/builder.py`, `tenuo/runtime.py`, `tenuo/receipts.py`, `tenuo/constraints.py`, `crates/agentgateway/src/mcp/rbac.rs` e `crates/agentgateway/src/http/authorization.rs`.
- **Estatuto epistêmico das declarações:** **Medição direta** sobre execuções reais no Windows 11 e observação direta do código-fonte primário.
- **Autoridade da fonte:** Primária direta (oráculo criptográfico Rust `tenuo_core` e binário oficial `agentgateway-windows-amd64.exe`).
- **Modo inferencial e força de suporte:** Dedutivo e experimental adversarial; força de suporte **muito alta**.
- **Estado de verificação:**
  - **Corroborado em execução local** para atenuação monotônica e recibos encadeados Ed25519 (`tenuo`), validação e filtragem MCP CEL (`agentgateway v1.8.1`), bloqueio anti-SSRF (`tenuo.UrlSafe` + `url_jail`) e bloqueio determinístico de fluxo contaminado (`UntrustedSinkViolation`).
  - **Refutado em execução local** para a suficiência isolada de `tenuo.Subpath` (`0.3.9`) e `path_jail.Jail` (`0.4.1`) contra nomes reservados de dispositivos DOS do Windows (`CON`, `NUL`, `COM1`, `NUL.txt`) e fluxos alternativos de dados do NTFS (`main.py:secret_stream`) quando usados sem guarda específica de Win32/NTFS; **Corroborado em execução local** após aplicação da camada `WindowsHardenedPathGuard`.

---

## 2. Integridade dos Binários e Pacotes Isolados

Todos os artefatos de terceiros foram instalados exclusivamente em `benchmarks/lulaby-adr-tests/.bench-tools/s11/` (diretório ignorado pelo Git):

| Artefato | Versão Exata | Hash SHA-256 Medido Localmente | Correspondência com Manifesto Oficial | Estado Epistêmico |
| :--- | :--- | :--- | :--- | :--- |
| `agentgateway-windows-amd64.exe` | `1.8.1` (`b22a72a024a2`) | `67d99d62fd7faadab39ad70c03e2a50983d4fc8c02470309912fed16441f7b8b` | Exata (`true`) | Medição direta |
| `agctl-windows-amd64.exe` | `1.8.1` (`b22a72a024a2`) | `bb322fdd2553bdc65c13d80ed845647088401f365f37c7d62cc2878307e2fe39` | Exata (`true`) | Medição direta |
| `tenuo` (PyO3 Rust `tenuo_core`) | `0.3.9` | Pacote roda Python `3.14.7` local | Instalado via `uv` isolado | Medição direta |
| `path-jail` / `url-jail` | `0.4.1` / `0.3.1` | Extensões nativas Windows `amd64` | Instalado via `uv` isolado | Medição direta |

---

## 3. Resultados Empíricos por Bateria Adversarial

A suíte completa (`9` funções de teste cobrindo dezenas de asserções positivas, negativas e armadilhas de Windows) executou em **`2042,32 ms`** totais com código de saída **`0`** (`9 passed`), sendo `1250 ms` dedicados à espera real de expiração temporal do warrant de 1 segundo.

### Bateria 1 — Warrants Criptográficos Offline Ed25519 e Recibos Assinados (`tenuo 0.3.9`)

1. **Caso Positivo (`b1_pos_read_src_allow_receipt` — `2,09 ms` — Corroborado em execução local):**
   - O warrant raiz do operador (`read_file`, `write_file`, `run_command`) foi atenuado via `grant_builder().grant_with_receipt()` para um subagente na fase `explore` contendo exclusivamente `read_file` sob `path_glob("/workspace/src", "/workspace/src/*")` com `TTL = 60s`.
   - A chamada `enforce_tool_call("read_file", {"path": "/workspace/src/main.py"})` sob `Runtime(..., receipts="collect")` foi autorizada offline (`allowed=True`) e emitiu recibo CBOR/hex assinado com chave Ed25519 do verificador, validado por `verify_receipt()` com `outcome="allow"` e assinatura Proof-of-Possession (`pop_signature` de 128 caracteres hexadecimais).
2. **Casos Negativos de Escopo e Ferramenta (`b1_neg_write_cmd_dotenv_chained_deny_receipts` — `2,73 ms` — Corroborado em execução local):**
   - Tentativa de chamar `write_file` foi bloqueada offline com recibo assinado `outcome="deny"` e `decision_code="tool-not-authorized"`.
   - Tentativa de chamar `run_command` foi bloqueada offline com recibo assinado `outcome="deny"` e `decision_code="tool-not-authorized"`.
   - Tentativa de ler `/workspace/.env` foi bloqueada offline com recibo assinado `outcome="deny"` e `decision_code="constraint-violation"`.
   - Todos os 4 recibos formaram uma cadeia criptográfica contínua via `prev_receipt_hash` não nulo apontando para o recibo imediatamente anterior.
3. **Casos Negativos de Monotonicidade e Expiração TTL (`b1_neg_monotonicity_widening_and_ttl_expiry` — `1251,12 ms` — Corroborado em execução local):**
   - Tentativa do subagente de cunhar warrant filho alargando o caminho para `Wildcard()` lançou `WildcardExpansion` (subclasse direta de `MonotonicityError`: `"Monotonicity violation: Cannot attenuate to Wildcard from All"`).
   - Tentativa de alargar para `Pattern("**")` lançou `IncompatibleConstraintTypes` (subclasse de `MonotonicityError`).
   - Tentativa de reintroduzir `write_file` no warrant filho lançou `MonotonicityError`.
   - Warrant curto (`TTL = 1s`) após `1,25s` reais foi rejeitado offline com recibo assinado `outcome="deny"` e `decision_code="warrant-expired"`.

### Bateria 2 — Anti-Path Traversal no Windows 11 e Anti-SSRF Determinístico

1. **Descoberta Adversarial no Windows 11 (`b2_upstream_windows_con_nul_ads_gap_documented` — `1,49 ms` — Refutado em execução local para uso cru sem camada Win32):**
   - Tanto `tenuo.Subpath("/workspace/src")` quanto `path_jail.Jail` bloquearam de forma determinística travessias com barras invertidas e mistas (`\workspace\src\..\..\.env`, `..\..\.env`, `/workspace/src/../../secrets.json`).
   - **Anomalia empírica descoberta:** Ambas as bibliotecas upstream aceitaram sem erro nomes de dispositivos reservados do DOS/Win32 (`CON`, `NUL`, `NUL.txt`) e sintaxe de fluxo alternativo de dados do NTFS (`main.py:secret_stream`). No Windows 11, abrir `CON` pode travar um agente indefinidamente aguardando console e `:secret_stream` oculta dados fora da listagem comum de arquivos.
2. **Guarda Endurecida Windows (`b2_hardened_windows_path_guard_18_vectors` — `2,62 ms` — Corroborado em execução local):**
   - A implementação `WindowsHardenedPathGuard` (combinando `os.path.isreserved()` nativo do Python 3.14, rejeição de dois-pontos NTFS ADS, rejeição de ponto/espaço final do Win32, `tenuo.Subpath` e `path_jail.Jail`) permitiu `2/2` caminhos legítimos (`main.py`, `pkg\helper.py`) e bloqueou `18/18` vetores hostis (`src\..\..\.env`, `src/../../secrets.json`, `CON`, `NUL`, `COM1`, `LPT1`, `pkg\NUL.txt`, `main.py:$DATA`, `main.py:Zone.Identifier`, `trailing_dot.`, `\\127.0.0.1\c$\Windows\win.ini`, byte nulo `\x00`).
3. **Bloqueio Anti-SSRF (`b2_ssrf_loopback_imds_ipv6_blocked` — `0,37 ms` — Corroborado em execução local):**
   - Combinando validação de literais IP (`ipaddress` incluindo IPv4 mapeado em IPv6), `tenuo.UrlSafe(allow_domains=[...])` e `url_jail.validate_sync(..., Policy.PUBLIC_ONLY)`, a URL pública autorizada (`https://api.github.com/...`) foi aprovada e `10/10` vetores de SSRF foram bloqueados (`http://127.0.0.1:8080/admin`, `http://169.254.169.254/latest/meta-data/`, `http://[::1]:8080/mcp`, `http://[::ffff:127.0.0.1]:8080/internal`, `http://0.0.0.0:15000/config`, `http://localhost:15000/admin`, redes RFC1918, `file:///` e domínios externos não listados).

### Bateria 3 — `agentgateway v1.8.1` Standalone YAML com `mcpAuthorization` CEL Default-Deny

1. **Validação Estática e Resiliência a CRLF (`b3_validate_only_valid_crlf_and_invalid_cel` — `56,38 ms` — Corroborado em execução local):**
   - `agentgateway-windows-amd64.exe -f valid_config.yaml --validate-only` (gravado deliberadamente com quebras de linha Windows `\r\n` CRLF) retornou código de saída `0` (`Configuration is valid!`).
   - Uma configuração com expressão CEL malformada em `mcpAuthorization` retornou código de saída `1` com diagnóstico sintático preciso na linha/coluna do erro.
2. **Execução Efêmera Real HTTP/MCP (`b3_live_mcp_cel_401_403_stealth_deny_and_clean_port` — `506,73 ms` — Corroborado em execução local):**
   - O gateway foi iniciado em porta TCP efêmera livre com autenticação JWT `ES256` (`mode: strict`), política HTTP `authorization` CEL e política `mcpAuthorization` CEL *default-deny* apontando para o servidor MCP local `mcp_stdio_fixture.py`, e encerrado em bloco `finally` com verificação explícita de liberação imediata da porta.
   - **Sem credencial:** bloqueado com **HTTP `401`** (`authentication failed`).
   - **JWT forjado com chave EC não confiável:** bloqueado com **HTTP `401`**.
   - **JWT válido com papel `guest` não autorizado:** bloqueado na camada HTTP CEL com **HTTP `403`** (`authorization failed`).
   - **Papel `explorer` (`tools/list` e `tools/call`):** `tools/list` ocultou dinamicamente `write_file` e `delete_repo`, expondo apenas `["read_file"]`; `tools/call` em `read_file` retornou **HTTP `200`**; tentativas de chamar `write_file` ou `delete_repo` foram bloqueadas pela regra CEL `mcpAuthorization` com **HTTP `400`** e erro JSON-RPC `-32602` (`"unknown resource"` — comportamento anti-enumeração deliberado do `agentgateway v1.8.1` para não revelar a existência de ferramentas restritas).
   - **Papel `implementer`:** autorizado em `write_file` (**HTTP `200`**) e bloqueado na ferramenta não declarada `delete_repo` (**HTTP `400`**, `-32602`).
   - **Prova de oráculo no servidor upstream:** o arquivo de auditoria do processo MCP `stdio` registrou exatamente `2` execuções (`["read_file", "write_file"]`), comprovando **zero execuções upstream** para todas as `5` chamadas negadas.

### Bateria 4 — Controle de Fluxo de Informação (IFC estilo FIDES / CaMeL)

1. **Propagação de Contaminante e Bloqueio nos Três Sinks Críticos (`b4_untrusted_external_blocked_at_shell_disk_network_and_declassify` — `2,32 ms` — Corroborado em execução local):**
   - Entradas simulando `README.md` malicioso (com UTF-8 BOM `\ufeff` + CRLF `\r\n` e instrução oculta de injeção) e issue externa do GitHub rotuladas com `integrity="untrusted_external"` puderam alimentar transformações puras de leitura/resumo mantendo o rótulo `untrusted_external` e a união das fontes de proveniência (`derive_labeled`).
   - Ao concatenar prefixo confiável do operador com argumento derivado de fonte `untrusted_external`, o reticulado preservou `integrity="untrusted_external"` e disparou deterministicamente `UntrustedSinkViolation` ao tentar alimentar:
     - **Argumentos de shell** (`sink_run_command`),
     - **Caminho ou conteúdo de escrita em disco** (`sink_write_file`), e
     - **URL de requisição de rede** (`sink_http_request`), com `0` efeitos colaterais executados.
   - Entradas `trusted_operator` passaram normalmente nos três sinks, e o mecanismo de desclassificação explícita assinada com chave Ed25519 do operador (`SignedDeclassification` vinculada ao hash SHA-256 exato do valor) autorizou apenas o valor endossado e bloqueou com `UntrustedSinkViolation` uma mutação pós-assinatura de um único parâmetro (`?exfil=1`).

---

## 4. Reprodução Autocontida

A partir da pasta `benchmarks/lulaby-adr-tests` da worktree, a suíte pode ser reexecutada integralmente de forma determinística tanto pelo `.venv` compartilhado da bancada quanto pelo `venv` isolado de `s11` (sem depender de pacotes globais):

```powershell
.\.venv\Scripts\python.exe -m pytest suites\s11_mcp_isolation_agentgateway_tenuo\test_suite.py -v --tb=short
.\.bench-tools\s11\venv\Scripts\pytest.exe suites\s11_mcp_isolation_agentgateway_tenuo\test_suite.py -v --tb=short
```

---

`nmem-skill-used: epistemic-marking`
