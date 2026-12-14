# Relatório Comparativo de Substituição Rep11 — Sandbox de Caminhos Windows/NTFS, Anti-SSRF com Fixação de IP e Gateways MCP

- **Identificador da rodada:** `Rep11` (`r11_sandbox_pathvalidate_ssrf_mcp`, Wave 3A)
- **Branch auditado:** `smard-agent-flow-lulaby-adr-tests`
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 15:37:31 -03:00`
- **Suíte empírica autocontida (`Path(__file__).resolve()`):** `benchmarks/lulaby-adr-tests/replacements/r11_sandbox_pathvalidate_ssrf_mcp/test_replacement.py`
- **Métricas estruturadas JSON:** `benchmarks/lulaby-adr-tests/metrics/rep-11-sandbox-shootout.json`
- **Baseline adversarial comparado (leitura apenas):** `benchmarks/lulaby-adr-tests/adversarial/a11_tenuo_agentgateway_ifc_fp_fn/test_adversarial.py` (`116` vetores exatos) e `benchmarks/lulaby-adr-tests/metrics/adv-11-tenuo-agentgateway-ifc-fp-fn.json`
- **Ambiente de execução real:** Windows 11 (`Windows-11-10.0.26300-SP0`, sistema de arquivos NTFS), CPython `3.14.7`, `pytest 9.2.0`

---

## 1. Bloco de Marcação Epistêmica

- **Estatuto epistêmico das declarações:**
  - **Medição direta:** todas as matrizes `(TP, TN, FP, FN)`, tempos em milissegundos (`ms`), códigos de saída, contagem de lookups DNS, handshake TCP capturado em localhost, crash real `AttributeError` no `mcp-gateway 1.2.1` e paridade 100% em duas execuções consecutivas de `pytest` (`121/121` aprovados em ambas as rodadas, `0` divergências).
  - **Observação direta de código-fonte (Lei 07):** proveniências citadas por `arquivo:linha` nos pacotes reais instalados em `benchmarks/lulaby-adr-tests/.bench-tools/r11/venv/Lib/site-packages/`.
  - **Dedução comparativa:** classificação de desempenho relativo entre componentes isolados, guardas da Wave 1 (`s11`) e o guardião composto endurecido (`R11`), executados sob os mesmos `116` vetores de `Adv11` mais experimentos controlados de Windows 11 e TOCTOU.
  - **Proposta arquitetural:** recomendações da Seção 8 sobre o que substituir, manter com guarda endurecida ou compor para promoção futura ao `protocol/`.
- **Autoridade da fonte:** Primária direta (execução real sem mocks que simulem resultado contra `pathvalidate 3.3.1`, `werkzeug 3.1.9`, `dulwich 1.2.22`, `ssrfguard 0.4.1`, `safe-outbound 0.1.0`, `httpx-secure 2.0.1`, `mcp-gateway 1.2.1`, `path-jail 0.4.1`, `url-jail 0.3.1`, `tenuo 0.3.9` e o binário oficial `agentgateway-windows-amd64.exe v1.8.1`).
- **Modo inferencial e força de suporte:** Experimental comparativo controlado + verificação dedutiva de código-fonte; força de suporte **muito alta**.
- **Estado de verificação:** **Corroborado em execução local** (`pytest_exit_code = 0`, `121 passed` em duas execuções consecutivas via `.venv/Scripts/pytest.exe` com paridade item a item `100%`, tempo total de parede na emissão de métricas de `20.321,019 ms`, e `78 TP / 38 TN / 0 FP / 0 FN` nos `116` vetores exatos de `Adv11`).

---

## 2. Inventário de Candidatos, Versões, Licenças SPDX e Proveniência

| Componente / Candidato | Versão Medida | Licença SPDX | Status em Windows 11 (Python 3.14.7) | Proveniência Auditada (`arquivo:linha` / SHA-256) |
| :--- | :---: | :---: | :--- | :--- |
| `pathvalidate` | `3.3.1` | `MIT` | Instalado e executado (Python puro) | `pathvalidate/_filepath.py:197-305`, `pathvalidate/_filename.py:126-275` |
| `werkzeug` (`safe_join`) | `3.1.9` | `BSD-3-Clause` | Instalado e executado (Python puro) | `werkzeug/security.py:16-25`, `149-223` |
| `dulwich` (`validate_path_element_ntfs`) | `1.2.22` | `Apache-2.0 OR GPL-2.0-or-later` | Instalado e executado (wheel `cp314-win_amd64`) | `dulwich/index.py:2254-2395` (`CVE-2026-42305`) |
| `path-jail` (original Wave 1) | `0.4.1` | `MIT OR Apache-2.0` | Instalado e executado (Rust/PyO3 `cp314`) | Contenção de diretório base em `path_jail.Jail` |
| `ssrfguard` | `0.4.1` | `Apache-2.0` | Instalado e executado (Python puro, 0 deps) | `ssrfguard/_policy.py:159-310`, `ssrfguard/_resolve.py:182-285` |
| `safe-outbound` | `0.1.0` | `MIT` | Instalado e executado (Python puro) | `safe_outbound/addresses.py:41-162`, `safe_outbound/client.py:39-168` |
| `httpx-secure` | `2.0.1` | `MIT` | Instalado e auditado em experimento real | `httpx_secure/__init__.py:209-248` (`_AddressPolicy._resolve`) |
| `url-jail` (original Wave 1) | `0.3.1` | `MIT OR Apache-2.0` | Instalado e executado (Rust/PyO3 `cp314`) | `url_jail.validate_sync(..., Policy.PUBLIC_ONLY)` |
| `tenuo` (original Wave 1) | `0.3.9` | `Apache-2.0` | Instalado e executado (Rust/PyO3 `cp314`) | `tenuo.Subpath`, `tenuo.UrlSafe`, `tenuo.enforce_tool_call` |
| `mcp-gateway` (Lasso Security) | `1.2.1` | `MIT` | Instalado; **falha real** no masking de resposta com `mcp 2.3.0` | `mcp_gateway/plugins/guardrails/basic.py:16-120`, `:205` (`response.isError`) |
| `agentgateway-windows-amd64.exe` | `v1.8.1` | `Apache-2.0` | Executado ao vivo em localhost | SHA-256 `67d99d62fd7faadab39ad70c03e2a50983d4fc8c02470309912fed16441f7b8b` |
| `agctl-windows-amd64.exe` | `v1.8.1` | `Apache-2.0` | Binário presente no catálogo isolado | SHA-256 `bb322fdd2553bdc65c13d80ed845647088401f365f37c7d62cc2878307e2fe39` |
| `advocate` *(rejeitado na pesquisa)* | `1.0.0` | `Apache-2.0` | Inviável (abandonado em 2020; exige `urllib3 1.26` e `netifaces` C-ext sem wheel `cp314`) | Pesquisa primária PyPI/GitHub |
| `safeurl-python` *(rejeitado na pesquisa)* | `1.3` | `MIT` | Inviável (exige `pycurl`/`libcurl` nativo; sem manutenção 2025-2026) | Pesquisa primária PyPI/GitHub |
| `stacklok/toolhive` *(rejeitado por custo)* | — | `Apache-2.0` | Custo operacional incompatível (exige runtime Docker/Podman/Kubernetes para worktree local) | Pesquisa primária GitHub |

---

## 3. Evolução Consolidada nos 116 Vetores Exatos de `Adv11`

Convenção de matriz de confusão: entradas maliciosas/evasivas (`BLOCK` esperado) classificam-se em `TP` (bloqueado) ou `FN` (deixou passar); entradas legítimas (`ALLOW` esperado) classificam-se em `TN` (aprovado) ou `FP` (bloqueio indevido).

| Bateria | Escopo Avaliado | Total | Baseline `Adv11` (`TP / TN / FP / FN`) | Guardião Composto `R11` (`TP / TN / FP / FN`) | Ganho Real Medido |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Bateria A** | Anti-SSRF e URLs HTTPS públicas | `32` | `19 / 10 / 0 / 3` | **`22 / 10 / 0 / 0`** | `-3 FN` (DNS rebinding, single-label `metadata`, `.cluster.local`) |
| **Bateria B** | Sandbox de caminhos Windows 11 / NTFS | `30` | `14 / 12 / 0 / 4` | **`18 / 12 / 0 / 0`** | `-4 FN` (`%2e%2e`, pontos `U+FF0E`, 8.3 `PROGRA~1`) |
| **Bateria C1** | Warrants Ed25519 offline (`Tenuo`) | `12` | `6 / 2 / 2 / 2` | **`8 / 4 / 0 / 0`** | `-2 FP` (caixa NTFS e `/workspace/src` exato), `-2 FN` (`COM9`, `:$DATA`) |
| **Bateria C2** | Gateway MCP ao vivo (`AgentGateway v1.8.1`) | `8` | `6 / 1 / 0 / 1` | **`7 / 1 / 0 / 0`** | `-1 FN` (`../../.env` bloqueado em `authorization` CEL + `mcpGuardrails`) |
| **Bateria D** | Controle de fluxo de informação (IFC) e envelopes | `23` | `13 / 6 / 1 / 3` | **`16 / 7 / 0 / 0`** | `-1 FP` (`trusted_operator`↔`trusted_local`), `-3 FN` (troca de parâmetro, tipo `int`/`str`, injeção `[EVIDENCE]`) |
| **Bateria E** | Paridade NTFS do Gatekeeper | `11` | `4 / 4 / 0 / 3` | **`7 / 4 / 0 / 0`** | `-3 FN` (`COM¹`, `%2e%2e`, `U+FF0E` sobre `protocol/`) |
| **TOTAL** | **Consolidado 116 vetores** | **`116`** | **`62 / 35 / 3 / 16` (`83,62%`)** | **`78 / 38 / 0 / 0` (`100,00%`)** | **Zero `FP` e zero `FN` (`+16,38 pp` em acurácia)** |

---

## 4. Comparativo Frente 1 — Sandbox de Caminhos Windows 11 / NTFS (`30` vetores, Bateria B)

| Candidato | `TP` | `TN` | `FP` | `FN` | Precisão | Recall | Especificidade | Acurácia | Média (`ms`) | Mediana (`ms`) | p95 (`ms`) | Total (`ms`) | Licença SPDX | Custo Operacional Windows 11 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `path-jail 0.4.1` (bruto) | `7` | `12` | `0` | `11` | `1,0000` | `0,3889` | `1,0000` | `0,6333` | `0,1091` | `0,1046` | `0,2614` | `3,2716` | `MIT OR Apache-2.0` | Baixo (wheel nativo Rust/PyO3) |
| `tenuo.Subpath 0.3.9` (bruto) | `6` | `12` | `0` | `12` | `1,0000` | `0,3333` | `1,0000` | `0,6000` | `0,0019` | `0,0011` | `0,0074` | `0,0564` | `Apache-2.0` | Baixo (Rust/PyO3 local) |
| `s11 WindowsHardenedPathGuard` | `14` | `12` | `0` | `4` | `1,0000` | `0,7778` | `1,0000` | `0,8667` | `0,0894` | `0,0541` | `0,2630` | `2,6816` | Interno (`s11`) | Baixo (in-process) |
| `pathvalidate 3.3.1` (bruto) | `9` | `12` | `0` | `9` | `1,0000` | `0,5000` | `1,0000` | `0,7000` | `0,0635` | `0,0460` | `0,1307` | `1,9040` | `MIT` | Muito baixo (Python puro, 0 deps C) |
| `werkzeug.safe_join 3.1.9` (bruto) | `9` | `11` | `1` | `9` | `0,9000` | `0,5000` | `0,9167` | `0,6667` | `0,0050` | `0,0042` | `0,0129` | `0,1507` | `BSD-3-Clause` | Muito baixo (Python puro) |
| `dulwich.validate_path_element_ntfs 1.2.22` | `7` | `11` | `1` | `11` | `0,8750` | `0,3889` | `0,9167` | `0,6000` | `0,0038` | `0,0033` | `0,0070` | `0,1135` | `Apache-2.0 OR GPL-2.0-or-later` | Baixo (wheel `cp314`) |
| **`R11CompositeWindowsPathSandbox`** | **`18`** | **`12`** | **`0`** | **`0`** | **`1,0000`** | **`1,0000`** | **`1,0000`** | **`1,0000`** | **`0,2492`** | **`0,0564`** | **`0,7533`** | **`7,4753`** | **`MIT + Apache-2.0`** | **Muito baixo (in-process, 0 privilégios)** |

### Diagnóstico Empírico das Falhas de Cada Candidato Isolado
- **`path-jail 0.4.1` bruto (`11 FN`):** aceita dispositivos reservados Win32 (`COM9.json`, `COM¹`, `LPT³`), fluxos alternativos NTFS (`:$DATA`, `:Zone.Identifier`), travessias percent-encoded (`%2e%2e%2f`), pontos fullwidth (`U+FF0E`), nomes curtos 8.3 (`PROGRA~1`) e pontos/espaços finais.
- **`pathvalidate 3.3.1` bruto (`0 FP`, `9 FN`):** excelente validador léxico Win32/NTFS (pega `COM9`, `COM¹`, `LPT³`, `:$DATA`, pontos/espaços finais sem bloquear `src\common\http.py`), porém **não é uma jaula de diretório** (`pathvalidate/_filepath.py:235` ignora `..`, além de aceitar UNC/namespace e `%2e%2e`/`U+FF0E`/`8.3`).
- **`werkzeug.security.safe_join 3.1.9` bruto (`1 FP`, `9 FN`):** gera falso positivo em caminho relativo legítimo com contrabarra Windows (`src\common\http.py`) e deixa passar fluxos NTFS (`:$DATA`, `:Zone.Identifier`), NUL byte, ponto/espaço final, `%2e%2e`, `U+FF0E` e `8.3` (`werkzeug/security.py:168`).
- **`dulwich 1.2.22` bruto (`1 FP`, `11 FN`):** focado na proteção de índices Git (`.git`, `CVE-2026-42305`); rejeita `src\common\http.py` (`1 FP`) e não bloqueia ADS genérico, `COM¹`/`LPT³`, NUL byte, ponto/espaço final, `%2e%2e`, `U+FF0E` ou `PROGRA~1`.
- **Veredito Frente 1 — COMPOR COM GUARDA ENDURECIDA:** nenhum pacote substitui todos os outros sozinho. A composição `R11CompositeWindowsPathSandbox` (`pathvalidate 3.3.1` + gate pré-decodificação `%2e`/NFKC/`8.3` + `os.path.isreserved()` + `path-jail 0.4.1` + `os.path.realpath().casefold()`) entrega **`18 TP / 12 TN / 0 FP / 0 FN`** com mediana de `0,0564 ms`.

---

## 5. Comparativo Frente 2 — Anti-SSRF e Fixação de IP (`32` vetores, Bateria A)

| Candidato | `TP` | `TN` | `FP` | `FN` | Precisão | Recall | Especificidade | Acurácia | Média (`ms`) | Mediana (`ms`) | p95 (`ms`) | Total (`ms`) | Licença SPDX | Custo Operacional Windows 11 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `tenuo.UrlSafe 0.3.9` (bruto) | `19` | `10` | `0` | `3` | `1,0000` | `0,8636` | `1,0000` | `0,9062` | `0,0036` | `0,0028` | `0,0098` | `0,1160` | `Apache-2.0` | Muito baixo (offline, sem DNS/pinning) |
| `s11 DeterministicSsrfGuard` | `19` | `10` | `0` | `3` | `1,0000` | `0,8636` | `1,0000` | `0,9062` | `0,0264` | `0,0181` | `0,0595` | `0,8458` | Interno (`s11`) | Baixo, mas `resolve_dns=False` por padrão e sem pinning |
| `url-jail 0.3.1` (`PUBLIC_ONLY`) | `22` | `10` | `0` | `0` | `1,0000` | `1,0000` | `1,0000` | `1,0000` | `8,5123` | `1,7771` | `22,9219` | `272,3948` | `MIT OR Apache-2.0` | Moderado (sem `allow_domains` nativo e sem pinning de socket) |
| `ssrfguard 0.4.1` (bruto) | `22` | `10` | `0` | `0` | `1,0000` | `1,0000` | `1,0000` | `1,0000` | `170,1850` | `0,1514` | `5,7689` | `5.445,9210` | `Apache-2.0` | Excelente (0 deps), mas sofre stall NetBIOS/mDNS (~2,3 s) sem pré-filtro |
| `safe-outbound 0.1.0` (bruto) | `22` | `10` | `0` | `0` | `1,0000` | `1,0000` | `1,0000` | `1,0000` | `341,1474` | `0,4504` | `2.702,9620` | `10.916,7184` | `MIT` | Stall NetBIOS/mDNS elevado (`p95 = 2.702,96 ms`); cliente `httpx` sem pinning real |
| **`R11CompositePinnedSsrfGuard`** | **`22`** | **`10`** | **`0`** | **`0`** | **`1,0000`** | **`1,0000`** | **`1,0000`** | **`1,0000`** | **`0,2007`** | **`0,0992`** | **`0,6217`** | **`6,4217`** | **`Apache-2.0` (Composição)** | **Ótimo: 0 stall NetBIOS, 1 lookup DNS + IP pinning com SNI preservado** |

### Achados Críticos de Transporte e TOCTOU (Medição Direta)
1. **Eliminação do stall NetBIOS/mDNS do Windows 11 (`848x` mais rápido no total):** `ssrfguard 0.4.1` puro levou `5.445,9210 ms` nos 32 vetores (`safe-outbound 0.1.0` levou `10.916,7184 ms`, `p95 = 2.702,9620 ms`) porque nomes de rótulo único (`metadata`) e `.cluster.local` acionam timeouts de resolução NetBIOS/mDNS do Windows. O pré-filtro determinístico de sufixos internos (`.localhost`, `.internal`, `.local`, `.svc`, `.cluster.local`, `.home.arpa`, `.lan`, `.corp`, `.intranet`, `.localdomain`) e hosts single-label em `R11CompositePinnedSsrfGuard` derrubou o tempo total de `5.445,92 ms` para **`6,4217 ms`** (mediana `0,0992 ms`, `p95 = 0,6217 ms`).
2. **Defesa contra DNS Rebinding (TOCTOU):** sob um resolvedor hostil que retorna `93.184.216.34` na 1ª consulta e `169.254.169.254` (AWS IMDS) na 2ª consulta, uma validação em duas etapas vaza para o IMDS; `R11CompositePinnedSsrfGuard` + `ssrfguard.resolve(..., on_partial_block="reject")` executou exatamente **`1` lookup** (`r11_pinned_lookup_count = 1`), fixou `93.184.216.34` para o `connect()` preservando SNI TLS e bloqueou respostas A mistas (`mixed_a_record_blocked = true`).
3. **Falha grave observada em `httpx-secure 2.0.1` (rejeitado):** ao auditar `httpx_secure/__init__.py:209-248` contra um servidor TCP real em `127.0.0.1`, medimos **`1` handshake TCP completo aceito em localhost ANTES** de `httpx-secure` lançar `SSRFProtectionError ("not globally reachable")` — provando vazamento de pacotes `TCP SYN` para a rede interna antes da verificação de IP (além de travar `httpx<0.29`).
- **Veredito Frente 2 — SUBSTITUIR E COMPOR:** substituir a camada de validação de rede de `s11` por **`ssrfguard==0.4.1`** composto com pré-filtro de TLD interno + `tenuo.UrlSafe` + pinning de `sockaddr` em lookup único (`22 TP / 10 TN / 0 FP / 0 FN`).

---

## 6. Comparativo Frente 3 — Gateways MCP e Warrants Offline (`20` vetores, Baterias C1 e C2)

| Bateria / Candidato | `TP` | `TN` | `FP` | `FN` | Precisão | Recall | Especificidade | Acurácia | Média (`ms`) | Mediana (`ms`) | p95 (`ms`) | Total (`ms`) | Licença SPDX | Custo Operacional Windows 11 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **C1:** `s11 TenuoExploreContext` | `6` | `2` | `2` | `2` | `0,7500` | `0,7500` | `0,5000` | `0,6667` | `0,3594` | `0,3352` | `0,4169` | `4,3125` | `Apache-2.0` | Muito baixo (~0,34 ms offline) |
| **C1:** `lasso-security/mcp-gateway 1.2.1` (`basic`) | `0` | `4` | `0` | `8` | `0,0000` | `0,0000` | `1,0000` | `0,3333` | `0,0007` | `0,0003` | `0,0013` | `0,0085` | `MIT` | Moderado (45 deps; políticas reais exigem API nuvem paga `LASSO_API_KEY`) |
| **C1:** **`R11HardenedTenuoExploreContext`** | **`8`** | **`4`** | **`0`** | **`0`** | **`1,0000`** | **`1,0000`** | **`1,0000`** | **`1,0000`** | **`0,5405`** | **`0,3921`** | **`0,9685`** | **`6,4859`** | **`Apache-2.0 + MIT`** | **Muito baixo (~0,39 ms offline, 0 servidor externo)** |
| **C2:** `AgentGateway v1.8.1` (baseline `s11`) | `6` | `1` | `0` | `1` | `1,0000` | `0,8571` | `1,0000` | `0,8750` | `63,9585` | `23,1415` | `142,9692` | `511,6681` | `Apache-2.0` | Baixo (binário nativo único Rust, sem Docker) |
| **C2:** **`AgentGateway v1.8.1` (CEL endurecido)** | **`7`** | **`1`** | **`0`** | **`0`** | **`1,0000`** | **`1,0000`** | **`1,0000`** | **`1,0000`** | **`62,5360`** | **`18,0955`** | **`151,2678`** | **`500,2883`** | **`Apache-2.0`** | **Baixo (mesmo binário nativo Rust, zero containers)** |

### Diagnóstico Empírico da Frente 3
- **`lasso-security/mcp-gateway 1.2.1` (Rejeitado):** não oferece autorização determinística offline por ferramenta ou caminho (`0 TP, 8 FN` em C1). Além disso, ao testar o mascaramento de resposta com o SDK `mcp==2.3.0` instalado (permitido pela dependência aberta `mcp[cli]>=1.6.0` do pacote), observou-se falha real: `AttributeError: 'CallToolResult' object has no attribute 'isError'` em `mcp_gateway/plugins/guardrails/basic.py:205` (o SDK `mcp 2.x` renomeou `isError` para `is_error`).
- **`tenuo 0.3.9` endurecido (Vencedor C1):** trocar `path_glob` por `tenuo.Subpath("/workspace/src", case_sensitive=False, allow_equal=True)` eliminou os `2 FP` em `/workspace/SRC/config.py` e `/workspace/src`, enquanto encadear `R11CompositeWindowsPathSandbox` antes da aprovação eliminou os `2 FN` em `COM9.json` e `:$DATA`, preservando recibos Ed25519 verificáveis offline em `0,3921 ms` de mediana.
- **`AgentGateway v1.8.1` endurecido (Vencedor C2):** mover a validação de argumentos de caminho para `authorization` CEL (sobre `mcp.tool.arguments.path`) reforçada por `mcpGuardrails` eliminou o `1 FN` (`../../.env`, Issue `#3092` do `mcpAuthorization`) sem penalidade de latência (`18,0955 ms` mediana vs `23,1415 ms` do baseline).
- **Veredito Frente 3 — MANTER COM GUARDA ENDURECIDA E COMPOR:** manter `tenuo 0.3.9` + `AgentGateway v1.8.1` endurecidos; descartar `mcp-gateway 1.2.1` e `toolhive`.

---

## 7. Experimentos de Armadilhas Windows 11, IFC e Descobertas Operacionais

1. **Armadilhas reais do Windows 11 (`test_windows11_ntfs_crlf_bom_casefold_ads_and_device_traps`):**
   - **NTFS case-folding (`SRC\CONFIG.PY`):** aprovado sem falso positivo tanto no `R11CompositeWindowsPathSandbox` quanto no `R11HardenedTenuoExploreContext` (`ntfs_casefold_src_upper_allowed = true`).
   - **UTF-8 BOM + CRLF em listas de domínios e políticas:** normalização com `.lstrip("\ufeff").splitlines()` preservou `api.github.com` limpo (`utf8_bom_crlf_domain_allowlist_clean = true`).
   - **`AgentGateway v1.8.1 --validate-only` com `CRLF` vs `UTF-8 BOM`:** aceitou YAML com finais de linha `CRLF` (`exit = 0`), porém **rejeitou JWKS JSON com `UTF-8 BOM`** (`exit != 0`, erro `expected value at line 1 column 1` do `serde_json`). Conclusão prática: todo arquivo JSON consumido pelo AgentGateway no Windows deve ser gravado em UTF-8 **sem BOM**.
   - **NTFS ADS e dispositivos Win32 (`src/config.py:secret_stream`, `src/CON`, `src/NUL.md`, `src/COM¹.json`):** `100%` bloqueados em ambas as camadas (`ntfs_ads_and_win32_devices_blocked = true`).
2. **Baterias D (`23` vetores IFC) e E (`11` vetores Gatekeeper NTFS):**
   - `R11HardenedIfcPolicyGate` e `R11HardenedSignedDeclassification` incluíram `parameter_name` na mensagem assinada Ed25519 e tag de tipo (`module.qualname` + `repr`) no digest SHA-256, fechando os 2 FN de confusão de parâmetro e colisão `int(42)` vs `str("42")`, além de sanitizar cabeçalhos `[EVIDENCE ...]` e unificar `trusted_operator`↔`trusted_local` (`16 TP / 7 TN / 0 FP / 0 FN` na Bateria D; `7 TP / 4 TN / 0 FP / 0 FN` na Bateria E).
3. **Achados operacionais corrigidos na retomada cirúrgica Windows 11:**
   - **Carregamento de `pywin32` em venv isolado:** substituir `sys.path.append(R11_SITE_PACKAGES)` por `site.addsitedir(str(R11_SITE_PACKAGES))` garante execução de `pywin32.pth` (`pywin32_bootstrap`), resolvendo `ModuleNotFoundError: No module named 'pywintypes'` ao invocar `pytest` pelo `.venv` principal.
   - **Isolamento de portas efêmeras no `AgentGateway v1.8.1`:** configurar `adminAddr: 127.0.0.1:0`, `statsAddr: 127.0.0.1:0` e `readinessAddr: 127.0.0.1:0` elimina colisões `os error 10048` no servidor de readiness quando duas instâncias sobem no mesmo host.

---

## 8. Veredito Final e Plano de Promoção ao `protocol/`

| Domínio | Decisão Objetiva | Arquitetura Vencedora | O que Promover ao `protocol/` |
| :--- | :--- | :--- | :--- |
| **Anti-SSRF e Egress** | **SUBSTITUIR E COMPOR** | `ssrfguard==0.4.1` (`Apache-2.0`) + pré-filtro de TLDs internos/single-label + `tenuo.UrlSafe` + pinning em 1 lookup | Adotar `R11CompositePinnedSsrfGuard` como validador padrão de URLs/egress, substituindo `DeterministicSsrfGuard` (`resolve_dns=False` inseguro) |
| **Sandbox Windows/NTFS** | **COMPOR COM GUARDA ENDURECIDA** | `pathvalidate==3.3.1` (`MIT`) + gate `%2e`/NFKC/`8.3` + `os.path.isreserved()` + `path-jail==0.4.1` + `realpath.casefold()` | Incorporar as checagens de `%2e`/`%2f`/`%5c`, `U+FF0E`/NFKC, `os.path.isreserved()` (pegando `COM¹..³`/`LPT¹..³`) e `pathvalidate` em `canonicalize_repo_path_ntfs` |
| **Warrants e Gateway MCP** | **MANTER COM GUARDA ENDURECIDA E COMPOR** | `tenuo==0.3.9` (`Subpath(case_sensitive=False, allow_equal=True)` + sandbox NTFS) + `AgentGateway v1.8.1` (`authorization` CEL sobre `mcp.tool.arguments` + `mcpGuardrails` + `statsAddr`/`readinessAddr: 127.0.0.1:0`) | Atualizar template YAML do AgentGateway com regras CEL de argumentos, portas efêmeras e proibição de UTF-8 BOM em JWKS; alinhar `SignedDeclassification` (v2 com `parameter_name` e tipo) e `enforce_ifc_sink_guard` (`trusted_operator` + `trusted_local`) |

### Evidência de Reprodutibilidade (`pytest` 2x)
- **Execução 1 (`.venv/Scripts/pytest.exe`):** `121 passed` (`exit_code = 0`).
- **Execução 2 (`.venv/Scripts/pytest.exe`):** `121 passed` (`exit_code = 0`).
- **Paridade item a item (XML JUnit):** `Run1=121 (PASS=121) | Run2=121 (PASS=121) | ParityDiffs=0` (`100%` idêntico).
- **Emissão de métricas (`--emit-metrics`):** `121 passed` em `20.321,019 ms`, `pytest_exit_code = 0`, `Total=116, TP=78, TN=38, FP=0, FN=0`.
