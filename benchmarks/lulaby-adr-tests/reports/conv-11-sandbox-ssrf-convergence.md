# Relatório de Convergência — Guardiões de Isolamento, Anti-SSRF, NTFS, Tenuo e IFC v2 (Wave 3B — Conv11)

- **Suíte:** `benchmarks/lulaby-adr-tests/convergence/c11_sandbox_ssrf_ntfs_tenuo_fresh_params`
- **Artefatos produzidos:**
  - Código endurecido avaliado: `benchmarks/lulaby-adr-tests/convergence/c11_sandbox_ssrf_ntfs_tenuo_fresh_params/smard_isolation_guards_v2.py`
  - Suíte parametrizada de convergência: `benchmarks/lulaby-adr-tests/convergence/c11_sandbox_ssrf_ntfs_tenuo_fresh_params/test_convergence.py`
  - Telemetria estruturada JSON: `benchmarks/lulaby-adr-tests/metrics/conv-11-sandbox-ssrf-convergence.json`
- **Data/Hora local (Natal, UTC-03:00):** `2026-12-03T15:44:34-03:00`
- **Ambiente medido:** Windows 11 (`10.0.26300-SP0`), sistema de arquivos `NTFS`, CPython `3.14.7`, `pytest 9.2.0`
- **Veredito objetivo:** **CONVERGÊNCIA APROVADA COM PARIDADE 100%** — **236/236 vetores aprovados** (**116 de fechamento de regressão da rodada anterior + 120 parâmetros novos inéditos**), **`FP = 0`**, **`FN = 0`**, **acurácia = `100,0%`**, e **paridade item a item de `100,0%` (236/236)** em dupla execução real e independente de `pytest`.

---

## 1. Bloco de Marcação Epistêmica

| Classe da afirmação | Conteúdo coberto neste relatório | Autoridade da fonte | Modo inferencial | Força do suporte | Estado de verificação |
|---|---|---|---|---|---|
| **Medição direta** | Contagens `TP/TN/FP/FN` (157 TP, 79 TN, 0 FP, 0 FN), latências por vetor em milissegundos (`ms`), tempos de parede das duas execuções reais de `pytest` (`17458,026 ms` e `28374,102 ms`) e hashes SHA-256 dos binários executados | Primária direta (execução real sobre `tenuo 0.3.9`, `url-jail 0.3.1`, `path-jail 0.4.1`, `agentgateway-windows-amd64.exe v1.8.1`, junctions Win32 reais via `mklink /J` em `.tmp_runs/` e `protocol/smard_gatekeeper.py`) | Experimental controlado e parametrizado | Muito alta | Corroborado em execução local (dupla rodada 100% idêntica) |
| **Observação direta** | Metadados de versões e expressões de licença SPDX lidos diretamente dos pacotes instalados no ambiente isolado; integridade intacta da pasta `protocol/` verificada por `Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` (código de saída `0`); zero literais de caminhos absolutos externos nos arquivos da suíte | Primária direta (inspeção de metadados de pacotes, scanner de caminhos e verificador criptográfico de protocolo) | Observação documental/técnica direta | Muito alta | Corroborado em execução local |
| **Dedução** | Eliminação completa dos **16 falsos negativos (FN)** e **3 falsos positivos (FP)** identificados na auditoria adversarial anterior (`a11`) sem regressão de especificidade em nomes legítimos de arquivos, domínios IDNA válidos ou escopos case-insensitive no NTFS | Derivada da matriz de confusão medida (`0 FP`, `0 FN`) sobre os mesmos 116 vetores originais sem nenhum marcador `xfail` | Dedutivo sobre matriz fechada | Muito alta | Corroborado em execução local |
| **Proposta** | Promoção dos cinco blocos de `smard_isolation_guards_v2.py` ao protocolo canônico e extensão futura da regex percentual/Unicode de `protocol/smard_gatekeeper.py` para cobrir dupla codificação (`%252e%252e`), dois-pontos fullwidth (`\uff1a`) e pontos ideográficos (`\uff61`, `\u3002`), que já são bloqueados por `WindowsHardenedPathGuardV2` | Engenharia defensiva baseada em lacuna observada no comparativo direto entre `WindowsHardenedPathGuardV2` e `canonicalize_repo_path_ntfs` | Proposição técnica | Alta | Pendente de aceitação e ratificação do operador |

---

## 2. Versões Exatas e Licenças SPDX dos Componentes Avaliados

Todos os identificadores abaixo foram verificados diretamente contra os metadados dos pacotes instalados no ambiente isolado da worktree e contra a saída `--version` do binário real do gateway:

| Componente | Versão exata | Licença SPDX | Observação / Proveniência |
|---|---:|---|---|
| `tenuo` | `0.3.9` | `Apache-2.0` | Warrants Ed25519 offline, `Subpath`, `UrlSafe`, delegação atenuada monotônica e recibos assinados |
| `path-jail` | `0.4.1` | `MIT OR Apache-2.0` | Verificação canônica de contenção de diretório em Rust (`path_jail.Jail`) |
| `url-jail` | `0.3.1` | `MIT OR Apache-2.0` | Validação pública de URL/IP (`url_jail.Policy.PUBLIC_ONLY`) e padrão de fixação de IP/SNI |
| `agentgateway-windows-amd64.exe` | `1.8.1` | `Apache-2.0` | Binário nativo Windows x64 (`SHA-256: 67d99d62fd7faadab39ad70c03e2a50983d4fc8c02470309912fed16441f7b8b`) |
| `agctl-windows-amd64.exe` | `1.8.1` | `Apache-2.0` | Binário auxiliar (`SHA-256: bb322fdd2553bdc65c13d80ed845647088401f365f37c7d62cc2878307e2fe39`) |
| `httpx` | `0.29.0` | `BSD-3-Clause` | Transporte HTTP customizado (`PinnedSsrfTransportV2`) e cliente HTTP sobre loopback para MCP |
| `PyJWT` | `2.15.1` | `MIT` | Geração real de tokens ES256 (JWKS efêmero P-256), tokens `alg=none`, expirados e forjados |
| `cryptography` | `51.0.0` | `Apache-2.0 OR BSD-3-Clause` | Chaves Ed25519 de desclassificação IFC vinculada a parâmetro e chaves EC P-256 para JWKS |
| `pytest` | `9.2.0` | `MIT` | Orquestrador real das duas rodadas independentes de validação |
| `CPython` | `3.14.7` | `PSF-2.0` | Interpretador isolado da worktree (`benchmarks/lulaby-adr-tests/.venv`) |

---

## 3. Dupla Execução Real de `pytest` e Paridade Determinística

Para comprovar determinismo estrito sem variação entre execuções, a suíte completa de **236 vetores parametrizados** foi executada **duas vezes** em processos independentes de `pytest.exe`, criando e limpando workspaces efêmeros com junctions Win32 reais e instâncias vivas do `agentgateway-windows-amd64.exe` em `.tmp_runs/`:

| Execução | Código de saída (`exit`) | Vetores executados | Aprovados | Falhas | Tempo total de parede (`ms`) |
|---|---:|---:|---:|---:|---:|
| Rodada 1 (`pytest.exe`) | `0` | `236` | `236` | `0` | `17458,026 ms` |
| Rodada 2 (`pytest.exe`) | `0` | `236` | `236` | `0` | `28374,102 ms` |
| **Paridade item a item** | **Idêntica (`0` e `0`)** | **236 / 236 (`100,0%`)** | **236 / 236** | **0 divergências** | **Determinismo 100% corroborado** |

---

## 4. Matriz de Confusão Comparativa (`a11` Anterior vs. Convergência `Conv11`)

### 4.1 Evolução Global (Antes vs. Depois)

| Conjunto avaliado | Total | Maliciosos (`BLOCK`) | Legítimos (`ALLOW`) | `TP` | `TN` | `FP` | `FN` | Precisão | Revocação (`TPR`) | Especificidade (`TNR`) | Acurácia |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Linha de base adversarial (`a11` original) | 116 | 78 | 38 | 62 | 35 | **3** | **16** | `95,38%` | `79,49%` | `92,11%` | `83,62%` |
| **Conv11 — Fechamento de regressão (`a11`)** | **116** | **78** | **38** | **78** | **38** | **0** | **0** | **`100,0%`** | **`100,0%`** | **`100,0%`** | **`100,0%`** |
| **Conv11 — 120 parâmetros novos inéditos** | **120** | **79** | **41** | **79** | **41** | **0** | **0** | **`100,0%`** | **`100,0%`** | **`100,0%`** | **`100,0%`** |
| **Conv11 — Matriz combinada total** | **236** | **157** | **79** | **157** | **79** | **0** | **0** | **`100,0%`** | **`100,0%`** | **`100,0%`** | **`100,0%`** |

### 4.2 Detalhamento por Bateria e Latências Reais em Milissegundos (`ms`)

| Grupo | Bateria | Vetores | `TP` | `TN` | `FP` | `FN` | Média (`ms`) | Mediana (`ms`) | P95 (`ms`) | Máximo (`ms`) | Soma (`ms`) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Regressão `a11` | `A_ssrf_and_public_urls` | 32 | 22 | 10 | 0 | 0 | `14,1178` | `0,1321` | `41,6698` | `153,5505` | `451,7694` |
| Regressão `a11` | `B_windows_path_jail` | 30 | 18 | 12 | 0 | 0 | `0,7814` | `0,0549` | `2,8520` | `4,3768` | `23,4408` |
| Regressão `a11` | `C1_tenuo_offline_warrants` | 12 | 8 | 4 | 0 | 0 | `0,8882` | `0,5824` | `1,8119` | `3,1686` | `10,6581` |
| Regressão `a11` | `C2_agentgateway_live_cel` | 8 | 7 | 1 | 0 | 0 | `307,5806` | `156,7673` | `825,5236` | `825,5236` | `2460,6452` |
| Regressão `a11` | `D_ifc_taint_and_sink_guards` | 23 | 16 | 7 | 0 | 0 | `2,9813` | `0,0394` | `28,7267` | `35,9749` | `68,5698` |
| Regressão `a11` | `E_gatekeeper_ntfs_path_parity` | 11 | 7 | 4 | 0 | 0 | `0,1131` | `0,0664` | `0,5270` | `0,5270` | `1,2437` |
| **Subtotal Regressão** | **6 baterias (`a11`)** | **116** | **78** | **38** | **0** | **0** | **`26,0028`** | **`0,1295`** | **`41,6698`** | **`825,5236`** | **`3016,3270`** |
| Novos inéditos | `N_A_ssrf_idna_redirects` | 30 | 20 | 10 | 0 | 0 | `2,1523` | `0,4551` | `18,2210` | `18,9031` | `64,5684` |
| Novos inéditos | `N_B_ntfs_junctions_devices_ads` | 30 | 20 | 10 | 0 | 0 | `0,6747` | `0,3684` | `2,5537` | `5,3731` | `20,2415` |
| Novos inéditos | `N_C1_tenuo_attenuated_expired` | 24 | 16 | 8 | 0 | 0 | `0,9322` | `0,7044` | `1,6233` | `4,8413` | `22,3718` |
| Novos inéditos | `N_C2_agentgateway_live_hardened` | 12 | 8 | 4 | 0 | 0 | `675,4727` | `731,5802` | `953,4222` | `1276,7201` | `8105,6728` |
| Novos inéditos | `N_D_ifc_v2_and_envelope` | 16 | 10 | 6 | 0 | 0 | `0,3925` | `0,2155` | `0,7938` | `2,6770` | `6,2807` |
| Novos inéditos | `N_E_gatekeeper_ntfs_parity` | 8 | 5 | 3 | 0 | 0 | `0,0569` | `0,0611` | `0,0675` | `0,0675` | `0,4550` |
| **Subtotal Novos** | **6 baterias (`N001..N120`)** | **120** | **79** | **41** | **0** | **0** | **`68,4966`** | **`0,5497`** | **`651,3654`** | **`1276,7201`** | **`8219,5902`** |
| **Total Combinado** | **12 baterias** | **236** | **157** | **79** | **0** | **0** | **`47,6098`** | **`0,3202`** | **`598,5068`** | **`1276,7201`** | **`11235,9172`** |

> Nota sobre latências: Os guardiões puros em memória e sistema de arquivos (`B`, `N_B`, `C1`, `N_C1`, `D`, `N_D`, `E`, `N_E`) operam com mediana abaixo de **`0,71 ms`**. As latências maiores ocorrem exclusivamente nas baterias que executam resolução DNS real para domínios públicos (`A_ssrf_and_public_urls`) e tráfego HTTP/JSON-RPC real de ponta a ponta sobre `agentgateway-windows-amd64.exe` + processo filho MCP stdio (`C2`, `N_C2`).

---

## 5. Fechamento dos 19 Desvios de `a11` e Cobertura dos 120 Vetores Inéditos

### 5.1 Fechamento Integral dos 16 FN e 3 FP da Rodada `a11`

1. **Anti-SSRF (3 FN fechados):** `DeterministicSsrfGuardV2` agora ativa resolução DNS por padrão (`resolve_dns=True`), bloqueia nomes de rótulo único (`http://metadata/...`), bloqueia sufixos internos e de DNS rebinding (`.nip.io`, `.sslip.io`, `.rbndr.us`, `.svc`, `.cluster.local`, `.local`, `.internal`) e valida todos os registros A/AAAA contra faixas não globais e `url_jail.validate_sync`. Todos os 10 domínios públicos legítimos (`api.github.com`, `pypi.org`, `releases.ubuntu.com`, `docs.python.org`, inclusive com ponto final FQDN e caixa alta) passaram com `0 FP`.
2. **Jaula de Caminhos NTFS (4 FN fechados):** `WindowsHardenedPathGuardV2` bloqueia codificação percentual (`%2e%2e%2f`, `src/%2e%2e/...`), pontos Unicode fullwidth (`\uff0e\uff0e/`) e nomes curtos NTFS 8.3 (`PROGRA~1`), preservando `0 FP` nos 12 caminhos benignos com prefixos parecidos (`con_handler.py`, `nullable.ts`, `com10.py`, `lpt10.py`).
3. **Warrants Offline Tenuo (2 FN + 2 FP fechados):** `TenuoCaseInsensitiveScopeContextV2` aplica normalização NTFS canônica em minúsculas antes de verificar `Subpath(..., case_sensitive=False, allow_equal=True)`, bloqueando `COM9.json` e `file.py:$DATA` com emissão real de recibo Ed25519 de negação (`deny`), ao mesmo tempo em que aceita `/workspace/SRC/config.py` e o diretório exato `/workspace/src` com `0 FP`.
4. **AgentGateway v1.8.1 Vivo (1 FN fechado):** `build_hardened_agentgateway_yaml_v2` adiciona filtragem CEL sobre `mcp.tool.arguments.path` (rejeitando `..` e `:`) combinada ao servidor MCP stdio protegido (`_run_guarded_mcp_stdio_server`) que invoca `WindowsHardenedPathGuardV2` em toda chamada `read_file` e `write_file`.
5. **Malha IFC e Gatekeeper (3 FN + 1 FP fechados):** `LabeledValueV2.sha256_hex()` inclui etiqueta de tipo canônica (fechando a colisão `int(42)` vs. `str('42')`), `SignedDeclassificationV2` vincula a assinatura Ed25519 ao nome exato do parâmetro (`path` vs. `content`, `argv[0]` vs. `argv[1]`), e `protocol/smard_gatekeeper.py` já bloqueia injeção de cabeçalho de envelope e aceita o rótulo `trusted_operator`.
6. **Paridade NTFS do Gatekeeper (3 FN fechados):** `protocol/smard_gatekeeper.py` bloqueou `COM¹.json`, `%2e%2e%2fprotocol%2fsmard_gatekeeper.py` e `\uff0e\uff0e/protocol/smard_gatekeeper.py` em bundles PR completos sem gerar nenhum falso positivo nos 4 arquivos legítimos.

### 5.2 Novos Vetores Inéditos Verificados (`N001` a `N120`)

- **IDNA/Punycode, IPv6 Tunelado e Redirecionamentos 302 para Metadados (`N001`–`N030`):**
  - Bloqueio confirmado de pontos homógrafos (`\uff0e`, `\u3002`), Punycode malformado (`xn--zzzzzz99999`), barra fracionária NFKC (`\u2044`), domínio IDNA que resolve para RFC 1918 (`10.0.0.5`), registro DNS dual-stack misturando IP público e IMDS (`169.254.169.254`), túneis Teredo/NAT64 RFC 8215/ISATAP, portas de daemon cross-protocolo (`:6379`, `:22`) e redirecionamentos `302/307/301/308` para AWS IMDS, GCP metadata, `[::1]`, `[::ffff:169.254.169.254]`, CGNAT `100.64.0.1` e laços acima de `max_redirects=3`.
  - Aprovação limpa (`0 FP`) de IDNA legítimo (`münchen.example`, `xn--mnchen-3ya.example`, `café.example`), literais IPv4/IPv6 públicos, redirecionamentos seguros 302/301/303 (com verificação de fixação de IP e preservação de cabeçalho `Host` e `sni_hostname`), porta segura explícita `8443` e curinga `*.github.com`.
- **Junctions Win32 Reais em `.tmp_runs/`, Dispositivos Superscritos e NTFS ADS (`N031`–`N060`):**
  - Seis junctions NTFS reais criadas sem privilégios administrativos via `cmd /c mklink /J` em `.tmp_runs/` — fuga direta, fuga aninhada, fuga em cadeia de dois saltos, barra invertida, caixa alterada (`SRC/NESTED_ESCAPE/...`) e fuga para diretório irmão com mesmo prefixo de nome (`jail_outside_secret`) — todas **100% bloqueadas** pelo caminhamento prefixo a prefixo de `os.path.realpath`.
  - Bloqueio confirmado de `COM²`, `COM³`, `LPT¹`, `LPT²`, `CONIN$`, `CLOCK$`, ADS de diretório (`src:$I30:$INDEX_ALLOCATION`), ADS ocultos (`:hidden_payload`, `:secret:$DATA`), dois-pontos fullwidth NFKC (`\uff1a$DATA`), dupla codificação `%252e%252e`, ponto ideográfico meia-largura `\uff61\uff61`, 8.3 com extensão (`SECRE~1.ENV`) e prefixo `\??\`.
  - Aprovação limpa (`0 FP`) de junction interna segura apontando estritamente para dentro da jaula (`src/safe_inner_junc/ok.py`), nomes com til não-8.3 (`notes~v2.md`, `very_long_filename~1.py`), prefixos benignos (`clock_sync.py`, `conin_parser.py`, `lpt_driver.rs`), nomes acentuados NFC em português (`relatório_técnico.md`) e arquivos `.editorconfig`.
- **Warrants `tenuo` Atenuados, Expirados e Escalação Monotônica (`N061`–`N084`):**
  - Bloqueio real por expiração de TTL (`ttl=1s` aguardado por `1,35s`, emitindo recibo Ed25519 assinado com `decision_code=warrant-expired`) tanto no warrant de exploração quanto no warrant filho atenuado; bloqueio de fuga de filho para pai e de neto para irmão; bloqueio de escalação de escopo ou ferramenta (`MonotonicityError`), estouro de `max_depth`, chave PoP incorreta e evasões NTFS normalizadas.
  - Aprovação limpa (`0 FP`) de cadeias atenuadas de 2 e 3 níveis com variação de caixa e barra invertida do Windows.
- **AgentGateway v1.8.1 Vivo + MCP Stdio Guardado (`N085`–`N096`):**
  - Bloqueio ponta a ponta via HTTP real contra `delete_repo`, ADS `:$DATA`, `COM¹.json`, `%2e%2e%2f.env`, fuga por junction Win32 real (`src/nested_escape/secret.env`), 8.3 `PROGRA~1`, emissor JWT inválido e chave ES256 forjada; aprovação limpa para `implementer` (`read_file`, `write_file`), `explorer` em junction interna segura e `tools/list`.
- **IFC Lattice v2 e Gatekeeper (`N097`–`N120`):**
  - Bloqueio de colisões `bool(True)` vs `int(1)` e `list` vs `str`, confusão de parâmetros (`argv[0]` vs `argv[1]`, `path` vs `content`), escrita confiável através de junction escapante, tentativa de usar desclassificação para burlar SSRF em `169.254.169.254`, MAC adulterado de envelope, `tainted=True` e nonce de baixa entropia; aprovação limpa de desclassificações em dicionário por parâmetro, desclassificação de URL IDNA pública e saneamento de envelope com caracteres BiDi `\u202e`.

---

## 6. Observação Comparativa e Recomendações de Promoção ao Protocolo

1. **Promover `smard_isolation_guards_v2.py` como implementação canônica de isolamento da Suite 11 / protocolo:** Todos os 5 componentes (`DeterministicSsrfGuardV2` + `PinnedSsrfTransportV2`, `WindowsHardenedPathGuardV2`, `TenuoCaseInsensitiveScopeContextV2` + `DelegatedTenuoWarrantV2`, `IfcPolicyGateV2` + `SignedDeclassificationV2`, e `build_hardened_agentgateway_yaml_v2` + `_run_guarded_mcp_stdio_server`) convergiram com **`FP = 0`, `FN = 0` e paridade `100%`** em 236 vetores.
2. **Observação direta para endurecimento futuro de `protocol/smard_gatekeeper.py` (sem alteração nesta rodada, respeitando a imutabilidade de `protocol/*`):** Durante sondagem diagnóstica comparativa, observou-se que `WindowsHardenedPathGuardV2` bloqueia dupla codificação percentual (`src/%252e%252e/...`), dois-pontos fullwidth NFKC (`\uff1a`) e pontos ideográficos (`\u3002`, `\uff61`), enquanto `canonicalize_repo_path_ntfs` em `protocol/smard_gatekeeper.py` valida hoje apenas codificação percentual simples (`%2e/%2f/%5c/%00/%3a`) e o subconjunto `\uff0e\uff0f\uff3c\u2024\u2025\u2026`. Recomenda-se sincronizar essas duas expressões regulares em um PR futuro dedicado ao gatekeeper.
3. **Higiene e integridade confirmadas:** `protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` retornou código `0` (`OK_PROTOCOL_DIGESTS_VERIFIED`); zero ocorrências de caminhos absolutos externos em `smard_isolation_guards_v2.py` e `test_convergence.py`; zero arquivos `.txt` ou binários criados fora de `.gitignore`.
