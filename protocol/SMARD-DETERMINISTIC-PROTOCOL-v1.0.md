<!-- doc-audience: human, preserve-voice -->
# Protocolo Determinístico Oficial SMard-Lulaby v1.0 — Governança Verificável da Intenção à Release

- **Identificador canônico:** `SMARD-DETERMINISTIC-PROTOCOL-v1.0` *(revisão consolidada pós-campanha empírica integral de 48 suítes reais e 16 Revisores Leaders `A`–`P` em Windows 11 NTFS)*
- **Repositório e branch de origem:** `mardemsean/smard-agent-flow-git` (`smard-agent-flow-lulaby-adr-tests`)
- **Estado atual de compromisso:** `presented / awaiting response` *(minuta técnica auditada, endurecida e submetida à deliberação soberana do operador; nenhum agente está autorizado a promovê-la para `ratified` por conta própria, conforme `RULES.md` R3 e `DOCUMENTARY-RATIFICATION.md`)*
- **Autoridade exclusiva de contratação e ratificação:** Professor Sean Mardem (Operador Soberano — SMard Labs Neural)
- **Escopo tecnológico vinculante:** Python `3.12–3.14+`, TypeScript / Node.js `22+` ESM, Rust (`cargo` / `rustc`), PowerShell `7.2+` (`.ps1` / `.psm1` / `.psd1`) e fluxos GitHub Actions (`.github/workflows/*.yml`), operando de forma idêntica em estações Windows 11 (`NTFS` / `CRLF` / `UTF-8 BOM`) e em executores Linux/Windows de integração contínua, sem dependência de SaaS proprietário fechado nem de GitHub Enterprise Cloud.

---

## Art. 1º — Objeto e Definição Estrita de Regra Determinística

1. Este Protocolo institui a cadeia mecânica, criptográfica e reproduzível que vincula **Intenção → Requisito (`REQUIREMENT-ZERO` / `requirement-NNNN`) → Decisão Arquitetural (`PREFLIGHT-ADR`) → Especificação e Ponte de Tarefas (`SPECS-TASKS-BRIDGE`) → Código-Fonte → Teste Automatizado → Pull Request → Release e Entrega (`DEL-NNNN`)**.
2. Para todos os efeitos deste Protocolo, considera-se **portão determinístico** exclusivamente o verificador computacional versionado que, recebendo os mesmos bytes de entrada, as mesmas versões fixadas de ferramentas e a mesma política assinada, produz invariavelmente o mesmo código de saída (`0` para conformidade; `!= 0` para bloqueio com identificação exata do arquivo, linha ou digest violado), sem consultar rede externa variável, relógio volátil, semente aleatória não fixada ou modelo de linguagem.
3. **Vedação absoluta de julgamento por IA:** pareceres, revisões, pontuações de risco ou mensagens `"LGTM"` emitidas por qualquer modelo de linguagem possuem natureza meramente auxiliar e consultiva, jamais satisfazendo requisito de aprovação, cobertura, conformidade arquitetural ou ratificação documental.

---

## Art. 2º — Fronteira Soberana entre Execução Automática e Decisão Humana

1. **Competência 100% Automática e Bloqueante (Impossível de Contornar por Argumento Textual):**
   - Validação sintática, checagem estática de tipos e ausência de nós de erro na árvore sintática;
   - Imposição de fronteiras arquiteturais entre camadas e ausência de dependências circulares;
   - Integridade de hashes criptográficos `SHA-256` entre documentos derivados, âncoras de símbolos AST, contratos entre linguagens e recibos de evidência;
   - Cobertura mínima obrigatória estritamente sobre as linhas novas ou modificadas no diff;
   - Varredura de segredos, vulnerabilidades novas em arquivos de dependências travadas (*lockfiles*), caracteres Unicode furtivos (*Trojan Source* / bidirecionais) e caminhos externos proibidos;
   - Verificação de árvore combinada pré-merge (`git merge-tree --write-tree` + verificação AST pós-merge) e validação de recibos criptográficos de execução de testes (`in-toto/witness` OIDC + assinatura SSH nativa multi-pai).
2. **Competência Humana Exclusiva e Inalienável (Reservada ao Operador):**
   - Fundar, emendar ou ratificar `REQUIREMENT-ZERO.MD`, `requirement-NNNN.md` e `PREFLIGHT-ADR.md`;
   - Alterar qualquer arquivo de governança ou política protegida (`protocol/**`, `*.rego`, `*.cedar`, `*.cedarschema`, `.importlinter`, `.dependency-cruiser.*`, `deny.toml`, `.github/workflows/**`, `CODEOWNERS`, `refs/gittuf/*`);
   - Conceder exceção temporária motivada (*waiver* com prazo e escopo explícitos), aceitar risco residual e autorizar publicação final em produção;
   - Executar o comando interativo de assinatura humana (`protocol/Sign-SmardDeterministicProtocol.ps1`), o qual rejeita mecanicamente invocações redirecionadas ou não-interativas de agentes (`exit 2`).

---

## Art. 3º — Cadeia Documental Viva, Rastreabilidade e Âncoras AST Poliglotas

1. **Rastreabilidade Documental e Cobertura Bidirecional nas Cinco Superfícies (`throughline >= v6.1.0` Apache-2.0 + `verify_bridge_coverage` em `protocol/smard_gatekeeper.py`):**
   - Por evidência empírica da campanha de substitutos (`Rep04`, `12/12`, `0 FP / 0 FN`, mediana `5,35 ms`), ficam **descontinuados** `bearcove/tracey v1.4.0` (sem binário Windows, vazamento de handles Win32 em daemon e `exit 0` em requisitos órfãos) e `Guardantix/doc-lattice v7.4.1` (falha fatal em `reconcile` no `win32` e sob `UTF-8 BOM`).
   - Todo documento derivado declara seu ancestral e tem seu `SHA-256` ratificado via `throughline` (com pré-normalização de BOM em `throughline.toml`), enquanto `smard_gatekeeper.py::verify_bridge_coverage` audita as cinco superfícies (`.py`, `.ts/.tsx`, `.rs`, `.ps1/.psm1`, `.yml`), bloqueando requisitos órfãos com `exit 1` e exigindo incremento explícito de revisão (`+N`).
   - Nos recibos formais de ratificação (`DOCUMENTARY-RATIFICATION.md`), o hash `SHA-256` incide sobre os bytes exatos em disco, acompanhado do par `(Encoding, EOL)`. Qualquer edição posterior à ratificação é presumida **material** por padrão e suspende a validade até nova manifestação humana.
2. **Deriva entre Requisito e Corpo de Função (`composite_polyglot_v3` — 0 FP / 0 FN nas 5 linguagens):**
   - Por evidência empírica (`Rep05`, `500/500` classificações idênticas, mediana `0,36 ms`), ficam **descontinuados** `raccioly/docguard v0.51.0` (`SyntaxError` sob `UTF-8 BOM` em Python e `F1 = 30,30%`) e `ubgo/docsync v0.1.10` (ausência de Rust e PowerShell 7).
   - **Python (`3.12–3.14+`):** `canonical_python_function_ast_sha256` v3 (`stdlib ast` puro em `protocol/smard_gatekeeper.py`, com normalização de stubs `...`/`pass` Ruff PIE790, suporte PEP 695/701 e rejeição fail-closed em colisões de nomes não qualificados entre classes/escopos).
   - **TypeScript ESM e Rust:** `ast-grep >= v0.51.3` (`MIT`) acoplado ao ledger dual `SHA-256` Documento↔Código com normalização `UTF-8 BOM`/`CRLF`.
   - **PowerShell 7 (`.ps1` / `.psm1`):** fica **proibido** o uso de `tree-sitter-powershell` como portão bloqueante (~8,3% de erro sintático). Toda análise sintática, bloqueio de invocação dinâmica (`&`/`./[scriptblock]::Create`/Lei 12 Área de Trabalho/NTFS ADS) e hash canônico AST (incluindo escopo raiz `__top_level__`) utiliza o parser oficial `[System.Management.Automation.Language.Parser]` via `Invoke-SmardPwshAstGate.ps1` v2.0.0 (`Conv05`, `200/200`, `0 FP / 0 FN`) + `PSScriptAnalyzer >= v1.25.0`.
   - **YAML / GitHub Actions:** `PyYAML` estrito com detecção de chaves duplicadas e rejeição de `UTF-16` / `UTF-8 BOM` não normalizado.

---

## Art. 4º — Três Zonas de Confiança e Atestação Criptográfica Git / CI

1. **Zona 1 (Estação de Trabalho — Confiança Restrita):** agentes operam em branches de tarefa sem acesso a chaves raiz de política, sem tokens OIDC de CI e sem permissão de push direto na branch principal.
2. **Zona 2 (Executor Efêmero de Integração Contínua — `in-toto/witness >= v0.12.0` endurecido):** executa a suíte completa sobre o commit exato sob `witness run -a git`, emitindo envelope DSSE `.intoto.jsonl` (`in-toto/attestation >= v1.2.0`) assinado por identidade efêmera OIDC/Fulcio (ou chave exclusiva de CI inacessível à Zona 1), com política Rego exigindo **conjunção estrita (`AND`)** entre `commithash == candidate_tree_commit_sha40`, `status == 0` e limpeza prévia de `build/`. Para proveniência estática SLSA v1.0 de releases, pode-se compor opcionalmente `sigstore/cosign >= v3.1.6` + `slsa-framework/verifier >= v0.1.2` (`dsseEnvelope` + `--require-signatures`, descartando `slsa-verifier v2.7.1` arquivado em `2026-12-02`).
3. **Zona 3 (Governança Criptográfica de Caminhos no Git — Substituição de `gittuf` por Assinatura SSH Nativa + Guardião Multi-Pai):**
   - Por evidência empírica (`Adv07`, `Rep06` e `Conv07`), fica **substituído** `gittuf v0.18.0` no Plano A devido a três falhas estruturais comprovadas em Windows 11 (bypass de rollback via merge commit de 2 pais em `changes.go:38-46`, glob case-sensitive no NTFS permitindo `.GITHUB/WORKFLOWS/...`, e falsos positivos persistentes em `SRC/` e `git merge --no-ff`).
   - A governança oficial opera por **Assinatura SSH Ed25519 Nativa do Git** (`gpg.format = ssh`, `gpg.ssh.allowedSignersFile`, fixando `gpg.ssh.program` no OpenSSH nativo Win32 e `core.longpaths = true`) combinada com o **Guardião Multi-Pai Determinístico** (`smard_git_attestation_guard.py`, `102/102`, `0 FP / 0 FN`, `0 MB` de binário extra e bootstrap `19,17x` mais rápido): inspeciona **todos os pais** de cada commit (incluindo octopus e criss-cross merges), aplica *casefold deny-wins* no NTFS, proíbe modos `120000` (symlink) e `160000` (submodule gitlink) em zonas protegidas e exige chave soberana humana para qualquer alteração em `protocol/**`, `.github/workflows/**`, `CODEOWNERS` ou `*.rego`/`*.cedar`.

---

## Art. 5º — Fronteiras Arquiteturais Executáveis e Contratos Entre Linguagens

1. **Memória e Interceptação Preventiva:** `MnemeHQ/mneme` governa `.mneme/project_memory.json`, operando em modo *fail-closed* (qualquer falha operacional bloqueia a escrita em vez de aprovar silenciosamente).
2. **Grafos Estáticos de Camadas por Linguagem (Substitutos Vencedores de `Rep08`, `0 FP / 0 FN`):**
   - **Python (`3.12–3.14+`):** **`seddonym/grimp >= v3.20`** (`BSD-2-Clause`) em processo acoplado à guarda AST v3 (`scan_python_ast_violations` em `protocol/smard_gatekeeper.py`, cobrindo arestas implícitas de `__init__.py`, `importlib`, `sys.modules`, `ctypes.CDLL`, `UTF-8 BOM` e NTFS ADS — `7,74 ms` médios, `>52x` mais rápido que `import-linter` e `tach`, vedando `tach` por falhar aberto em pacotes-ponte).
   - **TypeScript / JavaScript ESM:** **`oxlint >= v1.96.0` + `eslint-plugin-boundaries >= v7.4.5` + `eslint-import-resolver-oxc >= v0.15.0`** (100% `MIT`) com pré-guarda de remoção de `UTF-8 BOM` e varredura NTFS ADS, substituindo `dependency-cruiser 18.9.0` (que analisa silenciosamente `0 modules -> exit 0` sob `typescript@7.0.2`).
   - **Rust:** `cargo-deny >= v0.22.3` (`--offline`) + `cargo-audit` (`--no-fetch`) + `cargo-modules`.
   - **Regras AST Transversais:** `opengrep >= v2.1.0` (`LGPL-2.1`, vedado o pacote proprietário `semgrep-rules`).
   - **Fluxos GitHub Actions (`Rep07` + `Conv06`, `128/128`, `0 FP / 0 FN`):** **Trinca Endurecida + Pré-Guarda NTFS** (`zizmorcore/zizmor >= v1.33.1` com normalização efêmera de BOM + `jdx/jactionlint >= v2.7.0` calibrado + `Invoke-SmardPwshAstGate.ps1` v2.0.0 + suplemento AST PowerShell de 3ª ordem, 100% `MIT`), enumerando `.github/workflows` de forma case-insensitive para fechar o bypass de extensões `.YML` maiúsculas no NTFS e exigindo fixação por SHA-40, `persist-credentials: false` e `permissions` mínimas.
3. **Fechamento dos Três Pontos Cegos Estruturais (`Conv04`, `Rep10`, `Conv09`):**
   - **Importações dinâmicas e pontes nativas (`importlib` / `getattr` / `__import__` / `sys.modules` / `ctypes.CDLL`):** bloqueadas por `scan_python_ast_violations` v3 (`290/290`, `0 FP / 0 FN`, `0,0878 ms/vetor`) fora de registro explicitamente autorizado;
   - **Fronteiras FFI e HTTP/RPC:** **`tufin/oasdiff >= v1.41.0`** (`Apache-2.0`) sob guarda endurecida (`smard_contract_guard.py`: pré-voo BOM/ADS/NTFS, resolução recursiva de `$ref` 2xx, `jsonSchemaDialect`, `servers[].url`, `x-sunset`, bloqueio de `$ref` remoto anti-SSRF — `52,10 ms`), composto com **`bufbuild/buf >= v1.75.0`** (`Apache-2.0`) para contratos `.proto` e verificadores semânticos PyO3/NAPI-RS (`#[pyo3(name/signature)]`, `#[napi(js_name)]`, camelCase automático) + `rustc --emit=metadata` / `pyright` / `tsc`;
   - **Sincronia Especificação ↔ Configuração ↔ Docker:** validação determinística cruzada impedindo divergências de portas, hosts ou faixas de versão.

---

## Art. 6º — Portão Único de Pull Request (Cedar + OPA) e Fila Serializada Anti-Skew

1. **Juiz Hermético de Política em Dupla Camada (`Rep01` + `Conv02` — `0 FP / 0 FN`, `0` crashes):**
   - **Estágio Primário em Memória (`0,99 ms`, `300,5x` mais rápido que subprocesso `opa.exe`):** carregador estrito **RFC 8259** (rejeita chaves duplicadas, `NaN`/`Infinity`, overflow `1e309`, surrogates `U+D800..U+DFFF`, `UTF-16/32` e inteiros fora de `|x| <= 2^53 - 1`) + **`jsonschema >= v4.26.0` Draft 2020-12 strict-int** (`protocol/policy/smard_pr_bundle_2020_12.schema.json`) + Canonicalizador NTFS + **`cedar-policy` (`cedarpy >= v4.12.2` / `cedar >= v4.15.0`, Apache-2.0, verificado formalmente em Lean 4)** sobre `protocol/policy/smard_pr_gate.cedar` e `protocol/policy/smard_pr_gate.cedarschema`.
   - **Estágio Co-Verificador Declarativo (`OPA >= v1.23.0` + `Conftest >= v0.71.1`):** `protocol/policy/smard_pr_gate.rego` v3 (corrigido com escape Go RE2 `\x{ff0e}...\x{ff61}`, `is_strict_int_field`, `MAX_SAFE_INT = 2^53 - 1` e `scanner_telemetry` fail-closed), compilado sob `capabilities.hermetic.json` e **`--strict-builtin-errors`** com paridade decisória `100%` contra `smard_gatekeeper.py` v3. As políticas são lidas exclusivamente da branch base protegida.
2. **Cobertura Diferencial, Vulnerabilidades e Segredos (`Rep02` + `Rep03` + `Conv03`):**
   - **`diff-cover >= v11.0.5`:** cobertura estrita sobre linhas modificadas no diff (`fetch-depth: 0`);
   - **CVEs em Lockfiles (`Rep02`, `21/21`, `0 FP / 0 FN`):** **`aquasecurity/trivy >= v0.77.0 --offline-scan`** (`Apache-2.0`, `189,63 ms` médios — `10,8x` mais rápido) acoplado ao pré-normalizador de `UTF-8`/`UTF-16 BOM` e guarda NTFS/ADS/`NUL` como portão local hermético, composto com **`google/osv-scanner >= v2.7.1 --no-ignore`** pré-normalizado como segundo oráculo em CI + `cargo-audit`/`cargo-deny` offline em Rust;
   - **Segredos e Trojan Unicode (`Rep03` + `Conv03`, `289/289`, `0 FP / 0 FN`):** `protocol/smard_gatekeeper.py` v3 (`0,14 ms` p50, decodificação UTF-16 BOM, 24 famílias de credenciais + allowlist segura de placeholders marcados) composto com **`betterleaks >= v1.10.1`** (`MIT`, `138 ms`) em pré-commit/CI (rejeitando `trufflehog` por licença `AGPL-3.0`, `detect-secrets` por `51,1%` FP e `ripsecrets` por erro de compilação no Windows);
   - **`hmarr/codeowners`** (wrapper fail-closed) impedindo arquivos órfãos de revisão.
3. **Fila Especulativa Anti-Skew Semântico (`Rep12` + `Conv08`, `91/91`, `0 FP / 0 FN`):**
   - Nenhum Pull Request avança direto sobre base defasada. O portão serializado (`smard_semantic_merge_queue.py`) combina **`git merge-tree --write-tree --messages`** com driver sintático AST **`mergiraf >= v0.20.0`** fora de processo via `.git/info/attributes` (ou alternativa 100% `Apache-2.0` **`weave-driver >= v0.7.1`**), bisseção binária FIFO para isolar culpados em lotes de 2–8 PRs, auditoria em memória via `git ls-tree -r` (colisões NTFS, dispositivos Win32, submódulos `160000`), verificação AST pós-merge de aridade/assinatura/símbolos na árvore fundida sob `witness run` e promoção atômica via `git merge --no-ff`. (`jj v0.47` fica descartado por `MAX_PATH` e perda de assinatura SSH Ed25519 no rebase.)

---

## Art. 7º — Seleção Auditável de Contexto, Sanitização Unicode e Isolamento MCP / Tenuo

1. **Seletor Estrutural Híbrido Local (`Rep09` + `Conv10` — Substituição de `wingbox 0.19.2`):**
   - Por evidência empírica (`Rep09`, `49/49`, `0 FP / 0 FN`, mediana `301,84 ms`), fica **substituído** `aileron-tech/wingbox 0.19.2` (`0 nodes -> exit 0` sob `.gitignore` pai, crash sob BOM e cegueira para `src/`) e descartado `@sourcegraph/scip-python` (crash Windows 11).
   - O seletor canônico é o **`SmardScipAstCompositeSelector`** (`Python 3.14 AST endurecido` + `facebook/pyrefly >= v1.5.2 --report-scip` `MIT` + `astral-sh/ty >= v1.1.0` `MIT` + PageRank determinístico com desempate lexicográfico canônico + busca binária de orçamento de tokens), entregando determinismo bit-a-bit `100/100` em ordens embaralhadas e carimbo obrigatório de 5 campos (`repositório`, `arquivo::símbolo`, `commit SHA-40`, `data/hora ISO-8601` e `motivo determinístico`).
2. **Quarentena de Evidência Externa e Anti-Trojan Source:** todo material externo (repositórios via `ossf/scorecard >= v5.7.0`, issues, páginas web) passa pela remoção/bloqueio de caracteres Unicode invisíveis, bidirecionais (`U+202A..U+202E`, `U+2066..U+2069`), fillers (`U+2800`, `U+17B4..U+17B5`, `U+1BCA0..U+1BCA3`, `U+1D173..U+1D17A`) e tags (`U+E0000..U+E01EF`, ancorando `U+FE0F` apenas a emoji em Markdown), sendo encapsulado com `nonce` criptográfico de 128 bits, selo `HMAC-SHA256`, sanitização de delimitadores `[EVIDENCE]` sem corromper identificadores (`[evidence_row for ...]`), rejeição de cabeçalhos NUL/`U+2028` e rótulo `integrity_label: "untrusted_external"`, `executable: false`.
3. **Mandados Criptográficos, Anti-SSRF, Sandbox NTFS e Gateway MCP (`Rep11` + `Conv11`, `236/236`, `0 FP / 0 FN`):**
   - **Anti-SSRF:** `ssrfguard >= v0.4.1` (`Apache-2.0`) + pré-filtro TLD interno + `tenuo.UrlSafe` + pinning de IP em `1` lookup (descartado `httpx-secure` por vazar `TCP SYN` antes da checagem);
   - **Sandbox NTFS:** `pathvalidate >= v3.3.1` (`MIT`) + `path-jail >= v0.4.1` + gate `%2e`/`%252e`/NFKC/`8.3`/`os.path.isreserved`/NTFS ADS/`:stream` + `realpath.casefold`;
   - **Warrants e Gateway MCP:** mandados `Ed25519` offline `tenuo-ai/tenuo >= v0.3.9` com `Subpath(case_sensitive=False, allow_equal=True)` + `agentgateway >= v1.8.1` standalone (`jwtAuth: strict`, `authorization` CEL sobre `mcp.tool.arguments`, portas efêmeras `127.0.0.1:0` e JWKS sem BOM; descartado `lasso-security/mcp-gateway` por `8 FN` e crash).

---

## Art. 8º — Autocontenção Estrita de Worktree e Proteção da Área de Trabalho

1. Todo código, script, manifesto, teste ou configuração versionada sob este Protocolo resolve recursos exclusivamente dentro da própria worktree via caminhos relativos (`Path(__file__).resolve()` / `$PSScriptRoot`), sendo bloqueada pelo `smard_gatekeeper.py` qualquer referência a outras pastas de repositórios locais ou letras de unidade externas.
2. É terminantemente proibida a criação de arquivos, pastas ou atalhos na Área de Trabalho do operador (`Desktop`).

---

## Art. 9º — Cronograma Operacional de Implantação em Três Ondas

- **Onda 1 (Imediata — Zero Infraestrutura Externa):** ativação local e em CI de `smard_gatekeeper.py` v3, pipeline de política `RFC-8259 + jsonschema + Cedar` (`0,99 ms`) com co-verificação `OPA/Conftest` hermético (`--strict-builtin-errors`), Trinca GHA (`zizmor + jactionlint + Invoke-SmardPwshAstGate.ps1` v2.0.0 + pré-guarda NTFS), `grimp 3.20` (Python) + `oxlint + eslint-plugin-boundaries` (TS) + `cargo-deny`/`cargo-audit` (Rust) + `opengrep`, `diff-cover`, `trivy --offline-scan` + `osv-scanner --no-ignore`, `betterleaks`, `throughline + verify_bridge_coverage`, `composite_polyglot_v3` (`ast-grep`) e `SmardScipAstCompositeSelector` (`pyrefly + ty`).
- **Onda 2 (Fila Anti-Skew e Atestação Criptográfica):** ativação da fila especulativa `git merge-tree --write-tree` + `mergiraf` (ou `weave-driver`) + verificação AST pós-merge (`smard_semantic_merge_queue.py`), recibos `in-toto/witness` OIDC (`-a git` + Rego `commithash`) e governança de caminhos por Assinatura SSH Ed25519 Nativa + Guardião Multi-Pai (`smard_git_attestation_guard.py`).
- **Onda 3 (Fronteira Criptográfica de Agentes e MCP):** ativação de `agentgateway` standalone (`default-deny` CEL sobre argumentos + credenciais JIT), mandados `tenuo` `case_sensitive=False` por fase, `ssrfguard` com IP pinning, `pathvalidate + path-jail` e `SignedDeclassification` v2.

---

## Art. 10º — Cláusula de Contratação e Vigência

Este Protocolo permanece no estado `presented / awaiting response` até que o Operador Soberano (Professor Sean Mardem), por ato próprio e intransferível em terminal interativo humano, execute a cerimônia de ratificação vinculada ao recibo `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md` ou registre sua assinatura criptográfica explícita.
