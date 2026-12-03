<!-- doc-audience: human, preserve-voice -->
# Protocolo Determinístico Oficial SMard-Lulaby v1.0 — Governança Verificável da Intenção à Release

- **Identificador canônico:** `SMARD-DETERMINISTIC-PROTOCOL-v1.0`
- **Repositório e branch de origem:** `mardemsean/smard-agent-flow-git` (`smard-agent-flow-lulaby-adr-tests`)
- **Estado atual de compromisso:** `presented / awaiting response` *(minuta técnica auditada e submetida à deliberação soberana do operador; nenhum agente está autorizado a promovê-la para `ratified` por conta própria, conforme `RULES.md` R3 e `DOCUMENTARY-RATIFICATION.md`)*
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
   - Verificação de árvore combinada pré-merge (`git merge-tree --write-tree`) e validação de recibos criptográficos de execução de testes (`in-toto/witness` OIDC).
2. **Competência Humana Exclusiva e Inalienável (Reservada ao Operador):**
   - Fundar, emendar ou ratificar `REQUIREMENT-ZERO.MD`, `requirement-NNNN.md` e `PREFLIGHT-ADR.md`;
   - Alterar qualquer arquivo de governança ou política protegida (`protocol/**`, `*.rego`, `.importlinter`, `.dependency-cruiser.*`, `deny.toml`, `.github/workflows/**`, `CODEOWNERS`, `refs/gittuf/*`);
   - Conceder exceção temporária motivada (*waiver* com prazo e escopo explícitos), aceitar risco residual e autorizar publicação final em produção;
   - Executar o comando interativo de assinatura humana (`protocol/Sign-SmardDeterministicProtocol.ps1`), o qual rejeita mecanicamente invocações redirecionadas ou não-interativas de agentes (`exit 2`).

---

## Art. 3º — Cadeia Documental Viva e Detecção Automática de Deriva

1. **Deriva entre Documentos (`Guardantix/doc-lattice` + Recibo de Bytes Exatos):** todo documento derivado declara explicitamente seu ancestral (`derives_from`) e registra o resumo `SHA-256` verificável. Nos recibos formais de ratificação (`DOCUMENTARY-RATIFICATION.md`), o hash `SHA-256` incide sobre os bytes exatos em disco, acompanhado do marcador explícito `LF` ou `CRLF`. Qualquer edição posterior à ratificação é presumida **material** por padrão e suspende a validade até nova manifestação humana.
2. **Rastreabilidade de Cobertura nas Cinco Superfícies (`bearcove/tracey`):** requisitos e regras vinculam-se a funções e testes em `.py`, `.ts/.tsx`, `.rs`, `.ps1/.psm1` e `.yml` via anotações estruturais auditadas em pré-commit e CI, bloqueando requisitos órfãos ou especificações alteradas sem incremento explícito de revisão (`+N`).
3. **Deriva entre Requisito e Corpo de Função:**
   - **Python, TypeScript e Rust:** auditados via âncoras determinísticas `.docguard-anchor-lock.jsonl` (`raccioly/docguard >= v0.51.0` em modo estritamente determinístico `guard` / `anchors`, **ficando expressamente proibida a flag `verify --semantic`**). Mudanças puramente cosméticas (espaços, comentários, `CRLF`/`LF`) preservam o hash AST; qualquer mutação lógica no corpo da função reprova o portão até revisão explícita.
   - **PowerShell 7 (`.ps1` / `.psm1`):** fica **proibido** o uso de `tree-sitter-powershell` como portão bloqueante devido à taxa empírica de ~8,3% de falso erro sintático em construções reais (`--`, `--flag=valor`, tipos `.NET` aninhados). Toda análise sintática e cálculo de hash canônico AST em PowerShell 7 utiliza obrigatoriamente o parser oficial `[System.Management.Automation.Language.Parser]` somado ao `PSScriptAnalyzer >= v1.25.0`.

---

## Art. 4º — Três Zonas de Confiança e Atestação Criptográfica Git / CI

1. **Zona 1 (Estação de Trabalho — Confiança Restrita):** agentes operam em branches de tarefa sem acesso a chaves raiz de política, sem tokens OIDC de CI e sem permissão de push direto na branch principal.
2. **Zona 2 (Executor Efêmero de Integração Contínua):** executa a suíte completa sobre o commit exato sob `in-toto/witness run (>= v0.12.0)`, emitindo envelope DSSE `.intoto.jsonl` (`in-toto/attestation >= v1.2.0`) assinado por identidade efêmera OIDC/Fulcio (ou chave exclusiva de CI inacessível à Zona 1). Recibos gerados localmente na estação de trabalho falham deterministicamente em `witness verify`.
3. **Zona 3 (Registro Criptográfico no Git — `gittuf >= v0.18.0`):** políticas de proteção de branches e caminhos críticos residem em `refs/gittuf/*` encadeadas no *Reference State Log* (RSL) verificável offline (`gittuf verify-ref`). Toda verificação de caminho protegido aplica **normalização canônica case-insensitive (`casefold`)** para neutralizar ataques de variação de caixa em sistemas de arquivos `NTFS` (`.GITHUB/WORKFLOWS/CI.YML` == `.github/workflows/ci.yml`).

---

## Art. 5º — Fronteiras Arquiteturais Executáveis e Contratos Entre Linguagens

1. **Memória e Interceptação Preventiva:** `MnemeHQ/mneme` governa `.mneme/project_memory.json`, operando em modo *fail-closed* (qualquer falha operacional do verificador bloqueia a escrita em vez de aprovar silenciosamente).
2. **Grafos Estáticos de Camadas por Linguagem:**
   - **Python (`3.12–3.14+`):** `import-linter >= v2.17` validando camadas e independência transitiva (vedado `tach` com `source_roots` sobrepostos enquanto persistir não-determinismo de `HashSet`);
   - **TypeScript / JavaScript ESM:** `dependency-cruiser >= v18.9.0`;
   - **Rust:** `cargo-deny >= v0.22.3` + `cargo-modules`;
   - **Regras AST Transversais:** `opengrep >= v2.1.0` (`LGPL-2.1`, vedado o pacote proprietário `semgrep-rules`);
   - **Fluxos GitHub Actions:** dupla obrigatória `zizmorcore/zizmor >= v1.33.1` + `jdx/jactionlint >= v2.7.0`, exigindo fixação de todas as actions por commit `SHA` completo de 40 caracteres, `persist-credentials: false` e `permissions` mínimas explícitas.
3. **Fechamento dos Três Pontos Cegos Estruturais:**
   - **Importações dinâmicas (`importlib` / `getattr` / `__import__`):** bloqueadas fora de módulo explícito de registro autorizado e auditadas em execução de testes;
   - **Fronteiras FFI e HTTP:** contratos gerados e verificados por `git diff --exit-code` (`pyo3-stub-gen` para Rust↔Python, `ts-rs` para Rust↔TypeScript e `tufin/oasdiff >= v1.41.0` `breaking` para OpenAPI);
   - **Sincronia Especificação ↔ Configuração ↔ Docker:** validação determinística cruzada impedindo divergências de portas, hosts ou faixas de versão (como o caso `8080` vs `8888`).

---

## Art. 6º — Portão Único de Pull Request e Fila Serializada Anti-Skew

1. **Juiz Hermético de Política (`OPA >= v1.23.0` + `Conftest >= v0.71.1`):** avalia o pacote consolidado `pr_bundle.json` sob o manifesto `protocol/capabilities.hermetic.json` (que extirpa `http.send`, funções de rede e `time.now_ns` em tempo de compilação) e `--strict-builtin-errors`. As políticas `.rego` são lidas exclusivamente da branch base protegida.
2. **Cobertura Diferencial e Higiene de Dependências:** `diff-cover >= v11.0.5` exige cobertura estrita nas linhas modificadas pelo Pull Request (invocações separadas para XML e LCOV, `fetch-depth: 0`); `google/osv-scanner >= v2.7.1` barra vulnerabilidades novas em lockfiles; `gitleaks` barra segredos; e `hmarr/codeowners` (sob wrapper de saída não-zero) impede arquivos órfãos de revisão.
3. **Prevenção de Quebra Semântica Cruzada (*Semantic Merge Skew*):** nenhum Pull Request avança direto sobre base defasada. O portão serializado executa `git merge-tree --write-tree <base_atual> <head_pr>`, materializa a árvore combinada em checkout isolado, roda toda a bateria determinística sob `witness run` e promove exclusivamente via `git merge --no-ff`, preservando intactos os commits e assinaturas originais do autor.

---

## Art. 7º — Seleção Auditável de Contexto, Sanitização Unicode e Isolamento MCP / Tenuo

1. **Seletor Estrutural Híbrido Local:** combina grafo sintático e `PageRank` personalizado com resolução multi-salto (`astral-sh/ty >= 1.0.0` / `pyrefly >= 1.5.2` para Python `3.14`), ajuste binário de orçamento de tokens, filtro automático contra vazamento de chaves privadas/tokens e carimbo obrigatório de 5 campos (`repositório`, `arquivo::símbolo`, `commit SHA-40`, `data/hora ISO-8601` e `motivo determinístico da seleção`). Busca vetorial/semântica (`ChunkHound`) é restrita à descoberta exploratória fria e jamais participa de análise de impacto ou portão de PR.
2. **Quarentena de Evidência Externa e Anti-Trojan Source:** todo material externo (repositórios avaliados via `ossf/scorecard >= v5.7.0`, issues, páginas web) passa por remoção/bloqueio de caracteres Unicode invisíveis, bidirecionais (`U+202A..U+202E`, `U+2066..U+2069`) e tags (`U+E0000..U+E007F`), sendo encapsulado com `nonce` criptográfico de 128 bits por sessão e rótulo `integrity_label: "untrusted_external"`, `executable: false`. Conteúdo externo é tratado exclusivamente como dado passivo sob inspeção; qualquer tentativa de usá-lo como argumento de shell, escrita ou rede dispara bloqueio mecânico.
3. **Mandados Criptográficos e Gateway MCP:** delegações a subagentes operam sob mandados `Ed25519` offline atenuados por fase (`tenuo-ai/tenuo >= v0.3.9` + `url_jail`/`path_jail`/`proc_jail`), e conexões MCP externas atravessam `agentgateway >= v1.8.1` em modo standalone com `jwtAuth: strict`, regras CEL *default-deny* e injeção *just-in-time* de credenciais fora do ambiente do agente.

---

## Art. 8º — Autocontenção Estrita de Worktree e Proteção da Área de Trabalho

1. Todo código, script, manifesto, teste ou configuração versionada sob este Protocolo resolve recursos exclusivamente dentro da própria worktree via caminhos relativos (`Path(__file__).resolve()` / `$PSScriptRoot`), sendo bloqueada pelo `smard_gatekeeper.py` qualquer referência a outras pastas de repositórios locais ou letras de unidade externas.
2. É terminantemente proibida a criação de arquivos, pastas ou atalhos na Área de Trabalho do operador (`Desktop`).

---

## Art. 9º — Cronograma Operacional de Implantação em Três Ondas

- **Onda 1 (Imediata — Zero Infraestrutura Externa):** ativação local e em CI de `smard_gatekeeper.py`, `Conftest/OPA` hermético, `zizmor + jactionlint`, `PSScriptAnalyzer` + extrator AST PowerShell 7, `import-linter` / `dependency-cruiser` / `cargo-deny` / `opengrep`, `diff-cover`, `osv-scanner`, `gitleaks`, `tracey` / `doc-lattice` / `docguard` (modo âncora) e seletor híbrido de contexto com `ty`/`pyrefly`.
- **Onda 2 (Fila Anti-Skew e Atestação Criptográfica):** ativação do workflow serial `git merge-tree --write-tree` + recibos `in-toto/witness` OIDC + política de caminhos `gittuf` (`refs/gittuf/rsl`).
- **Onda 3 (Fronteira Criptográfica de Agentes e MCP):** ativação de `agentgateway` standalone (`default-deny` CEL + credenciais JIT), mandados `tenuo` por fase e isolamento `toolhive` para servidores MCP STDIO sensíveis.

---

## Art. 10º — Cláusula de Contratação e Vigência

Este Protocolo permanece no estado `presented / awaiting response` até que o Operador Soberano (Professor Sean Mardem), por ato próprio e intransferível em terminal interativo humano, execute a cerimônia de ratificação vinculada ao recibo `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md` ou registre sua assinatura criptográfica explícita.
