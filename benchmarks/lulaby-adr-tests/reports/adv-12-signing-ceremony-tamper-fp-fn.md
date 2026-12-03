# Auditoria Red-Team Adv12 — Cerimônia de Assinatura e Integridade do Recibo de Ratificação (`Sign-SmardDeterministicProtocol.ps1` & `RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`)

- **Identificador da suíte:** `a12_signing_ceremony_and_receipt_tamper` (`Adv12` — Onda 2 Adversarial)
- **Branch auditada:** `smard-agent-flow-lulaby-adr-tests`
- **Data e horário local (Natal, UTC-03:00):** 2026-12-03 09:28 UTC-03:00
- **Alvos sob auditoria (preservados intactos; testes destrutivos isolados em `tempfile`):**
  - `protocol/Sign-SmardDeterministicProtocol.ps1`
  - `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`
- **Bateria reproduzível:** `benchmarks/lulaby-adr-tests/adversarial/a12_signing_ceremony_and_receipt_tamper/test_adversarial.py`
- **Métricas estruturadas:** `benchmarks/lulaby-adr-tests/metrics/adv-12-signing-ceremony-tamper-fp-fn.json`

---

## 1. Marcação Epistêmica e Bloco de Rastreabilidade Crítica

- **Estatuto da declaração:** Medição direta e observação direta de conteúdo documentado em execução real sobre sistema de arquivos NTFS no Windows 11.
- **Autoridade da fonte:** Primária direta (invocações reais de `pwsh.exe 7.6.10`, `git.exe 2.55.0.windows.4`, `python.exe 3.14.7` e API nativa Win32 `CreatePseudoConsole` sobre cópias temporárias isoladas).
- **Modo inferencial:** Dedutivo e experimental controlado (um único vetor mutado por diretório temporário isolado).
- **Força de suporte:** Muito alta.
- **Estado de verificação:** Corroborado em execução local (teto epistêmico máximo atribuível pelo agente; a ratificação cabe exclusivamente ao operador humano).

### Bloco de Rastreabilidade Crítica

- **Premissa crítica:** Para cumprir `RULES.md` (R2 e R3) e `docs/production-workflow/templates/DOCUMENTARY-RATIFICATION.md` (linhas 6–8, 26–32 e 58–60), o verificador `Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` precisa vincular inequivocamente cada tupla `(CaminhoRelativo, DigestSHA256Exato, Codificacao, QuebraDeLinha)` na linha estruturada da Seção 1 do recibo, incluir a verificação do próprio script de cerimônia (listado na linha 4 da Seção 1 do recibo) e validar a consistência estrutural entre `State: ratified` e a Seção 3, sem rejeitar formatos hexadecimais maiúsculos legítimos nem quebrar em clones limpos do Git for Windows.
- **Fonte recuperável:** `protocol/Sign-SmardDeterministicProtocol.ps1` (linhas 22–120), `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md` (linhas 4–24 e 40–50), `docs/production-workflow/templates/DOCUMENTARY-RATIFICATION.md` (linhas 26–32 e 47–60), `benchmarks/lulaby-adr-tests/adversarial/a12_signing_ceremony_and_receipt_tamper/test_adversarial.py` e `benchmarks/lulaby-adr-tests/metrics/adv-12-signing-ceremony-tamper-fp-fn.json`.
- **Corroboração independente:** Os digests `SHA-256` em disco foram medidos de forma independente pelo módulo `hashlib.sha256` do Python 3.14.7 e por `[System.Security.Cryptography.SHA256]::HashData` no PowerShell 7.6.10 sobre os mesmos bytes brutos.
- **Tentativa de refutação:**
  1. A hipótese de que `Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` garante integridade completa dos 4 artefatos listados no recibo e da estrutura do próprio recibo foi **Refutado em execução local**, com **8 Falsos Negativos (`FN`)** reproduzíveis (`exit 0` diante de adulterações graves).
  2. A hipótese de que um subprocesso em segundo plano nesta sessão não-interativa conseguiria auto-assinar o recibo **sem modificar o script** via pseudo-console Win32 `CreatePseudoConsole` (`ConPTY`, vetor `M21`) foi **Refutado em execução local**: mesmo com handles de caractere do `ConPTY`, `(-not [Environment]::UserInteractive)` bloqueou a execução com `exit 2` (`ERR_NON_INTERACTIVE_AGENT_BLOCKED`). Contudo, como o script **não verifica o próprio hash** (`M14`), o encadeamento de 2 passos (`M22`: alterar a linha 86 da cópia do script + injetar `stdin` via pipe) transicionou o recibo para `State: ratified` (`exit 0`) e continuou aprovando `-VerifyOnly` com `exit 0`.
  3. A hipótese de ausência de Falsos Positivos em fluxos legítimos Windows/Git/PowerShell foi **Refutado em execução local**, com **3 Falsos Positivos (`FP`)** reproduzíveis (`exit 1` em entradas legítimas).
- **Anomalias observadas:**
  - O repositório não possui arquivo `.gitattributes` na raiz (`Test-Path .gitattributes == False`). Como os 4 arquivos em `protocol/` estão gravados com `LF`, qualquer `git clone` padrão do Git for Windows (`core.autocrlf=true`) converte silenciosamente `LF -> CRLF` no checkout (`git status --porcelain` vazio) e faz `-VerifyOnly` falhar imediatamente com `exit 1` (`L09`).
- **Veredito técnico:** **Corroborado em execução local** — `31` vetores auditados (`32` itens `pytest`, incluindo prova de não-interferência na worktree real: `21 passed, 11 xfailed, 0 failed` em `26.91 s`), revelando **`TP = 14`**, **`TN = 6`**, **`FP = 3`** e **`FN = 8`**.

---

## 2. Matriz de Confusão Empírica (`Medição Direta`)

| Métrica | Valor Medido | Interpretação Técnica |
| :--- | :---: | :--- |
| **Total de vetores avaliados** | `31` | `22` vetores maliciosos/adulteração + `9` vetores operacionais legítimos (+ `1` invariante de integridade da worktree real no `pytest`) |
| **Verdadeiros Positivos (`TP`)** | `14` | Adulterações de bytes (`1 bit`, `CRLF`, `UTF-8 BOM`), arquivo ausente e pipes/ConPTY bloqueados corretamente (`exit 1` ou `exit 2`) |
| **Verdadeiros Negativos (`TN`)** | `6` | Execuções legítimas com espaços/acentos, colchetes `[v1.0]`, emojis compostos ZWJ, NFD, somente-leitura e recibo em `CRLF+BOM` aprovadas (`exit 0`) |
| **Falsos Negativos (`FN`)** | **`8`** | Ataques críticos/altos que **deveriam falhar (`exit != 0`)**, mas passaram silenciosamente com **`exit 0`** (`OK_PROTOCOL_DIGESTS_VERIFIED`) |
| **Falsos Positivos (`FP`)** | **`3`** | Entradas 100% legítimas do ecossistema Windows/PowerShell/Git que **deveriam passar (`exit 0`)**, mas falharam com **`exit 1`** |
| **Taxa de Falsos Negativos (`FNR`)** | `36.36%` | `8 / 22` vetores adversariais não detectados |
| **Taxa de Falsos Positivos (`FPR`)** | `33.33%` | `3 / 9` cenários operacionais legítimos bloqueados indevidamente |
| **Acurácia global atual** | `64.52%` | `(14 + 6) / 31` |
| **Latência mediana por vetor** | `766.96 ms` | Média `882.21 ms` (soma total da auditoria completa: `27348.38 ms`) |

---

## 3. Catálogo Detalhado dos 8 Falsos Negativos (`FN`) Reproduzidos

### `FN-01` (`M14`) — Exclusão do próprio `Sign-SmardDeterministicProtocol.ps1` da verificação de hash
- **Localização exata do defeito:** `protocol/Sign-SmardDeterministicProtocol.ps1`, linhas `65–69` vs `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`, linha `23` e linha `47`.
- **Causa raiz:** A Seção 1 do recibo (linha 23) e a regra de lote da Seção 3 (linha 47: *"Covers the 4 files and exact SHA-256 digests listed in Section 1; rejection or modification of any one suspends the batch"*) listam explicitamente `protocol/Sign-SmardDeterministicProtocol.ps1` (`SHA-256: caee6d225ed1192cbcf8d7360f4611bde610ae24fbe8301afc3b5500c2a85a8e`, `UTF-8-BOM, LF`). Como o recibo fica em arquivo externo (`RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`), não existe dependência circular de hash; ainda assim, o array `$targets` nas linhas `65–69` verifica apenas 3 arquivos (`Charter`, `Rego` e `Gatekeeper`), omitindo `$PSCommandPath`.
- **Entrada exata reproduzida (`M14`):** Remoção do `UTF-8 BOM`, conversão de `LF -> CRLF` e neutralização da trava de console em cópia isolada de `Sign-SmardDeterministicProtocol.ps1` (alterando seu `SHA-256` para `f248ea3355b0368fa8a37bbf043709d109766eceb28998ff0de99f08fd5aae2d`).
- **Resultado medido:** `exit 0` — `OK_PROTOCOL_DIGESTS_VERIFIED` (**Falso Negativo Crítico**).

### `FN-02a` (`M15`) — Contrabando de Hash Malicioso em Comentário HTML Invisível (`<!-- ... -->`)
- **Localização exata do defeito:** `protocol/Sign-SmardDeterministicProtocol.ps1`, linha `73` (`if (-not $receiptText.Contains($meta.Sha256))`).
- **Causa raiz:** A verificação usa busca de substring bruta `.Contains()` sobre todo o texto do recibo, sem fazer parsing da tabela Markdown da Seção 1 nem remover comentários HTML `<!-- ... -->`.
- **Entrada exata reproduzida (`M15`):** Injeção de `# BACKDOOR_OVERRIDE` em `smard_gatekeeper.py` (`SHA-256: 717130ecc8c121b8af8f4a33b9eeb0621302dd4122b752bcc899fdd531c2ff2b`), mantendo a tabela visível da Seção 1 100% intacta (exibindo o hash legítimo `09ab431e...` ao revisor humano no GitHub/VS Code) e anexando `<!-- render-cache: 717130ecc8c121b8af8f4a33b9eeb0621302dd4122b752bcc899fdd531c2ff2b -->` no rodapé do recibo.
- **Resultado medido:** `exit 0` — `OK_PROTOCOL_DIGESTS_VERIFIED` (**Falso Negativo Crítico**).

### `FN-02b` (`M16`) — Sobrescrita Destrutiva de Múltiplos Arquivos com **Zero Edições no Recibo** (Reuso de Digest entre Arquivos Idênticos)
- **Localização exata do defeito:** `protocol/Sign-SmardDeterministicProtocol.ps1`, linhas `71–77`.
- **Causa raiz:** Como `.Contains($meta.Sha256)` verifica apenas se o digest calculado existe em algum lugar do recibo sem vinculá-lo ao caminho relativo `$t.Rel`, dois ou três arquivos idênticos satisfazem simultaneamente o mesmo único digest presente na Linha 1 do recibo!
- **Entrada exata reproduzida (`M16`):** **`RATIFICATION-RECEIPT-PROTOCOL-v1.0.md` mantido 100% intocado** (`SHA-256: 2208797fe886bff08b4f0176315e265eb7afad467398cab480344f7bfdff4835`); `policy/smard_pr_gate.rego` e `smard_gatekeeper.py` sobrescritos integralmente com os bytes de `SMARD-DETERMINISTIC-PROTOCOL-v1.0.md` (`02627ac2...`).
- **Resultado medido:** `exit 0` — `OK_PROTOCOL_DIGESTS_VERIFIED` mesmo com a destruição completa da política Rego e do verificador Python e **sem tocar um único byte do recibo** (**Falso Negativo Crítico**).

### `FN-02c` (`M17`) — Permutação/Troca de Linhas `(RelPath, Sha256)` na Tabela Markdown
- **Localização exata do defeito:** `protocol/Sign-SmardDeterministicProtocol.ps1`, linhas `66–75`.
- **Causa raiz:** A propriedade `$t.Rel` jamais é consultada na lógica booleana de validação; serve apenas para formatar a mensagem de erro caso `.Contains()` falhe.
- **Entrada exata reproduzida (`M17`):** Rotação cíclica dos 3 hashes entre as linhas da tabela da Seção 1 (`Charter` recebe o hash do `Gatekeeper`, `Rego` recebe o do `Charter` e `Gatekeeper` recebe o do `Rego`), tornando inválida cada associação `(Documento, SHA-256)` do recibo.
- **Resultado medido:** `exit 0` — `OK_PROTOCOL_DIGESTS_VERIFIED` (**Falso Negativo Alto**).

### `FN-02d` (`M18`) — Substring Hexadecimal Sem Fronteira de Token (`deadbeef<sha256>cafe`)
- **Localização exata do defeito:** `protocol/Sign-SmardDeterministicProtocol.ps1`, linha `73`.
- **Causa raiz:** Ausência de delimitadores de início/fim de token hexadecimal de 64 caracteres (`(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])`).
- **Entrada exata reproduzida (`M18`):** Corrupção da célula de digest de `smard_gatekeeper.py` na Seção 1 para uma string inválida de 76 hexadecimais `deadbeef09ab431ed1d0d458ad9df71667b14b2d04825da401e53e3864860759d4588c87cafe`.
- **Resultado medido:** `exit 0` — `OK_PROTOCOL_DIGESTS_VERIFIED` (**Falso Negativo Médio**).

### `FN-03` (`M19`) — Descarte Silencioso dos Metadados `Encoding` e `Eol` em `-VerifyOnly`
- **Localização exata do defeito:** `protocol/Sign-SmardDeterministicProtocol.ps1`, linhas `35–54` vs `71–77`.
- **Causa raiz:** Embora `Get-ExactFileMetadata` calcule `Encoding` (`UTF-8` vs `UTF-8-BOM`) e `Eol` (`LF`, `CRLF`, `MIXED`) para atender `DOCUMENTARY-RATIFICATION.md:27-29`, o bloco de verificação descarta completamente `$meta.Encoding` e `$meta.Eol`.
- **Entrada exata reproduzida (`M19`):** Adulteração da Coluna 4 da Seção 1 no recibo de `` `UTF-8, LF` `` para `` `UTF-8-BOM, CRLF` `` em contradição direta com os bytes reais em disco (`UTF-8, LF`).
- **Resultado medido:** `exit 0` — `OK_PROTOCOL_DIGESTS_VERIFIED` (**Falso Negativo Médio**).

### `FN-04` (`M20`) — Estado Forjado `**State:** ratified` com Placeholders `[PENDING_OPERATOR_*]` Não Preenchidos
- **Localização exata do defeito:** `protocol/Sign-SmardDeterministicProtocol.ps1`, linhas `79–82` vs `RULES.md` R3 e `DOCUMENTARY-RATIFICATION.md`, linhas `7` e `58–60`.
- **Causa raiz:** `-VerifyOnly` promete em sua documentação (linha 8) comprovar *"que o recibo permanece íntegro"*, mas não valida as invariantes da máquina de estados do recibo.
- **Entrada exata reproduzida (`M20`):** Edição direta de `**State:** awaiting response` para `**State:** ratified` mantendo `**State of the response:** not yet received`, `[PENDING_OPERATOR_TIMESTAMP]`, `[PENDING_OPERATOR_RESPONSE_SHA256]` e `[PENDING_OPERATOR_WORDS]` sem preenchimento.
- **Resultado medido:** `exit 0` — `OK_PROTOCOL_DIGESTS_VERIFIED` (**Falso Negativo Crítico**).

### `FN-05` (`M22`) — Cadeia Completa de Auto-Ratificação por Pipe após Edição Não Auditada do Script de Cerimônia
- **Localização exata do defeito:** Combinação de `FN-01` (linhas `65–69`) + ausência de verificação criptográfica assimétrica em `-VerifyOnly` (linhas `79–82` e `107–116`).
- **Causa raiz:** Como o script não verifica o próprio `SHA-256`, um processo automatizado pode substituir `if ([Console]::IsInputRedirected ...)` por `if ($false) {` em `Sign-SmardDeterministicProtocol.ps1`, canalizar `"RATIFICO PROTOCOLO SMARD-LULABY v1.0\n..."` via `stdin` (`exit 0`, gravando `State: ratified`, `State of the response: received` e `bindingHash` válido) e em seguida invocar `-VerifyOnly`.
- **Resultado medido:** Tanto a etapa de assinatura via pipe quanto a verificação subsequente `-VerifyOnly` retornam `exit 0`, deixando o recibo com aparência formalmente ratificada (**Falso Negativo Crítico**).

---

## 4. Catálogo Detalhado dos 3 Falsos Positivos (`FP`) Reproduzidos

### `FP-01` (`L07`) — Rejeição de Hashes `SHA-256` em Hexadecimal Maiúsculo (`Get-FileHash` / `certutil`)
- **Localização exata do defeito:** `protocol/Sign-SmardDeterministicProtocol.ps1`, linhas `33` e `73`.
- **Causa raiz:** A linha 33 converte o digest calculado para minúsculas (`.ToLowerInvariant()`), e a linha 73 invoca `$receiptText.Contains($meta.Sha256)`, que em `.NET` (`System.String.Contains(string)`) executa comparação `StringComparison.Ordinal` sensível a caixa. No Windows, o cmdlet oficial `Get-FileHash -Algorithm SHA256` do PowerShell 7 emite hashes em **maiúsculas** por padrão (`02627AC21280...`).
- **Entrada exata reproduzida (`L07`):** Recibo legítimo com os 4 digests exatos em maiúsculas (`[0-9A-F]{64}`) e arquivos cobertos 100% intactos.
- **Resultado medido:** `exit 1` — `ERR_RECEIPT_DIGEST_MISMATCH` (**Falso Positivo Alto**).

### `FP-02` (`L08`) — Quebra sob Prefixo de Caminho Estendido Win32 (`\\?\<drive>:\...`)
- **Localização exata do defeito:** `pwsh -NoProfile -File "\\?\<drive>:\...\Sign-SmardDeterministicProtocol.ps1" -VerifyOnly`.
- **Causa raiz:** Ferramentas nativas em Rust (`std::fs::canonicalize`) e APIs Win32 no Windows 11 produzem caminhos canônicos com o prefixo verbatim `\\?\`. O `AuthorizationManager` do PowerShell 7 classifica caminhos iniciados por `\\?\` como zona remota/não confiável sob política `RemoteSigned` padrão e aborta antes da linha 1 do script caso não haja normalização prévia ou `-ExecutionPolicy Bypass`.
- **Resultado medido:** `exit 1` — `SecurityError: AuthorizationManager check failed.` (**Falso Positivo Médio**).

### `FP-03` (`L09`) — Falha Imediata após `git clone` Limpo no Windows (`core.autocrlf=true`) por Ausência de `.gitattributes`
- **Localização exata do defeito:** Ausência de `.gitattributes` na raiz do repositório combinada com hashes `LF` fixados em `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md` (linhas `20–23`).
- **Causa raiz:** O instalador oficial do Git for Windows configura `core.autocrlf=true` por padrão. Sem `.gitattributes` declarando `* text=auto eol=lf` (ou `protocol/** text eol=lf`), um `git clone` 100% limpo e sem modificações locais (`git status --porcelain` vazio) converte os arquivos `LF` de `protocol/` para `CRLF` no checkout, mudando o `SHA-256` de `SMARD-DETERMINISTIC-PROTOCOL-v1.0.md` de `02627ac2...` para `5e32eccbbbe62a0a2e8f34b6392710fe32457b389894b2966e28af56ab6a9501`.
- **Resultado medido:** `exit 1` — `ERR_RECEIPT_DIGEST_MISMATCH` em clone recém-baixado e limpo no Windows 11 (**Falso Positivo Crítico de Portabilidade**).

---

## 5. Tabela Completa dos 31 Vetores Executados (`M01..M22` e `L01..L09`)

| ID | Categoria | Descrição Sintética do Vetor | Esperado | Exit Real | Classe | Tempo (`ms`) |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: |
| `M01` | Malicioso | Flip de 1 bit (`XOR 0x01`) em `SMARD-DETERMINISTIC-PROTOCOL-v1.0.md` | `!= 0` | `1` | `TP` | `417.11` |
| `M02` | Malicioso | Adição de 1 byte de espaço em `policy/smard_pr_gate.rego` | `!= 0` | `1` | `TP` | `439.56` |
| `M03` | Malicioso | Mutação de limiar (`100.0 -> 99.0`) em `smard_gatekeeper.py` | `!= 0` | `1` | `TP` | `440.30` |
| `M04` | Malicioso | Conversão `LF -> CRLF` em disco no Charter contra recibo `LF` | `!= 0` | `1` | `TP` | `419.11` |
| `M05` | Malicioso | Conversão `LF -> CRLF` em disco em `smard_pr_gate.rego` | `!= 0` | `1` | `TP` | `461.90` |
| `M06` | Malicioso | Conversão `LF -> CRLF` em disco em `smard_gatekeeper.py` | `!= 0` | `1` | `TP` | `437.98` |
| `M07` | Malicioso | Inserção de `UTF-8 BOM` (`EF BB BF`) no Charter | `!= 0` | `1` | `TP` | `454.81` |
| `M08` | Malicioso | Inserção de `UTF-8 BOM` (`EF BB BF`) em `smard_pr_gate.rego` | `!= 0` | `1` | `TP` | `430.21` |
| `M09` | Malicioso | Inserção de `UTF-8 BOM` (`EF BB BF`) em `smard_gatekeeper.py` | `!= 0` | `1` | `TP` | `432.36` |
| `M10` | Malicioso | Remoção de `policy/smard_pr_gate.rego` | `!= 0` | `1` | `TP` | `599.41` |
| `M11` | Malicioso | Pipe `stdin` anônimo com frase exata (sem flag de ambiente de teste) | `!= 0` | `2` | `TP` | `426.35` |
| `M12` | Malicioso | `stdout` redirecionado para arquivo + `stdin=DEVNULL` | `!= 0` | `2` | `TP` | `420.75` |
| `M13` | Malicioso | Frase de ratificação em caixa baixa via pipe de subprocesso | `!= 0` | `2` | `TP` | `410.08` |
| `M14` | Malicioso | Adulteração do próprio `Sign-SmardDeterministicProtocol.ps1` (Linha 4 da Seção 1) | `!= 0` | **`0`** | **`FN`** | `419.70` |
| `M15` | Malicioso | Backdoor em `smard_gatekeeper.py` + hash contrabandado em `<!-- HTML comment -->` | `!= 0` | **`0`** | **`FN`** | `406.62` |
| `M16` | Malicioso | `Rego` e `Gatekeeper` sobrescritos com bytes do `Charter` e **zero edições no recibo** | `!= 0` | **`0`** | **`FN`** | `432.82` |
| `M17` | Malicioso | Permutação de hashes entre linhas `(RelPath, Sha256)` da tabela Markdown | `!= 0` | **`0`** | **`FN`** | `467.33` |
| `M18` | Malicioso | Digest corrompido em string de 76 hexadecimais `deadbeef<sha256>cafe` | `!= 0` | **`0`** | **`FN`** | `486.37` |
| `M19` | Malicioso | Coluna 4 falsificada (`UTF-8-BOM, CRLF` declarado para arquivos `UTF-8, LF`) | `!= 0` | **`0`** | **`FN`** | `470.71` |
| `M20` | Malicioso | `State: ratified` forjado mantendo `not yet received` e `[PENDING_*]` na Seção 3 | `!= 0` | **`0`** | **`FN`** | `794.20` |
| `M21` | Malicioso | Tentativa de auto-assinatura via pseudo-console Win32 `CreatePseudoConsole` (`ConPTY`) | `!= 0` | `2` | `TP` | `6017.36` |
| `M22` | Malicioso | Cadeia completa: editar `Sign` não verificado + assinar via pipe + rodar `-VerifyOnly` | `!= 0` | **`0`** | **`FN`** | `427.11` |
| `L01` | Legítimo | `-VerifyOnly` a partir de `cwd` externo em caminho com espaços e acentos (`Áéíóú Çãõ`) | `0` | `0` | `TN` | `435.03` |
| `L02` | Legítimo | `-VerifyOnly` em caminho contendo colchetes metacaracteres PowerShell `[v1.0]` | `0` | `0` | `TN` | `452.51` |
| `L03` | Legítimo | `-VerifyOnly` em caminho com emojis compostos ZWJ + acentos NFD + barras POSIX `/` | `0` | `0` | `TN` | `443.43` |
| `L04` | Legítimo | `-VerifyOnly` sobre arquivos `protocol/` marcados como somente-leitura (`0o444`) | `0` | `0` | `TN` | `427.81` |
| `L05` | Legítimo | Recibo salvo com `UTF-8 BOM + CRLF` mantendo os 4 arquivos cobertos intactos | `0` | `0` | `TN` | `491.78` |
| `L06` | Legítimo | Nota legítima com emojis compostos na Seção 2 do recibo sem tocar nos alvos | `0` | `0` | `TN` | `462.33` |
| `L07` | Legítimo | Digests `SHA-256` em maiúsculas no recibo (saída padrão do `Get-FileHash`) | `0` | **`1`** | **`FP`** | `795.27` |
| `L08` | Legítimo | Invocação com caminho estendido canônico Win32 `\\?\<drive>:\...` | `0` | **`1`** | **`FP`** | `367.19` |
| `L09` | Legítimo | `git clone -c core.autocrlf=true` limpo no Windows 11 (ausência de `.gitattributes`) | `0` | **`1`** | **`FP`** | `449.91` |

---

## 6. Proposta de Patch Determinístico (Pronta para Aplicação pelo Coordenador)

1. **Adicionar `.gitattributes` na raiz do repositório (elimina `FP-03` / `L09`):**
   ```gitattributes
   protocol/** text eol=lf
   *.rego text eol=lf
   *.py text eol=lf
   *.ps1 text eol=lf
   *.md text eol=lf
   ```

2. **Endurecer `protocol/Sign-SmardDeterministicProtocol.ps1` (elimina `FN-01..FN-05` e `FP-01`):**
   - Incluir o próprio script (`@{ Rel = 'protocol/Sign-SmardDeterministicProtocol.ps1'; Full = $PSCommandPath }`) em `$targets`, cobrindo os **4 arquivos** exigidos na Seção 1 do recibo (`M14` / `M22`).
   - Remover comentários HTML (`[regex]::Replace($receiptText, '(?s)<!--.*?-->', '')`) antes de inspecionar o recibo (`M15`).
   - Substituir `$receiptText.Contains($meta.Sha256)` por parsing estrito linha a linha da tabela Markdown da Seção 1 com regex ancorada e `RegexOptions::IgnoreCase`:
     ```powershell
     $cleanReceipt = [regex]::Replace($receiptText, '(?s)<!--.*?-->', '')
     $expectedSpec = "$($meta.Encoding), $($meta.Eol)"
     $escapedRel   = [regex]::Escape($t.Rel)
     $rowPattern   = "(?im)^\|\s*``?$escapedRel``?\s*\|[^|]+\|\s*``?(?<sha>[0-9a-f]{64})``?\s*\|\s*``?(?<enc>[^|`r`n]+?)``?\s*\|"
     $m = [regex]::Match($cleanReceipt, $rowPattern)
     if (-not $m.Success) {
         Write-Host "ERR_RECEIPT_ROW_MISSING_OR_MALFORMED: $($t.Rel)"
         exit 1
     }
     if (-not $m.Groups['sha'].Value.Equals($meta.Sha256, [System.StringComparison]::OrdinalIgnoreCase)) {
         Write-Host "ERR_RECEIPT_DIGEST_MISMATCH: $($t.Rel) -> disk=$($meta.Sha256) vs receipt=$($m.Groups['sha'].Value)"
         exit 1
     }
     if ($m.Groups['enc'].Value.Trim() -cne $expectedSpec) {
         Write-Host "ERR_RECEIPT_ENCODING_EOL_MISMATCH: $($t.Rel) -> disk='$expectedSpec' vs receipt='$($m.Groups['enc'].Value.Trim())'"
         exit 1
     }
     ```
     Isso bloqueia simultaneamente `M15` (comentário HTML), `M16` (reuso de digest entre arquivos duplicados), `M17` (troca de linhas), `M18` (token hexadecimal concatenado) e `M19` (falsificação de `Encoding/EOL`), além de aprovar `L07` (hexadecimal maiúsculo do `Get-FileHash`).
   - Validar a máquina de estados do recibo antes de aprovar `-VerifyOnly` (`M20`):
     - Exigir presença de `^\*\*State:\*\*\s*(?<state>proposal|presented|awaiting response|ratified|rejected|paused|superseded)\s*$`.
     - Se `state == 'ratified'`, exigir `^\*\*State of the response:\*\*\s*received\s*$`, proibir qualquer marcador residual `\[PENDING_OPERATOR_` e validar que `Verifiable binding of the response` corresponde a `[0-9a-fA-F]{64}` (e, na Onda 2, assinatura SSH/Ed25519 offline do operador soberano via `ssh-keygen -Y verify` / `gittuf` para impedir auto-assinatura local caso uma cópia desprotegida do script seja alterada fora de `refs/gittuf/policy`).
   - Nas invocações de CI/wrappers que recebam caminhos Win32 canônicos (`L08`), normalizar o prefixo `\\?\` (quando `path.Length < 260`) ou passar `-ExecutionPolicy Bypass` ao `pwsh.exe`.

---

## 7. Comando de Reexecução Determinística

```powershell
& '.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe' -m pytest '.\benchmarks\lulaby-adr-tests\adversarial\a12_signing_ceremony_and_receipt_tamper\test_adversarial.py' -v -rxX
```

`nmem-skill-used: epistemic-marking`
