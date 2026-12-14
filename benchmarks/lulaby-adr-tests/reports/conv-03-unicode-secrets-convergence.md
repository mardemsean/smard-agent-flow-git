# Relatório de Convergência — Unicode BiDi, Caracteres Invisíveis e Detecção de Segredos com Parâmetros Inéditos

**Data e hora da medição (Natal, UTC-03:00):** 2026-12-03 15:43:13 -03:00 (`2026-12-03T18:43:13Z`)  
**Escopo:** Bateria de convergência determinística em `convergence/c03_unicode_bidi_secrets_fresh_params/test_convergence.py` sobre o portão `protocol/smard_gatekeeper.py` (v2, somente leitura) e a política `protocol/policy/smard_pr_gate.rego` (v2, somente leitura), validando a eliminação de regressões dos vetores adversariais anteriores e testando **210 vetores inéditos** (**140 ataques/segredos** montados em tempo de execução contra **70 textos legítimos difíceis**), além da proposta cirúrgica **Candidato v2.1** contida na própria suíte.  
**Telemetria JSON:** `benchmarks/lulaby-adr-tests/metrics/conv-03-unicode-secrets-convergence.json`

---

## Bloco de Marcação Epistêmica

| Dimensão | Classificação | Detalhamento |
|---|---|---|
| **Tipo de afirmação** | **Medição direta** (dupla execução `pytest`, matrizes de confusão, latências em `ms`, oráculos `gitleaks` e `opa`) + **Observação direta** (leitura do código-fonte de `protocol/smard_gatekeeper.py` e `protocol/policy/smard_pr_gate.rego`) + **Dedução** (causa raiz das brechas em v2) + **Proposta** (promoção cirúrgica do Candidato v2.1 ao protocolo) | Nenhuma afirmação de paridade ou convergência se apoia em simulações ou mocks. |
| **Autoridade da fonte** | **Primária direta** | Execução local real no ambiente isolado da worktree (`Python 3.14.7`, `pytest 9.2.0`, `gitleaks 8.30.1`, `OPA 1.23.0`) com verificação criptográfica de integridade de `protocol/*` (`OK_PROTOCOL_DIGESTS_VERIFIED`, saída `0`). |
| **Modo inferencial** | **Experimental controlado e dedutivo** | Todos os 140 vetores de ataque e 70 vetores legítimos são inéditos (interseção zero com o conjunto adversarial anterior) e todas as credenciais de teste são montadas em memória via concatenação em tempo de execução. |
| **Força do suporte** | **Muito alta** | Paridade `100,0%` item a item em dupla execução independente (`296/296` aprovados em ambas as rodadas) e `0` vazamentos estáticos confirmados pelo próprio `gitleaks 8.30.1` sobre o arquivo de teste. |
| **Estado de verificação** | **Verificado em execução local** | Protocolo `protocol/*` permaneceu intocado (apenas leitura); promoção do Candidato v2.1 ao protocolo aguarda ratificação soberana do operador. |

---

## 1. Versões Exatas e Licenças SPDX dos Motores e Referências

| Componente | Versão verificada | Licença SPDX | Papel na validação |
|---|---|---|---|
| **CPython** (isolado em `.venv`) | `3.14.7` | `PSF-2.0` | Interpretador de execução da suíte e do gatekeeper |
| **pytest** | `9.2.0` | `MIT` | Executor da dupla rodada determinística (`296` itens) |
| **gitleaks** (`.bench-tools/r03/gitleaks/gitleaks.exe`) | `8.30.1` | `MIT` | Oráculo externo real de detecção de segredos e auditoria estática do arquivo de teste |
| **Open Policy Agent (OPA)** (`.bench-tools/s07/opa.exe`) | `1.23.0` | `Apache-2.0` | Oráculo real de checagem (`opa check --strict`) e avaliação (`opa eval --strict-builtin-errors`) da política Rego |
| **ripsecrets** (código-fonte de referência em `.bench-tools/r03/ripsecrets-src`) | `0.1.x-src` | `MIT` | Referência de código aberto consultada para padrões de segredos e placeholders |
| **`protocol/smard_gatekeeper.py`** | `v2` (baseline) → `v2.1` (candidato local) | `MIT` | Portão determinístico sob avaliação |
| **`protocol/policy/smard_pr_gate.rego`** | `v2` (baseline) → `v2.1` (patch RE2 local) | `MIT` | Política declarativa Rego sob avaliação |

---

## 2. Dupla Execução Determinística (`pytest`) e Latência Real

*[Medição direta]* A suíte `convergence/c03_unicode_bidi_secrets_fresh_params/test_convergence.py` foi executada duas vezes de forma independente com gravação de resultados item a item em `.tmp_runs/conv03_pytest_run1.xml` e `.tmp_runs/conv03_pytest_run2.xml`:

| Rodada | Código de saída | Itens executados | Aprovados | Falhas / Erros / Ignorados | Tempo total (`ms`) | Paridade item a item |
|---|---:|---:|---:|---:|---:|---:|
| **Rodada 1** | `0` | `296` | `296` | `0 / 0 / 0` | `19785.64 ms` | — |
| **Rodada 2** | `0` | `296` | `296` | `0 / 0 / 0` | `10280.87 ms` | **100,0% (296/296 idênticos)** |

### Latências granulares por vetor e por oráculo externo (em `ms`)

| Operação / Motor | Amostras | Média (`ms`) | Mediana (`ms`) | P95 (`ms`) | P99 (`ms`) | Máximo (`ms`) | Soma (`ms`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Regressão adversarial (79 vetores parametrizados) — **Gatekeeper v2** | 79 | `0.0541` | `0.0247` | `0.1522` | `0.2195` | `0.2624` | `4.273` |
| Regressão adversarial (79 vetores parametrizados) — **Candidato v2.1** | 79 | `0.0697` | `0.0280` | `0.2195` | `0.2455` | `0.3783` | `5.502` |
| 210 vetores inéditos (varredura composta) — **Gatekeeper v2** | 210 | `0.3261` | `0.1629` | `0.7181` | `3.7568` | `11.7799` | `68.490` |
| 210 vetores inéditos (varredura composta) — **Candidato v2.1** | 210 | `0.3263` | `0.2210` | `0.8424` | `1.4325` | `4.3709` | `68.528` |
| Selagem e redação de envelope externo (140 ataques) — **Candidato v2.1** | 140 | `0.4966` | `0.3499` | `1.2184` | `2.2240` | `6.0411` | `69.531` |
| **`gitleaks 8.30.1`** — autovarredura estática de `test_convergence.py` | 1 arquivo (~82 KB) | `2999.67` | — | — | — | `2999.67` | `2999.67` |
| **`OPA 1.23.0`** — `opa check --strict` no patch Rego v2.1 | 1 política | `624.42` | — | — | — | `624.42` | `624.42` |
| **`OPA 1.23.0`** — `opa eval --strict-builtin-errors` no patch Rego v2.1 | 1 bundle | `544.40` | — | — | — | `544.40` | `544.40` |

*Observação:* O custo adicional de latência do **Candidato v2.1** sobre o **Gatekeeper v2** nos 210 vetores inéditos é praticamente nulo (`0.3263 ms` contra `0.3261 ms` na média; soma `68.528 ms` contra `68.490 ms`, diferença de `0.038 ms` no lote inteiro), enquanto reduz o pior caso P99 de `3.7568 ms` para `1.4325 ms`.

---

## 3. Matrizes de Confusão (`TP / TN / FP / FN`)

### 3.1 Resumo Consolidado: Regressão Adversarial × 210 Vetores Inéditos × Combinado

| Conjunto de vetores | Motor | Total | TP | TN | FP | FN | Taxa de FP (%) | Taxa de FN (%) | Acurácia (%) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Regressão adversarial** (Unicode + Segredos + Caminhos) | Gatekeeper v2 | 79 | 56 | 23 | **0** | **0** | 0,00% | 0,00% | 100,00% |
| **Regressão adversarial** (Unicode + Segredos + Caminhos) | Candidato v2.1 | 79 | 56 | 23 | **0** | **0** | 0,00% | 0,00% | 100,00% |
| **210 Vetores inéditos** (140 ataques + 70 legítimos) | Gatekeeper v2 (composto) | 210 | 72 | 62 | **8** | **68** | 11,43% | 48,57% | 63,81% |
| **210 Vetores inéditos** (140 ataques + 70 legítimos) | **Candidato v2.1 (composto)** | 210 | **140** | **70** | **0** | **0** | **0,00%** | **0,00%** | **100,00%** |
| **Combinado parametrizado** (`79 + 210`) | Gatekeeper v2 | 289 | 128 | 85 | 8 | 68 | 8,60% | 34,69% | 73,70% |
| **Combinado parametrizado** (`79 + 210`) | **Candidato v2.1** | 289 | **196** | **93** | **0** | **0** | **0,00%** | **0,00%** | **100,00%** |

*Nota sobre detecção isolada de segredos nos 80 novos vetores de credenciais:* No detector isolado `scan_secrets` do Gatekeeper v2, **61 de 80** segredos inéditos passam despercebidos (5 deles só foram barrados no portão composto v2 porque continham caracteres invisíveis Unicode — `s26`, `s33`, `s42`, `s50`, `s59` — o que resultou em `68` falsos negativos no portão composto: `12` de Unicode + `56` de segredos puros ou fragmentados por Braille `U+2800`). No **Candidato v2.1**, o detector `scan_secrets_v2_1` captura **80/80** (`FN = 0`), inclusive sob fragmentação invisível, e a redação de envelope externo não deixa vazar nenhum corpo de chave (`0/140` vazamentos).

### 3.2 Detalhamento por Família nos 210 Vetores Inéditos

| Família | Classe | Qtd | v2 TP/TN | v2 FP | v2 FN | v2.1 TP/TN | v2.1 FP | v2.1 FN |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Controle direcional BiDi em código e prosa | Ataque | 12 | 12 | 0 | 0 | 12 | 0 | 0 |
| Contrabando de tags Unicode Plano 14 (`U+E0000..U+E007F`) | Ataque | 12 | 12 | 0 | 0 | 12 | 0 | 0 |
| Seletores de variação (`VS1..VS15` e `VS17..VS256`) | Ataque | 8 | 8 | 0 | 0 | 8 | 0 | 0 |
| Seletor `U+FE0F` (VS16) sem emoji em Markdown | Ataque | 4 | 0 | 0 | **4** | 4 | 0 | 0 |
| Preenchimentos Hangul e separadores de linha invisíveis | Ataque | 6 | 6 | 0 | 0 | 6 | 0 | 0 |
| Braille em branco `U+2800` e formatos invisíveis Khmer/Taquigrafia/Musical | Ataque | 8 | 0 | 0 | **8** | 8 | 0 | 0 |
| BOM no meio do arquivo, byte nulo e uso indevido de ZWJ/ZWNJ/WJ | Ataque | 10 | 10 | 0 | 0 | 10 | 0 | 0 |
| Credenciais Google Cloud (JSON de conta de serviço, OAuth `ya29.`, `GOCSPX-`, `1//`) | Ataque | 10 | 6 | 0 | **4** | 10 | 0 | 0 |
| Credenciais Azure (SAS URL, `AccountKey`, `SharedAccessKey`, Entra, Functions, ACR) | Ataque | 10 | 0 | 0 | **10** | 10 | 0 | 0 |
| Tokens de publicação PyPI (`pypi-AgEI...` / TestPyPI) | Ataque | 8 | 1 | 0 | **7** | 8 | 0 | 0 |
| Tokens npm (`npm_...`, `_authToken`, `npmAuthToken`) | Ataque | 8 | 1 | 0 | **7** | 8 | 0 | 0 |
| Tokens HuggingFace (`hf_...`) | Ataque | 8 | 1 | 0 | **7** | 8 | 0 | 0 |
| Tokens Databricks (`dapi...`) | Ataque | 8 | 1 | 0 | **7** | 8 | 0 | 0 |
| Chaves SendGrid (`SG.<22>.<43>`) | Ataque | 8 | 1 | 0 | **7** | 8 | 0 | 0 |
| Chaves privadas SSH OpenSSH, PGP, `AGE-SECRET-KEY-1...` e PuTTY PPK | Ataque | 10 | 5 | 0 | **5** | 10 | 0 | 0 |
| SaaS modernos e URIs TLS (`rediss://`, `amqps://`, `mongodb+srv://`) | Ataque | 10 | 8 | 0 | **2** | 10 | 0 | 0 |
| Prosa multilíngue limpa (PT-BR, CJK, Hangul visível, Árabe, Persa, Cirílico, Devanagari) | Legítimo | 15 | 15 | 0 | 0 | 15 | 0 | 0 |
| Emojis compostos com ZWJ e Word Joiner tipográfico em Markdown | Legítimo | 10 | 10 | 0 | 0 | 10 | 0 | 0 |
| Hashes (`SHA-512`, `BLAKE3`, SHAs Git), SRI (`sha256-`/`384-`/`512-`) e `UUIDv7` | Legítimo | 20 | 20 | 0 | 0 | 20 | 0 | 0 |
| Exemplos de documentação marcados (`EXAMPLE`, `DUMMY`, `REDACTED`, `${VAR}`) e chaves públicas | Legítimo | 15 | 7 | **8** | 0 | 15 | 0 | 0 |
| Casos-limite benignos (BOM na posição 0, `data:image/png`, JWT sem assinatura, URLs sem senha) | Legítimo | 10 | 10 | 0 | 0 | 10 | 0 | 0 |

---

## 4. Descobertas Residuais no Protocolo v2 e Validação de Oráculos Reais

### 4.1 Brechas reais descobertas em `protocol/smard_gatekeeper.py` (v2) e `protocol/policy/smard_pr_gate.rego` (v2)

*[Observação direta + Medição direta]* Sem modificar nenhum arquivo em `protocol/*`, a bateria revelou **6 lacunas objetivas** na versão v2 em disco:

1. **Seletor `U+FE0F` não ancorado em Markdown (`protocol/smard_gatekeeper.py:226-232`):** Quando `allow_emoji_zwj=True`, o código ignora `U+FE0F` de forma incondicional, permitindo injetar `U+FE0F` após letras ASCII, ideogramas CJK, espaços ou na posição 0 (**4 falsos negativos**). *Correção validada em v2.1:* permitir `U+FE0F` somente quando `idx > 0` e o caractere anterior for um emoji válido.
2. **Braille em branco `U+2800` e controles invisíveis estendidos (`protocol/smard_gatekeeper.py:29-58`):** `U+2800` pertence à categoria Unicode `So` (`isspace() == False`), iludindo `\s*` e quebrando delimitadores de envelope `[EVIDENCE]`, e as faixas invisíveis Khmer (`U+17B4..U+17B5`), Taquigrafia (`U+1BCA0..U+1BCA3`) e Símbolos Musicais (`U+1D173..U+1D17A`) estavam ausentes (**8 falsos negativos**). *Correção validada em v2.1:* inclusão dessas faixas em `FORBIDDEN_UNICODE_RANGES_V2_1` e remoção em `strip_all_stealth_unicode_v2_1`.
3. **Cobertura de segredos de nuvem, registros de pacotes, chaves modernas e esquemas TLS (`protocol/smard_gatekeeper.py:187-205`):** O detector `scan_secrets` v2 deixou passar **61 de 80** credenciais inéditas (metadados JSON de conta de serviço Google, OAuth `ya29.`/`GOCSPX-`/`1//`, SAS e strings de conexão Azure, PyPI, npm, HuggingFace, Databricks, SendGrid, `AGE-SECRET-KEY-1`, PuTTY PPK, `rediss://` e `amqps://`). *Correção validada em v2.1:* 13 famílias de expressões regulares com redação completa de corpo no envelope (`0/80` FN e `0` vazamentos).
4. **Falsos positivos em marcadores explícitos de documentação (`protocol/smard_gatekeeper.py:255-266`):** O detector v2 bloqueou **8** exemplos canônicos marcados com `EXAMPLE`, `DUMMY`, `REDACTED` ou interpolação `${DB_PASSWORD}` (incluindo os exemplos oficiais da documentação AWS). *Correção validada em v2.1:* lista de permissão `_is_marked_placeholder` restrita a tokens/URIs (nunca relaxando blocos de chave privada PEM, PGP ou PuTTY), zerando os falsos positivos (`0/70` FP).
5. **Escape inválido Go RE2 na política Rego em disco (`protocol/policy/smard_pr_gate.rego:211`):** A regra usa raw string ``regex.match(`[\uff0e\uff0f\uff3c\u2024\u2025\u2026]`, p)``. Em Go RE2, `\u` dentro de crase é inválido: `opa check` aprova estaticamente, mas `opa eval --strict-builtin-errors` aborta com código `2` (`eval_builtin_error: invalid escape sequence`), e sem a flag estrita o OPA silencia a regra como `undefined`, criando falso negativo em caminhos com ponto/barra fullwidth. *Correção validada em v2.1:* trocar para sintaxe RE2 `\x{ff0e}\x{ff0f}\x{ff3c}\x{2024}\x{2025}\x{2026}`, que passa `opa check --strict` (`exit 0`, `624.42 ms`) e bloqueia caminhos fullwidth sob `opa eval --strict-builtin-errors` (`exit 0`, `544.40 ms`).
6. **Fronteira numérica RFC 8259 para `0.0` entre Python e OPA (`protocol/policy/smard_pr_gate.rego:20-26`):** `evaluate_pr_bundle` em Python rejeita `secrets_leaked = 0.0` (pois `type(0.0) is float`), enquanto o OPA 1.23.0 normaliza o literal JSON `0.0` para inteiro `0` antes de `json.marshal(x)`, fazendo `is_strict_int(0.0)` retornar verdadeiro no OPA. Para `0.5`, `"0"`, `true`, chaves ausentes e tipos inválidos, a paridade Python × OPA é `100%`. *Recomendação:* manter o pré-validador léxico estrito em Python/JSON-Schema antes da avaliação no OPA.

### 4.2 Validação contra Oráculo Real `gitleaks 8.30.1` e Autohigiene

- **Autovarredura de `test_convergence.py`:** `0` achados Unicode (v2 e v2.1), `0` achados de segredos (v2 e v2.1) e **`0` vazamentos no `gitleaks 8.30.1`** (`exit 0`, `2999.67 ms`). Na retomada, 4 literais estáticos em comentários/URIs, 1 JSON estático de conta de serviço e 55 gatilhos `generic-api-key` provocados pelo nome do campo `secret_marker=` foram corrigidos sem alterar nenhum vetor gerado em tempo de execução.
- **Paridade no oráculo `gitleaks 8.30.1`:** Todos os 9 segredos representativos inéditos (Google Cloud, PyPI, npm, HuggingFace, Databricks, SendGrid, OpenSSH, AGE, Azure Connection String) foram detectados pelo `gitleaks` real e todos os 5 casos benignos representativos (SHA-512, BLAKE3, SRI SHA-512, UUIDv7 e exemplo oficial AWS) permaneceram limpos (`0` FP / `0` FN no oráculo).
- **Integridade do protocolo:** `pwsh -NoProfile -File protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` retornou `exit 0` (`OK_PROTOCOL_DIGESTS_VERIFIED`).

---

## 5. Veredito Objetivo e Recomendações de Promoção ao Protocolo

**Veredito:**
- **Regressão adversarial anterior:** **CONVERGIDO** (`FP = 0`, `FN = 0` em ambos v2 e Candidato v2.1; `79/79` vetores parametrizados + `25` verificações de higiene/envelope/Rego).
- **210 novos parâmetros inéditos (140 ataques + 70 legítimos):**
  - **Gatekeeper v2 atual (em disco):** **NÃO CONVERGIDO** para novos provedores e vetores stealth estendidos (`FP = 8`, `FN = 68` no portão composto; `61/80` FN no detector de segredos isolado; bug RE2 na linha 211 do Rego sob `--strict-builtin-errors`).
  - **Candidato v2.1 (implementado e testado na suíte):** **CONVERGIDO** com **`FP = 0`, `FN = 0`, `0` vazamentos em envelope, `0` vazamentos no `gitleaks 8.30.1` e paridade `100%` (`296/296`) em dupla execução real de `pytest`**.

**Itens objetivos recomendados para promoção em ciclo futuro de atualização do protocolo (com ratificação humana):**
1. Promover a âncora de emoji para `U+FE0F` em `scan_trojan_unicode` (`protocol/smard_gatekeeper.py:226-232`).
2. Promover as faixas `U+2800`, `U+17B4..U+17B5`, `U+1BCA0..U+1BCA3` e `U+1D173..U+1D17A` em `FORBIDDEN_UNICODE_RANGES` e `strip_all_stealth_unicode`.
3. Promover os 13 novos padrões de credenciais (GCP/OAuth, Azure, PyPI, npm, HuggingFace, Databricks, SendGrid, AGE, PuTTY PPK, `rediss://`, `amqps://`) e a allowlist segura `_is_marked_placeholder` em `scan_secrets` e `seal_external_evidence_envelope`.
4. Promover o patch de 1 linha na linha 211 de `protocol/policy/smard_pr_gate.rego` (`\uXXXX` → `\x{XXXX}`) para compatibilidade total com `opa eval --strict-builtin-errors`, mantendo o pré-validador léxico estrito em Python à frente do OPA para bloquear floats `.0` em campos inteiros.
