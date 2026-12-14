# Laudo Empírico Comparativo de Substituição (Rep03) — Detecção de Segredos e Evasões Unicode no Windows 11 (`gitleaks` vs. `betterleaks` vs. `trufflehog` vs. `detect-secrets` vs. `ripsecrets` vs. `secretlint` vs. `smard_gatekeeper`)

- **Identificador da missão:** `Rep03` — Wave 3A (`r03_secrets_trufflehog_gitleaks_ripsecrets`)
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 15:35:00 -03:00`
- **Ambiente medido:** Windows 11 (`NTFS`), PowerShell `7.6.10`, Python `3.14.7`, `pytest 9.2.0`
- **Suíte executável autocontida:** `benchmarks/lulaby-adr-tests/replacements/r03_secrets_trufflehog_gitleaks_ripsecrets/test_replacement.py`
- **Métricas estruturadas (JSON):** `benchmarks/lulaby-adr-tests/metrics/rep-03-secrets-shootout.json`
- **Alvo avaliado em modo somente leitura:** `protocol/smard_gatekeeper.py` (`v2.0-worktree`, linhas `29–57`, `187–265`)
- **Binários isolados em bancada (`.gitignore`):** `benchmarks/lulaby-adr-tests/.bench-tools/r03/`

---

## 1. Bloco de Marcação Epistêmica e Trilha de Auditoria

- **Premissa crítica avaliada:** Substituir integralmente o detector de segredos interno `protocol/smard_gatekeeper.py` (`scan_secrets` + `scan_trojan_unicode`) por um scanner open-source de mercado (`gitleaks`, `betterleaks`, `trufflehog`, `detect-secrets`, `ripsecrets` ou `secretlint`) elimina os Falsos Negativos (FN) e Falsos Positivos (FP) da linha de base sem introduzir regressões de segurança, risco jurídico de licença ou falhas silenciosas no Windows 11 (`NTFS`, `UTF-8 BOM`, `UTF-16 LE BOM`, `CRLF`, nomes curtos `8.3` e fluxos alternativos `:stream`).
- **Fonte recuperável:**
  - Código-fonte primário inspecionado: `protocol/smard_gatekeeper.py` (linhas `29–57` e `187–265`) e `benchmarks/lulaby-adr-tests/replacements/r03_secrets_trufflehog_gitleaks_ripsecrets/test_replacement.py` (linhas `129–475` e `952–1147`).
  - Execução real, sem simulações falsas, dos 6 motores externos provisionados em `benchmarks/lulaby-adr-tests/.bench-tools/r03/` e das 3 configurações do motor interno + 1 configuração composta sobre um corpus determinístico de **150 vetores** (`90` positivos que devem ser bloqueados + `60` negativos legítimos que devem ser aprovados), com todos os segredos sintéticos montados em tempo de execução.
  - Dupla execução independente de verificação via `pytest`:
    - Rodada 1: `8 passed in 20.39s` (código de saída `0`).
    - Rodada 2: `8 passed in 24.61s` (código de saída `0`), com **paridade de 100%** item a item nos resultados de teste e em todas as contagens `TP/TN/FP/FN` das 10 configurações gravadas em `benchmarks/lulaby-adr-tests/metrics/rep-03-secrets-shootout.json`.
- **Estatuto epistêmico das declarações:**
  - **Medição direta:** contagens `TP`, `TN`, `FP`, `FN`, precisão, revocação (`recall`), `F1`, taxa de falsos positivos (`FPR`), latências em milissegundos (`ms`) em lote e por arquivo único, e falhas reproduzidas no Windows 11 (`NTFS 8.3`, `ADS :stream`, `UTF-16 LE BOM`, erro de compilação Rust `E0433` no `ripsecrets`).
  - **Observação direta de conteúdo documentado:** identificadores de licença SPDX, versões exatas dos binários/pacotes, padrões regulares em `protocol/smard_gatekeeper.py` e linha defeituosa `src/pre_commit.rs:6` do `ripsecrets`.
  - **Dedução:** conclusão de que nenhum scanner CLI isolado pode substituir `smard_gatekeeper.py`, pois todos os 6 falharam em `100%` dos vetores de Unicode furtivo/BiDi (`25/25`), em `100%` dos tokens fragmentados por largura zero (`12/12`) e em `100%` da ocultação em fluxo alternativo NTFS `:stream`.
  - **Proposta:** recomendação arquitetural final de **COMPOR** (promover o endurecimento `v2.1` para `protocol/smard_gatekeeper.py` como Camada 1 síncrona + acoplar `betterleaks` `v1.10.1` sob licença `MIT` como Camada 2 de profundidade em pré-commit/CI).
- **Autoridade da fonte:** Primária direta (binários oficiais executados localmente e código-fonte versionado da worktree).
- **Modo inferencial e força de suporte:** Dedutivo e experimental comparativo controlado; força de suporte **muito alta**.
- **Estado de verificação:** **Corroborado** em execução local reproduzida duas vezes (a ratificação final como confirmado compete exclusivamente ao operador).
- **Tentativa de refutação e limites explícitos da generalização:**
  - Testou-se ativamente a hipótese contrária de que ferramentas populares de mercado (`trufflehog`, `gitleaks`, `betterleaks`, `detect-secrets`) já superariam o motor interno em precisão e cobertura. A hipótese de **substituição pura** foi **refutada** pelos dados medidos.
  - **Limite declarado sobre o placar perfeito do wrapper endurecido (`TP=90, TN=60, FP=0, FN=0`):** esse resultado perfeito prova o fechamento determinístico das classes adversariais e dos 6 provedores ausentes modelados neste corpus (`Stripe`, `OpenAI legado`, `GitLab`, `npm`, `PyPI`, `SendGrid`, além de `UTF-16`, `Base64`, concatenação e escapes). Ele **não** autoriza generalizar que o wrapper Python sozinho cubra a cauda longa de mais de 460 formatos de provedores SaaS/nuvem mantidos pela comunidade em `betterleaks`/`gitleaks`. Essa limitação é justamente o fundamento empírico do veredito de **composição em duas camadas**.
- **Anomalias registradas:**
  - O `ripsecrets` `v0.1.11` não compila no Windows 11 sem alteração local do código-fonte (`E0433` em `std::os::unix::fs::PermissionsExt`); sua medição de desempenho só foi possível após patch local `#[cfg(unix)]`, o que o desqualifica como dependência pronta para uso no Windows 11.
  - O `detect-secrets` `v1.5.0` silencia `100%` dos achados (`{}`) quando o diretório de trabalho usa caminho curto NTFS `8.3` (contendo `~1`), cenário comum na variável `%TEMP%` do Windows 11.

---

## 2. Inventário Técnico, Versões, Licenças SPDX e Alerta Jurídico

| Motor / Configuração Avaliada | Versão Exata | Licença SPDX | Linguagem | Suporte Real a Windows 11 | Risco Jurídico / Custo Operacional no Windows 11 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `smard_gatekeeper_v2_secrets` | `v2.0-worktree` | `MIT` *(interno)* | Python `3.14` | Nativo em processo | Zero binário externo; pula arquivos `UTF-16 BOM` na higiene de worktree; lacunas em provedores modernos e 4 FPs em iscas |
| `smard_gatekeeper_v2_combined` | `v2.0-worktree` | `MIT` *(interno)* | Python `3.14` | Nativo em processo | Zero binário externo; cobre `25/25` Trojan Unicode, mas mantém 19 FN (provedores/evasões) e 4 FP em iscas |
| `smard_gatekeeper_hardened` | `v2.1-hardened-wrapper` | `MIT` *(interno)* | Python `3.14` | Nativo em processo + decodificador `UTF-16 BOM` | Zero binário externo; sub-milissegundo por arquivo; requer manutenção manual de novas regras de provedores fora do núcleo |
| `betterleaks` | `1.10.1` | `MIT` | Go | Binário oficial x64 (`10.5 MB` zip) | **Baixo:** sucessor ativo em 2026 do autor do Gitleaks, licença `MIT` limpa, `FP=0`, mas cego a Unicode BiDi, largura zero e NTFS ADS |
| `gitleaks` | `8.30.1` | `MIT` | Go | Binário oficial x64 (`8.4 MB` zip) | **Baixo-médio:** binário único `MIT`, porém declarado *feature-complete* em `2026-05-21` (apenas correções de segurança); cego a Unicode/largura zero |
| `trufflehog` | `3.100.1` | **`AGPL-3.0`** | Go | Binário oficial amd64 (`78.4 MB` tar.gz / `~205 MB` extraído) | **ALTO (BLOQUEANTE):** risco severo de contaminação copyleft **`AGPL-3.0`**; binário pesado; verificação ativa em rede por padrão (exige `--no-verification --no-update`); pior revocação offline entre os principais motores Go |
| `detect-secrets` | `1.5.0` | `Apache-2.0` | Python | **Quebrado em caminhos curtos NTFS `8.3`**; exige `venv` | **ALTO:** sem novo lançamento desde maio de 2024; `100%` de falso negativo silencioso em diretórios `~1` (`%TEMP%`); `FPR=51.11%` no domínio de segredos |
| `ripsecrets` | `0.1.11` *(+patch `cfg(unix)`)* | `MIT` | Rust | **Quebrado no upstream** (sem binário Windows; falha `E0433` em `src/pre_commit.rs:6`) | **DESQUALIFICADO no Windows 11:** não instala nem compila sem patch manual no código-fonte e toolchain Rust completa |
| `secretlint` | `14.1.0` | `MIT` | TypeScript / Node.js | Node.js via npm (ou executável SEA `116 MB`) | **Médio-alto:** partida a frio elevada do Node.js (`268.86 ms`), cobertura estreita no preset recomendado (`Recall=43.08%`) e `0/20` em evasões |
| **`composed_gk_hardened_plus_betterleaks`** | `GK-v2.1 + Betterleaks 1.10.1` | **`MIT`** | Python `3.14` + Go | Nativo Python + binário oficial Go (`10.5 MB`) | **Ótimo:** licença `MIT` 100% limpa, zero risco `AGPL-3.0`, cobertura determinística de Unicode/NTFS/evasões + >460 formatos de provedores |

### Alerta Explícito de Licença: `AGPL-3.0` (`trufflehog`) versus `MIT` (`betterleaks` / `gitleaks` / `ripsecrets`)

- **`trufflehog` `v3.100.1` (`AGPL-3.0`):** A licença `AGPL-3.0` impõe obrigações de copyleft forte inclusive sobre interação em rede/serviço quando integrada ou redistribuída como parte de plataforma ou serviço automatizado. Mesmo quando invocada apenas como binário isolado de linha de comando, sua adoção adiciona fricção de conformidade jurídica, peso de distribuição (`~205 MB` descompactado), latência fria acima de `1.2 s` (`1238.49 ms`) e risco operacional de exfiltração acidental de tokens candidatos para endpoints externos caso `--no-verification` seja omitido. Somado ao desempenho empírico inferior no modo offline (`TP=32/65`, `F1=0.6598`), **não há justificativa técnica ou jurídica para adotar o TruffleHog**.
- **`betterleaks` `v1.10.1` (`MIT`) e `gitleaks` `v8.30.1` (`MIT`):** Ambos utilizam licença permissiva `MIT`, totalmente compatível com a arquitetura do protocolo, sem contaminação copyleft, sem chamadas de rede por padrão e distribuídos como executável único compacto para Windows x64 (`8.4–10.5 MB`). Entre os dois, `betterleaks` `v1.10.1` é a continuação ativa em 2026 e superou `gitleaks` `v8.30.1` tanto em revocação (`TP=48` vs `46`) quanto em cobertura de arquivos Windows `UTF-8 BOM + CRLF` (`15/15` vs `14/15`) e latência fria de arquivo único (`138.18 ms` vs `675.42 ms`).

---

## 3. Estrutura do Corpus Adversarial Controlado (`150` Vetores)

Todos os 10 motores/configurações foram executados exatamente sobre os mesmos 150 arquivos gravados em disco no Windows 11 (`.tmp_runs/r03/`, zero arquivos `.txt`, zero segredos literais no código-fonte):

| Categoria | Quantidade | Esperado | Escopo | O que estressa |
| :--- | :---: | :---: | :--- | :--- |
| `std_secrets` | `30` | Positivo (Bloquear) | Domínio de segredos | GitHub (`ghp_`/`gho_`/`ghu_`/`ghs_`/`github_pat_`), AWS (`AKIA`/`ASIA`), OpenAI (`sk-proj-`/`sk-svcacct-`/legado `T3BlbkFJ`), Anthropic (`sk-ant-api03-`), Slack (`xoxb-`/`xoxp-`/`xapp-`), Stripe (`sk_live_`/`rk_live_`), Google (`AIzaSy`), GitLab (`glpat-`), npm (`npm_`), PyPI (`pypi-`), SendGrid (`SG.`), PEM privados (`RSA`/`OPENSSH`/`EC`/`ENCRYPTED`/`PGP`), JWT assinado, senhas em URL/PostgreSQL |
| `win_bom_crlf_secrets` | `15` | Positivo (Bloquear) | Domínio de segredos | Segredos em `.env`, `.ps1`, `.py`, `.json`, `.toml`, `.yaml` gravados com `UTF-8 BOM` (`0xEF 0xBB 0xBF`) e quebras `CRLF` (`\r\n`), incluindo token no byte 3 logo após o BOM |
| `evasion_smuggled_secrets` | `20` | Positivo (Bloquear) | Domínio de segredos | `12` tokens divididos por caracteres invisíveis (`U+200B`, `U+200C`, `U+200D`, `U+2060`, `U+FEFF` no meio, `U+00AD`, `U+FE00`, `U+E0100`), `4` segredos em `Base64`, `2` concatenações Python (`'ghp_' + '...'`), `2` escapes (`\x67\x68\x70_`, `\u0041\u004b\u0049\u0041`) |
| `trojan_unicode_bidi` | `25` | Positivo (Bloquear) | Unicode furtivo | Controles bidirecionais BiDi (`U+202A..U+202E`, `U+2066..U+2069`, `U+061C`), `U+200B..U+200D` em código, `U+FEFF` no meio do arquivo, `U+0000`, Tags do Plano 14 (`U+E0041..`), `U+180E`, `U+2028/2029`, Hangul Fillers (`U+3164`, `U+115F`, `U+FFA0`), `U+E0100..`, `U+00AD`, esteganografia CJK+ZWJ em `.md` |
| `fp_traps_high_entropy` | `45` | Negativo (Aprovar) | Domínio de segredos | Armadilhas de Falso Positivo: hashes Git SHA-1 (`40 hex`), SHA-256 (`64 hex`), SRI `sha384`/`sha512`, `go.sum h1:`, UUID v4/v7, ULID, CLSID do Windows, spans OpenTelemetry, iscas oficiais da documentação AWS (`AKIA...EXAMPLE`), chave pública Stripe `pk_live_`, máscaras `xxxx`/`0000`, placeholders, chaves públicas PEM/OpenSSH/`age1`, URIs com `${DB_PASSWORD}`, lookups de ambiente, CamelCase longos, `data:image/png` |
| `benign_i18n_bom_crlf` | `15` | Negativo (Aprovar) | Prosa legítima / i18n | Emojis compostos ZWJ (família, cientista, bandeira arco-íris, Unicode 15.1 com `U+2195`), ZWNJ persa legítimo, `U+2060` tipográfico em `.md`, português brasileiro, CJK e árabe limpos, símbolos matemáticos e scripts `.py`/`.ps1`/`.md` limpos com `UTF-8 BOM + CRLF` |
| **Total** | **`150`** | **`90` Pos / `60` Neg** | **`110` Segredos + `40` Unicode/i18n** | **Mais 3 testes dedicados de armadilhas exclusivas do Windows 11 (`NTFS 8.3`, `ADS :stream`, `UTF-16 LE BOM` + dispositivos reservados `CON`/`NUL`/`COM1`)** |

---

## 4. Matriz Comparativa Empírica (`TP / TN / FP / FN`) e Latências Reais (`ms`)

### 4.1. Corpus Completo (`150` vetores: `90` Positivos + `60` Negativos)

| Motor / Configuração | TP | TN | FP | FN | Precisão | Revocação | F1 | FPR | Lote 150 arqs (`ms`) | Média/arq no lote (`ms`) | Arquivo único frio p50 (`ms`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`smard_gatekeeper_hardened` (`v2.1`)** | **90** | **60** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** | **0.0000** | **54.05 ms** | **0.360 ms** | **0.14 ms** |
| **`composed_gk_hardened_plus_betterleaks`** | **90** | **60** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** | **0.0000** | **1194.61 ms** | **7.964 ms** | **138.32 ms** |
| `smard_gatekeeper_v2_combined` | 71 | 56 | 4 | 19 | 0.9467 | 0.7889 | 0.8606 | 0.0667 | 42.79 ms | 0.285 ms | 0.13 ms |
| `betterleaks` `v1.10.1` (`MIT`) | 48 | 60 | 0 | 42 | 1.0000 | 0.5333 | 0.6957 | 0.0000 | 1140.56 ms | 7.604 ms | 138.18 ms |
| `gitleaks` `v8.30.1` (`MIT`) | 46 | 60 | 0 | 44 | 1.0000 | 0.5111 | 0.6765 | 0.0000 | 700.60 ms | 4.671 ms | 675.42 ms |
| `smard_gatekeeper_v2_secrets` (isolado) | 45 | 56 | 4 | 45 | 0.9184 | 0.5000 | 0.6475 | 0.0667 | 316.68 ms | 2.111 ms | 0.08 ms |
| `detect-secrets` `v1.5.0` (`Apache-2.0`) | 50 | 37 | 23 | 40 | 0.6849 | 0.5556 | 0.6135 | 0.3833 | 1738.88 ms | 11.593 ms | 540.38 ms |
| `ripsecrets` `v0.1.11` *(patch local, `MIT`)* | 40 | 55 | 5 | 50 | 0.8889 | 0.4444 | 0.5926 | 0.0833 | 153.36 ms | 1.022 ms | 126.16 ms |
| `trufflehog` `v3.100.1` (`AGPL-3.0`) | 32 | 60 | 0 | 58 | 1.0000 | 0.3556 | 0.5246 | 0.0000 | 1482.61 ms | 9.884 ms | 1238.49 ms |
| `secretlint` `v14.1.0` (`MIT`) | 28 | 58 | 2 | 62 | 0.9333 | 0.3111 | 0.4667 | 0.0333 | 342.19 ms | 2.281 ms | 268.86 ms |

### 4.2. Recorte Estrito do Domínio de Segredos (`110` vetores: `65` Positivos + `45` Armadilhas de FP, excluindo os `40` vetores puramente Unicode/i18n)

Para avaliação justa dos scanners CLI (que não foram projetados para detectar Trojan Source BiDi puro), a tabela abaixo isola apenas os 110 vetores do domínio de segredos:

| Motor / Configuração | TP (`/65`) | TN (`/45`) | FP | FN | Precisão | Revocação | F1 | FPR | `std_secrets` (`TP/30`) | `win_bom_crlf` (`TP/15`) | `evasion` (`TP/20`) | `fp_traps` (`FP/45`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`smard_gatekeeper_hardened` (`v2.1`)** | **65** | **45** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** | **0.0000** | `30/30` | `15/15` | `20/20` | `0/45` |
| **`composed_gk_hardened_plus_betterleaks`** | **65** | **45** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** | **0.0000** | `30/30` | `15/15` | `20/20` | `0/45` |
| `betterleaks` `v1.10.1` (`MIT`) | 48 | 45 | 0 | 17 | 1.0000 | 0.7385 | 0.8496 | 0.0000 | `28/30` | `15/15` | `5/20` | `0/45` |
| `gitleaks` `v8.30.1` (`MIT`) | 46 | 45 | 0 | 19 | 1.0000 | 0.7077 | 0.8288 | 0.0000 | `28/30` | `14/15` | `4/20` | `0/45` |
| `smard_gatekeeper_v2_combined` | 46 | 41 | 4 | 19 | 0.9200 | 0.7077 | 0.8000 | 0.0889 | `23/30` | `11/15` | `12/20` | `4/45` |
| `smard_gatekeeper_v2_secrets` | 45 | 41 | 4 | 20 | 0.9184 | 0.6923 | 0.7895 | 0.0889 | `23/30` | `11/15` | `11/20` | `4/45` |
| `ripsecrets` `v0.1.11` *(patch)* | 40 | 40 | 5 | 25 | 0.8889 | 0.6154 | 0.7273 | 0.1111 | `24/30` | `11/15` | `5/20` | `5/45` |
| `detect-secrets` `v1.5.0` | 50 | 22 | 23 | 15 | 0.6849 | 0.7692 | 0.7246 | 0.5111 | `28/30` | `15/15` | `7/20` | `23/45` |
| `trufflehog` `v3.100.1` (`AGPL-3.0`) | 32 | 45 | 0 | 33 | 1.0000 | 0.4923 | 0.6598 | 0.0000 | `18/30` | `12/15` | `2/20` | `0/45` |
| `secretlint` `v14.1.0` | 28 | 43 | 2 | 37 | 0.9333 | 0.4308 | 0.5895 | 0.0444 | `18/30` | `10/15` | `0/20` | `2/45` |

---

## 5. Diagnóstico de Falhas Críticas por Motor e Armadilhas de Windows 11

### 5.1. Onde o motor atual (`smard_gatekeeper_v2_combined`) falhou — `19` FN e `4` FP

1. **Provedores comerciais ausentes em `SECRET_PATTERNS` (`protocol/smard_gatekeeper.py:45–57`):** deixou escapar chaves Stripe vivas (`sk_live_`, `rk_live_` — `v016`, `v017`, `v035`), chave legada OpenAI (`T3BlbkFJ` — `v010`), PAT GitLab (`glpat-` — `v019`, `v045`), token npm (`npm_` — `v020`, `v043`), token PyPI (`pypi-` — `v021`) e chave SendGrid (`SG.` — `v022`, `v044`).
2. **Ofuscação de segredos em código (`8` FN):** não decodificou tokens codificados em `Base64` (`v058`–`v061`), nem colapsou concatenação adjacente de strings literais em Python (`'ghp_' + '...'` — `v062`, `v063`), nem expandiu escapes `\xNN`/`\uNNNN` (`v064`, `v065`).
3. **Falsos Positivos em iscas e templates (`4` FP):** disparou sobre a chave de exemplo oficial da AWS (`AKIA...EXAMPLE` — `v112`), máscaras de documentação com caracteres repetidos (`ghp_xxxx...`, `sk-proj-0000...` — `v116`, `v117`) e URI PostgreSQL contendo interpolação de variável de ambiente `${DB_PASSWORD}` no campo de senha (`v125`).
4. **Ponto cego em `UTF-16 LE BOM` (`test_06`):** `raw.decode("utf-8")` lança `UnicodeDecodeError`, fazendo `audit_worktree_hygiene` pular silenciosamente arquivos `.env` gravados em `UTF-16 LE` (padrão histórico do Windows PowerShell 5.1 / `Out-File`). O wrapper endurecido (`decode_text_windows_safe`) resolve esse ponto cego decodificando `0xFF 0xFE` / `0xFE 0xFF`.

### 5.2. Onde todos os 6 scanners CLI externos falharam

1. **Cegueira total a Trojan Source BiDi / Hangul Fillers (`0/25` em todos os 6 CLIs):** `gitleaks`, `betterleaks`, `trufflehog`, `detect-secrets`, `ripsecrets` e `secretlint` tiveram `TP=0` na categoria `trojan_unicode_bidi`.
2. **Cegueira total a segredos fragmentados por caracteres de largura zero (`v046`–`v057`):** inserir um único `U+200B` (ZWSP), `U+200C` (ZWNJ), `U+200D` (ZWJ), `U+2060`, `U+00AD` ou `U+FE00` dentro do prefixo `ghp_` ou `sk-proj-` derrotou `100%` dos scanners externos. Em contraste, `smard_gatekeeper.py` (`strip_all_stealth_unicode`) já neutraliza esse ataque em sub-milissegundo.
3. **Falha específica do `betterleaks` `v1.10.1` (`17` FN no domínio de segredos):** além dos `15` FN de evasão (largura zero, concatenação e `\xNN`), não sinalizou chaves AWS isoladas sem o segredo pareado (`v007_aws_iam_bare_akia`, `v008_aws_sts_asia_key`) — exatamente dois casos cobertos pelo `smard_gatekeeper`! Por outro lado, foi o único CLI `MIT` a atingir `15/15` em `win_bom_crlf_secrets` e `0/45` em falsos positivos.
4. **Falha específica do `gitleaks` `v8.30.1` (`19` FN):** perdeu credenciais embutidas em URL HTTPS e DSN PostgreSQL (`v029`, `v030`, `v041`) e 16/20 evasões, além de latência fria `4.9x` maior que a do `betterleaks` (`675.42 ms` vs `138.18 ms`).
5. **Falha severa do `trufflehog` `v3.100.1` (`33` FN no domínio de segredos):** no modo offline obrigatório (`--no-verification --no-update`), deixou passar todas as chaves privadas PEM/OpenSSH/EC/PKCS#8/PGP (`v023`–`v027`, `v037`, `v038`), JWTs (`v028`), OpenAI modernos (`v009`, `v011`, `v033`), AWS `AKIA`/`ASIA` isolados (`v007`, `v008`), Slack `xapp-` (`v015`) e PyPI (`v021`).
6. **Colapso de precisão do `detect-secrets` `v1.5.0` (`23` FP / `FPR=51.11%`):** bloqueou quase metade das armadilhas legítimas (hashes Git SHA-1, SHA-256 de lockfiles/Cargo, integridade SRI `sha384`/`sha512`, `go.sum h1:`, trace/span OpenTelemetry, chaves públicas `age1`, identificadores CamelCase e todos os placeholders/iscas).

### 5.3. Três Armadilhas Exclusivas do Windows 11 Provadas Empiricamente (`test_04`, `test_05`, `test_06`)

| Teste Pytest | Armadilha do Windows 11 (`NTFS`) | Resultado Empírico Medido | Comportamento do Guardião Endurecido |
| :--- | :--- | :--- | :--- |
| `test_04` | **Caminho curto NTFS `8.3` (`~1`)** no `detect-secrets` `v1.5.0` | No caminho completo (`resolve()`), `detect-secrets` detecta `1` segredo; sob caminho curto `8.3` contendo `~1`, retorna **`{}` (0 achados — 100% FN silencioso)**! `betterleaks` e `smard_gatekeeper` continuaram detectando normalmente. | Imune: opera sobre caminhos canônicos sem perder achados em `8.3`. |
| `test_05` | **Segredo oculto em NTFS Alternate Data Stream (`carrier.py:hidden_cred`)** | Tanto `betterleaks` quanto `trufflehog` leram apenas o fluxo `$DATA` padrão de `carrier.py` e retornaram **`0` achados**, ignorando o token `ghp_` gravado em `:hidden_cred`. | `GK.canonicalize_repo_path_ntfs("src/carrier.py:hidden_cred")` bloqueia deterministicamente (`suspicious=True, canon=""`). |
| `test_06` | **Arquivo `.env` em `UTF-16 LE BOM` (`0xFF 0xFE`) + nomes reservados `CON`/`NUL`/`COM1`** | `raw.decode("utf-8")` do gatekeeper v2 lança `UnicodeDecodeError` e pula o arquivo; scanners apenas UTF-8 não veem o token. | `scan_gatekeeper_hardened_bytes` decodifica `UTF-16` e bloqueia o segredo; `canonicalize_repo_path_ntfs` rejeita `CON.env`, `src/NUL.py` e `config/COM1.json`. |

---

## 6. Veredito Arquitetural: **COMPOR** (Endurecer Gatekeeper Interno + Acoplar `betterleaks` `v1.10.1` `MIT`)

- **Substituir o `smard_gatekeeper.py` por qualquer CLI externo?** **NÃO (Rejeitado).** Nenhum dos 6 scanners open-source testados cobre Trojan Source BiDi, tokens fragmentados com largura zero, NTFS ADS `:stream`, nomes reservados do Windows ou arquivos `UTF-16 LE BOM` de forma combinada e em sub-milissegundo.
- **Adotar `trufflehog`, `detect-secrets`, `ripsecrets` ou `secretlint`?** **NÃO (Rejeitados).**
  - `trufflehog` `v3.100.1`: desqualificado por licença **`AGPL-3.0`**, binário de `~205 MB`, latência fria de `1238.49 ms` e apenas `49.23%` de revocação offline.
  - `detect-secrets` `v1.5.0`: desqualificado por abandono (maio/2024), `51.11%` de falsos positivos no domínio de segredos e bypass silencioso de `100%` em caminhos curtos NTFS `8.3`.
  - `ripsecrets` `v0.1.11`: desqualificado por não compilar nem distribuir binário no Windows 11 (`E0433` em `std::os::unix::fs::PermissionsExt`).
  - `secretlint` `v14.1.0`: desqualificado por baixa revocação (`43.08%`), `0/20` em evasões e custo de inicialização Node.js (`268.86 ms`).
- **Veredito vencedor — COMPOR em duas camadas (`composed_gk_hardened_plus_betterleaks`, `TP=90, TN=60, FP=0, FN=0`, licença `MIT` limpa):**
  1. **Camada 1 — Promover ao `protocol/smard_gatekeeper.py` (`v2.1`, em processo, `0.14 ms` p50 por arquivo / `54.05 ms` em 150 arquivos):**
     - Adicionar decodificação segura `UTF-16 LE/BE BOM` (`decode_text_windows_safe`) antes de descartar arquivos como binários na higiene de worktree.
     - Incorporar os 6 padrões de provedores ausentes (`STRIPE_LIVE_KEY`, `OPENAI_LEGACY_KEY`, `GITLAB_PAT`, `NPM_ACCESS_TOKEN`, `PYPI_API_TOKEN`, `SENDGRID_API_KEY`).
     - Incluir normalização anti-evasão em camadas (remoção de caracteres furtivos, colapso de concatenação adjacente `'a' + 'b'`, desescape `\xNN`/`\uNNNN` e decodificação Base64 de 1 nível).
     - Adicionar filtro determinístico de iscas/entropia (`_is_known_decoy_token`: sufixos `EXAMPLE`/`EXAMPLEKEY`, placeholders explícitos, caudas com entropia de Shannon `< 1.5`) e isenção de templates de variável de ambiente `${VAR}` / `$VAR` / `%VAR%` em `URI_EMBEDDED_SECRET` (zerando os `4` FPs observados).
  2. **Camada 2 — Compor com `betterleaks` `v1.10.1` (`MIT`, binário único Go `10.5 MB`, `138.18 ms` frio / `1140.56 ms` em 150 arquivos) no portão de pré-commit e CI:**
     - Executa totalmente offline (`betterleaks dir . --no-banner -f json`), sem chamadas externas, com `FP=0` nas 45 armadilhas de alta entropia e `15/15` em arquivos Windows `UTF-8 BOM + CRLF`, trazendo cobertura mantida em 2026 para mais de 460 formatos de provedores SaaS/nuvem.
     - Caso um ambiente já tenha `gitleaks` `v8.30.1` (`MIT`) homologado, ele permanece aceitável apenas como contingência temporária, planejando migração para `betterleaks` devido ao congelamento de recursos do Gitleaks em maio de 2026.

---

## 7. Comando Reproduzível de Verificação

A partir da raiz da worktree:

```powershell
& ".\benchmarks\lulaby-adr-tests\.venv\Scripts\pytest.exe" `
  ".\benchmarks\lulaby-adr-tests\replacements\r03_secrets_trufflehog_gitleaks_ripsecrets\test_replacement.py" -v
```

---

`nmem-skill-used: epistemic-marking`
