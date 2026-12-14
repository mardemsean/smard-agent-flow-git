# Suíte 10 — Seleção Estrutural de Contexto, Checadores `ty` / `pyrefly` (`SCIP`), Auditoria `wingbox` e Proveniência `COSE_Sign1`

- **Identificador da suíte:** `s10_structural_context_ty_pyrefly_provenance`
- **Data/hora da medição (Natal, UTC-03:00):** `2026-12-03 09:06 BRT` (`2026-12-03T12:06:56Z`)
- **Diretório da suíte autocontida:** `benchmarks/lulaby-adr-tests/suites/s10_structural_context_ty_pyrefly_provenance`
- **Motor de produção selado:** `benchmarks/lulaby-adr-tests/suites/s10_structural_context_ty_pyrefly_provenance/smard_context_selector.py`
- **Bateria reproduzível de testes:** `benchmarks/lulaby-adr-tests/suites/s10_structural_context_ty_pyrefly_provenance/test_suite.py`
- **Ferramentas isoladas (ignoradas pelo Git):** `benchmarks/lulaby-adr-tests/.bench-tools/s10/venv`
- **Métricas estruturadas:** `benchmarks/lulaby-adr-tests/metrics/10-ty-pyrefly-wingbox-and-context-selector.json`
- **Estado epistêmico global:** **Medição direta** das latências em milissegundos, tamanhos em bytes e códigos de saída; propriedades de detecção de tipos, falhas de contorno em Windows/NTFS e neutralização adversarial **Corroborado em execução local** por execução dupla determinística de `pytest` nos dois ambientes Python 3.14.7 (`9 passed` em `4.91 s` e `9 passed` em `4.81 s`, `0 failed`, `0 warnings`).

---

## 1. Ambiente Experimental e Versões Exatas dos Binários

Todos os pacotes de terceiros foram instalados exclusivamente no ambiente isolado `benchmarks/lulaby-adr-tests/.bench-tools/s10/venv` via `uv 0.12.5`, sem tocar no ambiente global do Windows 11. O motor `smard_context_selector.py` foi construído 100% sobre a biblioteca padrão do Python `3.14.7`, garantindo execução determinística tanto no `.venv` compartilhado da bancada quanto no venv isolado `s10`.

| Componente / Binário | Versão Exata Executada | Localização Relativa na Worktree | Estado Epistêmico |
| :--- | :--- | :--- | :--- |
| Sistema Operacional | `Windows 11 (10.0.26300-SP0)` em NTFS | Ambiente hospedeiro da bancada | Medição direta |
| Python (CPython) | `3.14.7` | `.venv/Scripts/python.exe` e `.bench-tools/s10/venv/Scripts/python.exe` | Medição direta |
| Gerenciador `uv` | `uv 0.12.5 (210d1f678 2026-08-14)` | Provisionador do venv isolado `s10` | Medição direta |
| `ty` (Astral) | `ty 1.1.0 (bcbb5d295 2026-12-03)` | `benchmarks/lulaby-adr-tests/.bench-tools/s10/venv/Scripts/ty.exe` | Medição direta |
| `pyrefly` (Meta) | `pyrefly 1.5.2` | `benchmarks/lulaby-adr-tests/.bench-tools/s10/venv/Scripts/pyrefly.exe` | Medição direta |
| `wingbox` | `wingbox 0.19.2` (`tree-sitter 0.25.2`) | `benchmarks/lulaby-adr-tests/.bench-tools/s10/venv/Scripts/wingbox.exe` | Medição direta |
| `pytest` / `cbor2` | `pytest 9.2.0` / `cbor2 6.3.0` | `.bench-tools/s10/venv` (validação cruzada RFC 8949 Tag 18) | Medição direta |

---

## 2. Medições Empíricas de `ty 1.1.0`, `pyrefly 1.5.2` (`--report-scip`) e `wingbox 0.19.2`

Os testes empíricos (5 repetições aquecidas por cenário em `collect_metrics.py`) exercitaram sintaxe nativa **PEP 695** do Python 3.14 (`type LedgerFrame[T] = dict[str, list[T]]` e funções genéricas `def pack_entries[T](...) -> LedgerFrame[T]`), arquivos fonte com quebras de linha Windows `CRLF` (`\r\n`) + `UTF-8 BOM` (`0xEF 0xBB 0xBF`), erros de tipo entre módulos distintos e armadilhas reais de `.gitignore` pai e `pyproject.toml` com `UTF-8 BOM`.

| Cenário Empírico | Ferramenta | Código de Saída Real | Mediana (`ms`) | Faixa (`min`–`max ms`) | Resultado Observado e Estado Epistêmico |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Positivo PEP 695 + CRLF/BOM** | `ty 1.1.0` | `0` (`5/5`) | `38.77 ms` | `36.49`–`39.73 ms` | **Corroborado em execução local** (`All checks passed!`) |
| **Negativo PEP 695 entre arquivos** | `ty 1.1.0` | `1` (`5/5`) | `38.21 ms` | `37.27`–`41.76 ms` | **Corroborado em execução local** (`invalid-explicit-return`: preserva o alias `LedgerFrame[int]` vs `LedgerFrame[str]`) |
| **Positivo PEP 695 + CRLF/BOM** | `pyrefly 1.5.2` | `0` (`5/5`) | `115.40 ms` | `112.37`–`126.38 ms` | **Corroborado em execução local** (`INFO 0 errors`) |
| **Positivo PEP 695 + `--report-scip`** | `pyrefly 1.5.2` | `0` (`5/5`) | `142.24 ms` | `117.71`–`257.33 ms` | **Medição direta** (`index.scip` gerado com `6956 bytes`, contendo símbolos `LedgerFrame` e `pack_entries`) |
| **Negativo PEP 695 entre arquivos** | `pyrefly 1.5.2` | `1` (`5/5`) | `120.37 ms` | `105.18`–`143.73 ms` | **Corroborado em execução local** (`[bad-return]`: expande estruturalmente `dict[str, list[str]]` vs `dict[str, list[int]]`) |
| **Armadilha `.gitignore` pai sem `.git` local** | `pyrefly 1.5.2` | `1` | `656.56 ms` | `448.19`–`656.56 ms` | **Corroborado em execução local** (`No Python files matched pattern` ao herdar exclusão do diretório pai) |
| **Positivo PEP 695 + CRLF/BOM (com `.git`)** | `wingbox 0.19.2` | `0` (`5/5`) | `603.41 ms` | `561.38`–`929.17 ms` | **Corroborado em execução local** (`3 nodes, 3 edges`; `TypeAlias` classificado apenas como `variable`) |
| **Negativo erro de tipo entre arquivos** | `wingbox 0.19.2` | `0` (`3/3`) | `1002.37 ms` | `830.27`–`2690.04 ms` | **Refutado em execução local** como barreira de tipos (construtor puramente sintático retorna `exit 0` diante de incompatibilidade PEP 695) |
| **Armadilha `.gitignore` pai sem `.git` local** | `wingbox 0.19.2` | `0` | `3134.57 ms` | `2928.82`–`3134.57 ms` | **Corroborado em execução local** (falso-verde silencioso: `Found 0 source files -- 0 nodes, 0 edges` com saída `0`) |
| **Armadilha Windows `UTF-8 BOM` em `pyproject.toml` + `package-dir` nomeado** | `wingbox 0.19.2` | `0` | `1166.03 ms` | `1166.03`–`1270.32 ms` | **Corroborado em execução local** (`Invalid statement (at line 1, column 1)`, `0` arestas de importação resolvidas e saída `0`) |
| **Seleção híbrida + PPR + Sanitização + COSE** | `SmardContextSelector` | `0` (API) | `31.52 ms` | `27.92`–`45.32 ms` | **Medição direta** (`6` envelopes COSE Tag 18 verificados, `0` vazamentos e `0` estouros de orçamento) |

---

## 3. Diagnóstico de Código-Fonte Primário e Bugs Reais Observados em `wingbox 0.19.2`

A inspeção direta do pacote instalado em `.bench-tools/s10/venv/Lib/site-packages/wingbox` revelou quatro lacunas concretas para seleção segura de contexto em Windows 11, todas reproduzidas em execução real na `test_suite.py`:

1. **Quebra com `UTF-8 BOM` em `pyproject.toml` (`wingbox/_scripts/lang/python/roots.py:38-39`):** `wingbox` abre `pyproject.toml` em modo binário (`open(path, "rb")`) e invoca `tomllib.load(manifest)` sem remover `0xEF 0xBB 0xBF` (padrão frequente de editores Windows e PowerShell legado). O parser falha com `WARNING: cannot read the Python source folders ... Invalid statement (at line 1, column 1)`, descarta todos os diretórios de pacotes configurados e encerra silenciosamente com código `0`. (**Estado epistêmico:** Corroborado em execução local).
2. **Cegueira para mapeamentos nomeados em `[tool.setuptools.package-dir]` (`wingbox/_scripts/lang/python/roots.py:42`):** mesmo sem BOM, a linha `folders += _strings(_table(setuptools.get("package-dir")).get(""))` lê exclusivamente a chave vazia `""`. Quando um projeto declara mapeamentos nomeados como `billing_core = "packages/billing_v2"`, `wingbox` produz `0` arestas de importação entre `from billing_core.engine import settle_batch` e a implementação real. (**Estado epistêmico:** Corroborado em execução local).
3. **Cobertura incompleta de `Path(__file__)` e arquivos declarativos (`dynamic.py:75-106`, `config_values.py:18`, `build_infra_topology.py:47-50`):** `wingbox` restringe caminhos literais de `Path` a chamadas `subprocess`/`os.system` terminadas em sufixos de script (`.py`, `.sh`, `.ps1`), ignorando `Path(__file__).resolve().parent / "schemas" / "limits.yaml"`, `.env.example` e `docker-compose.yml`. (**Estado epistêmico:** Observação direta de conteúdo documentado e Corroborado em execução local).
4. **Ausência de defesa contra Trojan Source, contrabando Unicode Tags, vazamento de segredos e falsificação de fronteira de evidência:** `wingbox` não sanitiza controles bidirecionais/invisíveis, não bloqueia credenciais e não assina envelopes de proveniência. (**Estado epistêmico:** Corroborado em execução local).

---

## 4. Arquitetura do Motor `smard_context_selector.py` e Bateria Adversarial

O motor `SmardContextSelector` (`suites/s10_structural_context_ty_pyrefly_provenance/smard_context_selector.py`) corrige integralmente essas lacunas em Python 3.14 puro:

- **Grafo Estrutural Híbrido + Personalized PageRank ($\alpha = 0.85$):** extrai classes, funções, constantes e `ast.TypeAlias` (PEP 695); decodifica `pyproject.toml` com remoção de BOM (`utf-8-sig`) e resolve chaves vazias e nomeadas de `[tool.setuptools.package-dir]`; expande padrões dinâmicos `importlib.import_module(f"billing_core.plugins.{slug}")` cruzando escalares de YAML/TOML/JSON e módulos irmãos; avalia expressões estáticas `Path(__file__).resolve().parent / ...`; e conecta leituras `os.getenv` / `${VAR}` a `.env.example` e `docker-compose.yml`. Na `test_04`, a soma das probabilidades converge para `1.000000` e todos os nós conectados superam em pontuação os 6 módulos distratores isolados.
- **Ajuste Binário Estrito de Orçamento de Tokens:** executa busca binária em dois estágios (prefixo máximo de esqueletos de assinatura seguido de promoção binária para definições completas, além de truncamento binário selado caso um único símbolo monolítico exceda o orçamento). Na varredura empírica (`max_tokens` em `0, 200, 650, 1200, 2400, 3400`), os tokens medidos pós-serialização foram `0, 0, 614, 1162, 2257, 3358` (`0` eventos de estouro), e orçamentos impossíveis com `require_non_empty=True` disparam `TokenBudgetError` deterministicamente (`test_08`).
- **Sanitizador Anti-Trojan Source e Anti-Stealth Unicode (`test_05`):** remove e registra auditoria estruturada (`SecurityEvent`) para controles bidirecionais `U+202A..U+202E` e `U+2066..U+2069` (`CVE-2021-42574`), invisíveis `U+200B..U+200F` e bloco **Unicode Tags** `U+E0000..U+E007F` (contrabando ASCII invisível para injeção de comandos em modelos de linguagem). Taxa de neutralização medida: `100.0%` (`0` pontos de código proibidos remanescentes).
- **Bloqueador de Segredos Embutido executado pós-normalização Unicode (`test_07`):** ao rodar após a limpeza Unicode, captura inclusive tokens fragmentados com caracteres de largura zero (`ghp_` + `U+200B` + sufixo), além de chaves GitHub (`ghp_<alnum>`, `github_pat_`), AWS (`AKIA<upper>`), Google/Gemini (`AIza<chars>`), OpenAI/Anthropic (`sk-proj-<chars>`) e blocos `PEM PRIVATE KEY`. Taxa de bloqueio medida: `100.0%`.
- **Envelope de Proveniência JSON + RFC 9052 `COSE_Sign1` (CBOR Tag 18, `HMAC-256` `alg=5`) com Nonce de 128 bits (`test_04`, `test_06`, `test_09`):** carimba `nonce` CSPRNG de 128 bits (`32` dígitos hexadecimais), `repository`, `revision_sha40`, `path`, `symbol`, `queried_at`, `selection_reason`, `integrity_label` (`trusted_local` vs `untrusted_external`), `executable: false` e `content_sha256`. Qualquer tentativa interna de injetar `[EVIDENCE ...]` ou fechar prematuramente `[/EVIDENCE nonce=...]` (mesmo dividida por `U+200B`) é neutralizada para `[#/EVIDENCE_LITERAL_DEFANGED`, e qualquer adulteração de 1 byte no corpo, no rótulo `executable` ou na chave falha deterministicamente em `verify_rendered_bundle` / `verify_cose_sign1`. A interoperabilidade binária do `COSE_Sign1` Tag 18 foi validada contra `cbor2 6.3.0`.

---

## 5. Trilha Epistêmica de Auditoria

- **Premissa crítica:** seletores de contexto baseados apenas em AST sintático sem sanitização Unicode, sem bloqueio de segredos e sem envelope de proveniência autenticado permitem omissão silenciosa de pacotes em Windows (`UTF-8 BOM` / `.gitignore` pai) e injeção adversarial no prompt.
- **Fonte recuperável:** código-fonte inspecionado em `.bench-tools/s10/venv/Lib/site-packages/wingbox/_scripts/` (`roots.py:38-42`, `dynamic.py:75-106`, `git_ignore.py:133-204`), binários `ty 1.1.0` e `pyrefly 1.5.2`, `suites/s10_structural_context_ty_pyrefly_provenance/smard_context_selector.py`, `test_suite.py` e `metrics/10-ty-pyrefly-wingbox-and-context-selector.json`.
- **Status das afirmações:** **Medição direta** para latências, tamanhos de artefato SCIP e contagens de tokens; **Observação direta de conteúdo documentado** para o código-fonte de `wingbox`; **Dedução** e **Corroborado em execução local** para a neutralização determinística dos quatro vetores adversariais.
- **Corroboração independente:** dupla execução limpa de `pytest 9.2.0` em dois ambientes distintos (`.venv` compartilhado sem pacotes externos e `.bench-tools/s10/venv` com validação cruzada `cbor2 6.3.0`).
- **Tentativa de refutação:** injeção de segredos divididos por `U+200B`, tags `[/EVIDENCE]` divididas por `U+200B`, adulteração pós-assinatura de `executable: true`, `pyproject.toml` com `UTF-8 BOM` + `CRLF` e varredura de orçamento `max_tokens=0..3400`.
- **Anomalias e limites declarados:** um envelope `COSE_Sign1` completo codificado em hexadecimal possui custo mínimo estrutural de aproximadamente `515` a `614` tokens; para orçamentos inferiores a esse piso (`max_tokens=0` ou `200`), o seletor preserva estritamente o limite retornando `0` envelopes (ou rejeitando via `TokenBudgetError` quando `require_non_empty=True`). Em `COSE_Sign1`, utilizou-se `HMAC-256` (`alg=5`) com chave efêmera por instância para manter zero dependências externas em Python 3.14 puro; ambientes multi-processo com verificação pública assimétrica devem substituir a primitiva por `EdDSA` (`Ed25519`, `alg=-8`).
- **Veredito técnico:** **Corroborado em execução local** (ratificação final reservada exclusivamente ao operador).

`nmem-skill-used: epistemic-marking`
