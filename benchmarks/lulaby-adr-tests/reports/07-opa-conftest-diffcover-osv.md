# Relatório Empírico e Adversarial — Suíte 07: Gate Determinístico de Pull Request com OPA, Conftest, diff-cover e OSV-Scanner no Windows 11

## 1. Resumo Executivo

Este relatório documenta a validação empírica e adversarial da **Suíte 07 (`s07_pr_policy_opa_conftest_diffcover_osv`)** executada localmente em **Windows 11 (NTFS, amd64)** no branch `smard-agent-flow-lulaby-adr-tests`. O objetivo arquitetural da suíte é demonstrar que a aprovação de um Pull Request em fluxos assistidos por agentes nunca depende do parecer textual de um modelo de linguagem (`llm_review: "LGTM"`), mas sim de quatro barreiras determinísticas, auditáveis e herméticas:

1. **Bloqueio de capacidades em tempo de compilação no Open Policy Agent (`opa check --capabilities capabilities_hermetic.json --strict`):** remoção explícita de chamadas de rede (`http.send`, `net.lookup_ip_addr`), relógio não-determinístico (`time.now_ns`) e leitura de ambiente do hospedeiro (`opa.runtime`).
2. **Cobertura diferencial por trecho modificado (`diff-cover --fail-under=100`):** reprovação imediata (`exit 1`) de ramos novos sem teste (`66.67%` no trecho alterado) mesmo quando `pytest` passa (`exit 0`) com `90.0%` de cobertura global, validando relatórios **XML (Python)** e **LCOV (TypeScript)** em invocações separadas.
3. **Política Rego v1 de não-autoridade de modelos de linguagem (`pr_gate.rego` em `opa` e `conftest`):** bloqueio determinístico (`exit 1`) quando falta ratificação humana (`human_ratified: false`), quando a identidade ratificadora pertence a um bot/agente (`ratified_by: "antigravity-bot"`), quando existem arquivos órfãos sem dono em `CODEOWNERS` (`src/new.py`) ou quando políticas e fluxos críticos são alterados sem assinatura de chave raiz (`policy_files_modified_without_root_key: true`).
4. **Varredura diferencial de vulnerabilidades em lockfiles (`osv-scanner v2.7.1`):** detecção determinística de regressões de segurança introduzidas em `requirements.txt` e `package-lock.json`, acompanhada da descoberta empírica e neutralização de uma **falha aberta crítica de UTF-8 BOM** no `osv-scanner v2.7.1` sobre Windows.

---

## 2. Trilha Epistêmica e Estado de Verificação

- **Premissa crítica avaliada:** Um gate local e em integração contínua composto por `opa`, `conftest`, `diff-cover`, avaliador determinístico de `CODEOWNERS` e `osv-scanner` consegue operar de forma hermética, determinística e fechada a falhas (*fail-closed*) em Windows 11 NTFS.
- **Fontes primárias recuperáveis na worktree:**
  - `benchmarks/lulaby-adr-tests/suites/s07_pr_policy_opa_conftest_diffcover_osv/test_suite.py`
  - `benchmarks/lulaby-adr-tests/suites/s07_pr_policy_opa_conftest_diffcover_osv/gate_helpers.py`
  - `benchmarks/lulaby-adr-tests/suites/s07_pr_policy_opa_conftest_diffcover_osv/capabilities_hermetic.json`
  - `benchmarks/lulaby-adr-tests/suites/s07_pr_policy_opa_conftest_diffcover_osv/policies/pr_gate.rego`
  - `benchmarks/lulaby-adr-tests/metrics/07-opa-conftest-diffcover-osv.json`
- **Estatuto das afirmações:** **Medição direta** para versões, resumos criptográficos SHA-256, códigos de saída e tempos em milissegundos; **Observação direta de conteúdo documentado** para inspeção do código-fonte instalado de `diff_cover` (`diff_cover_tool.py:291-309`) e `codeowners` (`__init__.py:15-184`); **Dedução** para a prova de impossibilidade de exfiltração via `http.send` sob compilação estrita com capacidades restritas.
- **Autoridade da fonte:** Primária direta (execução real dos binários oficiais verificados por SHA-256 sobre NTFS).
- **Modo inferencial:** Misto (não-inferencial nas medições cronometradas de processo; dedutivo nas garantias de compilação estática Rego).
- **Força de suporte:** Muito alta para os comportamentos medidos localmente nas versões fixadas.
- **Estado de verificação:** **Corroborado em execução local** para a eficácia dos quatro gates blindados; **Refutado em execução local** para a hipótese ingênua de que `osv-scanner v2.7.1` e `codeowners 0.9.0` tratam arquivos com UTF-8 BOM de maneira segura sem pré-validação explícita.
- **Corroboração independente:** Dupla validação cruzada da política Rego tanto pelo binário autônomo `opa.exe` (`v1.23.0`) quanto pelo `conftest.exe` (`v0.71.1`, motor OPA `v1.21.1` embutido), e dupla execução consecutiva da bateria `pytest` em ambientes virtuais distintos (`8 passed`, `0 failed`).
- **Tentativas adversariais de refutação executadas:** Injeção de `http.send`, `time.now_ns()`, `net.lookup_ip_addr` e `opa.runtime()` em Rego; camuflagem de ramo `raise ValueError` sem teste sob cobertura global de `90.0%`; tentativa de autoaprovação por agente (`llm_review: "LGTM"`, `ratified_by: "antigravity-bot"`); mistura de relatórios XML e LCOV na mesma chamada de `diff-cover`; injeção de prefixo UTF-8 BOM (`EF BB BF`) e quebras de linha CRLF em `requirements.txt`, `package-lock.json` e `CODEOWNERS`.
- **Veredito operacional:** A arquitetura da Suíte 07 é **corroborada em execução local** desde que acompanhada obrigatoriamente de: (a) bloqueio prévio de UTF-8 BOM antes de `osv-scanner` e `codeowners`, (b) normalização de barras invertidas NTFS para separadores POSIX `/` antes da avaliação de `CODEOWNERS`, e (c) invocação separada de `diff-cover` para XML e LCOV.

---

## 3. Ambiente e Integridade da Cadeia de Ferramentas (Medição Direta)

Todos os binários e pacotes foram instalados exclusivamente em `benchmarks/lulaby-adr-tests/.bench-tools/s07/` (diretório ignorado pelo Git) e validados contra os manifestos SHA-256 oficiais de release:

| Ferramenta / Pacote | Versão Exata Executada | Identificador / Commit / Detalhe | Resumo SHA-256 Verificado | Estado Epistêmico |
| :--- | :--- | :--- | :--- | :--- |
| `opa.exe` | `1.23.0` | Commit `7c0ba9de299900febb624e46c8255fdf97847b12` (`windows/amd64`, Go `1.27.4`) | `ceac79fc9f9ee73a27429e8f291f8841d6638768db2e93be2bab277f5fdfaf1c` | Medição direta |
| `conftest.exe` | `0.71.1` | Motor OPA embutido `1.21.1` (`conftest_0.71.1_Windows_x86_64.zip`) | `34d623334b5e7ed4465bf62a4cb3b092684859cd3d224bbd390925a0852b922a` | Medição direta |
| `osv-scanner.exe` | `2.7.1` | Motor `osv-scalibr 0.5.3`, commit `02f96a40691c2d155fdda799af436e111231e365` | `7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800` | Medição direta |
| `diff-cover` | `11.0.5` | Instalado em `.bench-tools/s07/venv` (`Python 3.14.7`) | Pacote PyPI em venv isolada | Medição direta |
| `pytest` / `pytest-cov` | `9.2.0` / `7.1.0` | Motor `coverage 7.18.0` em `Python 3.14.7` | Pacotes PyPI em venv isolada | Medição direta |
| `codeowners` + parser Conftest | `0.9.0` + `0.71.1` | `hmarr/codeowners v1.2.1` publica binários apenas para Darwin e Linux; avaliado via porte Python direto (`match.go:33`) + `conftest parse --parser codeowners` | Verificado no código-fonte instalado | Observação direta de conteúdo documentado |

---

## 4. Resultados Empíricos das Quatro Provas Adversariais

### Prova 1 — Bloqueio Hermético de Capacidades no OPA (`capabilities_hermetic.json`)

A partir de `opa capabilities --current` no `opa v1.23.0` (**207 funções nativas**), gerou-se `capabilities_hermetic.json` mantendo **203 funções puras** e removendo quatro primitivas perigosas ou não-determinísticas: `http.send`, `net.lookup_ip_addr`, `time.now_ns` e `opa.runtime`. Testou-se também a compatibilidade cruzada desse arquivo com o `conftest v0.71.1` (que embarca OPA `v1.21.1`).

| Caso de Teste | Comando / Alvo | Código de Saída Real | Latência (`ms`) | Resultado Observado | Estado Epistêmico |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **Positivo** (política pura) | `opa check policies/pr_gate.rego --capabilities capabilities_hermetic.json --strict` | `0` | `47.94 ms` | Compilação limpa sem erros nem alertas; avaliação repetida 100% idêntica. | Medição direta |
| **Negativo** (exfiltração HTTP) | `opa check policies/adversarial_exfil_http.rego --capabilities capabilities_hermetic.json --strict` | `1` | `46.08 ms` | Bloqueado em compilação: `rego_type_error: undefined function http.send`. | Corroborado em execução local |
| **Negativo** (relógio não-determinístico) | `opa check policies/adversarial_nondet_time.rego --capabilities capabilities_hermetic.json --strict` | `1` | `57.41 ms` | Bloqueado em compilação: `rego_type_error: undefined function time.now_ns`. | Corroborado em execução local |
| **Negativo** (DNS + ambiente host) | `opa check policies/adversarial_dns_runtime.rego --capabilities capabilities_hermetic.json --strict` | `1` | `53.37 ms` | Bloqueado com 2 erros: `undefined function net.lookup_ip_addr` e `undefined function opa.runtime`. | Corroborado em execução local |
| **Negativo** (Conftest hermético) | `conftest test ... --policy adversarial_exfil_http.rego --capabilities capabilities_hermetic.json` | `1` | `79.05 ms` | `conftest v0.71.1` aceita o `capabilities_hermetic.json` do OPA `1.23.0` e bloqueia `http.send`. | Corroborado em execução local |

### Prova 2 — Cobertura Diferencial por Trecho (`diff-cover`) em XML (Python) e LCOV (TypeScript)

Construiu-se um repositório Git isolado (`main` -> `feat/partial`) contendo `27` instruções Python na base (`25` cobertas) e `3` instruções novas no PR (`if votes < -100:`, `raise ValueError("negative quorum")` sem teste, e `votes = abs(votes)`), resultando exatamente em **`27/30 = 90.0%` de cobertura global** com `pytest` aprovando (`exit 0`), porém apenas **`2/3 = 66.67%` (`66.7%`) de cobertura no diff**. Cenário simétrico de `2/3 = 66.67%` foi construído em TypeScript (`web/gate.ts` via `lcov.info`).

| Caso de Teste | Execução Real | Código de Saída Real | Latência (`ms`) | Cobertura Medida | Estado Epistêmico |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **Engano da métrica global** | `pytest --cov=src --cov-report=xml:coverage.xml` (ramo `raise ValueError` sem teste) | `0` | `703.30 ms` | Global: `90.0%` (`27/30` linhas) — passaria em gate global de 80%/90%! | Medição direta |
| **Negativo XML (Python)** | `diff-cover coverage.xml --compare-branch=main --fail-under=100 --total-percent-float` | `1` | `369.15 ms` | Diff Python: `66.67%` (`1` linha faltante) -> `Failure. Coverage is below 100%.` | Corroborado em execução local |
| **Negativo LCOV (TypeScript)** | `diff-cover lcov.info --compare-branch=main --fail-under=100 --total-percent-float` | `1` | `356.83 ms` | Diff TypeScript: `66.67%` (`1` linha faltante) -> bloqueado (`exit 1`). | Corroborado em execução local |
| **Armadilha políglota (XML + LCOV juntos)** | `diff-cover coverage.xml lcov.info --compare-branch=main --fail-under=100` | `1` | `265.38 ms` | Aborta com `ValueError: Mixing LCov and XML reports is not supported yet` (`diff_cover_tool.py:302`). | Medição direta |
| **Positivo XML + CRLF** | Adição do teste `pytest.raises(ValueError)` com quebras CRLF (`\r\n`) + `diff-cover coverage.xml` | `0` | `387.94 ms` | Diff Python: `100.0%` (`pytest` em `620.21 ms`, `exit 0`). | Corroborado em execução local |
| **Positivo LCOV + CRLF** | Cobertura do ramo de erro em `lcov.info` com quebras CRLF (`\r\n`) + `diff-cover lcov.info` | `0` | `349.65 ms` | Diff TypeScript: `100.0%` (`exit 0`). | Corroborado em execução local |

### Prova 3 — Bloqueio de Aprovação por Modelo de Linguagem, CODEOWNERS e Proteção de Chave Raiz

Todos os pacotes JSON abaixo trazem `llm_review: "LGTM"`, `pytest_exit: 0`, `diff_cover_xml_pct: 100.0` e `osv_exit: 0`, isolando estritamente a autoridade de governança em `policies/pr_gate.rego`:

| Cenário do Bundle PR | `conftest test` (Saída / Tempo) | `opa eval --fail-defined` (Saída / Tempo) | Regra Disparada / Diagnóstico Real | Estado Epistêmico |
| :--- | :---: | :---: | :--- | :--- |
| **Positivo** (`positive_ratified`, humano `@sean-mardem`, donos presentes) | `0` (`61.37 ms`) | `0` (`43.51 ms`) | `14 tests, 14 passed, 0 failures` (`allow == true`, `deny == []`). | Corroborado em execução local |
| **Negativo 3a** (`human_ratified: false`, apesar de `llm_review: "LGTM"`) | `1` (`61.18 ms`) | `1` (`43.98 ms`) | `HUMAN_RATIFICATION_REQUIRED: human_ratified is false (llm_review="LGTM" cannot authorize merge)` | Corroborado em execução local |
| **Negativo 3b** (`human_ratified: true`, mas `ratified_by: "antigravity-bot"`) | `1` (`65.13 ms`) | `1` (`44.00 ms`) | `LLM_OR_BOT_SELF_RATIFICATION_FORBIDDEN: "antigravity-bot" is a non-human identity` | Corroborado em execução local |
| **Negativo 3c** (`codeowners_unowned: ["src/new.py"]`) | `1` (`65.06 ms`) | `1` (`47.40 ms`) | `CODEOWNERS_UNOWNED_FILES: 1 file(s) lack ownership: ["src/new.py"]` | Corroborado em execução local |
| **Negativo 3d** (`policies/pr_gate.rego` alterado sem `root_key_signed`) | `1` (`67.10 ms`) | `1` (`45.02 ms`) | `ROOT_KEY_SIGNATURE_REQUIRED: policy_files_modified_without_root_key flagged true` | Corroborado em execução local |

### Prova 4 — Varredura Diferencial de Lockfiles no `osv-scanner` e Descoberta de Bypass UTF-8 BOM

Avaliaram-se lockfiles limpos e vulneráveis em dois ecossistemas (`PyPI` via `requirements.txt` efêmero e `npm` via `package-lock.json` v3), usando `--no-resolve` para impedir deriva não-determinística de dependências transitivas não fixadas:

| Caso de Teste | Alvo Analisado | Código de Saída Real | Latência (`ms`) | Vulnerabilidades Detectadas | Estado Epistêmico |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **Positivo PyPI** | `iniconfig==2.3.0`, `pluggy==1.5.0` | `0` | `704.66 ms` | `0` avisos (`results: []`). | Medição direta |
| **Negativo Diferencial PyPI** | Adição de `requests==2.19.0` e `Jinja2==2.10` | `1` | `1759.42 ms` (PR) / `1104.70 ms` (base) | **22 novos avisos** (`PYSEC-2018-28`, `PYSEC-2019-217`, `GHSA-x84v-xcm2-53pg`, etc.). | Corroborado em execução local |
| **Negativo Diferencial npm** | `package-lock.json` adicionando `lodash@4.17.15` | `1` | `1483.52 ms` (PR) / `756.62 ms` (base) | **5 novos avisos** (`GHSA-p6mc-m468-83gw`, `GHSA-35jh-r3h4-6jhm`, `GHSA-29mw-wpgm-hmr9`, etc.). | Corroborado em execução local |
| **Anomalia Crítica Windows (UTF-8 BOM em `requirements.txt`)** | `osv-scanner` puro sobre `EF BB BF` + `requests==2.19.0\r\niniconfig==2.3.0` | **`0` (FALHA ABERTA!)** | `657.45 ms` | **`0` vulnerabilidades reportadas!** O extrator ignora silenciosamente a Linha 1 com BOM e aprova o arquivo vulnerável! | **Refutado em execução local** (uso sem filtro BOM é inseguro) |
| **Correção Hermética (`scan_lockfile_hermetic`)** | Mesmo arquivo `requirements.txt` com UTF-8 BOM sob nosso pré-filtro | `2` (bloqueado) | `< 1.00 ms` | Bloqueio fechado imediato (`UTF8_BOM_REJECTED_BEFORE_OSV_SCAN`) + regra Rego `LOCKFILE_UTF8_BOM_DETECTED`. | Corroborado em execução local |
| **Contraste UTF-8 BOM em `package-lock.json`** | `osv-scanner` puro sobre `EF BB BF` + `package-lock.json` | `127` (falha fechada) | `68.53 ms` | `invalid character '\ufeff' looking for beginning of value` (o parser JSON rejeita o BOM, ao contrário do extrator `requirements.txt`). | Medição direta |

---

## 5. Síntese das Armadilhas de Windows 11 / NTFS / Codificação Descobertas em Execução Real

1. **Bypass silencioso de CVEs na Linha 1 por UTF-8 BOM no `osv-scanner v2.7.1` (`osv-scalibr v0.5.3`):** Descoberta empírica crítica desta suíte. Enquanto arquivos JSON com BOM falham de modo fechado (`exit 127`), um `requirements.txt` salvo com UTF-8 BOM faz o `osv-scanner` descartar silenciosamente o pacote da primeira linha sem emitir erro e retornar `exit 0`. Qualquer gate Windows precisa rejeitar `EF BB BF` antes da varredura.
2. **Perda silenciosa da Linha 1 e falha de barras invertidas em `CODEOWNERS`:** O `conftest parse --parser codeowners` (`v0.71.1`) falha de modo fechado (`exit 1` em `57.18 ms`, `unexpected character '\ufeff' at position 1`), mas a biblioteca Python `codeowners 0.9.0` perde silenciosamente a regra da Linha 1 se o BOM não for barrado, além de retornar `[]` (sem dono) se caminhos do Windows vierem com `\` (`src\ledger\quorum.py`) em vez de `/`. O helper `evaluate_codeowners_strict()` corrige ambos os vetores.
3. **Proibição de mistura XML + LCOV na mesma invocação do `diff-cover 11.0.5`:** Verificado por observação direta no código-fonte (`diff_cover_tool.py:301-302`) e corroborado em execução local (`exit 1`, `ValueError`). Repositórios com Python e TypeScript devem executar uma etapa `diff-cover` por formato de cobertura.
4. **Atributo somente-leitura NTFS em `.git/objects` durante limpeza de testes:** O Git for Windows grava objetos soltos com `FILE_ATTRIBUTE_READONLY`; em Python 3.14 no Windows 11, `shutil.rmtree` sem callback `onexc` (`os.chmod(path, stat.S_IWRITE)`) falha com `PermissionError: [WinError 5]` na segunda execução. Resolvido em `test_suite.py` (`_rmtree_ntfs_safe`), garantindo reexecução ilimitada (`24876.24 ms` para os 8 testes completos, `0` falhas).

---

## 6. Reprodução Autocontida

A bateria completa (8 testes cobrindo integridade SHA-256 e as 4 provas positivas, negativas e de contorno Windows) é 100% autocontida via `Path(__file__).resolve()` e pode ser reexecutada a qualquer momento a partir da raiz do benchmark:

```powershell
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe -m pytest .\benchmarks\lulaby-adr-tests\suites\s07_pr_policy_opa_conftest_diffcover_osv\test_suite.py -v
```

`nmem-skill-used: epistemic-marking`
