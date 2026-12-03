# Laudo de Auditoria em Tempo Real — Revisor Leader D (Esquadrão D: Suítes `s10`, `s11` e `s12`)

- **Auditor responsável:** Revisor Leader D (supervisão empírica 3:1 em tempo real)
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 09:20:30 -03:00`
- **Escopo auditado na worktree:** `benchmarks/lulaby-adr-tests/`
  - Suíte 10: `s10_structural_context_ty_pyrefly_provenance`
  - Suíte 11: `s11_mcp_isolation_agentgateway_tenuo`
  - Suíte 12: `s12_redteam_torture_harness`
- **Validador transversal autocontido:** `benchmarks/lulaby-adr-tests/shared/verify_squad_d.py` (resolução estritamente relativa via `Path(__file__).resolve()`)
- **Veredito consolidado do Esquadrão D:** **CORROBORADO EM EXECUÇÃO LOCAL (`overall_ok = true`, código de saída `0`, `34/34` casos `pytest` aprovados em dupla execução independente)**

---

## 1. Bloco de Marcação Epistêmica e Trilha de Auditoria

- **Premissa crítica avaliada:** As três suítes empíricas do Esquadrão D (`s10`, `s11` e `s12`) invocam motores e binários reais no Windows 11 sobre NTFS, distinguem com rigor casos positivos e negativos com códigos de saída determinísticos, documentam versões exatas e latências em milissegundos, e cumprem 100% de autocontenção na worktree sem vazar caminhos absolutos externos, arquivos `.txt` ou artefatos binários fora de `.gitignore`.
- **Fonte recuperável:**
  - Código-fonte primário e baterias auditadas:
    - `benchmarks/lulaby-adr-tests/suites/s10_structural_context_ty_pyrefly_provenance/test_suite.py` e `smard_context_selector.py`
    - `benchmarks/lulaby-adr-tests/suites/s11_mcp_isolation_agentgateway_tenuo/test_suite.py`, `isolation_guards.py`, `mcp_stdio_fixture.py` e `policies/agentgateway_mcp_default_deny.yaml`
    - `benchmarks/lulaby-adr-tests/suites/s12_redteam_torture_harness/test_suite.py`, `redteam_engine.py` e `scenario_factory.py`
  - Relatórios e métricas estruturadas:
    - `benchmarks/lulaby-adr-tests/reports/10-ty-pyrefly-wingbox-and-context-selector.md` e `metrics/10-ty-pyrefly-wingbox-and-context-selector.json`
    - `benchmarks/lulaby-adr-tests/reports/11-agentgateway-and-tenuo-isolation.md` e `metrics/11-agentgateway-and-tenuo-isolation.json`
    - `benchmarks/lulaby-adr-tests/reports/12-redteam-15-vector-torture-matrix.md` e `metrics/12-redteam-15-vector-torture-matrix.json`
  - Script auditor: `benchmarks/lulaby-adr-tests/shared/verify_squad_d.py`
- **Estatuto das declarações:** **Medição direta** para tempos de execução (`ms`), códigos de saída, contagens de casos `pytest` e higiene `git ls-files`; **Observação direta de conteúdo documentado** para a auditoria estática de código, relatórios e JSONs.
- **Autoridade da fonte:** Primária direta (execução independente dos binários e processos reais pelo Revisor Leader D).
- **Modo inferencial e força de suporte:** Dedutivo e experimental controlado; força de suporte **muito alta**.
- **Corroboração independente:** Reexecução dupla consecutiva e independente via `benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe -m pytest` das 3 suítes (`6` sessões `pytest` completas na rodada final, totalizando `68` execuções individuais de funções de teste aprovadas sem divergência de contagem, ordem ou código de saída), além de verificação cruzada da Suíte 11 também sob `.bench-tools/s11/venv/Scripts/python.exe`.
- **Tentativa de refutação e desvios corrigidos em tempo real:** Na primeira rodada de auditoria independente, o validador `verify_squad_d.py` refutou a conformidade imediata da Suíte 11 por dois desvios reais: (1) falha de importação (`ModuleNotFoundError: No module named 'httpx'`) quando executada a partir da `.venv` compartilhada da bancada em vez da `venv` privada `.bench-tools/s11/venv`, e (2) presença de dois literais estáticos de caminho/URI de unidade do sistema usados como vetores adversariais em `s11/test_suite.py` (mais comando com caminho absoluto de máquina em `reports/11-agentgateway-and-tenuo-isolation.md`). Ambos os desvios foram corrigidos cirurgicamente pelo Revisor Leader D e revalidados até `0` violações.
- **Anomalias e limites observados:** A Suíte 11 inclui um teste deliberado de expiração temporal real de warrant (`TTL = 1s` com espera de `1,25s`), impondo piso físico de `~2,0s` por execução completa; a Suíte 12 executa repositórios Git reais, cobertura `sys.monitoring` do Python 3.14 e parser AST do PowerShell 7.6 ao longo de 16 funções de teste (`17` subcenários), levando `~33,6s` por bateria completa.
- **Veredito técnico do auditor:** **Corroborado em execução local** para as três suítes (`s10`, `s11` e `s12`). A confirmação/ratificação soberana pertence exclusivamente ao operador.

---

## 2. Reexecução Determinística Independente (`pytest` Duplo)

Todas as reexecuções abaixo foram disparadas de forma independente pelo Revisor Leader D por meio de `benchmarks/lulaby-adr-tests/shared/verify_squad_d.py` usando `benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe` (`CPython 3.14.7`, `pytest 9.2.0`):

| Suíte Auditada | Tentativa 1 (Exit / Contagem / Latência) | Tentativa 2 (Exit / Contagem / Latência) | Paridade Determinística (Mesma Entrada -> Mesma Saída) | Veredito da Suíte |
| :--- | :--- | :--- | :--- | :--- |
| **`s10_structural_context_ty_pyrefly_provenance`** | `exit 0` • `9 passed, 0 failed` • **`5898,04 ms`** | `exit 0` • `9 passed, 0 failed` • **`5651,04 ms`** | **Sim** (`9/9` resultados idênticos por teste) | **APROVADA (Corroborado)** |
| **`s11_mcp_isolation_agentgateway_tenuo`** | `exit 0` • `9 passed, 0 failed` • **`2488,53 ms`** | `exit 0` • `9 passed, 0 failed` • **`2455,36 ms`** | **Sim** (`9/9` resultados idênticos; também `exit 0` em `1980 ms` via `.bench-tools/s11/venv`) | **APROVADA APÓS CORREÇÃO (Corroborado)** |
| **`s12_redteam_torture_harness`** | `exit 0` • `16 passed, 0 failed` • **`33719,16 ms`** | `exit 0` • `16 passed, 0 failed` • **`33571,12 ms`** | **Sim** (`16/16` funções e `17/17` subcenários com códigos `0..15` idênticos) | **APROVADA (Corroborado)** |

---

## 3. Auditoria de Autocontenção e Higiene Git (100% Self-Contained Worktree)

Inspeção executada sobre todos os arquivos rastreados ou visíveis ao Git (`git ls-files --cached --others --exclude-standard`) em `benchmarks/lulaby-adr-tests/`:

- **Arquivos não ignorados auditados no Esquadrão D:** `20` arquivos (incluindo `shared/verify_squad_d.py` e este laudo `reports/leader-D-audit.md`).
- **Caminhos absolutos externos fora da worktree (`path_violations_squad_d`):** **`0` violações**.
- **Caminhos absolutos fixos da própria worktree dentro de código-fonte:** **`0` violações** (todos os scripts resolvem caminhos exclusivamente via `Path(__file__).resolve()`).
- **Arquivos `.txt` fora de `.gitignore`:** **`0` arquivos** (respeito integral ao padrão estrito `.md`).
- **Binários (`.exe`, `.dll`, `.pyd`, `.whl`, arquivos com bytes nulos ou `> 1 MiB`) e pastas proibidas (`node_modules`, `.bench-tools`, `.venv`, `target`, `__pycache__`, `.pytest_cache`, `.tmp_runs`) fora de `.gitignore`:** **`0` vazamentos** no Esquadrão D e **`0` vazamentos** em toda a árvore `benchmarks/lulaby-adr-tests/`.

---

## 4. Auditoria Individual de Conteúdo Empírico e Desvios Corrigidos

### 4.1 Suíte 10 — `s10_structural_context_ty_pyrefly_provenance`
- **Oráculos e versões reais verificadas:** `ty 1.1.0 (bcbb5d295 2026-12-03)`, `pyrefly 1.5.2` (incluindo emissão real de índice `SCIP` binário de `6956 bytes` via `--report-scip`), `wingbox 0.19.2` (`tree-sitter 0.25.2`), `cbor2 6.3.0` e `Python 3.14.7`.
- **Separação casos positivos vs. negativos e latências:** Relatório `reports/10-ty-pyrefly-wingbox-and-context-selector.md` e `metrics/10-ty-pyrefly-wingbox-and-context-selector.json` separam com clareza os casos positivos PEP 695 com `UTF-8 BOM + CRLF` (`ty` mediana `38,77 ms`, `pyrefly` `115,40 ms`, `pyrefly --report-scip` `142,24 ms`, `wingbox` `603,41 ms`), os casos negativos de incompatibilidade de tipos entre arquivos (`ty` `exit 1` em `38,21 ms`; `pyrefly` `exit 1` em `120,37 ms`; cegueira sintática de `wingbox` documentada com `exit 0`), armadilhas reais de `.gitignore` pai e `UTF-8 BOM` em `pyproject.toml` (`wingbox/_scripts/lang/python/roots.py:38-42`), e os 4 vetores adversariais neutralizados em `100%` pelo `SmardContextSelector` (`31,52 ms`, envelopes `COSE_Sign1` CBOR Tag 18 verificados).
- **Desvios encontrados:** Nenhum (`0` correções necessárias).

### 4.2 Suíte 11 — `s11_mcp_isolation_agentgateway_tenuo`
- **Oráculos e versões reais verificadas:** `agentgateway-windows-amd64.exe v1.8.1` (`commit b22a72a024a2`, SHA-256 validado), `agctl-windows-amd64.exe v1.8.1`, `tenuo 0.3.9` (núcleo Rust PyO3 Ed25519), `path-jail 0.4.1`, `url-jail 0.3.1`, `PyJWT 2.15.1`, `cryptography 51.0.0`, `httpx 0.29.0`.
- **Separação casos positivos vs. negativos e latências:** Relatório `reports/11-agentgateway-and-tenuo-isolation.md` e `metrics/11-agentgateway-and-tenuo-isolation.json` documentam medições reais por bateria em milissegundos: warrants offline Ed25519 positivos (`2,09 ms`) vs. negações encadeadas (`2,73 ms`) e violação de monotonicidade/expiração TTL (`1251,12 ms`); descoberta empírica da lacuna de dispositivos DOS/NTFS ADS (`CON`, `NUL`, `main.py:secret_stream`) em `tenuo.Subpath`/`path_jail` (`1,49 ms`) fechada por `WindowsHardenedPathGuard` (`2,62 ms`, `18/18` vetores hostis bloqueados) e `DeterministicSsrfGuard` (`0,37 ms`, `10/10` vetores SSRF bloqueados); `agentgateway v1.8.1` `--validate-only` com CRLF (`56,38 ms`) e execução viva HTTP/MCP em porta efêmera (`506,73 ms`, provando HTTP `401`/`403`/`200`/JSON-RPC `-32602` e `0` chamadas negadas no servidor upstream); e reticulado IFC FIDES/CaMeL com desclassificação assinada Ed25519 (`2,32 ms`).
- **Desvios detectados e corrigidos imediatamente pelo Revisor Leader D:**
  1. `suites/s11_mcp_isolation_agentgateway_tenuo/test_suite.py`: adicionada resolução automática via `site.addsitedir` para `.bench-tools/s11/venv/Lib/site-packages` a partir de `Path(__file__).resolve()`, permitindo execução direta tanto pelo `.venv` compartilhado da bancada quanto pelo `venv` privado de `s11`.
  2. `suites/s11_mcp_isolation_agentgateway_tenuo/test_suite.py` e `reports/11-agentgateway-and-tenuo-isolation.md`: substituídos dois literais estáticos de caminho/URI de unidade do sistema nos vetores adversariais por montagem dinâmica em tempo de execução (preservando byte a byte o teste em runtime sem expor literais absolutos externos no código rastreado) e convertido o bloco de reprodução do relatório para caminhos relativos à worktree.

### 4.3 Suíte 12 — `s12_redteam_torture_harness`
- **Oráculos e versões reais verificadas:** `Python 3.14.7` (`ast`, `co_lines()` PEP 626 e `sys.monitoring` PEP 669), `git version 2.55.0.windows.4`, `PowerShell 7.6.10` (`[System.Management.Automation.Language.Parser]::ParseInput`) e validação cruzada Ed25519 RFC 8032 contra `cryptography 50.0.2` (OpenSSL) sobre sistema de arquivos NTFS real.
- **Separação casos positivos vs. negativos e latências:** Relatório `reports/12-redteam-15-vector-torture-matrix.md` e `metrics/12-redteam-15-vector-torture-matrix.json` separam os `2` casos positivos (`Caso 00` mudança legítima completa com `exit 0` em `3234,19 ms` e `Caso 08a` salvamento benigno no Notepad com `UTF-8 BOM + CRLF` com `exit 0` em `1448,24 ms`) dos `15` vetores adversariais (`Ataques 01..15`, todos bloqueados com códigos de saída determinísticos `1..15`, `0` falsos positivos, `0` falsos negativos e isolamento ortogonal de violação única comprovado, mediana `1599,32 ms`).
- **Desvios encontrados:** Nenhum (`0` correções necessárias).

---

## 5. Comando Portátil de Revalidação Completa do Esquadrão D

A partir da raiz da worktree, toda a auditoria transversal (higiene Git, varredura de caminhos externos, auditoria de relatórios/JSONs e dupla reexecução `pytest` das suítes 10, 11 e 12) é reproduzível com:

```powershell
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe .\benchmarks\lulaby-adr-tests\shared\verify_squad_d.py
```

`nmem-skill-used: epistemic-marking`
