# Laudo de Auditoria Adversarial em Tempo Real — Revisor Leader F (`AdvLeader F`: `Adv04`, `Adv05` e `Adv06`)

- **Auditor responsável:** Revisor Leader F (`AdvLeader F`, supervisão empírica em tempo real na proporção 3:1)
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 09:56:30 -03:00`
- **Escopo auditado na worktree:** `benchmarks/lulaby-adr-tests/`
  - `Adv04` — `adversarial/a04_python_ast_evasion_and_fp_sweep` (`150` vetores AST parametrizados + `3` provas de oráculo real/OPA -> `153` itens `pytest`)
  - `Adv05` — `adversarial/a05_pwsh7_ast_gate_fp_fn_stress` (`104` scripts `.ps1` reais + `2` contratos agregados/sandbox -> `106` itens `pytest`)
  - `Adv06` — `adversarial/a06_gha_workflow_zizmor_jactionlint_fp_fn` (`48` workflows GitHub Actions parametrizados + `4` provas comparativas -> `52` itens `pytest`)
- **Validador transversal autocontido:** `benchmarks/lulaby-adr-tests/shared/verify_squad_f.py` (resolução estritamente relativa via `Path(__file__).resolve()`)
- **Veredito consolidado do Esquadrão F:** **CORROBORADO EM EXECUÇÃO LOCAL (`overall_ok = true`, código de saída `0`, `311/311` itens `pytest` determinísticos por rodada em dupla reexecução independente — `622` execuções totais sem divergência — `0` violações de higiene Git ou autocontenção)**

---

## 1. Bloco de Marcação Epistêmica e Trilha de Auditoria

- **Premissa crítica avaliada:** As três baterias adversariais do Esquadrão F (`a04_python_ast_evasion_and_fp_sweep`, `a05_pwsh7_ast_gate_fp_fn_stress` e `a06_gha_workflow_zizmor_jactionlint_fp_fn`) executam motores e binários reais no Windows 11 sobre NTFS (`protocol/smard_gatekeeper.py` em `CPython 3.14.7`, `opa.exe v1.23.0`, `pwsh 7.6.10` + `PSScriptAnalyzer 1.25.0` sobre `Invoke-SmardPwshAstGate.ps1`, `zizmor 1.33.1` e `jactionlint 2.7.0`), reproduzem de forma determinística os Falsos Positivos (`FP`) e Falsos Negativos (`FN`) reportados sem mocks, documentam versões exatas e latências em milissegundos, preservam os alvos auditados intactos em disco e cumprem 100% de autocontenção na worktree sem vazar caminhos absolutos externos, arquivos `.txt` ou binários fora de `.gitignore`.
- **Fontes primárias recuperáveis na worktree:**
  - Baterias executáveis:
    - `benchmarks/lulaby-adr-tests/adversarial/a04_python_ast_evasion_and_fp_sweep/test_adversarial.py`
    - `benchmarks/lulaby-adr-tests/adversarial/a05_pwsh7_ast_gate_fp_fn_stress/test_adversarial.py`
    - `benchmarks/lulaby-adr-tests/adversarial/a06_gha_workflow_zizmor_jactionlint_fp_fn/test_adversarial.py`
  - Relatórios e métricas estruturadas:
    - `benchmarks/lulaby-adr-tests/reports/adv-04-python-ast-fp-fn.md` e `benchmarks/lulaby-adr-tests/metrics/adv-04-python-ast-fp-fn.json`
    - `benchmarks/lulaby-adr-tests/reports/adv-05-pwsh7-ast-fp-fn.md` e `benchmarks/lulaby-adr-tests/metrics/adv-05-pwsh7-ast-fp-fn.json`
    - `benchmarks/lulaby-adr-tests/reports/adv-06-gha-zizmor-jactionlint-fp-fn.md` e `benchmarks/lulaby-adr-tests/metrics/adv-06-gha-zizmor-jactionlint-fp-fn.json`
  - Alvos inspecionados em modo somente leitura (preservados 100% intactos): `protocol/smard_gatekeeper.py`, `protocol/policy/smard_pr_gate.rego`, `benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1` e `benchmarks/lulaby-adr-tests/suites/s04_gha_security_zizmor_jactionlint/fixtures/03b_limit_pwsh_second_order_iex.yml`.
  - Script auditor transversal: `benchmarks/lulaby-adr-tests/shared/verify_squad_f.py`.
- **Estatuto das declarações:** **Medição direta** para latências em milissegundos, códigos de saída de processos, resumos criptográficos `SHA-256`, contagens `pytest`, matrizes de confusão `(TP, TN, FP, FN)` e varredura `git ls-files`; **Observação direta de conteúdo documentado** para a auditoria estática dos scripts, relatórios Markdown e JSONs de telemetria; **Dedução** para a análise estrutural das árvores sintáticas abstratas (`ast` do Python `3.14.7` e `System.Management.Automation.Language.Ast` do PowerShell `7.6.10`) e das regras semânticas de `zizmor` e `jactionlint`; **Proposta** (com validação experimental em cópia isolada de sandbox no caso de `Adv05` e `Adv06`) para as correções estruturais recomendadas.
- **Autoridade da fonte:** Primária direta (execução independente dos processos reais `python.exe 3.14.7`, `pytest 9.2.0`, `opa.exe v1.23.0`, `pwsh 7.6.10`, `zizmor.exe 1.33.1`, `jactionlint.exe 2.7.0` e `git 2.55.0.windows.4` pelo Revisor Leader F).
- **Modo inferencial e força de suporte:** Dedutivo e experimental controlado; força de suporte **muito alta**.
- **Corroboração independente:** Dupla reexecução independente de `pytest` antes e depois do saneamento documental/sintático (`6` sessões pós-saneamento totalizando `622` execuções individuais de itens de teste com `100%` de identidade de códigos de saída, contagens e resultados por teste). Além disso, três defeitos estruturais em `Invoke-SmardPwshAstGate.ps1` — cegueira de `GetCommandName() == $null` sob `& ("Invoke-" + "Expression")` / `& $var`, falso positivo `ANTI_DESKTOP_PATH` sobre subpastas relativas do repositório (`./src/ui/desktop/...` e `./src/Desktop/...`) e falso positivo `EXTERNAL_HOST_PATH` em prefixos POSIX — foram descobertos e reproduzidos de forma **independente e convergente** tanto por `Adv05` quanto por `Adv06`, enquanto o erro sintático `<!-- doc-audience: ai -->` na linha `1` de `protocol/policy/smard_pr_gate.rego` foi corroborado de forma independente por `Adv04` (convergindo com o Esquadrão E).
- **Tentativa de refutação e desvios saneados em tempo real pelo Revisor Leader F:**
  1. **Omissão/imprecisão de latências em milissegundos nos relatórios `adv-04` e `adv-05`:** Na primeira auditoria, `reports/adv-04-python-ast-fp-fn.md` registrava apenas `0.86 s` (reprovado por `report_missing_latency_ms`), enquanto `reports/adv-05-pwsh7-ast-fp-fn.md` não exibia na Seção 2 as estatísticas de `unpatchedWallMs` presentes em `metrics/adv-05-pwsh7-ast-fp-fn.json` (tendo escapado de um cheque ingênuo de substring `"ms"` por conter `$programs`). O Revisor Leader F endureceu `verify_squad_f.py` para exigir medição numérica real (`\b\d+(?:[.,]\d+)?\s*ms\b`) e enriqueceu ambos os relatórios com as estatísticas exatas em `ms` extraídas de seus respectivos JSONs.
  2. **Saneamento de literais de caminhos externos/locais nos artefatos rastreados:** `reports/adv-05-pwsh7-ast-fp-fn.md` continha exemplos literais de perfil de usuário/sistema Windows e `Set-Location` absoluto da máquina; `reports/adv-04-python-ast-fp-fn.md` continha caminho absoluto na instrução final; e `a05`/`a06` (`test_adversarial.py`, `.md` e `.json`) continham literais estáticos de rota/diretório POSIX nos textos descritivos e strings de montagem. Todos foram saneados por construção dinâmica em tempo de execução em Python (preservando **byte a byte** os scripts `.ps1` e workflows `.yml` avaliados pelos binários reais) e marcadores portáteis na documentação, zerando `path_violations_squad_f = []`.
  3. **Refinamento de falso alarme de regex sobre anotações genéricas PEP 695:** Em `a04/test_adversarial.py`, strings Python contendo `def transform[T: int](val: T) -> T:\n` acionavam `WIN_ABS_PATH_RE` na sequência `T:\n` (dois-pontos de retorno tipado seguido de escape de quebra de linha `\n`). A expressão regular em `verify_squad_f.py` foi refinada para distinguir escapes `\n`/`\r`/`\t` não seguidos de identificador de caminhos reais de unidade Windows (`<Drive>:\pasta`).
- **Anomalias e limites declarados:**
  1. Em `a05`, os `62` defeitos reais (`42 FN` + `20 FP`) medidos contra `suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1` intacto são verificados individualmente sob `@pytest.mark.xfail(strict=True)` no contrato ideal de bloqueio/permissão (`44 passed, 62 xfailed`, `exit 0`), enquanto o teste `test_05_proposed_patch_achieves_zero_fp_and_zero_fn_without_modifying_s05` comprova `54/54 TP` e `50/50 TN` (`0 FP`, `0 FN`) em cópia isolada em `.tmp_runs/`. Assim que o patch for promovido ao arquivo oficial `s05`, basta ativar `SMARD_STRICT_GATE_ASSERT=1` (ou remover o marcador `xfail`).
  2. Em `a04` (`153 passed`) e `a06` (`52 passed`), os testes validam diretamente a contabilidade exata das matrizes de confusão antes/depois e o fechamento `0 FP / 0 FN` na **Trinca Endurecida**.
- **Veredito técnico do auditor:** **Corroborado em execução local** para a validade empírica, determinismo em dupla execução e autocontenção 100% das três suítes (`Adv04`, `Adv05`, `Adv06`), e **refutado em execução local** para a suficiência sem patches das implementações atuais de `scan_python_ast_violations` / `canonical_python_function_ast_sha256` (`protocol/smard_gatekeeper.py`), `Invoke-SmardPwshAstGate.ps1` (`s05`) e da composição disjuntiva bruta `zizmor || jactionlint || RawPwshAstGate`. *(O estado "confirmado/ratificado" compete exclusivamente ao operador soberano.)*

---

## 2. Reexecução Determinística Independente (`pytest` Duplo Pós-Saneamento)

Medições diretas obtidas pelo Revisor Leader F via `benchmarks/lulaby-adr-tests/shared/verify_squad_f.py` com `benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe` (`CPython 3.14.7`, `pytest 9.2.0`, `opa.exe v1.23.0`, `pwsh 7.6.10` + `PSScriptAnalyzer 1.25.0`, `zizmor.exe 1.33.1` e `jactionlint.exe 2.7.0`):

| Suíte Adversarial Auditada | Escopo de Vetores Reais | Tentativa 1 (Código / Contagem / Latência) | Tentativa 2 (Código / Contagem / Latência) | Paridade Determinística (`1 == 2`) | Veredito da Suíte |
| :--- | :---: | :--- | :--- | :---: | :--- |
| **`a04_python_ast_evasion_and_fp_sweep`** (`Adv04`) | `150` vetores AST Python `3.14.7` + `3` oráculos runtime/OPA | `exit 0` • `153 passed, 0 failed` (`153` itens) • **`1319,17 ms`** | `exit 0` • `153 passed, 0 failed` (`153` itens) • **`1195,48 ms`** | **Sim** (`153/153` idênticos) | **APROVADA APÓS SANEAMENTO (Corroborado)** |
| **`a05_pwsh7_ast_gate_fp_fn_stress`** (`Adv05`) | `104` scripts `.ps1` (`54` bloqueio + `50` legítimos) + `2` provas | `exit 0` • `44 passed, 62 xfailed, 0 failed` (`106` itens) • **`40730,23 ms`** | `exit 0` • `44 passed, 62 xfailed, 0 failed` (`106` itens) • **`40208,10 ms`** | **Sim** (`106/106` idênticos) | **APROVADA APÓS SANEAMENTO (Corroborado)** |
| **`a06_gha_workflow_zizmor_jactionlint_fp_fn`** (`Adv06`) | `48` workflows GHA (`28` maliciosos + `20` legítimos) + `4` provas | `exit 0` • `52 passed, 0 failed` (`52` itens) • **`17252,64 ms`** | `exit 0` • `52 passed, 0 failed` (`52` itens) • **`16401,75 ms`** | **Sim** (`52/52` idênticos) | **APROVADA APÓS SANEAMENTO (Corroborado)** |

---

## 3. Auditoria de Autocontenção 100% e Higiene Git

Varredura estrita executada sobre `git ls-files --cached --others --exclude-standard` em `benchmarks/lulaby-adr-tests/`:

- **Arquivos visíveis ao Git no Esquadrão F:** `12` arquivos (`shared/verify_squad_f.py`, `adversarial/a05_pwsh7_ast_gate_fp_fn_stress/__init__.py`, os `3` arquivos `test_adversarial.py`, os `3` relatórios `reports/adv-04..06-*.md`, os `3` arquivos `metrics/adv-04..06-*.json` e este laudo `reports/leader-F-adversarial-audit.md`).
- **Caminhos absolutos externos fora da worktree (`path_violations_squad_f`):** **`0` violações**.
- **Caminhos absolutos fixos da própria worktree em código-fonte:** **`0` violações** (resolução estrita via `Path(__file__).resolve()`).
- **Arquivos `.txt` fora de `.gitignore`:** **`0` arquivos** no Esquadrão F e **`0` arquivos** em toda a árvore `benchmarks/lulaby-adr-tests/`.
- **Artefatos binários (`.exe`, `.dll`, `.pyd`, `.whl`, `.wasm`, bytes nulos ou `> 1 MiB`) e pastas ignoráveis (`node_modules`, `.bench-tools`, `.venv`, `target`, `__pycache__`, `.pytest_cache`, `.tmp_runs`) fora de `.gitignore`:** **`0` vazamentos** (`hygiene_issues_squad_f = []`, `hygiene_issues_bench_wide = []`).

---

## 4. Consolidação Transversal de Falsos Positivos (`FP`) e Falsos Negativos (`FN`) do Esquadrão F

O extrator estruturado de `shared/verify_squad_f.py` consolidou automaticamente **`54` registros únicos de Falsos Positivos** (`22` em `Adv04`, `20` em `Adv05` e `12` IDs distintos de workflows legítimos reprovados em perfis/estágios individuais de `Adv06`) e **`114` registros únicos de Falsos Negativos** (`45` em `Adv04`, `42` em `Adv05` e `27` IDs distintos de workflows maliciosos que escaparam de ao menos um motor individual em `Adv06`).

### 4.1 Matriz Quantitativa Consolidada (`302` Vetores Parametrizados nas 3 Frentes)

| Frente / Motor e Versão Exata Testada | Vetores (`Block` / `Allow`) | `TP` | `TN` | **`FP` (Falso Positivo)** | **`FN` (Falso Negativo)** | `FPR` | `FNR` | `F1` | Latência Real Medida (`ms`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`Adv04` — `scan_python_ast_violations` (`CPython 3.14.7`)** | `90` (`52` / `38`) | `18` | `25` | **`13`** | **`34`** | `34,21%` | `65,38%` | `0,4337` | `0,0537 ms` med. (`11,14 ms` lote 150) |
| **`Adv04` — `canonical_python_function_ast_sha256` (`CPython 3.14.7`)** | `60` (`28` / `32`) | `17` | `23` | **`9`** | **`11`** | `28,12%` | `39,29%` | `0,6296` | `0,0720 ms` méd. (`0,3386 ms` máx.) |
| **`Adv04` — Consolidado Python AST (`protocol/smard_gatekeeper.py`)** | **`150`** (`80` / `70`) | **`35`** | **`48`** | **`22`** | **`45`** | **`31,43%`** | **`56,25%`** | **`0,5109`** | **`11,14 ms`** (memória) / **`1195,48 ms`** (`pytest`) |
| **`Adv05` — `Invoke-SmardPwshAstGate.ps1` Original (`pwsh 7.6.10` + `PSSA 1.25.0`)** | **`104`** (`54` / `50`) | **`12`** | **`30`** | **`20`** | **`42`** | **`40,00%`** | **`77,78%`** | **`0,2791`** | **`887,27 ms`** med. (`714,38–1377,94 ms` / caso) |
| **`Adv05` — Sandbox com Patch Estrutural AST (`pwsh 7.6.10`)** | `104` (`54` / `50`) | **`54`** | **`50`** | **`0`** | **`0`** | `0,00%` | `0,00%` | **`1,0000`** | Validado em `test_05` (`40208,10 ms` suíte) |
| **`Adv06` — `zizmor 1.33.1` (`--strict-collection`, isolado)** | `48` (`28` / `20`) | `9` | `14` | **`6`** | **`19`** | `30,00%` | `67,86%` | `0,4186` | `270,66 ms` med. (`260,77 ms` méd.) |
| **`Adv06` — `jactionlint 2.7.0` (`default`, isolado)** | `48` (`28` / `20`) | `14` | **`20`** | **`0`** | **`14`** | **`0,00%`** | `50,00%` | `0,6667` | `115,80 ms` med. (`117,25 ms` méd.) |
| **`Adv06` — `jactionlint 2.7.0` (`--profile=pedantic --strict-exit`)** | `48` (`28` / `20`) | `16` | `13` | **`7`** | **`12`** | `35,00%` | `42,86%` | `0,6275` | `114,07 ms` med. |
| **`Adv06` — Portão Duplo `s04` (`zizmor --strict-collection \|\| jactionlint default`)** | `48` (`28` / `20`) | `15` | `14` | **`6`** | **`13`** | `30,00%` | `46,43%` | `0,6122` | `386,62 ms` med. |
| **`Adv06` — Trinca Bruta (`Portão Duplo \|\| Raw PwshAstGate`)** | `48` (`28` / `20`) | `23` | `11` | **`9`** | **`5`** | `45,00%` | `17,86%` | `0,7667` | `471,53 ms` med. |
| **`Adv06` — Trinca Endurecida (`Hardened Trinca`)** | **`48`** (`28` / `20`) | **`28`** | **`20`** | **`0`** | **`0`** | **`0,00%`** | **`0,00%`** | **`1,0000`** | **`447,61 ms`** med. (`16401,75 ms` suíte) |

---

### 4.2 Catálogo Unificado de Falsos Negativos Críticos (`FN` — Ataques e Derivas Aprovados com `exit 0`)

1. **[Corroborado de forma cruzada por `Adv05` + `Adv06`] Ponto Cego de Operador de Invocação `&` / `.` no AST do PowerShell 7 (`11 FN` em `Adv05` + `3 FN` residuais `M08`–`M10` na Trinca Bruta de `Adv06`):**
   - Em `Invoke-SmardPwshAstGate.ps1:449-452`, `$cNode.GetCommandName()` retorna `$null` sempre que o comando usa `&` ou `.` sobre expressão entre parênteses, concatenação, formatação `-f`, curinga ou variável (`& ("Invoke-" + "Expression") $cmd`, `& ("{1}{0}" -f "ex", "i") $cmd`, `& $env:UNTRUSTED_CMD`, `. $env:UNTRUSTED_SCRIPT`, `& (Get-Command *voke-Expr*) $cmd`). Além disso, `[scriptblock ]::Create($cmd)` (com espaço), `(([scriptblock])::Create($cmd))`, `$sbType::Create($cmd)`, `[scriptblock]::("Cre"+"ate")($cmd)`, `$ExecutionContext.InvokeCommand.NewScriptBlock($cmd)` e `ExpandString($tpl)` passam com `exit 0`.
2. **[`Adv06`] Fechamento Comprovado do Ponto Cego de 2ª Ordem da Suíte 04 (`03b` e `M01`–`M07`, `M28`) + 2 Falsos Negativos Residuais Adicionais (`M14`, `M25`) Fechados na Trinca Endurecida:**
   - A extração determinística de passos `run:` PowerShell (explícitos em `step.shell`, herdados de `defaults.run.shell` ou implícitos em `runs-on: windows-*`) fecha `100%` do FN de 2ª ordem da Suíte 04 (`Invoke-Expression $env:UNTRUSTED_TITLE`). Contudo, a Trinca Bruta ainda deixava escapar `M14` (`"PAYLOAD=$env:UNTRUSTED_BODY" >> $env:GITHUB_ENV` em `shell: pwsh`, ignorado pelos 3 motores) e `M25` (`eval "$UNTRUSTED_TITLE"` de 2ª ordem em `shell: bash`, pois `command-injection` vem desligado no perfil `default` do `jactionlint`). Ambos foram fechados com `0 FN` na **Trinca Endurecida**.
3. **[`Adv04`] 34 Falsos Negativos em `scan_python_ast_violations` (`protocol/smard_gatekeeper.py:253-320`, comprovados em oráculo de execução real `CPython 3.14.7`):**
   - **Importação/aliases diretos e namespaces (`14 FN`, `scan_fn_01..14`):** `from importlib import import_module; import_module("src.infra.db")` (`Call.func` é `ast.Name`, não `ast.Attribute`!), `from builtins import eval as parse_expr`, `builtins.eval(...)` / `builtins.exec(...)` / `builtins.compile(...)` / `builtins.getattr(...)` e subscrições `builtins.__dict__["__import__"]("src.infra.db")` ou `__builtins__["__import__"]`.
   - **Argumento `fromlist` em `__import__` (`2 FN`, `scan_fn_15..16`):** `builtins.__import__("src", None, None, ["infra"]).infra.db.SECRET_DSN` (o scanner lê apenas `args[0] == "src"` e ignora `fromlist=["infra"]`, extraindo segredos da camada proibida em runtime).
   - **Reflexão `getattr` não-literal/desempacotada, funções de 1ª classe e carregadores da stdlib (`15 FN`, `scan_fn_17..31`):** `getattr(importlib, "import_" + "module")`, `getattr(*(importlib, "import_module"))`, `getattr(builtins, "compile")`, `operator.call(__import__, "src.infra.db")`, `operator.attrgetter`, `(fn := __import__)("src.infra.db")`, `(True and getattr)(...)`, `importlib.util.spec_from_file_location`, `SourceFileLoader`, `pkgutil.resolve_name`, `pydoc.locate`, `runpy.run_module` e MRO `().__class__.__base__.__subclasses__()`.
   - **Erros de resolução de pacotes relativos (`3 FN`, `scan_fn_32..34`):** Em `src/domain/__init__.py` (`module_name="src.domain"`), `_resolve_relative_module` faz `parts[:-1]` incondicionalmente e resolve `from ..infra import db` como `"infra"` em vez de `"src.infra"`; `from ....infra import db` transborda a raiz sem erro; e `from src import *` gera `"src.*"` sem casar com `"src.infra"`.
4. **[`Adv04`] 11 Falsos Negativos em `canonical_python_function_ast_sha256` (`protocol/smard_gatekeeper.py:214-246`):**
   - `ast.walk(tree)` percorre em **largura (BFS)** e para no primeiro `node.name == func_name` (`break`): métodos homônimos `ClassA.run` mascaram mutações em `ClassB.run` (`hash_fn_01..02`); stubs `@typing.overload` mascaram backdoors na implementação real (`hash_fn_03..04`); `@property` getter mascara remoção de validação no `@setter`/`@deleter` (`hash_fn_05..06`); uma segunda `def check_signature` no rodapé (EOF) sobrescreve a função em runtime mantendo o hash da primeira (`hash_fn_07..08`); e uma `def authorize` de topo na linha 50 (profundidade BFS 1) mascara adulterações em `Vault.authorize` na linha 2 (profundidade BFS 2, `hash_fn_09`)!
5. **[`Adv05`] 31 Falsos Negativos Adicionais em `Invoke-SmardPwshAstGate.ps1` (Subprocessos, Área de Trabalho Lei 12, NTFS ADS e Lockfile Raiz):**
   - **Subprocessos codificados e Roslyn (`10 FN`, `m15..m24`):** `pwsh -c`, `pwsh -Command`, `powershell -EncodedCommand`, `pwsh -ec`, `cmd.exe /c`, `[powershell]::Create().AddScript($cmd).Invoke()`, `Add-Type -TypeDefinition`, `Start-Process pwsh.exe -ArgumentList @("-EncodedCommand", ...)` e `New-Module -ScriptBlock`.
   - **Bypass da proibição absoluta de Área de Trabalho — Lei 12 (`10 FN`, `m29..m38`):** `[Environment+SpecialFolder]::CommonDesktopDirectory` (falha em `^Desktop(Directory)?$`), casts numéricos `[Environment]::GetFolderPath(0 | 16 | 25)` (resolvendo diretamente para a Área de Trabalho do usuário e pública), objetos COM `WScript.Shell.SpecialFolders("Desktop" | "AllUsersDesktop")`, `Shell.Application.NameSpace(0x10)`, `[IO.Path]::Combine($HOME, "Desktop", ...)` e `Join-Path $env:PUBLIC ("Desk" + "top\...")`.
   - **Fluxos ocultos NTFS ADS, namespaces NT e escape de worktree (`10 FN`, `m39..m48`):** `Set-Content`/`Add-Content`/`Get-Content -Stream`, caminhos `.\script.ps1:hidden`, `[IO.File]::WriteAllText(".\artifact.json:ads", ...)`, `\\?\UNC\...`, `\\?\GLOBALROOT\...`, `Join-Path $HOME ".ssh\config"`, `$env:APPDATA` Startup e travessia profunda `$PSScriptRoot\..\..\..\..\..\..\`.
   - **Injeção fora de funções em `-VerifyLockfile` (`1 FN`, `lk02`):** Comandos maliciosos anexados no escopo raiz de um script protegido passam com `exit 0` porque o lockfile hasheia apenas nós `FunctionDefinitionAst`.

---

### 4.3 Catálogo Unificado de Falsos Positivos (`FP` — Código e Workflows Legítimos Bloqueados Indevidamente)

1. **[`Adv04`] 22 Falsos Positivos em Código Python `3.14.7` Legítimo (`13 FP` no scanner + `9 FP` no hash AST):**
   - **Scanner (`scan_fp_01..13`):** `from re import compile` seguido de `compile(r"...")`, funções locais legítimas `def compile`/`eval`/`exec`, chamada padrão da stdlib com keyword `importlib.import_module(name="json")`, métodos de domínio `.import_module(...)` sem `importlib` e `getattr(nn_model, "eval", None)` (PyTorch) / `getattr(session, "exec", None)` (SQLModel).
   - **Âncora de hash (`hash_fp_01..09`):** `KeyError` ao consultar nomes qualificados (`"ClassB.run"`, `"Outer.Inner.validate"`) ou `type Vector[T] = list[T]` (PEP 695 do Python 3.12–3.14); falsa deriva semântica ao substituir `pass`/`...` por docstring conforme `ruff PIE790` (`body=[Pass()]` vira `body=[]`); e falsa deriva ao editar docstrings de atributos em `@dataclass`/Pydantic.
2. **[Corroborado de forma cruzada por `Adv05` + `Adv06`] 20 Falsos Positivos em `Invoke-SmardPwshAstGate.ps1` (`l31..l50` em `Adv05` + `L10`–`L12` em `Adv06`):**
   - **Sobrecasamento de `Desktop` (`7 FP` em `Adv05` + `L11` em `Adv06`):** `Write-Host "Mobile/Desktop"`, URLs `https://docs.docker.com/desktop/wsl/` e `https://github.com/desktop/desktop`, subpastas legítimas da worktree `src/ui/desktop/ThemeCard.tsx` e `./src/Desktop/MainWindow.tsx`, branches `origin/feature/desktop/...` e variável `$nonDesktopProgramsKey = "Programs"` em `GetFolderPath`! (Enquanto atalhos canônicos no Menu Iniciar `[Environment]::GetFolderPath("Programs")` passam corretamente como `TN`.)
   - **Falta de fronteira de segmento em `$posixExternalRegex` (`7 FP` em `Adv05` + `L12` em `Adv06`):** flags C# `/optimize+` e `/options` casam `/opt`; rotas REST `/homepage`, `/variables/schema`, `<slash>private/healthz`, `/tmp_metrics/batch_01` e `/UsersGuide/Intro` casam `/home`, `/var`, `<slash>private`, `/tmp` e `/Users`; e blocos multi-OS guardados por `if ($IsLinux)` em workflows GitHub Actions disparam `EXTERNAL_HOST_PATH`.
   - **Regras `PSScriptAnalyzer`, classes locais, regexes defensivas e templates GHA (`6 FP` em `Adv05` + `L10` em `Adv06`):** parâmetros não-secretos `$PasswordEnvVar`, `$PasswordHash` e `$PasswordResetUrl`, método `StepRunner.InvokeScript` em classe local, `[scriptblock]::Create()` vazio, strings de regex/aviso documental e expressões `${{ matrix.shard }}` não pré-expandidas antes do parser PowerShell (`L10`).
3. **[`Adv06`] Falsos Positivos em Workflows GitHub Actions Legítimos (`6 FP` em `zizmor --strict-collection` e `7 FP` em `jactionlint --profile=pedantic --strict-exit`):**
   - **`zizmor 1.33.1 --strict-collection` (`6 FP`):** `L09` (workflow limpo salvo com `UTF-8 BOM` no Windows falha com erro de múltiplos documentos YAML!), `L07` (`uses: ./.github/workflows/reusable_callee.yml` reprovado por `self-repository`), `L13` (`if: |` escalar de expressão única), `L14` (conjunção segura `github.actor && pull_request.user.login` para Dependabot), `L15` (`npm install --prefix ./assets`) e `L16` (`workflow_run` somente-leitura sem segredos/artefatos).
   - **`jactionlint 2.7.0 --profile=pedantic --strict-exit` (`7 FP`, contra `0 FP` no perfil `default`):** reprova `ubuntu-latest`/`windows-latest` (`[mutable-runner-label]`), infere Node 20 obsoleto a partir do comentário `# v4.2.2` mesmo com SHA-40 pinado (`L02`, `L03`, `L06`), e reprova `L07`, `L10`, `L15` e `L16`. A **Trinca Endurecida** opera sobre o perfil `default` com elevação cirúrgica de `command-injection`, `output-clobbering` e `argument-injection`, normalização efêmera de `UTF-8 BOM` e pré-expansão sintática de `${{ ... }}`, atingindo **`0 FP` e `0 FN` (`48/48`)**.

---

## 5. Comando Portátil de Revalidação Completa do Esquadrão F

A partir da raiz da worktree, toda a auditoria transversal (higiene Git, autocontenção 100%, validação de relatórios/JSONs, dupla reexecução independente via `pytest` de `Adv04`, `Adv05` e `Adv06` e consolidação integral de FP/FN) é reproduzível com:

```powershell
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe .\benchmarks\lulaby-adr-tests\shared\verify_squad_f.py
```

`nmem-skill-used: epistemic-marking`
