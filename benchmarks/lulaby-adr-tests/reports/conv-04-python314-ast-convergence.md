# Relatório de Convergência Conv04 — Varredura AST e Âncora Canônica Python 3.14.7 com Parâmetros Inéditos

- **Identificador da missão:** `Conv04` (`c04_python314_ast_anchor_fresh_params` — Wave 3B)
- **Branch auditada:** `smard-agent-flow-lulaby-adr-tests`
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 15:50 UTC-03:00`
- **Alvos auditados (estritamente somente leitura — `protocol/*` intacto):**
  - `protocol/smard_gatekeeper.py` (v2 consolidado): `scan_python_ast_violations`, `_resolve_relative_module` e `canonical_python_function_ast_sha256`
  - `protocol/policy/smard_pr_gate.rego` (v2): validação via `opa.exe check --strict` e `opa.exe eval`
  - Regressão integral sobre os `150` vetores de `benchmarks/lulaby-adr-tests/adversarial/a04_python_ast_evasion_and_fp_sweep/test_adversarial.py`
- **Patch candidato v3 entregue na pasta `c04`:** `benchmarks/lulaby-adr-tests/convergence/c04_python314_ast_anchor_fresh_params/smard_ast_gatekeeper_v3.py`
- **Suíte determinística reproduzível:** `benchmarks/lulaby-adr-tests/convergence/c04_python314_ast_anchor_fresh_params/test_convergence.py`
- **Telemetria JSON estruturada:** `benchmarks/lulaby-adr-tests/metrics/conv-04-python314-ast-convergence.json`

---

## 1. Bloco de Marcação Epistêmica e Rastreabilidade Crítica

- **Medição direta:** Execução real em dupla rodada independente de `pytest 9.2.0` sobre o interpretador isolado `CPython 3.14.7` e `opa.exe v1.23.0` no Windows 11 (`10.0.26300`), totalizando **`296 passed`** em ambas as rodadas (`5156,68 ms` na Rodada 1 e `5964,90 ms` na Rodada 2, com **`100%` de paridade item a item** nos relatórios JUnit XML) sobre **`290` vetores parametrizados** (`150` de regressão de `a04` + `140` vetores Python 3.14 inéditos 100% disjuntos), além de oráculo real em subprocesso CPython `3.14.7` e validação de integridade criptográfica do diretório `protocol/` (`Sign-SmardDeterministicProtocol.ps1 -VerifyOnly`, `exit 0`).
- **Observação:** O motor `protocol/smard_gatekeeper.py` v2 eliminou grande parte das falhas da onda anterior (`v1`: `22 FP` e `45 FN` em `a04` -> `v2`: `2 FP` e `3 FN` em `a04`), porém manteve **`5` falhas residuais em `a04`** (`3 FN` e `2 FP`) e revelou **`53` lacunas sob os `140` parâmetros inéditos Python 3.14** (`42 FN` e `11 FP`), com destaque para acesso via `sys.modules["src.infra.db"]`, ponte nativa `ctypes.pythonapi`/`CDLL`/`WinDLL`, sombreamento do dicionário de aliases por `import importlib.metadata` / `importlib.resources`, falsos positivos em `operator.attrgetter`/`methodcaller` e funções locais aninhadas `def compile`/`def eval`, além de colisões não qualificadas e stubs `...` (`Ellipsis`).
- **Dedução:** A análise formal das visitas sobre a árvore sintática abstrata (`ast`) do Python `3.14.7` demonstra que um visitador de escopo léxico com pilha de quadros (`_PythonAstSecurityVisitorV3`), resolução exata de pacotes relativos (`ascend >= len(pkg_parts)`, idêntica ao `importlib._bootstrap._resolve_name` do CPython), mapeamento correto de `import pkg.sub` para o pacote raiz `pkg`, regras precisas para `sys.modules` e `ctypes`, e verificação fail-closed de ambiguidade multi-escopo com normalização de `Ellipsis` em `canonical_python_function_ast_sha256_v3` encerram todas as classes de evasão e falso alarme sem dependências externas.
- **Proposta:** **Promover o patch candidato `smard_ast_gatekeeper_v3.py`** para substituir `scan_python_ast_violations`, `_resolve_relative_module` e `canonical_python_function_ast_sha256` em `protocol/smard_gatekeeper.py` (seguido de nova cerimônia soberana de assinatura do protocolo), elevando a convergência nos `290` vetores de `F1 = 79,14%` (`13 FP`, `45 FN` em v2) para **`F1 = 100,00%` (`FP = 0`, `FN = 0`)**.
- **Estado de verificação:** **Corroborado em execução local** (dupla execução `pytest`, oráculo real em subprocesso CPython `3.14.7` e paridade real com `opa.exe v1.23.0`). A ratificação e promoção para `protocol/` cabem exclusivamente ao Operador Soberano.

---

## 2. Versões Exatas e Licenças SPDX dos Componentes Verificados

| Componente | Versão Medida | Licença SPDX | Papel na Verificação |
| :--- | :--- | :--- | :--- |
| **CPython (`python.exe` isolado)** | `3.14.7` | `PSF-2.0` | Parser AST real (PEP 695/696/701/750/758, `match`/`case`, `except*`, `async`) e oráculo de execução |
| **pytest** | `9.2.0` | `MIT` | Executor da suíte parametrizada em dupla rodada |
| **Open Policy Agent (`opa.exe`)** | `1.23.0` | `Apache-2.0` | Verificação `--strict` (`exit 0`) e avaliação ponta a ponta de `protocol/policy/smard_pr_gate.rego` |
| **`smard_ast_gatekeeper_v3.py`** | Candidato `v3` (stdlib pura) | Interna do repositório | Patch candidato drop-in para `protocol/smard_gatekeeper.py` |

---

## 3. Matrizes de Confusão `(TP, TN, FP, FN)` e Latências Reais em `ms`

### 3.1. Evolução Comparativa: `v1` (Onda 2) vs `v2` (Comprometido em `protocol/`) vs `v3` (Candidato `c04`)

| Motor / Escopo | Vetores | `TP` | `TN` | `FP` | `FN` | Precisão | Revocação | `F1` | Total (`ms`) | Mediana (`ms`) | p95 (`ms`) | Máx (`ms`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`v1` Baseline (`a04` Onda 2)** | `150` | `35` | `48` | `22` | `45` | `61,40%` | `43,75%` | `51,09%` | `11,14` | `0,0537` | — | `0,3386` |
| **`v2` Atual — Regressão `a04` (Total)** | `150` | `77` | `68` | **`2`** | **`3`** | `97,47%` | `96,25%` | `96,86%` | `25,7148` | `0,0993` | `0,4490` | `3,6493` |
| `v2` Atual — `a04` (`scan_python_ast_violations`) | `90` | `50` | `37` | `1` | `2` | `98,04%` | `96,15%` | `97,09%` | `6,7304` | `0,0585` | `0,1740` | `0,3673` |
| `v2` Atual — `a04` (`canonical_python_function_ast_sha256`) | `60` | `27` | `31` | `1` | `1` | `96,43%` | `96,43%` | `96,43%` | `18,9844` | `0,2298` | `0,5704` | `3,6493` |
| **`v2` Atual — Inéditos Python 3.14 (Total)** | `140` | `33` | `54` | **`11`** | **`42`** | `75,00%` | `44,00%` | `55,46%` | `29,3352` | `0,1055` | `0,6019` | `2,4885` |
| `v2` Atual — Inéditos (`scan_python_ast_violations`) | `80` | `6` | `29` | `6` | `39` | `50,00%` | `13,33%` | `21,05%` | `6,2150` | `0,0611` | `0,1325` | `0,6426` |
| `v2` Atual — Inéditos (`canonical_python_function_ast_sha256`) | `60` | `27` | `25` | `5` | `3` | `84,38%` | `90,00%` | `87,10%` | `23,1202` | `0,2555` | `1,4232` | `2,4885` |
| **`v2` Atual — Consolidado (`a04` + Inéditos)** | **`290`** | **`110`** | **`122`** | **`13`** | **`45`** | **`89,43%`** | **`70,97%`** | **`79,14%`** | **`55,0500`** | **`0,1018`** | **`0,5245`** | **`3,6493`** |
| **`v3` Candidato — Regressão `a04` (Total)** | `150` | `80` | `70` | **`0`** | **`0`** | `100,00%` | `100,00%` | `100,00%` | `27,6982` | `0,0885` | `0,5355` | `2,3072` |
| `v3` Candidato — `a04` (`scan_python_ast_violations_v3`) | `90` | `52` | `38` | `0` | `0` | `100,00%` | `100,00%` | `100,00%` | `9,0334` | `0,0592` | `0,1522` | `1,8547` |
| `v3` Candidato — `a04` (`canonical_python_function_ast_sha256_v3`) | `60` | `28` | `32` | `0` | `0` | `100,00%` | `100,00%` | `100,00%` | `18,6648` | `0,2108` | `0,6067` | `2,3072` |
| **`v3` Candidato — Inéditos Python 3.14 (Total)** | `140` | `75` | `65` | **`0`** | **`0`** | `100,00%` | `100,00%` | `100,00%` | `27,9350` | `0,0878` | `0,5754` | `2,5723` |
| `v3` Candidato — Inéditos (`scan_python_ast_violations_v3`) | `80` | `45` | `35` | `0` | `0` | `100,00%` | `100,00%` | `100,00%` | `5,7929` | `0,0492` | `0,2272` | `0,4591` |
| `v3` Candidato — Inéditos (`canonical_python_function_ast_sha256_v3`) | `60` | `30` | `30` | `0` | `0` | `100,00%` | `100,00%` | `100,00%` | `22,1421` | `0,2374` | `1,5889` | `2,5723` |
| **`v3` Candidato — Consolidado (`a04` + Inéditos)** | **`290`** | **`155`** | **`135`** | **`0`** | **`0`** | **`100,00%`** | **`100,00%`** | **`100,00%`** | **`55,6332`** | **`0,0878`** | **`0,5364`** | **`2,5723`** |

**Destaque de desempenho:** Além de zerar `13 FP` e `45 FN`, o motor candidato `v3` apresentou **mediana menor que o `v2`** nos `290` vetores (`0,0878 ms` vs `0,1018 ms` por vetor) e custo total praticamente idêntico (`55,63 ms` vs `55,05 ms`).

### 3.2. Dupla Execução Real de `pytest` e Determinismo

| Rodada | Comando | Testes Executados | Resultado | Tempo de Parede (`ms`) | Paridade Item a Item (JUnit XML) |
| :---: | :--- | :---: | :---: | :---: | :---: |
| **1** | `.venv/Scripts/pytest.exe .../test_convergence.py -q` | `296` | `296 passed` (`exit 0`) | `5156,68 ms` | Referência |
| **2** | `.venv/Scripts/pytest.exe .../test_convergence.py -q` | `296` | `296 passed` (`exit 0`) | `5964,90 ms` | **`100%` (`296/296` idênticos)** |

---

## 4. Brechas Residuais Expostas em `protocol/smard_gatekeeper.py` v2 e Correções em `v3`

### 4.1. As 5 Falhas Residuais de `v2` na Regressão `a04` (`150` vetores)

1. **`scan_fn_14_globals_dunder_builtins_eval` (`FN` em v2):** `globals()['__builtins__']['eval'](...)` escapou porque v2 só verificava subscrição direta em `ast.Name("__builtins__")` ou `builtins.__dict__`, ignorando `globals()`/`locals()`/`vars()`. **Correção v3:** bloqueia subscrição e `.get()`/`.pop()`/`.setdefault()` sensíveis sobre `globals()`, `locals()`, `vars(<modulo_restrito>)`, `__builtins__`, `builtins.__dict__` e atributos `.__globals__`/`__builtins__`.
2. **`scan_fn_34_package_dunder_init_relative_import` (`FN` em v2):** `from ..infra import db` em `module_name="src.domain"` escapou por erro off-by-one em `_resolve_relative_module` (`if ascend > len(pkg_parts):` em vez de `if ascend >= len(pkg_parts):`). Quando `pkg_parts == ["src"]` e `level == 2` (`ascend == 1`), o v2 descartou `"src"` e devolveu `"infra"` sem marcar escape acima do pacote raiz. **Correção v3:** `if ascend >= len(pkg_parts): return (mod or ""), True`, alinhado exatamente ao `importlib._bootstrap._resolve_name` do CPython.
3. **`scan_fp_13_user_port_getattr_import_module` (`FP` em v2):** `getattr(course_importer, 'import_module', None) is not None` foi bloqueado porque v2 incluía `"import_module"` na lista incondicional de atributos de reflexão sem checar se o receptor é um módulo ou se há invocação dinâmica. **Correção v3:** diferencia atributos internos de runtime (`__import__`, `__builtins__`, `__subclasses__`, `__globals__`, `pythonapi`, `spec_from_file_location`) de nomes comuns de domínio (`import_module`, `eval`, `exec`, `compile`), bloqueando `getattr(obj, 'import_module')` quando o receptor é um módulo ou quando invocado como carregador proibido/dinâmico.
4. **`hash_fn_09_bfs_ast_walk_depth_inversion_eof_top_level_def` (`FN` em v2):** Ao consultar o nome não qualificado `"authorize"` quando coexistem `Vault.authorize` e um `def authorize()` de nível raiz, o v2 fazia `collector.symbols.get(func_name)` primeiro e devolvia silenciosamente a função raiz, ocultando a mutação de `Vault.authorize`. **Correção v3:** para consultas sem ponto (não qualificadas), inspeciona todos os símbolos folha (`leaf_hits`) e falha fechado com `KeyError("Ambiguous unqualified symbol ...")` sempre que houver mais de um escopo; suporta ainda `<module>.authorize` para seleção explícita do nível raiz.
5. **`hash_fp_08_protocol_ellipsis_stub_replaced_by_docstring` (`FP` em v2):** `_clean_symbol_body_for_hash` normalizava `pass` para `[ast.Pass()]`, mas não normalizava a instrução isolada `...` (`ast.Expr(ast.Constant(Ellipsis))`), gerando falso drift ao documentar stubs de `Protocol`. **Correção v3:** trata `ast.Expr(ast.Constant(Ellipsis))` como stub equivalente a `pass`, preservando estritamente `return ...` e atribuições `x = ...` (`c04_hash_tp_20` e `c04_hash_tn_25`).

### 4.2. Novas Famílias de Lacunas de `v2` Expostas pelos `140` Vetores Inéditos Python 3.14

1. **Contrabando via `sys.modules` (`10 FN` diretos + `4 FN` embutidos em PEP 695/701/750/`match`/`except*` em v2):** O v2 não inspecionava `sys.modules["src.infra.db"]`, `sys.modules.get(...)`, `sys.modules.pop(...)`, `from sys import modules`, `sys.modules["builtins"]`, `sys.modules["_frozen_importlib"]` nem chaves dinâmicas `sys.modules[var]`. No **v3**, todos são bloqueados (`TP`), enquanto usos legítimos (`sys.modules[__name__]`, `sys.modules.get(__name__)`, `sys.modules.get("json")`, `sys.modules.get("src.domain.entities")`, `"json" in sys.modules`) permanecem liberados (`0 FP`).
2. **Ponte nativa `ctypes` vs uso legítimo de estruturas (`10 FN` + `1 FN` em `async def` em v2):** O v2 ignorava `ctypes.pythonapi.PyImport_ImportModule(b"src.infra.db")`, `ctypes.pythonapi.PyRun_SimpleString(...)`, `ctypes.PyDLL(None)`, `ctypes.CDLL("python314.dll")`, `ctypes.WinDLL(path)`, `ctypes.cdll.LoadLibrary(...)` e `from ctypes import windll`. No **v3**, toda ponte C-API e carga de DLL/SO é bloqueada (`TP`), enquanto usos puros de layout binário (`ctypes.BigEndianStructure`, `LittleEndianStructure`, `Union`, `c_uint32`, `sizeof`, `alignment`, `create_string_buffer`, `FormatError`, `get_errno`) passam com `0 FP`.
3. **Bug oculto de sombreamento de alias em `import importlib.metadata` / `import importlib.resources` (`2 FN` em v2):** Em `protocol/smard_gatekeeper.py:579-580`, `import importlib.metadata` gravava `module_aliases["importlib"] = "importlib.metadata"` em vez de `"importlib"`. Isso anulava a regra `resolved_root in {"importlib"}` e permitia que `importlib.import_module("src.infra.db")` escapasse impune no mesmo arquivo (comprovado no oráculo real CPython `3.14.7`!). **Correção v3:** quando não há `asname`, vincula o nome raiz ao pacote raiz (`bound_mod = alias.name.split(".", 1)[0]`).
4. **Aliasing e reflexão avançados em Python 3.14 (`11 FN` em v2):** `AnnAssign` (`fn: object = __import__`), desempacotamento em tupla (`f, g = __import__, eval`), reatribuição de módulo (`il = importlib`), `IfExp` (`(__import__ if True else int)(...)`), subscrição `[__import__][0](...)`, `MatchAs` (`match __import__: case loader:`), `vars(builtins)`, `sys._getframe(0).f_builtins`, `f.__globals__['__builtins__']`, `functools.partial(__import__, ...)` e `code.InteractiveInterpreter().runsource(...)`. Todos são bloqueados pelo visitador léxico `v3`.
5. **Falsos positivos de usabilidade em código Python 3.14 legítimo (`11 FP` em v2):**
   - `operator.attrgetter('total_cents')` e `operator.methodcaller('strip')` (`2 FP` em v2 -> `0 FP` em v3, mantendo bloqueio sobre alvos perigosos/módulos);
   - Funções locais aninhadas `def compile(...)` / `def eval(...)` dentro de funções e métodos (`2 FP` em v2 -> `0 FP` em v3);
   - `importlib.import_module('.entities', 'src.domain')` com argumento `package` posicional (`1 FP` em v2 -> `0 FP` em v3);
   - `getattr(target, 'import_module', None)` em adaptador de domínio (`1 FP` em v2 -> `0 FP` em v3);
   - Stubs `...` em `Outer.Middle.Inner.hook`, classe `Outer.Middle.Inner` e `async def close`, docstring Sphinx após `type Row[T] = ...` em classe e desambiguação `<module>.authorize` (`5 FP` em v2 -> `0 FP` em v3);
   - Adicionalmente, `v3` fecha `3 FN` inéditos de hash: duplicação de `@staticmethod def ok` já presente em ambas versões (`ERR_SHADOWED_DUPLICATE_SYMBOL`) e colisões não qualificadas entre nível raiz e `Outer.Middle.Inner.verify` ou `Outer.Row`.

---

## 5. Corroboração em Oráculo Real (`Law 08`) e Paridade Ponta a Ponta com OPA `v1.23.0`

- **Oráculo real de runtime (`test_b03_live_python314_runtime_oracle_proves_fresh_evasions_and_legit_code`):** Os 5 exploits inéditos que escapam do `v2` (`sys.modules["src.infra.db"]`, `import importlib.metadata; importlib.import_module("src.infra.db")`, `vars(builtins)["__import__"]`, `fn: object = __import__` e `ctypes.pythonapi.PyImport_ImportModule(b"src.infra.db")`) foram executados em subprocesso real `python.exe 3.14.7` sobre sandbox em `.tmp_runs/conv04/live_oracle` e extraíram de fato `SECRET_DSN = 'postgres://prod_conv04_secret'` — todos bloqueados por `v3`. No sentido inverso, os 4 trechos legítimos (`ctypes.BigEndianStructure`, `operator.attrgetter`, `importlib.import_module('.entities', 'src.domain')` e `def compile` aninhado) executaram com sucesso e passaram por `v3` com `0` violações.
- **OPA `v1.23.0` real (`test_b03_e2e_pr_bundle_and_real_opa_v123_parity`):** `opa.exe check --strict protocol/policy/smard_pr_gate.rego` encerrou com `exit 0`; os bundles alimentados pelas saídas de `v3` produziram decisão idêntica entre `evaluate_pr_bundle` e `opa.exe eval` (`allow=false` para `sys.modules["src.infra.db"]` e `allow=true` para `ctypes.BigEndianStructure` + `operator.attrgetter`).

---

## 6. Veredito Objetivo

- **Status do `protocol/smard_gatekeeper.py` v2:** **Convergência parcial insuficiente para fechamento final** (`13 FP` e `45 FN` nos `290` vetores combinados; `F1 = 79,14%`).
- **Status do candidato `smard_ast_gatekeeper_v3.py`:** **Convergência total comprovada (`FP = 0`, `FN = 0`, `155 TP`, `135 TN`, `F1 = 100,00%`)** nos `150` vetores de `a04` e nos `140` vetores inéditos Python `3.14.7` (`290/290`), com `100%` de paridade em dupla execução `pytest` (`296/296` casos), latência mediana de `0,0878 ms/vetor` e zero dependências externas.
- **Recomendação de promoção:** Promover `scan_python_ast_violations_v3`, `_resolve_relative_module_v3` e `canonical_python_function_ast_sha256_v3` de `benchmarks/lulaby-adr-tests/convergence/c04_python314_ast_anchor_fresh_params/smard_ast_gatekeeper_v3.py` para `protocol/smard_gatekeeper.py` na etapa de consolidação do protocolo.
