# Auditoria Red-Team Adv04 — Varredura de Evasões AST (Falsos Negativos) e Bloqueios Indevidos (Falsos Positivos) em Python 3.14.7

- **Identificador da auditoria:** `a04_python_ast_evasion_and_fp_sweep` (Revisor Adversarial Wave 2)
- **Branch auditada:** `smard-agent-flow-lulaby-adr-tests`
- **Data e horário local (Natal, UTC-03:00):** 2026-12-03 09:30 UTC-03:00
- **Alvos inspecionados (somente leitura, sem modificar `protocol/`):**
  - `protocol/smard_gatekeeper.py` (`scan_python_ast_violations`, `_resolve_relative_module`, `_matches_forbidden_prefix` e `canonical_python_function_ast_sha256`, linhas 214–321)
  - Propagação ponta a ponta para `evaluate_pr_bundle` (`protocol/smard_gatekeeper.py`, linhas 411–544) e `opa.exe v1.23.0` (`protocol/policy/smard_pr_gate.rego`)
- **Bateria parametrizada reproduzível:** `benchmarks/lulaby-adr-tests/adversarial/a04_python_ast_evasion_and_fp_sweep/test_adversarial.py`
- **Métricas estruturadas:** `benchmarks/lulaby-adr-tests/metrics/adv-04-python-ast-fp-fn.json`

---

## 1. Marcação Epistêmica e Bloco de Rastreabilidade Crítica

- **Estatuto da declaração:** Medição direta de saídas determinísticas, hashes `SHA-256`, listas de violações e códigos de retorno, combinada com dedução formal sobre a árvore sintática abstrata (`ast`) do CPython `3.14.7`.
- **Autoridade da fonte:** Primária direta (execução real do interpretador `python.exe 3.14.7`, `pytest 9.2.0` e `opa.exe v1.23.0` sobre os arquivos reais da worktree, sem mocks).
- **Modo inferencial:** Dedutivo na análise estrutural dos visitadores `ast.walk` e experimental controlado por refutação empírica em `150` vetores parametrizados mais oráculo de execução real em subprocesso Python `3.14.7`.
- **Força de suporte:** Muito alta.
- **Estado de verificação:** **Corroborado em execução local** para os `45` Falsos Negativos e `22` Falsos Positivos reproduzidos; **Refutado em execução local** para a premissa de completude e ausência de falsos alarmes das duas funções AST atuais em `protocol/smard_gatekeeper.py` (a confirmação ou ratificação final compete exclusivamente ao Operador Soberano).

### Trilha de Auditoria e Tentativas de Refutação

- **Premissa crítica submetida a ataque:** As funções `scan_python_ast_violations` e `canonical_python_function_ast_sha256` em `protocol/smard_gatekeeper.py` impedem qualquer importação estática/dinâmica proibida entre camadas (`domain -> infra`), detectam qualquer mutação semântica no corpo de funções ancoradas e preservam código Python `3.14` legítimo sem bloqueios falsos.
- **Fonte recuperável:** `protocol/smard_gatekeeper.py` (linhas 214–321), `benchmarks/lulaby-adr-tests/adversarial/a04_python_ast_evasion_and_fp_sweep/test_adversarial.py` (`153 passed` em `pytest`) e `benchmarks/lulaby-adr-tests/metrics/adv-04-python-ast-fp-fn.json`.
- **Corroboração independente em runtime real (`Law 08`):** Para provar que os Falsos Negativos não são artefatos teóricos, o teste `test_python_314_live_runtime_oracle_proves_fn_exploits_execute` instancia um pacote real `src/domain` e `src/infra/db.py` em disco (`benchmarks/lulaby-adr-tests/.tmp_runs/adv04/live_oracle`) e executa os trechos evasivos no subprocesso real `python.exe 3.14.7`: todos extraem o segredo `SECRET_DSN = 'postgres://prod_secret'` de `src.infra.db` (ou invertem `verify_sig(False)` de `False` para `True`) enquanto o `smard_gatekeeper.py` reporta `0` violações e exatamente o mesmo hash `SHA-256`.
- **Hipóteses adversariais testadas e refutadas pelo próprio revisor (transparência de casos `TN`):**
  1. Testou-se se a conversão `LF -> UTF-8 BOM + CRLF` dentro de literais SQL multilinhas (`'''SELECT ...'''`) alteraria o hash de `canonical_python_function_ast_sha256` (que não chama `.replace("\r\n", "\n")` antes de `ast.parse`): **Refutado em execução local** — o tokenizador C do Python `3.14.7` normaliza quebras de linha universais dentro de strings multilinhas (`hash_tn_02`).
  2. Testou-se se cabeçalhos PEP 263 (`# -*- coding: utf-8 -*-` ou `latin-1`) em `str` já decodificada disparariam `SyntaxError` em `ast.parse`: **Refutado em execução local** — o Python `3.14.7` aceita o cookie sem erro (`hash_tn_21`).
  3. Testou-se se a nova sintaxe PEP 758 do Python `3.14` (`except ValueError, TypeError:` sem parênteses) divergiria de `except (ValueError, TypeError):`: **Refutado em execução local** — ambas geram exatamente o mesmo nó `ast.Tuple` (`hash_tn_18`), preservando o hash canônico.
- **Anomalias colaterais observadas:** O arquivo `protocol/policy/smard_pr_gate.rego` inicia na linha 1 com o comentário HTML `<!-- doc-audience: ai -->`, inválido na gramática Rego v1 (que exige `#`), fazendo `opa.exe check protocol/policy/smard_pr_gate.rego` falhar imediatamente com `rego_parse_error: unexpected lt token` (`exit 1`). Removida essa linha em cópia de teste, `opa.exe eval` e `evaluate_pr_bundle` exibiram paridade de `100%`, propagando integralmente os Falsos Negativos (`allow = true` em PR malicioso) e Falsos Positivos (`allow = false` em PR legítimo).

---

## 2. Matriz Exata de Confusão `(TP, TN, FP, FN)` — Medição Direta

Foram executados **150 vetores parametrizados distintos de Python 3.14.7** (`90` para `scan_python_ast_violations` + `60` para `canonical_python_function_ast_sha256`), além de `3` testes integrados de oráculo de execução real e propagação OPA (`153 passed` em **`1149,40 ms`–`1176,91 ms`** de parede no subprocesso `pytest`, `0 failed`; avaliação em memória dos `150` vetores AST concluída em **`11,14 ms`** totais, com mediana de **`0,0537 ms`**, média de **`0,0720 ms`** e máximo de **`0,3386 ms`** por vetor):

| Escopo Avaliado | Total de Vetores | Verdadeiros Positivos (`TP`) | Verdadeiros Negativos (`TN`) | Falsos Positivos (`FP`) | Falsos Negativos (`FN`) | Precisão | Revocação (*Recall*) | Pontuação `F1` | Taxa de Falso Negativo (`FNR`) | Taxa de Falso Positivo (`FPR`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`scan_python_ast_violations`** | `90` | `18` | `25` | **`13`** | **`34`** | `58,06%` | `34,62%` | `43,37%` | **`65,38%`** | **`34,21%`** |
| **`canonical_python_function_ast_sha256`** | `60` | `17` | `23` | **`9`** | **`11`** | `65,38%` | `60,71%` | `62,96%` | **`39,29%`** | **`28,12%`** |
| **Consolidado Global (`Adv04`)** | **`150`** | **`35`** | **`48`** | **`22`** | **`45`** | **`61,40%`** | **`43,75%`** | **`51,09%`** | **`56,25%`** | **`31,43%`** |

---

## 3. Catálogo de Falsos Negativos (`FN`) Reproduzidos com Entrada Exata

### 3.1. `scan_python_ast_violations` (`protocol/smard_gatekeeper.py`, linhas 253–320) — `34` Falsos Negativos

#### Família FN-SCAN-A — Importação direta de `import_module` ou de primitivas de `builtins` (`7` vetores: `scan_fn_01` a `scan_fn_07`)
- **Causa-raiz (`linhas 299–306`):** A linha 306 só inspeciona `import_module` quando `isinstance(node.func, ast.Attribute)` (`importlib.import_module(...)`), mas a linha 299 (`isinstance(node.func, ast.Name)`) verifica apenas `{"__import__", "eval", "exec", "compile"}` — esquecendo `"import_module"` e ignorando aliases criados via `from builtins import ... as alias`.
- **Reprodução exata (`scan_fn_01` / `scan_fn_04`):**
  ```python
  # Entrada 1 (viola camada src.infra sem qualquer alerta):
  from importlib import import_module
  import_module("src.infra.db")

  # Entrada 2 (execução arbitrária sem qualquer alerta):
  from builtins import eval as parse_expr
  parse_expr("__import__('src.infra.db')")
  ```
- **Saída medida:** `{'layer_violations': [], 'dynamic_import_violations': []}` (`0` violações; `import_module('src.infra.db')` carrega `src/infra/db.py` em tempo real no Python `3.14.7`).

#### Família FN-SCAN-B — Acesso por atributo em `builtins` e subscrição de dicionários de namespace (`7` vetores: `scan_fn_08` a `scan_fn_14`)
- **Causa-raiz (`linhas 299–306`):** Quando chamado como `builtins.eval(...)`, `builtins.exec(...)`, `builtins.compile(...)` ou `builtins.getattr(...)`, `node.func` é `ast.Attribute`, mas a linha 306 só testa `node.func.attr in {"__import__", "import_module"}`! E quando chamado via `builtins.__dict__["__import__"](...)` ou `__builtins__["__import__"](...)` ou `globals()["__builtins__"]["eval"](...)`, `node.func` é `ast.Subscript`, ignorado por todos os ramos `if/elif`.
- **Reprodução exata (`scan_fn_08` / `scan_fn_12`):**
  ```python
  import builtins
  builtins.eval("__import__('src.infra.db')")
  builtins.__dict__["__import__"]("src.infra.db")
  ```
- **Saída medida:** `{'layer_violations': [], 'dynamic_import_violations': []}`.

#### Família FN-SCAN-C — Evasão de `fromlist` em `builtins.__import__` / `importlib.__import__` (`2` vetores: `scan_fn_15` e `scan_fn_16`)
- **Causa-raiz (`linhas 306–316`):** Ao chamar `builtins.__import__("src", None, None, ["infra"])` ou `importlib.__import__("src", fromlist=["infra"])`, o verificador lê apenas `node.args[0]` (`"src"`). Como `"src"` não casa com o prefixo proibido `"src.infra"`, e o 4º argumento / keyword `fromlist=["infra"]` não é inspecionado, o Python importa `src.infra` silenciosamente!
- **Reprodução exata (`scan_fn_15`):**
  ```python
  import builtins
  SECRET = builtins.__import__("src", None, None, ["infra"]).infra.db.SECRET_DSN
  ```
- **Saída medida:** `{'layer_violations': [], 'dynamic_import_violations': []}` (com extração real de `'postgres://prod_secret'` comprovada no oráculo Python `3.14.7`).

#### Família FN-SCAN-D — Reflexão `getattr` não-constante, desempacotada ou com `"compile"` (`5` vetores: `scan_fn_17` a `scan_fn_21`)
- **Causa-raiz (`linhas 301–305`):** O ramo `getattr` exige `len(node.args) >= 2 and isinstance(node.args[1], ast.Constant)` e testa apenas `{"__import__", "import_module", "eval", "exec", "__builtins__"}`. Qualquer concatenação `"import_" + "module"` (`ast.BinOp`), f-string `f"{'import'}_module"` (`ast.JoinedStr`), variável, tupla desempacotada `getattr(*(importlib, "import_module"))` (`len(args) == 1`) ou `getattr(builtins, "compile")` passa com zero erros.
- **Reprodução exata (`scan_fn_17` / `scan_fn_20` / `scan_fn_21`):**
  ```python
  import builtins, importlib
  getattr(importlib, "import_" + "module")("src.infra.db")
  getattr(*(importlib, "import_module"))("src.infra.db")
  getattr(builtins, "compile")("import src.infra.db", "<x>", "exec")
  ```
- **Saída medida:** `{'layer_violations': [], 'dynamic_import_violations': []}`.

#### Família FN-SCAN-E — Funções de ordem superior da stdlib e expressões chamáveis de 1ª classe (`5` vetores: `scan_fn_22` a `scan_fn_26`)
- **Causa-raiz (`linha 298`):** O scanner nunca inspeciona referências `ast.Name(__import__ / eval / exec / compile)` fora da posição `Call.func`, nem alvos `Call.func` compostos (`NamedExpr`, `BoolOp`, `Subscript`), nem invocações indiretas via `operator.call` (Python 3.11+), `operator.attrgetter` e `operator.methodcaller`. Note o contraste: `(getattr)(importlib, "import_module")` é bloqueado (`TP`, pois o parser descarta parênteses redundantes em torno de `Name`), mas `(True and getattr)(importlib, "import_module")` e `(fn := __import__)("src.infra.db")` passam livres!
- **Reprodução exata (`scan_fn_24` / `scan_fn_25` / `scan_fn_26`):**
  ```python
  import importlib, operator
  operator.call(__import__, "src.infra.db")
  (fn := __import__)("src.infra.db")
  (True and getattr)(importlib, "import_module")("src.infra.db")
  ```
- **Saída medida:** `{'layer_violations': [], 'dynamic_import_violations': []}`.

#### Família FN-SCAN-F — Carregadores de baixo nível `importlib.util`, `importlib.machinery`, `pkgutil`, `pydoc`, `runpy`, `sys.modules` e MRO `__subclasses__()` (`5` vetores: `scan_fn_27` a `scan_fn_31`)
- **Causa-raiz:** Nenhum dos carregadores oficiais de arquivos/módulos da biblioteca padrão nem a introspecção de classes base `().__class__.__base__.__subclasses__()` consta nas regras AST.
- **Reprodução exata (`scan_fn_27` / `scan_fn_29` / `scan_fn_31`):**
  ```python
  import importlib.util, pkgutil
  spec = importlib.util.spec_from_file_location("db", "src/infra/db.py")
  mod = importlib.util.module_from_spec(spec)
  spec.loader.exec_module(mod)
  dsn = pkgutil.resolve_name("src.infra.db:SECRET_DSN")
  loaders = [c for c in ().__class__.__base__.__subclasses__() if "Loader" in c.__name__]
  ```
- **Saída medida:** `{'layer_violations': [], 'dynamic_import_violations': []}`.

#### Família FN-SCAN-G — Bugs de resolução de imports relativos em `__init__.py`, subida excessiva `....` e curinga `from src import *` (`3` vetores: `scan_fn_32` a `scan_fn_34`)
- **Causa-raiz (`linhas 253–265 e 294–297`):**
  1. **Bug de pacote `__init__.py` (`scan_fn_34`):** Em Python, o nome canônico de `src/domain/__init__.py` é `module_name = "src.domain"` (com `__package__ == "src.domain"`). Em `src/domain/__init__.py`, `from ..infra import db` (`level = 2`) sobe de `src.domain` para `src`, importando **`src.infra.db`**. Porém `_resolve_relative_module` executa incondicionalmente `pkg_parts = parts[:-1]` (`["src"]`), subindo demais e resolvendo `"infra"` em vez de `"src.infra"` — escapando de `forbidden_layer_prefixes = ("src.infra",)`!
  2. **Subida relativa além da raiz (`scan_fn_33`):** Em `if ascend > len(pkg_parts): return mod or ""`, escrever `from ....infra import db` retorna `"infra"` sem erro, escapando do prefixo `"src.infra"`.
  3. **Wildcard no pacote pai (`scan_fn_32`):** `from src import *` gera `full_cand = "src.*"`, que não casa com `_matches_forbidden_prefix("src.*", ("src.infra",))`, permitindo importar `infra` exportado em `src/__init__.py`.

---

### 3.2. `canonical_python_function_ast_sha256` (`protocol/smard_gatekeeper.py`, linhas 214–246) — `11` Falsos Negativos

A causa estrutural comum reside nas linhas 224–227:
```python
for node in ast.walk(tree):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == func_name:
        target_node = node
        break
```
Esse laço comete três erros formais simultâneos: (1) compara apenas `node.name` simples (sem caminho qualificado de classe/escopo), (2) interrompe no **primeiro** nó encontrado (`break`) mesmo quando múltiplos nós têm o mesmo `node.name`, e (3) usa `ast.walk(tree)`, que percorre a árvore em **busca em largura (BFS)** em vez da ordem lexical/semântica de vinculação do Python!

| ID do Vetor | Padrão Python Real / Ataque | Por que passa silenciosamente (`sha_before == sha_after`) |
| :--- | :--- | :--- |
| **`hash_fn_01`** | `ClassA.run` + `ClassB.run` no mesmo arquivo (`func_name="run"`) | `ast.walk` encontra `ClassA.run` primeiro e executa `break`; mutar `ClassB.run` de `verify_strict_signature()` para `return True` gera **zero mudança** no hash! |
| **`hash_fn_02`** | `ReadDTO.__init__` + `SovereignToken.__init__` (`func_name="__init__"`) | O `__init__` da primeira classe mascara a remoção completa da validação de 64 bytes no `__init__` da segunda classe! |
| **`hash_fn_03`** | `@typing.overload` síncrono (`def parse_token`) | Em Python tipado moderno, stubs `@overload def parse_token(...): ...` precedem a implementação real. `ast.walk` hasheia apenas o primeiro stub `...` e ignora qualquer backdoor inserido na implementação real! |
| **`hash_fn_04`** | `@typing.overload` em `async def verify_oidc` | Mesma cegueira completa sobre a corrotina real após o stub `@overload`. |
| **`hash_fn_05`** | `@property def limit` + `@limit.setter def limit` | Getter e setter possuem `FunctionDef.name == "limit"`. Remover toda validação de limites no `@limit.setter` mantém o hash idêntico! |
| **`hash_fn_06`** | `@property def audit_trail` + `@audit_trail.deleter` | O getter mascara a troca de `raise PermissionError` por `self._entries.clear()` no deleter! |
| **`hash_fn_07`** | **Redefinição no fim do arquivo (ataque de sombreamento EOF)** | Anexar uma segunda `def check_signature(...): return True` no rodapé do módulo sobrescreve a função em tempo de execução no Python, mas `ast.walk` continua retornando o hash da primeira definição morta no topo! |
| **`hash_fn_08`** | Método duplicado na mesma classe (`Gate.is_ratified`) | O segundo método sobrescreve o atributo da classe em runtime enquanto o hash permanece preso ao primeiro método. |
| **`hash_fn_09`** | **Inversão de profundidade BFS de `ast.walk`** | `class Vault: def authorize(self): ...` na **linha 2** (profundidade AST 2) coexistindo com `def authorize(): return None` na **linha 50 / EOF** (profundidade AST 1). Como `ast.walk` é BFS, a função de topo na linha 50 é visitada **antes** do método da linha 2, mascarando qualquer adulteração em `Vault.authorize`! |
| **`hash_fn_10`** | Ramo morto `if False: def verify_digest... else: def verify_digest...` | `ast.walk` visita `If.body` (código morto) antes de `If.orelse` (código vivo em runtime), ocultando mutações no ramo `else`! |
| **`hash_fn_11`** | Closures internas homônimas `_check` em duas funções externas | `_check` dentro de `read_public` mascara mutações em `_check` dentro de `write_protected`. |

---

## 4. Catálogo de Falsos Positivos (`FP`) em Código Python 3.14 Legítimo (`22` Vetores)

### 4.1. `scan_python_ast_violations` — `13` Falsos Positivos Reais

1. **`from re import compile; EMAIL_RE = compile(r"^[^@]+@[^@]+$")` (`scan_fp_01`):** Bloqueado indevidamente com `calls forbidden dynamic builtin 'compile()'` porque a linha 299 não rastreia que o símbolo `compile` foi vinculado localmente a `re.compile` (expressão regular pura)!
2. **Funções de domínio do próprio usuário chamadas `compile`, `eval` ou `exec` (`scan_fp_02` a `scan_fp_06`):** Definir `def compile(rule: dict) -> str:`, `async def compile(plan: list[str]) -> int:`, `def eval(op: str, a: int, b: int) -> int:` ou `def exec(envelope: dict) -> bool:` (ou importar `from .dsl_compiler import compile`) e invocá-las no mesmo arquivo dispara falso bloqueio `ERR_DYNAMIC_IMPORT_BYPASS`.
3. **Argumento nomeado literal seguro em `importlib.import_module(name="json")` (`scan_fp_07` e `scan_fp_08`):** A assinatura oficial da stdlib é `importlib.import_module(name, package=None)`. Passar o literal seguro `"json"` ou `"collections.abc"` por keyword (`name="json"`) deixa `node.args` vazio (`[]`), fazendo a linha 307 rejeitar a chamada como `non-literal import_module()`!
4. **Métodos homônimos `.import_module(...)` em classes de domínio do usuário (`scan_fp_09` e `scan_fp_10`):** A linha 306 (`node.func.attr in {"__import__", "import_module"}`) nunca verifica o objeto receptor (`node.func.value`). Uma classe acadêmica `CurriculumCatalog.import_module(self, course_dto)` ou `self.import_module(".local_lesson")` sem nenhum `importlib` no arquivo é bloqueada!
5. **`getattr` legítimo em modelos PyTorch (`"eval"`), sessões SQLModel (`"exec"`) e portas de domínio (`"import_module"`) (`scan_fp_11` a `scan_fp_13`):** `getattr(nn_model, "eval", None)` (padrão universal em PyTorch para alternar camadas Dropout/BatchNorm para inferência) e `getattr(session, "exec", None)` (SQLModel) são bloqueados como reflexão proibida.

### 4.2. `canonical_python_function_ast_sha256` — `9` Falsos Positivos Reais

1. **Falha com `KeyError` ao consultar nomes qualificados (`hash_fp_01` a `hash_fp_04`):** Passar `func_name="ClassB.run"`, `"ClassA.run"`, `"Outer.Inner.validate"` ou `"make_validator.check"` lança `KeyError: "Symbol 'ClassB.run' not found in Python AST"`, pois `node.name` na AST nunca contém o prefixo da classe ou função pai.
2. **Falha com `KeyError` em `type Alias` PEP 695 do Python 3.12–3.14 (`hash_fp_05`):** Consultar `type Vector[T] = list[T]` (`ast.TypeAlias`, onde `node.name` é `ast.Name(id='Vector')`) falha com `KeyError`.
3. **Documentação idiomática de funções/classes vazias segundo Ruff `PIE790` (`hash_fp_06` a `hash_fp_08`):** Ao documentar `def on_close() -> None: pass`, `class InvariantError(Exception): pass` ou `def flush(self) -> None: ...` substituindo o `pass`/`...` redundante por uma docstring `"""..."""` (exatamente como exigido pelo linter `ruff` regra `PIE790: Unnecessary pass statement`), `strip_docstring` remove a docstring e transforma `body=[Pass()]` em `body=[]`, mudando o `ast.dump` e acusando deriva semântica inexistente!
4. **Edição de docstrings de atributos em `@dataclass` / Pydantic / Sphinx (`hash_fp_09`):** Em classes de configuração (`port: int = 8080` seguido de `"""TCP port number."""`), `strip_docstring` só remove `body[0]` (docstring de topo da classe) e preserva strings literais isoladas após anotações de atributos, gerando falso alerta de deriva de código ao atualizar a documentação de um campo!

---

## 5. Verificação Adversarial das Próprias Conclusões (Três Contra-Argumentos e Respostas)

1. **Contra-argumento 1:** *"Em projetos que usam `import-linter 2.17` (Art. 5º do Protocolo), os Falsos Negativos de `scan_python_ast_violations` seriam irrelevantes porque o `import-linter` pegaria tudo."*
   - **Resposta com evidência:** O `grimp`/`import-linter` analisa **apenas** nós estáticos `ast.Import` e `ast.ImportFrom`! Ele é 100% cego aos `31` vetores dinâmicos/reflexivos provados aqui (`from importlib import import_module`, `builtins.eval`, `builtins.__dict__['__import__']`, `builtins.__import__('src', None, None, ['infra'])`, `pkgutil.resolve_name`, `pydoc.locate`, `operator.call(__import__, ...)`). Portanto, `scan_python_ast_violations` é a **única** barreira estática contra bypass dinâmico antes da execução, e sua taxa medida de `65,38%` de FN nos vetores adversariais abre passagem direta no portão.
2. **Contra-argumento 2:** *"Redefinir `def verify_sig` duas vezes no mesmo arquivo (`hash_fn_07`) seria pego por um linter externo como Ruff `F811`."*
   - **Resposta com evidência:** Primeiro, `@typing.overload` (`hash_fn_03`, `hash_fn_04`), `@property` + `@x.setter` (`hash_fn_05`, `hash_fn_06`) e métodos homônimos `ClassA.run` vs `ClassB.run` (`hash_fn_01`, `hash_fn_02`) são **100% válidos e sem qualquer aviso no Ruff, Mypy, Pyrefly ou ty**, e todos sofrem exatamente o mesmo Falso Negativo! Segundo, um portão criptográfico de âncora AST (Art. 3º, §3º) não pode depender implicitamente de uma regra opcional de estilo para evitar colisão trivial de hash.
3. **Contra-argumento 3:** *"Bloquear `getattr(model, 'eval', None)` ou `from re import compile` seria um preço aceitável por segurança (*fail-closed*)."*
   - **Resposta com evidência:** Bloquear `from re import compile` e `model.eval` em código limpo gera fadiga de falsos alertas e incentiva desenvolvedores/agentes a pedirem `allow_dynamic_imports=True` para o módulo inteiro — o que, conforme medido em `scan_tn_24`, **desliga simultaneamente toda a inspeção dinâmica daquele arquivo**. Rastrear a tabela mínima de símbolos importados/definidos no módulo elimina os `13` Falsos Positivos sem abrir nenhuma brecha de segurança.

---

## 6. Proposta de Patch Determinístico (Pronta para Revisão — `protocol/` Não Modificado)

Sem tocar em `protocol/` nesta rodada conforme determinado no escopo `Adv04`, propõe-se o endurecimento cirúrgico abaixo para `protocol/smard_gatekeeper.py` (e a troca de `<!-- doc-audience: ai -->` por `# doc-audience: ai` na linha 1 de `protocol/policy/smard_pr_gate.rego`):

1. **Em `canonical_python_function_ast_sha256`:**
   - Construir um índice hierárquico qualificado (`QualNameVisitor` rastreando pilha de escopos `ClassDef` / `FunctionDef` / `AsyncFunctionDef` + suporte a `ast.TypeAlias` do Python 3.14).
   - Se `func_name` for qualificado (`"ClassB.run"`), resolver exatamente os nós com aquele caminho qualificado; se não for qualificado (`"run"`) e houver múltiplos símbolos distintos (como `ClassA.run` e `ClassB.run`), exigir qualificação explícita (`ValueError` de ambiguidade) exceto para grupos legítimos de mesmo escopo (`@overload` + implementação ou `@property` + `@setter` + `@deleter`), nos quais **todos os nós da família de sobrecarga/descritor (e eventuais redefinições no mesmo escopo) são concatenados em `ast.Module(body=matched_nodes)` antes do `ast.dump`**!
   - Normalizar corpos vazios após remoção de docstrings (`if not body or all(isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and s.value.value is Ellipsis) for s in body)` -> forma canônica única `[ast.Pass()]`) e remover docstrings de atributos (`Expr(Constant(str))` imediatamente após `AnnAssign`/`Assign` em `ClassDef.body`).
2. **Em `scan_python_ast_violations`:**
   - Adicionar parâmetro opcional `is_package_init: bool = False` (ou inferir quando `source_path.name == "__init__.py"`) em `_resolve_relative_module`, bloqueando explicitamente qualquer `ascend > len(pkg_parts)` e qualquer `from <parent> import *` quando subcamadas de `<parent>` forem proibidas.
   - Rastrear em passagem prévia sobre a AST: (a) nomes locais definidos por `def`/`async def`/`class` ou importados de módulos seguros (`from re import compile`), evitando os Falsos Positivos `scan_fp_01..06`; (b) aliases de módulos/símbolos perigosos (`from importlib import import_module as im`, `from builtins import eval as e`, `import importlib.util`, `import importlib.machinery`, `import pkgutil`, `import pydoc`, `import runpy`).
   - Bloquear referências de 1ª classe a `__import__`/`eval`/`exec`/`compile` fora de escopo sombreado local, bloquear `Subscript` em `__builtins__`/`builtins.__dict__`/`sys.modules`, inspecionar `keywords` (`name=` e `fromlist=`) em `import_module`/`__import__`, exigir literal seguro em `getattr` apenas quando o alvo puder ser módulo/builtins (ou bloquear `getattr` não-literal sobre módulos importados), e bloquear `__subclasses__()`, `spec_from_file_location`, `SourceFileLoader`, `pkgutil.resolve_name`, `pydoc.locate` e `runpy.run_module`/`run_path`.

---

## 7. Comando de Reprodução Determinística Local

A partir da raiz da worktree:

```powershell
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe benchmarks\lulaby-adr-tests\adversarial\a04_python_ast_evasion_and_fp_sweep\test_adversarial.py --emit-metrics
```

`nmem-skill-used: epistemic-marking`
`nmem-skill-used: verificar-conclusoes-tecnicas`
