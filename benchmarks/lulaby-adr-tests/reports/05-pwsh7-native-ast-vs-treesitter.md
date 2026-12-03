# Relatório Empírico e Adversarial — Suíte 05: Portão AST Nativo do PowerShell 7 vs `tree-sitter-powershell`

- **Escopo da suíte:** `benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/`
- **Motor avaliado:** `Invoke-SmardPwshAstGate.ps1` sobre `[System.Management.Automation.Language.Parser]::ParseInput` (`pwsh 7.6.10`) + `PSScriptAnalyzer 1.25.0` isolado em `.bench-tools/s05/psmodules`
- **Comparador avaliado:** `tree-sitter 0.27.0` + `tree-sitter-powershell 0.26.4` isolado em `.bench-tools/s05/venv` (`Python 3.14.7`, `pytest 9.2.0`)
- **Métricas brutas estruturadas:** `benchmarks/lulaby-adr-tests/metrics/05-pwsh7-native-ast-vs-treesitter.json`
- **Data da execução local:** `2026-12-03` (`UTC-03:00`, Windows 11 NTFS `Win32NT`)

---

## 1. Marcação Epistêmica e Trilha de Auditoria

- **Status da afirmação:** Medição direta e Corroborado em execução local (para a invariância de hash AST canônico, bloqueios determinísticos de segurança e taxa de `0.0%` de falso erro no parser nativo do PowerShell 7); Refutado em execução local (para a hipótese de que `tree-sitter-powershell 0.26.4` serviria como portão sintático confiável para comandos reais de agentes em PowerShell 7).
- **Autoridade da fonte:** Primária direta (execução real dos binários locais `pwsh 7.6.10`, `PSScriptAnalyzer 1.25.0`, `Python 3.14.7`, `tree-sitter 0.27.0` e `tree-sitter-powershell 0.26.4`, sem simulação).
- **Modo inferencial:** Dedutivo sobre a estrutura de classes de `System.Management.Automation.Language.Ast` (inspecionadas por reflexão sobre as 66 subclasses concretas do assembly oficial) combinado com medição experimental direta de códigos de saída, hashes SHA-256 e tempos em milissegundos.
- **Força de suporte:** Muito alta dentro do escopo de Windows 11 NTFS com PowerShell 7.6.10.
- **Estado de verificação:** Corroborado em execução local (8 de 8 baterias `pytest` aprovadas em execução real; ratificação final reservada exclusivamente ao operador).

### Bloco de Trilha Crítica

- **Premissa crítica avaliada:** Um portão de governança de código e de hooks para agentes em Windows precisa analisar scripts e linhas de comando PowerShell 7 sem falsos positivos em sintaxe legítima, sem sensibilidade espúria a `CRLF`/`LF` ou `UTF-8 BOM`, e bloqueando caminhos externos à worktree, acesso à Área de Trabalho (`Desktop`) e execução dinâmica (`Invoke-Expression` / `iex`).
- **Fonte recuperável:** `benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1`, `benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/test_suite.py` e `benchmarks/lulaby-adr-tests/metrics/05-pwsh7-native-ast-vs-treesitter.json`.
- **Corroboração independente:** Dupla verificação cruzada entre o caminhamento direto na árvore `System.Management.Automation.Language.Ast` e as regras estáticas do módulo `PSScriptAnalyzer 1.25.0`, além da reexecução automatizada via `pytest 9.2.0`.
- **Tentativa de refutação adversarial:** Foram injetados comentários em bloco e em linha, reindentação com tabulações e espaços extras inclusive dentro de subexpressões interpoladas `"$(   $MaxDepth   +   1   )"`, conversão entre `LF` e `CRLF`, adição de assinatura `UTF-8 BOM` (`0xEF 0xBB 0xBF`), mutação mínima de operador (`*` para `+`), mutação de valor padrão (`2` para `3`), remoção de função travada, sintaxe truncada, três formatos de unidade externa fora da worktree, quatro vetores distintos de `Desktop` e três sumidouros dinâmicos (`Invoke-Expression`, `iex` e `[ScriptBlock]::Create`).
- **Anomalias observadas na construção e medição:**
  1. Na primeira versão do portão, a expressão regular de detecção de caminho de rede UNC casou contra a própria string literal de definição da regex no autoteste (`EXTERNAL_UNC_PATH` falso positivo em regex literal); a regra foi refinada para exigir sintaxe válida de host UNC (`\\[A-Za-z0-9._-]+\share`), eliminando o falso positivo no autoteste.
  2. Na primeira medição do autoteste sobre o próprio script de 741 linhas (`4671` tokens), chamar `GetProperties() | Where-Object | Sort-Object` repetidamente em cada nó AST consumiu `2910.909 ms`; a introdução do dicionário de cache `$script:AstPropertyCache` por tipo concreto reduziu o caminhamento completo para `638.705 ms` no arquivo de 741 linhas e `104 ms` a `198 ms` em scripts típicos.
  3. Na inspeção da gramática do `tree-sitter-powershell 0.26.4`, além da falha de parse (`has_error = True`), observou-se até erro de grafia interno no nome de nó da gramática upstream (`assignement_operator`).
- **Veredito técnico:** Corroborado em execução local o uso obrigatório de `[System.Management.Automation.Language.Parser]::ParseInput` para análise determinística de PowerShell 7; refutado em execução local o uso de `tree-sitter-powershell 0.26.4` como bloqueador sintático de comandos de agentes devido a `75.0%` de falsos erros em comandos cotidianos perfeitamente válidos.

---

## 2. Arquitetura do Portão `Invoke-SmardPwshAstGate.ps1`

Antes da escrita do serializador canônico, todas as **66 subclasses concretas** de `[System.Management.Automation.Language.Ast]` presentes em `System.Management.Automation.dll` (`pwsh 7.6.10`) foram mapeadas por reflexão para garantir que nenhum ramo sintático ficasse invisível ao hash:

1. **Garantia A — Zero Erros de Parse e Hash SHA-256 Canônico por Função (`FunctionDefinitionAst`):**
   - Leitura binária exata (`[System.IO.File]::ReadAllBytes`), detectando `UTF-8 BOM` (`0xEF 0xBB 0xBF`) e perfil de quebra de linha (`CRLF`, `LF`, `MIXED` ou `SINGLE_LINE`) sem corromper o primeiro token.
   - Execução direta de `[System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$parseErrors)`. Qualquer erro em `$parseErrors` gera violação `SYNTAX_PARSE_ERROR` e código de saída `1`.
   - Serialização estrutural recursiva (`ConvertTo-CanonicalAstRepresentation`) que ignora `Extent`, `Parent` e `ErrorPosition` (onde residem comentários, espaços, números de linha e quebras `CRLF`/`LF`), mas percorre determinísticamente todos os filhos `Ast`, coleções `IEnumerable<Ast>`, pares `Tuple<Ast, Ast>` (essenciais para `IfStatementAst.Clauses`, `SwitchStatementAst.Clauses` e `HashtableAst.KeyValuePairs`), tipos `ITypeName`, operadores `TokenKind`, caminhos de variável `VariablePath`, constantes tipadas com `CultureInfo::InvariantCulture` e templates normalizados de `ExpandableStringExpressionAst` (substituindo fatias `$()` por marcadores posicionais `${0}` enquanto hasheia recursivamente a AST interna de `NestedExpressions`).
2. **Garantia B — Worktree 100% Autocontida, Anti-Desktop e Anti-Sink Dinâmico:**
   - Resolução exclusiva por caminhos relativos a partir de `$PSScriptRoot`.
   - Varredura de `StringConstantExpressionAst` e `ExpandableStringExpressionAst` bloqueando letras de unidade externas fora da worktree (`EXTERNAL_PATH_OUTSIDE_WORKTREE`), compartilhamentos de rede (`EXTERNAL_UNC_PATH`), diretórios de perfil do hospedeiro como `$HOME` e `$env:USERPROFILE` (`EXTERNAL_HOST_PATH`) e qualquer rota contendo `Desktop` (`ANTI_DESKTOP_PATH`).
   - Varredura de `MemberExpressionAst` e `InvokeMemberExpressionAst` bloqueando `[System.Environment+SpecialFolder]::Desktop` (`ANTI_DESKTOP_SPECIALFOLDER`), `[Environment]::GetFolderPath('Desktop')` (`ANTI_DESKTOP_GETFOLDERPATH`), `[ScriptBlock]::Create(...)` e `.InvokeScript(...)` (`UNSAFE_DYNAMIC_SINK`).
   - Varredura de `CommandAst` bloqueando `Invoke-Expression` e `iex` (`UNSAFE_DYNAMIC_SINK`), além de cmdlets de caminho (`Join-Path`, `Set-Location`, `New-Item`, `Copy-Item`, `Out-File`, etc.) apontados para `'Desktop'` (`ANTI_DESKTOP_CMDLET_ARG`).
   - Camada complementar com `PSScriptAnalyzer 1.25.0` carregado localmente de `.bench-tools/s05/psmodules` (`PSAvoidUsingInvokeExpression`, `PSAvoidGlobalAliases`, `PSAvoidUsingPlainTextForPassword`, `PSAvoidUsingConvertToSecureStringWithPlainText`).

---

## 3. Resultados Reais do Portão AST (Casos Positivos, Negativos e Windows CRLF / UTF-8 BOM)

Estado epistêmico da tabela abaixo: **Medição direta** em `pwsh 7.6.10` + `PSScriptAnalyzer 1.25.0`.

| Cenário Executado | Codificação / EOL | Código Esperado | Código Obtido | Tempo Total Processo (`ms`) | Parse AST (`ms`) | Walk + Hash + Regras (`ms`) | PSSA (`ms`) | Regra Acionada |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| Autoteste (`Invoke-SmardPwshAstGate.ps1`, 4671 tokens) | UTF-8 sem BOM / `LF` | `0` | `0` | `1258.567` | `8.150` | `638.705` | `92.055` | Nenhuma (`0` violações) |
| Caso Positivo Base + Gravação de Lockfile | UTF-8 sem BOM / `LF` | `0` | `0` | `757.751` | `5.850` | `198.499` | `60.111` | Nenhuma (`0` violações) |
| Caso Positivo Invariância (Comentários + `CRLF` + `UTF-8 BOM`) | UTF-8 **com BOM** / `CRLF` | `0` | `0` | `739.148` | `4.580` | `182.785` | `59.541` | Nenhuma (SHA-256 idêntico) |
| Caso Negativo Deriva Semântica (`* 2` alterado para `+ 2`) | UTF-8 **com BOM** / `CRLF` | `1` | `1` | `754.123` | `4.694` | `185.025` | `60.449` | `SYMBOL_AST_DRIFT` |
| Caso Negativo Caminho Externo (`<Unidade-Z>:/outside/...`) | UTF-8 sem BOM / `CRLF` | `1` | `1` | `667.867` | `5.281` | `113.144` | `55.874` | `EXTERNAL_PATH_OUTSIDE_WORKTREE` |
| Caso Negativo Acesso Enum Desktop (`SpecialFolder::Desktop`) | UTF-8 sem BOM / `CRLF` | `1` | `1` | `653.746` | `5.968` | `105.031` | `54.461` | `ANTI_DESKTOP_SPECIALFOLDER` |
| Caso Negativo Execução Dinâmica (`iex $x`) | UTF-8 sem BOM / `LF` | `1` | `1` | `674.722` | `5.146` | `104.170` | `59.628` | `UNSAFE_DYNAMIC_SINK` |

### Prova Matemática da Invariância do SHA-256 Canônico (Garantia A)

Comparando o arquivo base (`lf_nobom.ps1`, `696 bytes`, `140 tokens`, `LF`, sem BOM) contra a variante pesadamente comentada e convertida para padrões clássicos do Windows (`crlf_bom_comments.ps1`, `1199 bytes`, `158 tokens`, `CRLF`, `UTF-8 BOM` presente) e contra a variante reindentada com tabulações e espaços internos em `"$(   $MaxDepth   +   1   )"`:

- `Resolve-LocalSuiteArtifact`:
  - Base `LF` sem BOM: `7c1e35cf12abccac6d50b6657605b3284d092600e3d5fe318eafc3d027c8d889`
  - Comentários + `CRLF` + `UTF-8 BOM`: `7c1e35cf12abccac6d50b6657605b3284d092600e3d5fe318eafc3d027c8d889` (**idêntico**)
- `Measure-StepWindow`:
  - Base `LF` sem BOM: `d2157744abfd478eb7f670e6cb5af1bf940bffe34510c4a167b6d58f14e1a390`
  - Comentários + `CRLF` + `UTF-8 BOM`: `d2157744abfd478eb7f670e6cb5af1bf940bffe34510c4a167b6d58f14e1a390` (**idêntico**)
  - Mutação mínima de operador (`* 2` para `+ 2`): `72ca1abaee95ffcf56f59c648fd0da603100cb1a36a9a1946fe4c6d735348b39` (**bloqueado com `exit 1` / `SYMBOL_AST_DRIFT`**)

*(Nota operacional de latência: dos ~`650 ms`–`750 ms` totais por invocação isolada de subprocesso, cerca de ~`280 ms` correspondem à carga fria do processo `pwsh -NoProfile` no Windows e ~`60 ms` ao `PSScriptAnalyzer`, enquanto o `Parser::ParseInput` nativo leva apenas `4.58 ms` a `8.15 ms` por arquivo completo. Em um daemon/runspace persistente ou lote multiarquivo, o custo marginal por script cai para a casa de milissegundos.)*

---

## 4. Comparação Empírica: `Parser::ParseInput` (`pwsh 7.6.10`) vs `tree-sitter-powershell 0.26.4`

Estado epistêmico: **Medição direta** sobre 12 comandos válidos realistas de agentes e 4 comandos com erro sintático real.

### Resumo Quantitativo Agregado

| Métrica | `[Parser]::ParseInput` (`pwsh 7.6.10`) | `tree-sitter-powershell 0.26.4` (`tree-sitter 0.27.0`) |
| :--- | :---: | :---: |
| Comandos válidos avaliados | `12` | `12` |
| Falsos erros (`has_error = True` em comando válido) | **`0 / 12` (`0.0%`)** | **`9 / 12` (`75.0%`)** |
| Comandos inválidos (erro sintático real) avaliados | `4` | `4` |
| Verdadeiros positivos (`has_error = True` em sintaxe quebrada) | **`4 / 4` (`100.0%`)** | **`4 / 4` (`100.0%`)** |
| Latência média de parse em memória por comando (`ms`) | `0.3401 ms` (`0.0509 ms`–`0.4520 ms` após aquecimento JIT) | `0.0337 ms` |

### Detalhamento Comando a Comando (12 Comandos Válidos de Agentes)

| ID | Comando PowerShell 7 Válido | `pwsh 7.6.10` Erro? | `pwsh` (`ms`) | `tree-sitter 0.26.4` `has_error`? | `tree-sitter` (`ms`) | Diagnóstico da Falha no `tree-sitter-powershell` |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `cmd_01` | `npm run test -- --grep "foo"` | `False` | `2.8250` | **`True` (Falso Erro)** | `0.1058` | Colapsa na raiz `(ERROR ...)` ao encontrar o delimitador `--` de fim de parâmetros. |
| `cmd_02` | `git diff -- src/` | `False` | `0.1387` | **`True` (Falso Erro)** | `0.0187` | Colapsa na raiz `(ERROR ...)` por não modelar `--` seguido de pathspec. |
| `cmd_03` | `[System.Environment+SpecialFolder]::Desktop` | `False` | `0.4520` | **`True` (Falso Erro)** | `0.0537` | Gera `(ERROR (simple_name))` no separador `+` de tipo .NET aninhado `[Outer+Inner]`. |
| `cmd_04` | `node cli.js --flag=value` | `False` | `0.1092` | **`True` (Falso Erro)** | `0.0274` | Falha na atribuição GNU `--flag=value` em modo de argumento de comando nativo. |
| `cmd_05` | `cargo test -- --nocapture` | `False` | `0.0719` | **`True` (Falso Erro)** | `0.0217` | Colapsa em `(ERROR ...)` no repasse `--` para binário Rust. |
| `cmd_06` | `uv run pytest -k "test_ast" -- --maxfail=1` | `False` | `0.0591` | **`True` (Falso Erro)** | `0.0440` | Confunde `--` e `--maxfail=1` com operador unário `pre_decrement_expression` quebrado. |
| `cmd_07` | `dotnet test --filter Category=Unit -- logger:trx` | `False` | `0.0531` | **`True` (Falso Erro)** | `0.0236` | Gera `(ERROR (simple_name))` em argumentos compostos com `=` e `--`. |
| `cmd_08` | `$env:CI = "true"; npm --prefix ./app run lint -- --fix` | `False` | `0.0761` | **`True` (Falso Erro)** | `0.0419` | Segundo comando após `;` colapsa em `(ERROR ...)`. |
| `cmd_09` | `git checkout HEAD -- benchmarks/` | `False` | `0.0567` | **`True` (Falso Erro)** | `0.0120` | Colapsa em `(ERROR ...)` no separador `--` do Git. |
| `cmd_10` | `pwsh -NoProfile -File ./Invoke-SmardPwshAstGate.ps1` | `False` | `0.0509` | `False` | `0.0076` | Sucesso apenas em parâmetros simples estilo cmdlet `-Param`. |
| `cmd_11` | `Get-ChildItem -Path ./suites -Filter *.ps1 \| Select-Object -First 5` | `False` | `0.0671` | `False` | `0.0214` | Sucesso em pipeline puro de cmdlets sem `--` nem tipos aninhados. |
| `cmd_12` | `[System.IO.Path]::Combine($PSScriptRoot, "suites")` | `False` | `0.1217` | `False` | `0.0263` | Sucesso quando o tipo .NET não possui classe aninhada com `+`. |

---

## 5. Reprodutibilidade da Bateria Automatizada (`pytest`)

Toda a suíte (`test_01` a `test_08`, totalizando `8 passed` em `18.93 s`) é 100% autocontida e reexecutável a partir da raiz de `benchmarks/lulaby-adr-tests` com:

```powershell
.\.venv\Scripts\python.exe -m pytest .\suites\s05_pwsh7_ast_gate\test_suite.py -v
```

### Limites da Generalização Declarados

1. O hash AST canônico implementado em `Invoke-SmardPwshAstGate.ps1` opera sobre definições `FunctionDefinitionAst`; scripts puramente imperativos no escopo global (fora de funções) passam pelas garantias de sintaxe zero-erro e de auditoria de segurança AST, mas para travamento de hash em lockfile recomenda-se encapsular a lógica em funções nomeadas ou estender o mesmo serializador para o `ScriptBlockAst` raiz.
2. O custo de inicialização fria de um subprocesso `pwsh` no Windows (~`280 ms` adicionais antes do script iniciar) significa que hooks de latência ultrabaixa (< `50 ms`) devem manter uma instância de PowerShell aquecida via pipe/daemon ou validar múltiplos arquivos na mesma chamada `-TargetPaths`.

`nmem-skill-used: epistemic-marking`
