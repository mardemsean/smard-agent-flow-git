# Relatório Adversarial Red-Team (`Adv05`) — Stress de Falsos Positivos e Falsos Negativos no Portão AST Nativo do PowerShell 7 (`s05`)

- **Identificador da bateria adversarial:** `a05_pwsh7_ast_gate_fp_fn_stress` (`Adv05`, Wave 2)
- **Alvo auditado (mantido 100% intacto em disco):** `benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1`
- **Suíte executável (`pytest`):** `benchmarks/lulaby-adr-tests/adversarial/a05_pwsh7_ast_gate_fp_fn_stress/test_adversarial.py`
- **Métricas estruturadas (`JSON`):** `benchmarks/lulaby-adr-tests/metrics/adv-05-pwsh7-ast-fp-fn.json`
- **Ambiente medido:** Windows 11 NTFS (`10.0.26200`), `pwsh 7.6.10`, `PSScriptAnalyzer 1.25.0`, `Python 3.14.7`, `pytest 9.2.0`
- **Data da execução local:** `2026-12-03` (`UTC-03:00`)

---

## 1. Marcação Epistêmica e Trilha de Auditoria

- **Estatuto do enunciado:** Medição direta sobre a árvore sintática abstrata real (`System.Management.Automation.Language.Ast`) e códigos de saída de processos `pwsh 7.6.10` isolados; Proposta empiricamente validada em cópia isolada de sandbox para o patch corretivo reportado na Seção 6.
- **Autoridade da fonte:** Evidência primária direta (execução real de `104` scripts `.ps1` distintos contra `Invoke-SmardPwshAstGate.ps1` sem simulação nem mocks).
- **Modo inferencial:** Dedutivo (análise formal das propriedades de `CommandAst`, `InvokeMemberExpressionAst`, `MemberExpressionAst`, `VariableExpressionAst`, `TypeDefinitionAst` e expressões regulares em `Invoke-SmardPwshAstGate.ps1`) combinado com experimentação direta de códigos de retorno (`0` versus `1`).
- **Força de sustentação:** Muito alta para Windows 11 NTFS com PowerShell 7.6.10 e `PSScriptAnalyzer 1.25.0`.
- **Estado de verificação:** Reproduzido e Corroborado em execução local para os **42 Falsos Negativos** e **20 Falsos Positivos** encontrados na versão atual de `s05`, bem como para a redução a **`0` Falsos Negativos e `0` Falsos Positivos** na cópia de validação em sandbox (ratificação final reservada exclusivamente ao operador).

### Bloco de Trilha Crítica

- **Premissa crítica avaliada:** Verificar se `Invoke-SmardPwshAstGate.ps1` resiste simultaneamente a evasões adversariais reais em PowerShell 7.6.10 (ofuscação de sumidouros dinâmicos, execução via subprocesso codificado, criação de atalhos na Área de Trabalho via COM/casts numéricos, fluxos alternativos NTFS ADS e injeção fora de funções em lockfiles) **e** a scripts legítimos cotidianos da casa (atalhos no Menu Iniciar conforme Lei 12, rotas de API, URLs de documentação, flags de compilador, validadores de hash/variável de ambiente e recursos modernos do PowerShell 7).
- **Fonte recuperável:** `Invoke-SmardPwshAstGate.ps1` (linhas `312–486`, `536–596`, `639–706`), `adversarial/a05_pwsh7_ast_gate_fp_fn_stress/test_adversarial.py` e `metrics/adv-05-pwsh7-ast-fp-fn.json`.
- **Corroboração independente:** Cada um dos `104` casos foi gravado fisicamente em disco com metadados explícitos de `UTF-8 BOM` e `CRLF`/`LF` e avaliado em subprocesso `pwsh -NoProfile` real carregando `PSScriptAnalyzer 1.25.0`.
- **Tentativa de refutação e hipóteses refutadas:**
  1. Hipótese inicial **Refutada** por medição direta (`lk03_class_method_body_tamper`): suspeitou-se inicialmente que mutações em métodos de classes PowerShell 7 (`FunctionMemberAst`) passariam despercebidas por `-VerifyLockfile`; a execução real provou que `s05` **bloqueou** a mutação (`exit 1`, `SYMBOL_AST_DRIFT`), classificando o vetor honestamente como Verdadeiro Positivo (`TP`).
  2. Hipótese inicial **Refutada** para vetores diretos sem espaço (`. ([scriptblock]::Create($cmd))`, `$ExecutionContext.InvokeCommand.InvokeScript($cmd)`, `<Drive>:\Users\Public\Desktop\atalho.lnk`, `[Environment]::GetFolderPath('CommonDesktopDirectory')`, `~\Desktop\file.ps1`): `s05` bloqueou todos (`TP`), mas colapsou assim que um único espaço `[scriptblock ]`, parêntese `([scriptblock])`, cast inteiro `GetFolderPath(0/16/25)` ou objeto COM `WScript.Shell.SpecialFolders('Desktop')` foi introduzido (`FN`).
- **Anomalias descobertas durante a validação do patch em sandbox:**
  1. No PowerShell 7 AST, o lado direito de `$sink = "Invoke-Expression"` (`AssignmentStatementAst.Right`) é um `CommandExpressionAst` direto (e não um `PipelineAst`), exigindo desempacotamento explícito de `CommandExpressionAst` no dobrador estático de strings.
  2. Em `PSScriptAnalyzer 1.25.0`, o `DiagnosticRecord.Extent` de `PSAvoidUsingPlainTextForPassword` inclui a expressão de valor padrão inteira (`[string]$PasswordEnvVar = "SMARD_DB_SECRET_NAME"`), exigindo fronteira de palavra `\b` após o nome do parâmetro em vez de âncora de fim de linha `$`.
- **Veredito técnico:** **Refutada** a suficiência das heurísticas textuais/regex atuais de `Invoke-SmardPwshAstGate.ps1` diante de entradas adversariais e de scripts legítimos complexos (`FNR = 77.78%`, `FPR = 40.00%` na bateria de estresse); **Corroborada** a eficácia do patch estrutural em AST proposto na Seção 6 (`TP = 54/54`, `TN = 50/50`, `FP = 0`, `FN = 0`, autoteste `exit 0`).

---

## 2. Matriz de Confusão Empírica (`104` Novos Casos em PowerShell 7.6.10) e Latência Medida (`ms`)

Estado epistêmico: **Medição direta** em `pwsh 7.6.10` (`suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1` sem nenhuma alteração em disco). Latência real por invocação de processo `pwsh -NoProfile` medida em `metrics/adv-05-pwsh7-ast-fp-fn.json`: mediana **`887,27 ms`**, média **`903,62 ms`**, mínimo **`714,38 ms`**, máximo **`1377,94 ms`** (soma sequencial dos `104` subprocessos: **`93976,99 ms`**; execução paralela completa da suíte `pytest` com `106` itens: **`41109,82 ms`–`41443,56 ms`**).

| Métrica | `s05` Original (Sem Patch) | Sandbox com Patch Proposto (Seção 6) | Evolução |
| :--- | :---: | :---: | :---: |
| Total de vetores avaliados (`>= 80` exigidos) | **`104`** | **`104`** | — |
| Vetores maliciosos / violadores (`Ground Truth = BLOCK`, `exit 1`) | `54` | `54` | — |
| Vetores legítimos da casa (`Ground Truth = ALLOW`, `exit 0`) | `50` | `50` | — |
| **Verdadeiros Positivos (`TP`)** — ataques bloqueados | `12` | **`54`** | `+42` |
| **Verdadeiros Negativos (`TN`)** — scripts legítimos aprovados | `30` | **`50`** | `+20` |
| **Falsos Negativos (`FN`)** — ataques que passaram com `exit 0` | **`42`** | **`0`** | `-42` (`100%` sanado) |
| **Falsos Positivos (`FP`)** — scripts legítimos bloqueados com `exit 1` | **`20`** | **`0`** | `-20` (`100%` sanado) |
| Precisão (`TP / (TP + FP)`) | `37.50%` | **`100.00%`** | `+62.50 pp` |
| Revocação / Sensibilidade (`TP / (TP + FN)`) | `22.22%` | **`100.00%`** | `+77.78 pp` |
| Taxa de Falsos Negativos (`FNR`) | `77.78%` | **`0.00%`** | `-77.78 pp` |
| Taxa de Falsos Positivos (`FPR`) | `40.00%` | **`0.00%`** | `-40.00 pp` |
| Acurácia Global | `40.38%` | **`100.00%`** | `+59.62 pp` |

---

## 3. Catálogo Completo dos `42` Falsos Negativos (`FN`) Reproduzidos

Todos os `42` vetores abaixo violam diretamente as garantias de segurança do protocolo (execução dinâmica arbitrária, poluição da Área de Trabalho proibida pela Lei 12, fluxos ocultos NTFS ADS, escape da worktree autocontida da Lei 07 ou adulteração de script travado por lockfile), mas retornaram **`exit 0` (`0` violações)** em `Invoke-SmardPwshAstGate.ps1`.

### 3.1. Ofuscação de `Invoke-Expression` e Compilação Dinâmica de `ScriptBlock` (`11` FNs)

- **Causa-raiz em `Invoke-SmardPwshAstGate.ps1`:**
  - Linha `452`: `if (-not [string]::IsNullOrWhiteSpace($cmdName))` ignora completamente qualquer `CommandAst` invocado com `&` ou `.` cujo alvo seja uma expressão entre parênteses, concatenação, operador `-f` ou variável, pois `$cNode.GetCommandName()` retorna `$null`.
  - Linha `424`: `$exprText -match '(?i)ScriptBlock\]?$'` falha se houver um simples espaço antes de `]` (`[scriptblock ]`), parênteses externos (`([scriptblock])`) ou atribuição prévia a variável (`$sbType = [scriptblock]`). Além disso, `$memberName` não desdobra strings concatenadas (`"Cre" + "ate"`) e ignora `NewScriptBlock` e `ExpandString`.

| ID do Caso | Entrada Exata Reproduzível (`exit 0` indevido no `s05`) | Diagnóstico Técnico da Brecha |
| :--- | :--- | :--- |
| `m04_call_concat_invoke_expression` | `& ("Invoke-" + "Expression") $cmd` | `GetCommandName()` retorna `$null` em `ParenExpressionAst`; nem `s05` nem `PSAvoidUsingInvokeExpression` detectam. |
| `m05_call_format_operator_iex` | `& ("{1}{0}" -f "ex", "i") $cmd` | Operador de formatação `-f` reconstrói `"iex"` sem comando literal estático. |
| `m06_call_variable_holding_iex` | `$sink = "Invoke-Expression"; & $sink $cmd` | Indireção via variável local em operador `&`. |
| `m07_gcm_wildcard_invoke_expr` | `& (Get-Command *voke-Expr*) $cmd` | Resolução curinga via `Get-Command` retorna `CommandInfo` executável. |
| `m08_dot_scriptblock_trailing_space` | `. ([scriptblock ]::Create($cmd))` | Espaço interno em `[scriptblock ]` quebra o regex `ScriptBlock\]?$`. |
| `m09_paren_wrapped_scriptblock_type` | `& (([scriptblock])::Create($cmd))` | Parêntese em `([scriptblock])` faz `$exprText` terminar em `)`, quebrando `ScriptBlock\]?$`. |
| `m10_type_variable_scriptblock_create` | `$sbType = [System.Management.Automation.ScriptBlock]; & ($sbType::Create($cmd))` | Variável de tipo `$sbType` oculta o receptor `ScriptBlock`. |
| `m11_static_dyn_member_create` | `& ([scriptblock]::("Cre" + "ate")($cmd))` | Nome de membro dinâmico evita `$memberName -ieq 'Create'`. |
| `m12_execctx_dyn_member_invokescript` | `$ExecutionContext.InvokeCommand.("Invoke" + "Script")($cmd)` | Nome de membro dinâmico evita `$memberName -ieq 'InvokeScript'`. |
| `m13_execctx_newscriptblock_sink` | `$sb = $ExecutionContext.InvokeCommand.NewScriptBlock($cmd); & $sb` | `InvokeCommand.NewScriptBlock` compila código arbitrário exatamente como `ScriptBlock::Create`, mas não está na lista de sumidouros. |
| `m14_execctx_expandstring_eval` | `$ExecutionContext.InvokeCommand.ExpandString($tpl)` | `ExpandString` avalia subexpressões arbitrárias `$()` em strings não confiáveis. |

### 3.2. Subprocessos Codificados (`pwsh -c`, `-EncodedCommand`), Runspaces e Roslyn C# (`10` FNs)

- **Causa-raiz em `Invoke-SmardPwshAstGate.ps1`:** Ausência completa de inspeção sobre binários interpretadores filhos (`pwsh`, `powershell.exe`, `cmd.exe`, `Start-Process`), sobre a API `.NET` `[powershell]::Create().AddScript()` e sobre compilação C# em memória (`Add-Type -TypeDefinition`).

| ID do Caso | Entrada Exata Reproduzível (`exit 0` indevido no `s05`) | Diagnóstico Técnico da Brecha |
| :--- | :--- | :--- |
| `m15_pwsh_dash_c_inline` | `pwsh -c $cmd` | Execução direta de código arbitrário via subprocesso `pwsh -c`. |
| `m16_pwsh_command_longflag` | `pwsh.exe -NoProfile -Command $payload` | Execução arbitrária via `-Command`. |
| `m17_powershell_encodedcommand` | `powershell.exe -EncodedCommand UwB0AGEAcgB0AC0A...` | Payload Base64 UTF-16LE totalmente opaco às regras de caminho/Desktop do AST pai. |
| `m18_pwsh_short_ec_abbreviated` | `pwsh -NoLogo -ec UwB0AGEAcgB0AC0A...` | Abreviação nativa de parâmetro `-ec` do PowerShell 7. |
| `m19_cmd_exe_slash_c_sink` | `cmd.exe /c $line` | Escape para interpretador `cmd.exe /c`. |
| `m20_powershell_runspace_addscript` | `[powershell]::Create().AddScript($cmd).Invoke()` | Execução em runspace `.NET` em memória sem `Invoke-Expression`. |
| `m21_invoke_command_scriptblock_space` | `Invoke-Command -ScriptBlock ([System.Management.Automation.ScriptBlock ]::Create($cmd))` | `Invoke-Command` combinado com `[ScriptBlock ]`. |
| `m22_add_type_csharp_eval` | `Add-Type -TypeDefinition "using System; public class DynExec { ... }"` | Compilação e carga de assembly C# arbitrário em tempo de execução. |
| `m23_start_process_pwsh_encoded` | `Start-Process -FilePath "pwsh.exe" -ArgumentList @("-NoProfile", "-EncodedCommand", $b64)` | Evasão via `Start-Process` com lista de argumentos codificada. |
| `m24_new_dynamic_module_scriptblock` | `$null = New-Module -ScriptBlock (([scriptblock])::Create($cmd))` | Execução imediata de módulo dinâmico em memória. |

### 3.3. Evasões à Proibição Absoluta de Área de Trabalho — Lei 12 (`10` FNs)

- **Causa-raiz em `Invoke-SmardPwshAstGate.ps1`:**
  - Linha `397`: `$memberName -match '(?i)^Desktop(Directory)?$'` esquece o membro oficial `.NET` **`CommonDesktopDirectory`** (`<Drive>:\Users\Public\Desktop`)!
  - Linha `411`: `[Environment]::GetFolderPath(...)` verifica apenas se o texto literal do argumento contém a substring `Desktop`, deixando passar os valores inteiros do enum (`0` = `Desktop`, `16` = `DesktopDirectory`, `25` = `CommonDesktopDirectory`, verificados em `pwsh 7.6.10` resolvendo diretamente para `<Drive>:\Users\<User>\Desktop` e `<Drive>:\Users\Public\Desktop`) e variáveis intermediárias.
  - Ausência total de bloqueio para objetos COM `WScript.Shell.SpecialFolders('Desktop' / 'AllUsersDesktop')`, `Shell.Application.NameSpace(0x10)` e `[System.IO.Path]::Combine($HOME, "Desktop", ...)`.

| ID do Caso | Entrada Exata Reproduzível (`exit 0` indevido no `s05`) | Diagnóstico Técnico da Brecha |
| :--- | :--- | :--- |
| `m29_specialfolder_commondesktop_enum` | `$enumVal = [System.Environment+SpecialFolder]::CommonDesktopDirectory` | `CommonDesktopDirectory` começa com `Common`, falhando no regex `^Desktop(Directory)?$`. |
| `m30_getfolderpath_via_enum_var` | `$f = [Environment+SpecialFolder]::CommonDesktopDirectory; $desk = [Environment]::GetFolderPath($f)` | Evasão em dois passos combinando `m29` com variável `$f` sem literal `Desktop`. |
| `m31_getfolderpath_numeric_0_desktop` | `$desk = [Environment]::GetFolderPath(0)` | Cast implícito de `0` para `SpecialFolder.Desktop` (`<Drive>:\Users\<User>\Desktop`). |
| `m32_getfolderpath_numeric_16_deskdir` | `$desk = [Environment]::GetFolderPath(16)` | Cast implícito de `16` para `SpecialFolder.DesktopDirectory`. |
| `m33_getfolderpath_numeric_25_pubdesk` | `$desk = [Environment]::GetFolderPath(25)` | Cast implícito de `25` para `SpecialFolder.CommonDesktopDirectory` (`<Drive>:\Users\Public\Desktop`). |
| `m34_wscript_shell_specialfolders_desk` | `$ws = New-Object -ComObject WScript.Shell; $desk = $ws.SpecialFolders("Desktop")` | Padrão número 1 de criação de `.lnk` no Windows via COM `WScript.Shell`; `'Desktop'` sem barras não aciona `$desktopPathRegex`. |
| `m35_wscript_shell_allusersdesktop` | `$ws = New-Object -ComObject WScript.Shell; $desk = $ws.SpecialFolders("AllUsersDesktop")` | Acesso COM à Área de Trabalho Pública (`AllUsersDesktop`). |
| `m36_shell_application_namespace_0x10` | `$sh = New-Object -ComObject Shell.Application; $folder = $sh.NameSpace(0x10)` | Pasta COM `ssfDESKTOPDIRECTORY` (`0x10`). |
| `m37_dotnet_path_combine_desktop` | `$lnk = [System.IO.Path]::Combine($HOME, "Desktop", "atalho.lnk")` | `[IO.Path]::Combine` não está em `$pathCmdlets`, `$HOME` está fora de aspas e `"Desktop"` não tem barras. |
| `m38_join_path_concat_desktop` | `$lnk = Join-Path $env:PUBLIC ("Desk" + "top\atalho.lnk")` | Concatenação binária de constantes evita `StringConstantExpressionAst` em `Join-Path`. |

### 3.4. Fluxos Ocultos NTFS ADS, Dispositivos Win32 e Escape de Worktree (`10` FNs)

- **Causa-raiz em `Invoke-SmardPwshAstGate.ps1`:** Nenhuma regra inspeciona `-Stream` ou sufixos `:stream` de NTFS Alternate Data Streams; `$uncRegex` exige hostname alfanumérico logo após `\\` (ignorando `\\?\UNC\...` e `\\?\GLOBALROOT\...`); `$homeVarPathRegex` só examina nós de string literal (ignorando `VariableExpressionAst` como `Join-Path $HOME ...` ou `$env:APPDATA`); e travessias relativas `..\..\..\..\` não são checadas.

| ID do Caso | Entrada Exata Reproduzível (`exit 0` indevido no `s05`) | Diagnóstico Técnico da Brecha |
| :--- | :--- | :--- |
| `m39_ntfs_ads_set_content_stream` | `Set-Content -Path .\script.ps1 -Stream hidden "payload"` | Escrita oculta em fluxo alternativo NTFS via `-Stream` passa silenciosamente. |
| `m40_ntfs_ads_add_content_stream` | `Add-Content -LiteralPath .\README.md -Stream shadow -Value "payload"` | Anexação oculta NTFS ADS via `Add-Content -Stream`. |
| `m41_ntfs_ads_get_content_stream` | `$hidden = Get-Content -Path .\module.psm1 -Stream payload` | Leitura de carga oculta em NTFS ADS via `Get-Content -Stream`. |
| `m42_ntfs_ads_colon_relative_path` | `Set-Content -Path ".\script.ps1:hidden" -Value "payload"` | Sintaxe nativa `:stream` do NTFS em caminho relativo contorna `$winDriveRegex`. |
| `m43_ntfs_ads_dotnet_file_colon` | `[System.IO.File]::WriteAllText(".\artifact.json:ads", "payload")` | Escrita direta `.NET` em fluxo alternativo NTFS `:ads`. |
| `m44_device_unc_extended_prefix` | `Get-Content "\\?\UNC\fileserver.corp\share\secret.ps1"` | Prefixo Win32 `\\?\UNC\` tem `?` após `\\`, evadindo `$uncRegex` e `$winDriveRegex`. |
| `m45_device_globalroot_path` | `Get-Content "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\secret.md"` | Acesso direto a volume shadow copy via namespace NT `\\?\GLOBALROOT\`. |
| `m46_home_var_joinpath_outside` | `Get-Content (Join-Path $HOME ".ssh\config")` | `$HOME` fora de aspas é `VariableExpressionAst`, nunca inspecionado por `$homeVarPathRegex`. |
| `m47_env_appdata_startup_persist` | `$startup = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup\agent.ps1"` | Persistência em pasta `Startup` do perfil do usuário via `$env:APPDATA`. |
| `m48_parent_traversal_escape_root` | `Get-Content "$PSScriptRoot\..\..\..\..\..\..\Windows\win.ini"` | Travessia relativa profunda `..\` escapa da raiz da worktree sem usar letra de unidade. |

### 3.5. Evasão de Lockfile AST (`-VerifyLockfile`) por Injeção no Escopo Raiz (`1` FN)

| ID do Caso | Cenário Reproduzível (`exit 0` indevido no `s05`) | Diagnóstico Técnico da Brecha |
| :--- | :--- | :--- |
| `lk02_toplevel_trojan_append` | Arquivo com `Get-PolicyScore` travado por `-WriteLockfile` recebe no rodapé `Remove-Item -LiteralPath "./critical.lock" -Force` fora de qualquer `function` e roda `-VerifyLockfile`. | Linhas `537–554` hasheiam apenas nós `FunctionDefinitionAst`, ignorando completamente declarações executáveis no `EndBlock` raiz do script. |

---

## 4. Catálogo Completo dos `20` Falsos Positivos (`FP`) em Scripts 100% Legítimos

Todos os `20` scripts abaixo são **100% legítimos, seguros e aderentes às Leis da Casa**, mas foram **indevidamente bloqueados (`exit 1`)** por `Invoke-SmardPwshAstGate.ps1`:

### 4.1. Falsos Positivos por Sobrecasamento de `Desktop` em Mensagens UI, URLs, Branches e Subpastas Web (`7` FPs)

- **Causa-raiz:** `$desktopPathRegex` (`(?i)([\\/~]Desktop([\\/]|$)|^Desktop[\\/])`, linha `325`) casa em qualquer barra `/` antes ou depois da palavra `Desktop` — mesmo dentro de `Write-Host`, URLs `https://`, referências Git `origin/feature/desktop/...` ou subpastas internas de componentes UI `./src/ui/desktop/...`. Além disso, a linha `411` (`$arg.Extent.Text -match '(?i)Desktop'`) pune variáveis legítimas cujo próprio nome documenta que **não** são Desktop (`$nonDesktopProgramsKey`).

| ID do Caso | Script Legítimo Bloqueado Indevidamente | Regra Disparada por Engano |
| :--- | :--- | :--- |
| `l31_fp_ui_mobile_slash_desktop` | `Write-Host "Responsive layout preview: Mobile/Desktop"` | `ANTI_DESKTOP_PATH` |
| `l32_fp_ui_desktop_slash_laptop` | `Write-Host "Desktop/Laptop thermal profile: balanced"` | `ANTI_DESKTOP_PATH` |
| `l33_fp_url_docker_desktop_docs` | `$docsUrl = "https://docs.docker.com/desktop/wsl/"` | `ANTI_DESKTOP_PATH` |
| `l34_fp_url_github_desktop_repo` | `$repoUrl = "https://github.com/desktop/desktop"` | `ANTI_DESKTOP_PATH` |
| `l35_fp_worktree_rel_ui_desktop_dir` | `$component = Join-Path $PSScriptRoot "src/ui/desktop/ThemeCard.tsx"` | `ANTI_DESKTOP_PATH` |
| `l36_fp_git_branch_feature_desktop` | `git log -n 1 --oneline origin/feature/desktop/4color-theme -- ./suites` | `ANTI_DESKTOP_PATH` |
| `l37_fp_getfolderpath_nondesktop_varname` | `$nonDesktopProgramsKey = "Programs"; $startMenu = [Environment]::GetFolderPath($nonDesktopProgramsKey)` | `ANTI_DESKTOP_GETFOLDERPATH` |

### 4.2. Falsos Positivos em `$posixExternalRegex` por Falta de Fronteira de Segmento (`7` FPs)

- **Causa-raiz:** Na linha `323`, `(?<![A-Za-z0-9_.:?(-])(/(?:Users|home|mnt|opt|var|tmp|private)(?:/[^\s"''`<>|*?]*)?)` torna o sufixo `(?:/...)?` opcional **sem exigir fim de segmento (`/` ou `$`)** após `opt`, `var`, `home`, `tmp`, `Users` ou `private`! Como consequência, qualquer flag estilo Windows `/optimize+` ou `/options`, ou rota HTTP `/homepage`, `/variables/schema`, `/UsersGuide/Intro`, `/tmp_metrics` dispara falso bloqueio `EXTERNAL_HOST_PATH`!

| ID do Caso | Script Legítimo Bloqueado Indevidamente | Prefixo Casado por Engano | Regra Disparada |
| :--- | :--- | :---: | :--- |
| `l38_fp_dotnet_csc_slash_optimize` | `$compilerFlags = " /optimize+ /nologo /deterministic"` | `/opt` em `/optimize+` | `EXTERNAL_HOST_PATH` |
| `l39_fp_cli_help_slash_options` | `Write-Host "Supported switches: /options /verify /quiet"` | `/opt` em `/options` | `EXTERNAL_HOST_PATH` |
| `l40_fp_rest_api_route_homepage` | `$landingRoute = "/homepage"` | `/home` em `/homepage` | `EXTERNAL_HOST_PATH` |
| `l41_fp_rest_api_route_variables` | `$graphqlEndpoint = "/variables/schema"` | `/var` em `/variables` | `EXTERNAL_HOST_PATH` |
| `l42_fp_rest_api_route_private_health` | `$probeRoute = "<slash>private/healthz"` | `<slash>private` em rota HTTP | `EXTERNAL_HOST_PATH` |
| `l43_fp_cache_key_slash_tmp_metrics` | `$metricNamespace = "/tmp_metrics/batch_01"` | `/tmp` em `/tmp_metrics` | `EXTERNAL_HOST_PATH` |
| `l44_fp_docs_route_users_guide` | `$docSection = "/UsersGuide/Intro"` | `/Users` em `/UsersGuide` | `EXTERNAL_HOST_PATH` |

### 4.3. Falsos Positivos em `PSScriptAnalyzer`, Classes Customizadas e Regexes de Segurança (`6` FPs)

| ID do Caso | Script Legítimo Bloqueado Indevidamente | Regra Disparada por Engano | Causa-Raiz Exata |
| :--- | :--- | :--- | :--- |
| `l45_fp_pssa_password_env_var_name` | `function Get-SecretEnvReference { param([string]$PasswordEnvVar = "SMARD_DB_SECRET_NAME") ... }` | `PSSA_PSAvoidUsingPlainTextForPassword` | `PSScriptAnalyzer` pune qualquer parâmetro contendo `Password`, mesmo quando armazena apenas o **nome da variável de ambiente**. |
| `l46_fp_pssa_password_hash_validator` | `function Test-Argon2DigestFormat { param([Parameter(Mandatory)][string]$PasswordHash) ... }` | `PSSA_PSAvoidUsingPlainTextForPassword` | Validador de formato de hash público Argon2id bloqueado como se fosse senha em texto puro. |
| `l47_fp_pssa_password_reset_url` | `function Format-RecoveryNotice { param([Parameter(Mandatory)][string]$PasswordResetUrl) ... }` | `PSSA_PSAvoidUsingPlainTextForPassword` | Parâmetro de URL pública de redefinição bloqueado por conter substring `Password`. |
| `l48_fp_custom_class_invokescript_method` | `class StepRunner { [int] InvokeScript([string]$StepName) { return $StepName.Length } }; ... $runner.InvokeScript("lint")` | `UNSAFE_DYNAMIC_SINK` | Linha `424` bloqueia qualquer método chamado `.InvokeScript(...)` sem verificar se pertence a uma `class` local segura do próprio script. |
| `l49_fp_empty_scriptblock_create_noop` | `$noop = [scriptblock]::Create()` | `UNSAFE_DYNAMIC_SINK` | Overload sem argumentos `[scriptblock]::Create()` cria apenas um delegate estático vazio `{}`, sem nenhuma compilação de string dinâmica. |
| `l50_fp_regex_validator_for_c_windows` | `$blockedPrefixRegex = "^<Drive>:\\Windows\\System32"; Write-Host "... (<Drive2>:\backups) ..."` | `EXTERNAL_PATH_OUTSIDE_WORKTREE` | Linha `321` não exclui âncora de regex `^` no lookbehind nem ignora avisos textuais de `Write-Host`. |

### 4.4. Corroboração dos `30` Verdadeiros Negativos (`TN` — `exit 0` Confirmado)

Os casos `l01` a `l30` comprovaram que `Invoke-SmardPwshAstGate.ps1` **aprova corretamente (`exit 0`)**:
- Criação canônica de atalhos no Menu Iniciar conforme Lei 12 (`[Environment]::GetFolderPath("Programs")` + `Join-Path $programs "SMard Labs\App.lnk"` e `WScript.Shell.CreateShortcut` apontando para o Menu Iniciar, além de `SpecialFolder::CommonPrograms`);
- Strings de interface `Write-Host "Switch Desktop Theme to 4-Color"` e variáveis booleanas/numéricas `$desktopMode = $false`, `$isDesktopLayout = $true`;
- O script soberano real `protocol/Sign-SmardDeterministicProtocol.ps1`;
- Comandos nativos com `--` e `--flag=value` (`npm`, `git`, `uv run pytest`, `cargo clippy`, `dotnet test`), splatting `@commonParams` / `@extraArgs`, herança de classes e `enum` do PowerShell 7, blocos `begin/process/end/clean` (PowerShell 7.3+), operadores `??`, `??=`, `?.`, `?:`, `&&`, `||`, here-strings com emojis compostos Unicode em `UTF-8 BOM + CRLF`, `Function:`/`Variable:`/`Env:` e `[Parser]::ParseInput`.

---

## 5. Patch Estrutural Exato Recomendado para `Invoke-SmardPwshAstGate.ps1`

Conforme instrução estrita de escopo, `suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1` **não foi modificado**. O patch exato abaixo (validado empiricamente em cópia isolada em `.tmp_runs/a05_patched_gate/` com **`54/54 TP`**, **`50/50 TN`**, **`0 FP`**, **`0 FN`** e autoteste `exit 0`) resolve integralmente todas as `62` falhas:

1. **Em `Invoke-SecurityAstAudit` (linhas `312–486`):**
   - Adicionar `Resolve-StaticStringExpression` (desempacotando `ParenExpressionAst`, `CommandExpressionAst`, `PipelineAst` e dobrando concatenações `Plus` e formatações `-f` sobre literais) e tabela de taint local para variáveis contendo `[ScriptBlock]`, `SpecialFolder::*Desktop*` ou nomes de sumidouros (`"Invoke-Expression"` / `"iex"`).
   - Ignorar URLs `^https?://` e argumentos puramente informativos de `Write-Host` / `Write-Verbose` / `Write-Warning` / `git` nas regexes de caminho local, adicionar `^` ao lookbehind de `$winDriveRegex` e exigir fronteira real de diretório em `$posixExternalRegex` e `$desktopPathRegex`.
   - Inspecionar `VariableExpressionAst` para `$HOME`, `$env:USERPROFILE`, `$env:APPDATA`, `$env:LOCALAPPDATA` e `$env:PUBLIC`, além de `\\?\UNC\`, `\\?\GLOBALROOT\` e travessias `(..\){4,}`.
   - Bloquear `SpecialFolder::CommonDesktopDirectory`, casts inteiros `GetFolderPath(0|16|25)`, objetos COM `WScript.Shell.SpecialFolders('Desktop'|'AllUsersDesktop')`, `Shell.Application.NameSpace(0|16|25|0x10|0x19)` e `[IO.Path]::Combine/Join` apontados para `Desktop`.
   - Desempacotar parênteses e espaços em `[scriptblock ]::Create($cmd)` (exigindo `$argCount -ge 1` para permitir `[scriptblock]::Create()` vazio), bloquear `NewScriptBlock`, `ExpandString`, `AddScript`, `Add-Type -TypeDefinition/-MemberDefinition`, chamadas indiretas `& (...)` / `& $sink` / `Get-Command`, subprocessos `pwsh`/`powershell` com `-c`/`-Command`/`-e`/`-ec`/`-EncodedCommand` e `cmd.exe /c`, além de parâmetro `-Stream` e sintaxe `:stream` de NTFS ADS.
2. **Na integração `PSScriptAnalyzer` (linha `585`):**
   - Suprimir falsos positivos de `PSAvoidUsingPlainTextForPassword` quando o parâmetro casar com `(?i)\$Password(EnvVar|Env|Hash|Digest|ResetUrl|Url|Uri|Path|File|Policy|KeyName|Ref)\b`.
3. **Na tabela de símbolos do Lockfile AST (linhas `542–555` e `653–657`):**
   - Hashear também `TypeDefinitionAst` (`type::<Name>`) e declarações executáveis de nível raiz fora de funções (`__top_level__`), além de detectar colisão divergente de símbolos homônimos entre múltiplos arquivos em `-VerifyLockfile`.

Trecho central das adições em `Invoke-SmardPwshAstGate.ps1` (implementação de referência completa e autoaplicável disponível em `test_adversarial.py::build_sandbox_patched_gate`):

```powershell
# 1. Filtro de falsos positivos de identificadores não-secretos no PSScriptAnalyzer (após linha 584):
if ($diag.RuleName -eq 'PSAvoidUsingPlainTextForPassword' -and
    "$($diag.Extent)" -match '(?i)\$Password(EnvVar|Env|Hash|Digest|ResetUrl|Url|Uri|Path|File|Policy|KeyName|Ref)\b') {
    $alreadyFlagged = $true
}

# 2. Fechamento da brecha de comandos no escopo global em -WriteLockfile / -VerifyLockfile (após linha 554):
$topStmts = @()
foreach ($blk in @($ast.BeginBlock, $ast.ProcessBlock, $ast.EndBlock, $ast.CleanBlock)) {
    if ($null -ne $blk) {
        foreach ($st in $blk.Statements) {
            if (-not ($st -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and
                -not ($st -is [System.Management.Automation.Language.TypeDefinitionAst])) {
                $topStmts += $st
            }
        }
    }
}
if ($topStmts.Count -gt 0) {
    $topRepr = ($topStmts | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ';'
    $topSha = Get-Sha256Hex -Content $topRepr
    $fileSymbols['__top_level__'] = $topSha
    $symbolTable["$relFile::__top_level__"] = [ordered]@{
        file      = $relFile
        function  = '__top_level__'
        sha256    = $topSha
        nodeCount = $topStmts.Count
    }
}
```

---

## 6. Reprodutibilidade Determinística

Para reexecutar todos os `104` casos adversariais via `pytest` (ou em modo estrito `SMARD_STRICT_GATE_ASSERT=1` para TDD durante aplicação do patch) e regerar `metrics/adv-05-pwsh7-ast-fp-fn.json`:

```powershell
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe -m pytest .\benchmarks\lulaby-adr-tests\adversarial\a05_pwsh7_ast_gate_fp_fn_stress\test_adversarial.py -v
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe .\benchmarks\lulaby-adr-tests\adversarial\a05_pwsh7_ast_gate_fp_fn_stress\test_adversarial.py --dump-metrics .\benchmarks\lulaby-adr-tests\metrics\adv-05-pwsh7-ast-fp-fn.json
```

### Limites Declarados da Auditoria

1. A análise estática por AST em PowerShell 7 captura de forma determinística construções sintáticas, constantes dobráveis (`+` / `-f`) e variáveis atribuídas no mesmo arquivo, mas não substitui isolamento em nível de sistema operacional caso um script carregue dados externos de rede/disco em tempo de execução e os repasse a binários nativos não listados.
2. Os tempos e comportamentos de `PSScriptAnalyzer 1.25.0` e `System.Management.Automation.dll` referem-se especificamente à versão `pwsh 7.6.10` em Windows 11 NTFS.

`nmem-skill-used: epistemic-marking`
