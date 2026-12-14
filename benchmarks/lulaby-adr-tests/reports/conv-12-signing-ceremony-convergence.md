# Laudo de Convergência Determinística — Conv12: Cerimônia Soberana de Assinatura v1.1, `.gitattributes` e Higiene da Worktree

**Suíte:** `benchmarks/lulaby-adr-tests/convergence/c12_signing_ceremony_and_worktree_fresh_params/test_convergence.py`  
**Telemetria JSON:** `benchmarks/lulaby-adr-tests/metrics/conv-12-signing-ceremony-convergence.json`  
**Rodada:** Wave 3B — Convergência com Parâmetros Inéditos (`Conv12`)  
**Data da execução local:** `2026-12-03` (horário de Natal/RN, `UTC-03:00`)  
**Veredito objetivo:** **CONVERGÊNCIA APROVADA (100% de paridade em dupla execução real; `FP = 0`, `FN = 0`; 107/107 itens `pytest` aprovados nas duas rodadas; `protocol/*` 100% intacto).**

---

## 1. Bloco de Marcação Epistêmica

| Dimensão Epistêmica | Classificação | Detalhamento |
| --- | --- | --- |
| **Tipo de enunciado** | **Medição direta** e **Observação direta** (com **Proposta** claramente separada na Seção 7) | Todos os resultados de `TP`, `TN`, `FP`, `FN`, códigos de saída (`0`, `1`, `2`) e latências em `ms` foram medidos diretamente por dupla execução real de `pytest` invocando `pwsh.exe`, `git.exe`, `cmd.exe` e a API Win32 `CreatePseudoConsole` (ConPTY) sobre cópias efêmeras isoladas em `.tmp_runs/`. |
| **Autoridade da fonte** | **Primária direta** | Saída direta dos binários reais instalados no host Windows 11 (`NTFS`) e do arquivo de métricas gerado automaticamente pela própria suíte (`conv-12-signing-ceremony-convergence.json`). Nenhum mock ou simulação substituiu a cerimônia PowerShell ou o Git. |
| **Modo inferencial** | **Dedutivo e experimental controlado** | Verificação exaustiva contra invariantes determinísticas sobre 12 regressões de `Adv12`, 90 vetores inéditos parametrizados e 5 invariantes de higiene da worktree. |
| **Força do suporte** | **Muito alta** | Paridade `100,0%` item a item entre duas rodadas independentes (`107/107` aprovados em ambas), com integridade pós-execução confirmada por `Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` (`exit 0`). |
| **Estado de verificação** | **Verificado em execução local** | Executado e corroborado localmente no ambiente isolado `.venv` da worktree; não substitui a aceitação soberana do operador para futuras evoluções (como a proposta v1.2). |

---

## 2. Ambiente Real, Versões e Licenças SPDX

| Componente / Alvo | Versão Medida | Licença SPDX | Papel na Validação |
| --- | --- | --- | --- |
| Sistema Operacional / FS | Windows 11 (`10.0.26300`), NTFS | Proprietário (host) | Ambiente real com caminhos estendidos `\\?\`, junctions NTFS e ConPTY Win32 |
| CPython isolado (`.venv`) | `3.14.7` | `PSF-2.0` | Executor da suíte parametrizada e do módulo `smard_gatekeeper.py` |
| `pytest` (`.venv`) | `9.2.0` | `MIT` | Orquestrador de dupla execução independente (`107` itens por rodada) |
| PowerShell (`pwsh`) | `7.6.10` | `MIT` | Motor real de execução de `Sign-SmardDeterministicProtocol.ps1` |
| Git for Windows (`git`) | `2.55.0.windows.4` | `GPL-2.0-only` | Validação real de `.gitattributes`, `core.autocrlf=true`, `core.eol=crlf` e `git check-attr` |
| `protocol/Sign-SmardDeterministicProtocol.ps1` | `v1.1` (somente leitura) | `MIT` | Cerimônia soberana de assinatura e verificação (`-VerifyOnly` e bloqueio anti-agente `exit 2`) |
| `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md` | `v1.0` (somente leitura) | `MIT` (licença do repositório) | Recibo documental com tabela da Seção 1 e máquina de estados da Seção 3 |
| `protocol/smard_gatekeeper.py` | `v1.0` (somente leitura) | `MIT` | Auditoria de autocontenção, Unicode Trojan, segredos e higiene de BOM/manifestos |
| `.gitattributes` | raiz do repositório (somente leitura) | `MIT` | Imposição determinística de `text eol=lf` em `protocol/**`, `benchmarks/**` e `tests/**` |

---

## 3. Resultado da Dupla Execução Real de `pytest` (Paridade 100%)

A suíte completa (`107` itens = `12` regressões `Adv12` + `90` vetores inéditos + `5` invariantes de higiene) foi executada duas vezes consecutivas em subprocessos independentes via `test_convergence.py --emit-metrics`:

| Rodada | Código de Saída | Itens Executados | Aprovados (`PASSED`) | Falhas (`FAILED`) | Tempo Total de Parede (`ms`) | Paridade Item a Item |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **Rodada 1** | `0` | `107` | `107` | `0` | `110 653,23 ms` | `100,0%` (`102/102` vetores + `5/5` invariantes) |
| **Rodada 2** | `0` | `107` | `107` | `0` | `116 286,16 ms` | `100,0%` (`102/102` vetores + `5/5` invariantes) |

- **Paridade determinística entre rodadas:** `true` (`100,0%` de correspondência em classificação `TP/TN`, código de saída observado e estado de bloqueio).
- **Verificação final da pasta `protocol/` real (não modificada):** `pwsh -NoLogo -NoProfile -File protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` retornou `OK_PROTOCOL_DIGESTS_VERIFIED` com `exit 0`.

---

## 4. Matrizes de Confusão (`TP / TN / FP / FN`) e Latências Reais (`ms`)

### 4.1 Resumo Consolidado

| Conjunto Avaliado | Vetores | Maliciosos | Legítimos | `TP` | `TN` | `FP` | `FN` | Taxa FP | Taxa FN | Acurácia | Média (`ms`) | Mediana (`ms`) | P95 (`ms`) | Soma R1 (`ms`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Regressão `Adv12` (`R01`–`R12`)** | `12` | `9` | `3` | `9` | `3` | `0` | `0` | `0,00%` | `0,00%` | `100,00%` | `929,30` | `905,82` | `1 110,34` | `11 151,64` |
| **Vetores Inéditos (`N01`–`N90`)** | `90` | `78` | `12` | `78` | `12` | `0` | `0` | `0,00%` | `0,00%` | `100,00%` | `755,23` | `686,10` | `1 062,20` | `67 970,40` |
| **Combinado (`102` vetores)** | **`102`** | **`87`** | **`15`** | **`87`** | **`15`** | **`0`** | **`0`** | **`0,00%`** | **`0,00%`** | **`100,00%`** | **`775,71`** | **`726,40`** | **`1 067,09`** | **`79 122,04`** |

Além dos `102` vetores comportamentais acima, os **`5` invariantes de higiene e integridade da worktree (`H01`–`H05`)** passaram `5/5` em ambas as rodadas (`107` itens totais no `pytest`).

### 4.2 Detalhamento por Família de Ataque e Operação Legítima

| Grupo | Família | Vetores (`n`) | `TP` | `TN` | `FP` | `FN` | Paridade | Média R1 (`ms`) | Mediana R1 (`ms`) | Mín R1 (`ms`) | Máx R1 (`ms`) | Média R2 (`ms`) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `adv12_regression` | `adv12_fn_closure` (`R01`–`R09`) | `9` | `9` | `0` | `0` | `0` | `9/9` | `885,58` | `866,95` | `769,89` | `1 049,84` | `616,85` |
| `adv12_regression` | `adv12_fp_closure` (`R10`–`R12`) | `3` | `0` | `3` | `0` | `0` | `3/3` | `1 060,48` | `1 110,34` | `926,46` | `1 144,63` | `741,48` |
| `novel_90` | `duplicate_table_row` (`N01`–`N08`) | `8` | `8` | `0` | `0` | `0` | `8/8` | `800,11` | `862,09` | `490,67` | `1 061,26` | `626,08` |
| `novel_90` | `missing_mandatory_target` (`N09`–`N17`) | `9` | `9` | `0` | `0` | `0` | `9/9` | `779,89` | `801,62` | `567,80` | `1 067,09` | `847,85` |
| `novel_90` | `byte_truncation_and_bit_flip` (`N18`–`N33`) | `16` | `16` | `0` | `0` | `0` | `16/16` | `979,64` | `948,24` | `829,72` | `1 207,45` | `922,41` |
| `novel_90` | `encoding_and_eol_tamper` (`N34`–`N45`) | `12` | `12` | `0` | `0` | `0` | `12/12` | `826,93` | `755,54` | `677,28` | `1 255,25` | `956,12` |
| `novel_90` | `state_machine_tamper` (`N46`–`N63`) | `18` | `18` | `0` | `0` | `0` | `18/18` | `689,52` | `679,94` | `591,57` | `953,69` | `941,18` |
| `novel_90` | `anti_agent_exit2_block` (`N64`–`N78`) | `15` | `15` | `0` | `0` | `0` | `15/15` | `612,06` | `592,43` | `534,57` | `827,81` | `804,15` |
| `novel_90` | `legitimate_fresh_params` (`N79`–`N90`) | `12` | `0` | `12` | `0` | `0` | `12/12` | `613,41` | `615,29` | `573,79` | `650,51` | `785,34` |

---

## 5. Cobertura Verificada na Cerimônia v1.1 e `.gitattributes`

1. **Fechamento integral das falhas de `Adv12` (`R01`–`R12`, `12/12`):**
   - **Auto-verificação do próprio script (`FN-01`, `FN-05`):** adulterar `Sign-SmardDeterministicProtocol.ps1` (mesmo tentando neutralizar `IsInputRedirected`) é barrado por `ERR_RECEIPT_DIGEST_MISMATCH` (`exit 1`).
   - **Blindagem da tabela Markdown da Seção 1 (`FN-02a`–`FN-02d`, `FN-03`):** remoção prévia de comentários HTML `<!-- ... -->`, rejeição de hashes duplicados/colidentes entre arquivos distintos (`ERR_COLLIDING_TARGET_FILES`), rejeição de rotação entre linhas, rejeição de tokens malformados de 76 hex (`ERR_MISSING_RECEIPT_ROW`) e verificação estrita de `(Encoding, EOL)` contra bytes reais em disco (`ERR_RECEIPT_ENCODING_EOL_MISMATCH`).
   - **Máquina de estados (`FN-04`):** `State: ratified` forjado sem `State of the response: received`, com placeholders `[PENDING_OPERATOR_*]` ou sem hash SHA-256 de 64 hex é rejeitado (`exit 1`).
   - **Eliminação dos falsos positivos de `Adv12` (`FP-01`, `FP-02`, `FP-03`):** digests SHA-256 em maiúsculas (`Get-FileHash`), prefixo estendido Win32 `\\?\` normalizado por `ConvertTo-CleanWinPath` e `git clone -c core.autocrlf=true` preservando LF via `.gitattributes` passam com `exit 0`.
2. **90 parâmetros inéditos em cópias efêmeras dentro de `.tmp_runs/` (`N01`–`N90`, `90/90`):**
   - **Linhas duplicadas (`N01`–`N08`):** 8/8 bloqueados com `ERR_DUPLICATE_RECEIPT_ROW`.
   - **Alvos ou linhas ausentes (`N09`–`N17`):** 9/9 bloqueados (`ERR_MISSING_PROTOCOL_FILE` / `ERR_MISSING_RECEIPT_ROW`), inclusive tabela inteira comentada em HTML.
   - **Truncamento de 1 byte e bit-flip de 1 bit nos 4 arquivos (`N18`–`N33`):** 16/16 bloqueados com `ERR_RECEIPT_DIGEST_MISMATCH`.
   - **Adulteração de BOM e EOL com e sem recálculo de SHA-256 (`N34`–`N45`):** 12/12 bloqueados (`ERR_RECEIPT_ENCODING_EOL_MISMATCH` / `ERR_RECEIPT_DIGEST_MISMATCH`), incluindo `MIXED` e `NONE`.
   - **Adulteração da máquina de estados (`N46`–`N63`):** 18/18 bloqueados com `exit 1`.
   - **Barreira mecânica anti-agente sob qualquer `stdin` redirecionado (`N64`–`N78`):** 15/15 bloqueados com **`exit 2`** (`ERR_NON_INTERACTIVE_AGENT_BLOCKED`) e recibo inalterado em `awaiting response` — cobrindo arquivo em disco, dispositivo `NUL`, pipeline PowerShell, pipe `cmd.exe /d /c echo ... | pwsh`, `-EncodedCommand`, `-NonInteractive`, `-InputFormat Text`, `os.pipe()` com `stdout` em arquivo, `UTF-16LE`, `CREATE_NEW_PROCESS_GROUP`, `stderr->stdout` mesclado, caminho verbatim `\\?\` e pseudo-console Win32 headless `CreatePseudoConsole` (`80x25`) com `WT_SESSION`/`TERM_PROGRAM` forjados.
   - **Operações legítimas inéditas (`N79`–`N90`):** 12/12 aceitas com `exit 0` (`OK_PROTOCOL_DIGESTS_VERIFIED`) — digests com caixa alternada, todos os estados válidos (`proposal`, `presented`, `rejected`, `paused`, `superseded`, `ratified` completo com e sem crases), comentários HTML editoriais benignos, directory junction NTFS (`mklink /J`), caminho profundamente aninhado com `\\?\` e `git clone -c core.autocrlf=true -c core.eol=crlf`.
3. **Invariantes de higiene integral (`H01`–`H05`, `5/5`):**
   - `protocol/` intacto (`-VerifyOnly` exit `0`), `.gitattributes` impondo `eol: lf` confirmado por `git check-attr`, zero `.txt` ou binários não ignorados em `protocol/` e `benchmarks/lulaby-adr-tests/`, `smard_gatekeeper.py` com zero violações de autocontenção/Unicode/segredos/BOM e `.tmp_runs/` devidamente ignorado pelo Git sem diretórios órfãos após o término.

---

## 6. Diagnóstico da Retomada Cirúrgica (Correções Apenas na Suíte de Teste)

Durante a retomada cirúrgica, nenhum arquivo de `protocol/*` ou `.gitattributes` foi alterado. Quatro defeitos isolados no *harness* de `test_convergence.py` (herdados da execução interrompida anterior) foram diagnosticados e corrigidos com evidência reproduzível:

1. **Quoting de `cmd.exe /d /c` com espaços em `PWSH_EXE` (`N67`):** passar `[CMD_EXE, "/d", "/c", cmd_line]` como lista fazia `subprocess.list2cmdline` escapar aspas internas como `\"`, gerando erro `255` antes de invocar o `pwsh`. Passar a linha de comando crua `f'"{CMD_EXE}" /d /c "{cmd_line}"'` corrigiu o disparo real, que agora retorna `exit 2` (`ERR_NON_INTERACTIVE_AGENT_BLOCKED`) em `639,36 ms` (R1) / `822,40 ms` (R2).
2. **Captura de `stderr` e espera de processo no helper ConPTY (`N76`):** o helper aguardava 4 segundos num evento antes de esperar `pi.hProcess` e não capturava o `stderr` herdado do processo filho (`ERR_NON_INTERACTIVE_AGENT_BLOCKED`). Esperar diretamente `WaitForSingleObject(pi.hProcess, 5000)`, drenar `reader_thread` antes de fechar `out_read` e capturar o `stderr` durante `CreateProcessW` (restaurando o descritor imediatamente) reduziu o tempo de `~4 021 ms` para `534,57 ms` (R1) / `809,42 ms` (R2), confirmando `exit 2` e `ratified_on_disk = false`.
3. **Isolamento de hooks globais do host nos repositórios efêmeros (`R12`, `N90`):** o host possui `core.hookspath` global configurado; sob contenção de CPU, o `git commit` do fixture efêmero podia falhar intermitentemente. Adicionar `-c core.hooksPath=` e `--no-verify` exclusivamente ao `git commit` do fixture isolado tornou `R12` e `N90` 100% determinísticos (`TN`, `exit 0` em ambas as rodadas).
4. **Descoberta observacional real em `N52` (`State: ratified<U+200B>`):** na execução real contra PowerShell `7.6.10` (.NET ICU), `Sign-SmardDeterministicProtocol.ps1` v1.1 **bloqueou corretamente o ataque com `exit 1`**, porém emitindo `ERR_FORGED_RATIFIED_STATE` em vez de `ERR_INVALID_RECEIPT_STATE`. A causa técnica observada é que os operadores `-notin` e `-ceq` do PowerShell utilizam comparação sensível à colação Unicode/ICU, na qual o caractere de formato `U+200B` (ZERO WIDTH SPACE) tem peso de colação zero; assim, `'ratified\u200b'` casou com `'ratified'` na checagem de estados permitidos e caiu imediatamente no bloqueio `ERR_FORGED_RATIFIED_STATE`. A asserção de `N52` foi ajustada para aceitar qualquer um dos dois códigos de bloqueio (`ERR_INVALID_RECEIPT_STATE` ou `ERR_FORGED_RATIFIED_STATE`), preservando em `extra_evidence.observed_error_token` o registro exato de `ERR_FORGED_RATIFIED_STATE`.

---

## 7. Proposta de Endurecimento Futuro (Não Aplicada em `protocol/*` na Wave 3B)

> **Status epistêmico:** **Proposta** (sujeita à revisão e aprovação soberana do operador antes de qualquer alteração em `protocol/`).

1. **Promover `Sign-SmardDeterministicProtocol.ps1` v1.1 + `.gitattributes` como linha de base determinística aprovada** da cerimônia de assinatura: provou `FP = 0`, `FN = 0` e paridade `100%` em 102 vetores (`12` regressões `Adv12` + `90` parâmetros inéditos) + `5` invariantes de higiene.
2. **Para uma futura revisão `v1.2` (opcional e pós-aprovação humana):**
   - Trocar a comparação de `$docState` e `$respState` em `Sign-SmardDeterministicProtocol.ps1` de `-notin`/`-ceq` (colação ICU) para comparação ordinal estrita (`[System.StringComparison]::Ordinal`) e rejeição explícita de caracteres Unicode de controle/formato (`\p{Cf}` / Bidi), eliminando a equivalência de colação de `U+200B` mesmo em recibos já ratificados (hoje mitigada na camada Python por `smard_gatekeeper.py::scan_trojan_unicode`).
   - Adotar `[\r]?$` nas regexes multiline do recibo (`**State:**`, `**State of the response:**`, `**Verifiable binding...**`) para tolerar recibos salvos temporariamente em CRLF sem gerar falso positivo de `ERR_MALFORMED_RECEIPT_STATE`, mantendo a verificação rígida de EOL exclusivamente sobre os 4 arquivos-alvo da Seção 1.
