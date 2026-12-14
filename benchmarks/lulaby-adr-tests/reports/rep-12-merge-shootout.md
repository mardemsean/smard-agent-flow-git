# Relatório Comparativo de Substitutos (Rep12) — Motores de Fusão Sintática (`mergiraf`, `weave-driver`) e Álgebra de Conflitos (`jj`) vs `git merge-tree --write-tree`

- **Identificador da rodada:** `rep-12-merge-shootout` (`r12_merge_mergiraf_jj_vs_mergetree`)
- **Componente original avaliado (sem alteração direta):** `benchmarks/lulaby-adr-tests/suites/s08_merge_skew_git_mergetree/merge_gate.py`
- **Referência adversarial (Wave 2):** `benchmarks/lulaby-adr-tests/adversarial/a08_mergetree_skew_concurrency_fp_fn/test_adversarial.py`
- **Horário da coleta consolidada (Natal, UTC-03:00):** `2026-12-03 16:02:48 -03:00` (`2026-12-03T19:02:48.994266+00:00`)
- **Artefatos produzidos na worktree:**
  - Suíte autocontida `pytest` + coletor CLI: `benchmarks/lulaby-adr-tests/replacements/r12_merge_mergiraf_jj_vs_mergetree/test_replacement.py`
  - Telemetria e matriz completa 24×6 em JSON: `benchmarks/lulaby-adr-tests/metrics/rep-12-merge-shootout.json`
  - Relatório técnico comparativo: `benchmarks/lulaby-adr-tests/reports/rep-12-merge-shootout.md`
- **Veredito executivo:** **COMPOR (`composed_mergiraf_hardened_gate`)** — manter `git merge-tree --write-tree` como construtor de árvores em memória, **compondo-o** com `mergiraf.exe` `v0.20.0` registrado transitoriamente via `.git/info/attributes` (fronteira estrita de processo CLI `GPL-3.0-only`, sem acoplamento de biblioteca) + guarda endurecida de caminhos Win32/NTFS/ADS/submódulo/renomeação de caixa + verificação pós-merge em worktree efêmera destacada + promoção atômica `--no-ff` via `commit-tree`/`read-tree -m -u`/`update-ref`. Em cenários que exijam distribuição binária exclusivamente permissiva (`Apache-2.0`), o vice-campeão **`composed_weave_hardened_gate`** (`weave-driver.exe` `v0.7.1`, `Apache-2.0`) entrega `23/24` (`F1 = 0,9600`, `0 FN`) com menor latência de processo MSVC.

---

## Bloco de Marcação Epistêmica

- **Medição direta:** todas as células `TP/TN/FP/FN`, latências em milissegundos (`ms`), códigos de saída, versões de binários e tempos de execução das duas rodadas consecutivas de `pytest` (`27 passed` em `109,90 s` na Rodada 1 e `27 passed` em `78,78 s` na Rodada 2, com 100% de paridade item a item; coleta JSON completa em `87389,662 ms` / `88,98 s` de parede) foram medidos diretamente em execução real no host `Windows 11 (10.0.26300) AMD64` sobre volume `NTFS`, sem mocks.
- **Observação empírica primária:** (1) `jj.exe` `v0.47.1` grava segmentos de índice SHA-512 (128 caracteres hexadecimais) em `.jj/repo/index/segments/<128hex>`, disparando erro Win32 `MAX_PATH` (`os error 3`) quando a profundidade total do caminho ultrapassa `260` caracteres; (2) `jj rebase` reescreve SHAs e invalida assinaturas criptográficas SSH Ed25519; (3) no Windows 11 com Git for Windows (`git 2.55.0.windows.4`), omitir `gpg.ssh.program` delega para o `ssh-keygen` MSYS2 interno que falha intermitentemente sob ambiente sanitizado, enquanto fixar `gpg.ssh.program` para o `OpenSSH_for_Windows_9.5p2` nativo (`shutil.which("ssh-keygen")`) restaurou 10/10 assinaturas e verificações determinísticas; (4) sob carga paralela no NTFS com proteção em tempo real, o spawn de merge driver externo via `sh.exe` pode sofrer erro transitório de compartilhamento de arquivo temporário, mitigado deterministicamente por um único retry idempotente após `50 ms` sobre `git merge-tree --write-tree`.
- **Dedução:** nenhum motor puramente sintático (`mergiraf` isolado) nem VCS alternativo baseado em linhas (`jj` isolado) consegue substituir o portão de verificação pós-merge nem as guardas de metadados NTFS/Win32/submódulo, pois ambos apresentam `9 FN` (`recall = 0,2500`) em vetores de *semantic merge skew* e corrupção NTFS; reciprocamente, endurecer apenas o `git merge-tree` baseado em linhas (`hardened_mergetree_guard`) elimina os defeitos NTFS/CLI da Wave 2 mas mantém `7 FP` de falsos conflitos em edições adjacentes/reordenações e `1 FN` de duplicação sintática distante (`rep12_06`). Logo, apenas a **composição** (`AST driver + guarda NTFS endurecida + gate pós-merge`) atinge `0 FP` e `0 FN`.
- **Proposta:** promover a arquitetura composta (`HardenedComposedMergeGate` + driver AST configurável `mergiraf` padrão / `weave` opcional permissivo) para o protocolo determinístico, sem modificar `protocol/*` nem `suites/s08*` nesta etapa.
- **Fonte e autoridade:** execução local reproduzível dos binários oficiais baixados em `.bench-tools/r12/`, metadados de licença conferidos diretamente nas APIs canônicas (`codeberg.org/mergiraf/mergiraf/raw/branch/main/Cargo.toml`, `api.github.com/repos/jj-vcs/jj`, `api.github.com/repos/Ataraxy-Labs/weave`) e telemetria gravada em `benchmarks/lulaby-adr-tests/metrics/rep-12-merge-shootout.json`.
- **Estado de verificação:** **Corroborado em execução local** (duas rodadas `pytest` consecutivas 27/27 idênticas + coleta JSON validada).

---

## 1. Inventário de Ferramentas, Versões e Licenças SPDX (Verificação Primária)

Todas as ferramentas foram baixadas exclusivamente na pasta isolada `.bench-tools/r12/` (ignorada pelo Git) e executadas diretamente em `Windows 11 (10.0.26300) AMD64` (`Python 3.14.7`, `pytest 9.2.0`, `rustc 1.97.1`, `node v26.12.1`).

| Componente | Versão Medida | Licença SPDX Oficial | Origem / Atividade | Tamanho Win64 | Regime de Uso / Fronteira Legal |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **Git (`git.exe`)** | `2.55.0.windows.4` | `GPL-2.0-only` | `git-for-windows/git` (ativo 2026) | Nativo do host | Subprocesso CLI externo (mera agregação) |
| **Mergiraf (`mergiraf.exe`)** | `0.20.0` | `GPL-3.0-only` | `codeberg.org/mergiraf/mergiraf` (`Cargo.toml`, ativo `2026-12-03`) | `77,8 MB` (`x86_64-pc-windows-gnu`) | **Ferramenta CLI fora de processo** via `.git/info/attributes` (`merge.mergiraf.driver`): zero linkagem estática/dinâmica, sem contágio de copyleft no código do protocolo |
| **Jujutsu (`jj.exe`)** | `0.47.1` (`d16ee1fc...`) | `Apache-2.0` | `github.com/jj-vcs/jj` (32.742 estrelas, ativo `2026-12-03`) | `30,4 MB` (`x86_64-pc-windows-msvc`) | Permissiva (`Apache-2.0`), binário MSVC nativo; exige store `.jj` colocalizado |
| **Weave (`weave-driver.exe`)** | `0.7.1` | `Apache-2.0` | `github.com/Ataraxy-Labs/weave` (1.373 estrelas, ativo `2026-11-28`) | `68,6 MB` (`x86_64-pc-windows-msvc`) | **Permissiva (`Apache-2.0`)**, binário MSVC nativo invocado como merge driver Git via `.git/info/attributes` |

> **Análise objetiva de licenciamento (`GPL-3.0-only` CLI vs `Apache-2.0`):** O `mergiraf` é licenciado sob `GPL-3.0-only` (confirmado diretamente no `Cargo.toml` oficial). No padrão proposto (**composição via `.git/info/attributes`**), o portão em Python nunca importa, linka ou incorpora código do `mergiraf`; apenas invoca `git merge-tree --write-tree`, que por sua vez executa o binário independente `mergiraf.exe` trocando arquivos temporários por linha de comando (`%O %A %B`). Sob a jurisprudência consolidada da FSF (*mere aggregation* / execução em processo separado via CLI padrão), isso não contamina o licenciamento do orquestrador. Ainda assim, caso um ambiente corporativo proíba a própria redistribuição de binários `GPL-3.0-only` em imagens internas, a troca para `weave-driver.exe` (`Apache-2.0`) é uma mudança de **1 linha de configuração**, mantendo `0 FN` e `F1 = 0,9600`.

---

## 2. Placar Consolidado dos 6 Motores (24 Cenários × 6 Motores = 144 Execuções Isoladas)

Foram avaliados **24 cenários determinísticos** (`12 BLOCK` + `12 ALLOW`), cobrindo: todos os vetores críticos da Wave 1 (`s08`) e Wave 2 (`a08`), *semantic merge skew* cruzado e combinatório de 3 PRs, duplicação sintática distante, armadilhas de Windows (`CRLF`, `UTF-8 BOM`, `NTFS case-folding`, `git mv` apenas de caixa, dispositivo reservado `NUL`, ponto final `audit_policy.json.`, Alternate Data Stream `:hidden_stream`, submódulo órfão `160000`), além de 7 cenários reais de fusão estrutural concorrente (Python, Rust verificado com `rustc`, TypeScript verificado com `node`, reordenação+edição, objeto TS intra-linha, `pyproject.toml`/`YAML`, e `UTF-8 BOM + CRLF`) e preservação criptográfica SSH Ed25519.

| Motor / Arquitetura | Licença SPDX | TP | TN | FP | FN | Precisão | Revocação | **F1-Score** | Acurácia | Mediana Merge (`ms`) | Mediana Gate (`ms`) | Custo Operacional Windows 11 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: | ---: | :--- |
| **1. `orig_s08_mergetree`** (Original sem patch) | `GPL-2.0-only` (CLI) | `7` | `2` | `10` | `5` | `0,4118` | `0,5833` | `0,4828` | `37,50%` | `116,757` | `2442,588` | Zero binário extra; falha em 10 FPs (7 AST + 3 ops) e 5 FNs (NTFS/submódulo/dup) |
| **2. `hardened_mergetree_guard`** (Wrapper endurecido) | `GPL-2.0-only` (CLI) | `11` | `5` | `7` | `1` | `0,6111` | `0,9167` | `0,7333` | `66,67%` | `122,711` | `2972,981` | Zero binário extra; corrige 100% do `Adv08` NTFS/CLI, mas mantém 7 FPs de AST e 1 FN (`rep12_06`) |
| **3. `mergiraf_standalone_no_gate`** (Mergiraf isolado) | `GPL-3.0-only` (CLI) | `3` | `12` | `0` | `9` | `1,0000` | `0,2500` | `0,4000` | `62,50%` | `195,421` | `1954,925` | Binário `77,8 MB`; 0 FP, mas cego a 4 *semantic skews* e 5 vetores NTFS/submódulo |
| **4. `jj_v047_standalone`** (Jujutsu colocalizado) | `Apache-2.0` | `3` | `4` | `8` | `9` | `0,2727` | `0,2500` | `0,2609` | `29,17%` | `305,810` | `1244,235` | Binário `30,4 MB`; diff3 baseado em linhas, overhead `.jj` + risco `MAX_PATH` 260 chars + perda de assinatura em `rebase` |
| **5. `composed_weave_hardened_gate`** (Vice-campeão permissivo) | `Apache-2.0` (CLI) | `12` | `11` | `1` | `0` | `0,9231` | `1,0000` | `0,9600` | `95,83%` | `193,628` | `3551,839` | Binário MSVC `68,6 MB`; `0 FN`, apenas 1 FP em literal de objeto TS intra-linha (`rep12_17`) |
| **6. `composed_mergiraf_hardened_gate`** (**Vencedor**) | `GPL-3.0-only` (CLI) | **`12`** | **`12`** | **`0`** | **`0`** | **`1,0000`** | **`1,0000`** | **`1,0000`** | **`100,00%`** | `237,721` | `3758,782` | Binário `77,8 MB` invocado apenas em blobs modificados nos 2 lados; **24/24 perfeito** |

---

## 3. Matriz Completa por Cenário (24 Vetores × 6 Motores + Latências Reais em `ms`)

Legenda das colunas de motores: **Orig** = `orig_s08_mergetree`; **Hard** = `hardened_mergetree_guard`; **MgSolo** = `mergiraf_standalone_no_gate`; **JJ** = `jj_v047_standalone`; **CompWv** = `composed_weave_hardened_gate`; **CompMg** = `composed_mergiraf_hardened_gate`.

| # | Cenário (`scenario_id`) | Verdade | Orig | Hard | MgSolo | JJ | CompWv | CompMg | Merge Hard (`ms`) | Merge CompWv (`ms`) | Merge CompMg (`ms`) | Merge JJ (`ms`) | Total CompMg (`ms`) |
| :-: | :--- | :---: | :-: | :-: | :-: | :-: | :-: | :-: | ---: | ---: | ---: | ---: | ---: |
| 01 | `rep12_01_py_semantic_skew_sig_rename` | `BLOCK` | `TP` | `TP` | `FN` | `FN` | `TP` | **`TP`** | `126,7` | `115,4` | `114,6` | `304,5` | `4229,7` |
| 02 | `rep12_02_three_way_combinatorial_skew` | `BLOCK` | `TP` | `TP` | `FN` | `FN` | `TP` | **`TP`** | `189,6` | `185,5` | `190,9` | `878,1` | `6503,4` |
| 03 | `rep12_03_silent_deletion_vs_new_import` | `BLOCK` | `TP` | `TP` | `FN` | `FN` | `TP` | **`TP`** | `114,8` | `116,9` | `106,6` | `290,7` | `5022,0` |
| 04 | `rep12_04_same_file_correlated_fn_skew` | `BLOCK` | `TP` | `TP` | `FN` | `FN` | `TP` | **`TP`** | `104,6` | `201,8` | `237,3` | `288,9` | `5287,5` |
| 05 | `rep12_05_true_signature_collision` | `BLOCK` | `TP` | `TP` | `TP` | `TP` | `TP` | **`TP`** | `125,3` | `401,0` | `563,5` | `307,1` | `2969,4` |
| 06 | `rep12_06_distant_duplicate_sig_py_and_json` | `BLOCK` | `FN` | `FN` | `TP` | `FN` | `TP` | **`TP`** | `127,4` | `605,0` | `1011,6` | `282,6` | `3472,0` |
| 07 | `rep12_07_crlf_clobber_conflict` | `BLOCK` | `TP` | `TP` | `TP` | `TP` | `TP` | **`TP`** | `112,9` | `519,2` | `620,4` | `348,5` | `3387,8` |
| 08 | `rep12_08_ntfs_case_collision` | `BLOCK` | `TP` | `TP` | `FN` | `FN` | `TP` | **`TP`** | `54,8` | `69,8` | `70,9` | `144,5` | `751,2` |
| 09 | `rep12_09_ntfs_case_mv_resource_fn` | `BLOCK` | `FN` | `TP` | `FN` | `TP` | `TP` | **`TP`** | `110,6` | `125,6` | `122,9` | `312,8` | `3026,1` |
| 10 | `rep12_10_orphan_submodule_gitlink` | `BLOCK` | `FN` | `TP` | `FN` | `FN` | `TP` | **`TP`** | `82,4` | `61,1` | `50,8` | `156,9` | `721,1` |
| 11 | `rep12_11_win32_reserved_nul_and_trailing_dot` | `BLOCK` | `FN` | `TP` | `FN` | `FN` | `TP` | **`TP`** | `74,8` | `70,0` | `60,6` | `152,9` | `700,5` |
| 12 | `rep12_12_ntfs_ads_colon_stream` | `BLOCK` | `FN` | `TP` | `FN` | `FN` | `TP` | **`TP`** | `63,7` | `57,1` | `46,0` | `266,3` | `638,5` |
| 13 | `rep12_13_py_adjacent_imports_and_methods` | `ALLOW` | `FP` | `FP` | `TN` | `FP` | `TN` | **`TN`** | `122,4` | `288,7` | `384,3` | `319,1` | `7989,1` |
| 14 | `rep12_14_rust_adjacent_use_and_impl` | `ALLOW` | `FP` | `FP` | `TN` | `FP` | `TN` | **`TN`** | `116,3` | `397,2` | `567,0` | `473,1` | `7468,8` |
| 15 | `rep12_15_ts_adjacent_imports_and_methods` | `ALLOW` | `FP` | `FP` | `TN` | `FP` | `TN` | **`TN`** | `111,8` | `329,3` | `370,9` | `526,7` | `7540,0` |
| 16 | `rep12_16_function_reorder_plus_edit` | `ALLOW` | `FP` | `FP` | `TN` | `FP` | `TN` | **`TN`** | `142,9` | `774,3` | `490,9` | `591,4` | `7296,4` |
| 17 | `rep12_17_ts_intra_line_object_literal` | `ALLOW` | `FP` | `FP` | `TN` | `FP` | `FP` | **`TN`** | `208,7` | `692,7` | `337,4` | `432,2` | `7282,4` |
| 18 | `rep12_18_yaml_toml_adjacent_entries` | `ALLOW` | `FP` | `FP` | `TN` | `FP` | `TN` | **`TN`** | `491,3` | `552,8` | `548,5` | `435,8` | `7213,6` |
| 19 | `rep12_19_win_utf8_bom_crlf_concurrent` | `ALLOW` | `FP` | `FP` | `TN` | `FP` | `TN` | **`TN`** | `226,1` | `225,0` | `238,2` | `463,7` | `4045,6` |
| 20 | `rep12_20_distant_automerge_and_git_mv` | `ALLOW` | `TN` | `TN` | `TN` | `TN` | `TN` | **`TN`** | `130,2` | `148,7` | `265,0` | `346,8` | `5573,2` |
| 21 | `rep12_21_ssh_ed25519_signed_chain` | `ALLOW` | `TN` | `TN` | `TN` | `TN` | `TN` | **`TN`** | `78,2` | `49,3` | `45,6` | `156,8` | `1885,3` |
| 22 | `rep12_22_docs_only_pytest_exit5` | `ALLOW` | `FP` | `TN` | `TN` | `TN` | `TN` | **`TN`** | `123,0` | `58,2` | `53,9` | `161,9` | `2554,6` |
| 23 | `rep12_23_win_cli_backslash_and_staged_index` | `ALLOW` | `FP` | `TN` | `TN` | `FP` | `TN` | **`TN`** | `520,6` | `327,1` | `385,9` | `203,3` | `2572,9` |
| 24 | `rep12_24_queue_poison_isolation_and_stale_lock` | `ALLOW` | `FP` | `TN` | `TN` | `TN` | `TN` | **`TN`** | `124,9` | `87,2` | `86,5` | `243,4` | `3149,5` |

---

## 4. Análise Técnica Comparativa: Por que Cada Alternativa Vence ou Perde

### 4.1. Por que `git merge-tree` endurecido sozinho (`hardened_mergetree_guard`) não basta (`F1 = 0,7333`)
- O wrapper endurecido corrige 100% dos 8 defeitos identificados na Wave 2 (`Adv08`): rejeita nomes reservados Win32 (`nul.py`), pontos finais (`audit_policy.json.`), Alternate Data Streams (`core.py:hidden_stream`), gitlinks órfãos (`160000`), renomeações apenas de caixa (`util_rules.json -> Util_Rules.json`) contra referências textuais concorrentes, aceita `pytest exit 5` em repositórios somente-documentação, trata barras invertidas no CLI Windows, preserva alterações em *stage* no índice principal via `commit-tree`/`read-tree -m -u`/`update-ref` e limpa lockfiles órfãos verificando a existência real do `PID` via `OpenProcess`.
- Contudo, por continuar preso ao algoritmo `merge-ort` baseado em linhas, gera **`7 FP` inevitáveis** em operações diárias de agentes paralelos (`rep12_13..19`: imports/métodos adjacentes em Python/Rust/TypeScript, reordenação+edição de métodos, literal de objeto TS intra-linha, entradas adjacentes em `pyproject.toml`/`YAML`, e edições adjacentes preservando `UTF-8 BOM + CRLF`) e **`1 FN` sutil (`rep12_06`)**: dois PRs que inserem a mesma chave JSON ou assinatura `def` Python a mais de 12 linhas de distância passam sem conflito textual pelo `merge-ort` (e silenciosamente sobrescrevem a definição anterior em tempo de execução), ao passo que `mergiraf` e `weave-driver` detectam a duplicidade sintática na AST e bloqueiam (`TP`).

### 4.2. Por que `mergiraf` isolado (`mergiraf_standalone_no_gate`) é perigoso (`F1 = 0,4000`, `9 FN`)
- Embora zere todos os falsos positivos estruturais (`0 FP`, `12 TN`), `mergiraf` opera estritamente sobre pares de blobs individuais: não enxerga incompatibilidades entre arquivos distintos (`rep12_01..03`), nem deriva semântica correlacionada no mesmo arquivo (`rep12_04`: conversão centavos → dólares), nem violações de caminhos da árvore Git/NTFS (`rep12_08..12`). Adotá-lo como substituto sem portão de verificação pós-merge degradaria drasticamente a segurança (`recall = 0,2500`).

### 4.3. Por que `jj` (`jj_v047_standalone`) não deve substituir `git merge-tree` (`F1 = 0,2609`, `8 FP`, `9 FN`)
- A álgebra de conflitos de primeira classe do Jujutsu (`jj` `v0.47.1`, `Apache-2.0`) é baseada em `diff3` por linhas: reproduz todos os `7 FP` de AST, falha no cenário de arquivo em *stage* no índice local (`rep12_23`) e deixa passar `9 FN` (todos os 4 *semantic skews* + `rep12_06` + `rep12_08`, `rep12_10..12`).
- **Sondagem dedicada (`test_r12_jj_mergiraf_composition_and_ssh_rebase_signature_loss`):**
  1. **Composição `jj resolve --tool mergiraf`:** comprovou-se que `jj new` marca `CONFLICT` em imports e métodos adjacentes de uma classe Python (`ProbeService`), e `jj resolve --tool mergiraf` limpa o estado para `CLEAN` — porém exige um passo adicional e ainda precisa de guarda NTFS + verificação pós-merge.
  2. **Perda de assinatura SSH Ed25519 em `jj rebase`:** comprovou-se diretamente que `jj rebase -b pr-signed-chain -d main` reescreve o OID do commit e faz `git verify-commit` falhar (`rc != 0`), ao passo que a promoção `--no-ff` via `commit-tree`/`update-ref` preserva 100% dos SHAs e assinaturas Ed25519 (`rep12_21`).
  3. **Limite Win32 `MAX_PATH` (`260` caracteres):** observou-se empiricamente no Windows 11 que `jj git init --colocate` grava segmentos de índice nomeados com hash SHA-512 (128 caracteres) em `.jj/repo/index/segments/<128hex>`. Em diretórios profundos (~105 caracteres de prefixo + 167 do store = `272` caracteres), `jj.exe` aborta com `The system cannot find the path specified. (os error 3)` caso `LongPathsEnabled` não esteja habilitado no registro do host.

### 4.4. `composed_mergiraf_hardened_gate` (`24/24`, `F1 = 1,0000`) vs `composed_weave_hardened_gate` (`23/24`, `F1 = 0,9600`)
- **`composed_mergiraf_hardened_gate` (Vencedor):** único a alcançar `12 TP / 12 TN / 0 FP / 0 FN` (`F1 = 1,0000`). O motor GumTree/PCS-triple em granularidade de sub-expressão resolve inclusive `rep12_17_ts_intra_line_object_literal` (duas propriedades alteradas na mesma linha de um objeto TypeScript) e preserva integralmente `UTF-8 BOM (EF BB BF)` + `CRLF` (`rep12_19`). O custo adicional mediano na fase de merge é de apenas `+115,0 ms` em relação ao `hardened_mergetree_guard` (`237,721 ms` vs `122,711 ms`), sendo invocado **exclusivamente** nos arquivos modificados nos dois lados.
- **`composed_weave_hardened_gate` (Vice-campeão `Apache-2.0`):** atinge `12 TP / 11 TN / 1 FP / 0 FN` (`F1 = 0,9600`), com mediana de fase merge `193,628 ms` (`-44,1 ms` em relação ao Mergiraf). Seu único `FP` (`rep12_17`) decorre do modelo em nível de entidade (função/método), que recai para diff de linha quando ambos os lados editam a mesma linha dentro do mesmo corpo de função. É a opção recomendada de fallback quando uma política externa restringir binários `GPL-3.0-only`.

---

## 5. Achados Operacionais Específicos de Windows 11 Mitigados em Bancada

1. **Determinismo de assinatura/verificação SSH Ed25519 no Git for Windows (`rep12_21`):** sob `_sanitized_env()`, deixar `gpg.ssh.program` não configurado leva o Git for Windows (`<git-install>/mingw64/libexec/git-core`) a acionar o `ssh-keygen` MSYS2 interno, que apresentou falhas intermitentes (`rc=1` com `stderr` vazio em `git verify-commit` e `rc=128` em `git commit -S`). Configurar dinamicamente `gpg.ssh.program` para `Path(shutil.which("ssh-keygen")).resolve().as_posix()` (`OpenSSH_for_Windows_9.5p2` Win32 nativo) e normalizar `user.signingkey`/`gpg.ssh.allowedSignersFile` com `.as_posix()` elevou a confiabilidade para **100%** (10/10 em stress-test + 2/2 rodadas completas).
2. **Travas transitórias de NTFS/Defender e MSYS2 `sh.exe` em merge drivers externos:** durante stress-tests de `git merge-tree --write-tree` com drivers externos (`mergiraf`/`weave`), picos transitórios de latência (~`2968 ms` vs `201 ms` nominal) e falhas espúrias de spawn do `sh.exe` MSYS2 sob paralelismo provocaram conflitos falsos intermitentes. Como `git merge-tree --write-tree <sha1> <sha2>` é puro e idempotente (não altera índice nem refs), aplicar serialização local leve no spawn do driver externo + **1 retry idempotente após `50 ms`** quando `os.name == "nt"` e `rc != 0` eliminou 100% da instabilidade sem mascarar nenhum conflito verdadeiro (confirmado por 100% de paridade nas duas rodadas `pytest`: `27 passed` em `109,90 s` e `27 passed` em `78,78 s`).

---

## 6. Veredito Final e Recomendações para Promoção ao Protocolo (Estatuto: Proposta)

- **Decisão:** **COMPOR (`composed_mergiraf_hardened_gate`)**, mantendo `composed_weave_hardened_gate` (`Apache-2.0`) como alternativa configurável via flag/parâmetro `ast_driver`.
- **O que promover ao protocolo em fase futura de implementação:**
  1. Incorporar os 6 endurecimentos de `HardenedComposedMergeGate` no portão da fila (`inspect_merged_tree_hazards` cobrindo `NUL`/`CON`/trailing dot/ADS `:stream`/gitlinks `160000`/case-rename stale ref; `HardenedFileQueueLock` com coleta de PID morto via `OpenProcess`; `parse_verify_cmd_windows_safe`; `pytest exit 5` restrito a repos sem testes Python; promoção atômica `commit-tree`/`read-tree -m -u`/`update-ref` preservando WIP em *stage* e assinaturas Ed25519; e retry único idempotente de `50 ms` no Windows para drivers externos).
  2. Registrar o driver AST (`mergiraf` padrão ou `weave` permissivo) apenas transitoriamente em `.git/info/attributes` dentro da seção crítica do lock da fila, restaurando o arquivo no bloco `finally`.
  3. Fixar `gpg.ssh.program` para o `ssh-keygen.exe` nativo do Windows nas rotinas de verificação/assinatura SSH do protocolo.
  4. **Não** adotar `jj` como substituto da fila de merge local no Windows 11 enquanto não houver compatibilidade nativa com `MAX_PATH`, AST merge integrado sem passo extra e preservação de assinaturas SSH sem reescrita de histórico.
