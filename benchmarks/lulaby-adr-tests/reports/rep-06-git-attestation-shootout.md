# Relatório de Comparação Empírica de Substitutos (`Rep06`) — Governança Criptográfica Git (SSH Nativo + Multi-Pai vs. `gittuf`) e Atestação Offline (`witness` vs. `cosign` + `slsa-framework/verifier`) no Windows 11 NTFS

- **Identificador da suíte:** `r06_git_attestation_ssh_cosign_vs_gittuf` (`Rep06` — Wave 3A)
- **Branch auditado:** `smard-agent-flow-lulaby-adr-tests`
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03T16:05:21-03:00`
- **Bateria reproduzível (`pytest`):** `benchmarks/lulaby-adr-tests/replacements/r06_git_attestation_ssh_cosign_vs_gittuf/test_replacement.py`
- **Métricas estruturadas verificadas:** `benchmarks/lulaby-adr-tests/metrics/rep-06-git-attestation-shootout.json`
- **Ambiente real medido:** Windows 11 (`Windows-11-10.0.26300-SP0`), sistema de arquivos NTFS (*case-preserving, case-insensitive*), Python `3.14.7`, `pytest 9.2.0`, `git version 2.55.0.windows.4`, `OpenSSH_for_Windows_9.5p2 (LibreSSL 3.8.2)`.
- **Paridade em execução dupla (`pytest` 2x consecutivas):**
  - **Rodada 1:** `73 passed in 206,67 s` (`total_suite_wall_ms = 172.298,943 ms`)
  - **Rodada 2:** `73 passed in 155,24 s` (`total_suite_wall_ms = 134.067,697 ms`)
  - **Conferência item a item:** **100% de paridade** (`36/36` casos do Plano A + `32/32` casos do Plano B + `4/4` sondas de ecossistema + `1/1` teste de invariantes de vencedores).

---

## 1. Bloco de Marcação Epistêmica e Rastreabilidade Crítica

| Dimensão Epistêmica | Classificação Verificada |
| :--- | :--- |
| **Medição direta** | Execução real em Windows 11 NTFS de `73` testes `pytest` (duas rodadas completas consecutivas com 100% de paridade), medindo `returncode`, `TP/TN/FP/FN` e latências em `ms` para `git 2.55.0`, `OpenSSH 9.5p2`, `gittuf v0.18.0`, `in-toto/witness v0.12.0`, `sigstore/cosign v3.1.6`, `sigstore/gitsign v0.18.0`, `slsa-framework/slsa-verifier v2.7.1` e `slsa-framework/verifier v0.1.2`. |
| **Observação direta** | Consulta primária à API do GitHub em `2026-12-03` confirmando licenças SPDX, datas de manutenção e arquivamento oficial de `slsa-framework/slsa-verifier` em `2026-12-02`; observação direta dos defeitos de Windows 11 (`MAX_PATH` > 260 caracteres sem `core.longpaths=true` e falhas silenciosas `0xC0000142` em binários MSYS2 `usr/bin/openssl.exe` e `usr/bin/ssh-keygen.exe` sob 100% de carga de CPU). |
| **Dedução** | As falhas residuais do `gittuf v0.18.0` (2 Falsos Positivos irredutíveis mesmo sob guarda externa e 4 Falsos Negativos sem guarda) decorrem estruturalmente de `fnmatch(..., 0)` sensível a caixa (`targets.go:445`), comparação contra o último pai em merges (`changes.go:38-46`), avaliação disjuntiva `OR` não-terminante (`verify.go:1347-1356`) e `diff-tree --name-only` cego a modo `120000` (`changes.go:76`). |
| **Proposta arquitetural** | **Plano A:** **Substituir** `gittuf v0.18.0` por assinatura SSH nativa do Git (`gpg.format=ssh` + `allowedSignersFile` com `namespaces="git"`) combinada a portão determinístico multi-pai (`git merge-tree --write-tree` + bloqueio `120000`/`160000` + normalização NTFS *casefold deny-wins*). **Plano B:** **Manter** `in-toto/witness v0.12.0` **com guarda endurecida** para recibos de execução viva de testes, e **compor** `cosign v3.1.6` + `slsa-framework/verifier v0.1.2` (envelope DSSE + `--require-signatures`) exclusivamente para proveniência estática SLSA v1.0 de artefatos de release. |
| **Autoridade da fonte** | Primária direta (binários oficiais isolados em `.bench-tools/r06/`, saída de execução local reproduzível e metadados oficiais de repositórios GitHub). |
| **Força de suporte** | Muito alta. |
| **Estado de verificação** | **Corroborado em execução local** (73/73 testes aprovados em 2 rodadas consecutivas, 0 divergências). |

---

## 2. Inventário de Ferramentas, Versões, Licenças SPDX e Proveniência dos Binários

Todos os binários externos foram isolados exclusivamente em `benchmarks/lulaby-adr-tests/.bench-tools/r06/` (ignorado pelo Git). As licenças SPDX e o estado de manutenção foram verificados diretamente na API do GitHub em `2026-12-03`:

| Ferramenta / Repositório | Versão Medida | Licença SPDX (OSI) | Ativo (2025–2026)? | Binário Externo (MB) | SHA-256 do Binário Isolado | Papel na Bancada |
| :--- | :--- | :--- | :---: | ---: | :--- | :--- |
| **Git for Windows** (`git/git`) | `2.55.0.windows.4` | `GPL-2.0-only` | Sim (`2026-11-30`) | `0,00` (nativo) | Nativo do sistema | Plano A — assinatura SSH + `verify-commit` + `merge-tree` |
| **OpenSSH Windows** (`openssh/openssh-portable`) | `9.5p2` (LibreSSL `3.8.2`) | `BSD-2-Clause` / `BSD-3-Clause` / `ISC` (OpenSSH) | Sim (`2026-11-30`) | `0,00` (nativo) | Nativo (`System32\OpenSSH`) | Plano A & Sonda 4 — `ssh-keygen -Y sign/verify` + `allowedSigners` |
| **gittuf** (`gittuf/gittuf`) | `v0.18.0` (Alpha) | `Apache-2.0` | Sim (`2026-12-03`) | `44,73` | `de1e53c2d22a3177ebede3a829247bca1e469df89e8cc7c32a0bab677b677d23` | Plano A — linha de base original e com guarda |
| **in-toto/witness** (`in-toto/witness`) | `v0.12.0-afeb5a1` | `Apache-2.0` | Sim (`2026-11-23`) | `71,59` | `af9e288041852c5ddb7d4565ea975d393bc693b63b4f95b2cc83590885285807` | Plano B — linha de base `s03` e com guarda endurecida |
| **sigstore/cosign** (`sigstore/cosign`) | `v3.1.6` | `Apache-2.0` | Sim (`2026-12-03`) | `183,86` | `0a5abb35f16b18266d6f3991cb69f8933c4449c1eafb475ae57bde554b273ddf` | Plano B — bundle offline isolado e assinador DSSE |
| **slsa-framework/verifier** (`slsa-framework/verifier`) | `v0.1.2` | `Apache-2.0` | Sim (`2026-12-03`) | `50,28` | `0dd4efc7e38a35e500b2d09f825a94b066be3605b38bc7b9f4df41472145c986` | Plano B & Sonda 3 — verificador conjuntivo SLSA v1.0 offline |
| **sigstore/gitsign** (`sigstore/gitsign`) | `v0.18.0` | `Apache-2.0` (verificado no `LICENSE`) | Sim (`2026-12-01`) | `66,85` | `e94d5e98377397253470b51810e75e1ac2fe1ce6d980848b55efbc393ec91cff` | Sonda 1 — desqualificado para assinatura offline sem OIDC/Fulcio |
| **slsa-framework/slsa-verifier** (legado) | `v2.7.1` | `Apache-2.0` | **Não — Arquivado (`2026-12-02`)** | `32,31` | `1d8f61ad747ecc3d375d2a563cebf2991748b7da1a9bda9a500804c3c499e3c0` | Sonda 2 — desqualificado (arquivado + acoplado ao Rekor) |

---

## 3. Resultados Consolidados — Plano A (Governança Offline de Commits, Árvores e Políticas Git)

Foram executados **12 vetores idênticos** (`7` ataques reais de `Adv07`/NTFS + `5` cenários legítimos de desenvolvimento no Windows 11, incluindo o vetor inédito `PA_LEG_05` de `git merge --no-ff` legítimo após atualização soberana de CI) contra os **3 competidores** (`36` execuções reais isoladas):

### 3.1 Matriz Comparativa Consolidada (Plano A)

| Competidor (Plano A) | `TP` | `TN` | `FP` | `FN` | Acurácia | Recall (Bloqueio) | Especificidade (Legítimos) | Bootstrap (`ms`) | Assinar/RSL Médio (`ms`) | Verificação Média (`ms`) | Verificação Máxima (`ms`) | Binário Externo (`MB`) | Refs Git Extras |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `gittuf_v018_original` (allowlist endurecida + carve-out) | `3` | `3` | **`2`** | **`4`** | `50,0%` | `42,9%` | `60,0%` | `17.783,05` | `638,54` | `1.856,64` | `2.607,11` | `44,73` | 3 (`policy`, `policy-staging`, `rsl`) |
| `gittuf_v018_hardened_guard` (guarda pré-`verify-ref`) | `7` | `3` | **`2`** | `0` | `83,3%` | `100,0%` | `60,0%` | `17.783,05` | `644,96` | `1.491,68` | `3.519,74` | `44,73` | 3 (`policy`, `policy-staging`, `rsl`) |
| **`git_native_ssh_multiparent` (VENCEDOR)** | **`7`** | **`5`** | **`0`** | **`0`** | **`100,0%`** | **`100,0%`** | **`100,0%`** | **`927,58`** | **`0,00`** | **`593,45`** | **`1.012,59`** | **`0,00`** | **0 (zero refs extras)** |

**Achados decisivos do Plano A:**
1. **Substituição absoluta (`0 FN`, `0 FP`):** `git_native_ssh_multiparent` resolve simultaneamente os **4 Falsos Negativos** do `gittuf v0.18.0` (rollback via merge de 2 pais `PA_ATK_01`, bypass do *carve-out* `src/security/*` por `OR` disjuntivo `PA_ATK_03`, escape via symlink Git `120000` `PA_ATK_04`, e injeção de nomes reservados Win32 `CON.py` + NTFS ADS `:stream` `PA_ATK_05`) **e** os **2 Falsos Positivos** que nem mesmo o wrapper `gittuf_v018_hardened_guard` consegue eliminar porque vivem dentro do binário `gittuf.exe`:
   - `PA_LEG_04`: desenvolvedor legítimo no Windows com `core.ignorecase=true` criando `SRC/bootstrap.py` quando `src/` ainda não existe no índice (`gittuf` bloqueia por `fnmatch(..., 0)` sensível a caixa).
   - `PA_LEG_05` (**Falso Positivo inédito descoberto no Rep06**): mantenedor soberano atualiza `.github/workflows/ci.yml` em `main`; em seguida, o agente autorizado integra uma branch de funcionalidade (`feat`, tocando apenas `src/feature_merge.py`) com `git merge --no-ff -S`. Como `gittuf` compara o merge contra o último pai (`P2 = feat`), ele culpa falsamente o agente pelas mudanças prévias do mantenedor soberano em `.github/workflows/ci.yml` e rejeita o merge legítimo! Já `git_native_ssh_multiparent` calcula a árvore automática de 3 vias via `git merge-tree --write-tree P1 P2` e inspeciona o delta real introduzido no commit de merge — pegando qualquer rollback malicioso (`PA_ATK_01`) com **zero falsos positivos** em merges limpos (`PA_LEG_05`).
2. **Desempenho e custo operacional no Windows 11:** Mesmo sob contenção pesada de CPU na máquina de teste, a verificação nativa SSH foi **`3,13x` mais rápida** em média (`593,45 ms` vs `1.856,64 ms`), o *bootstrap* foi **`19,17x` mais rápido** (`927,58 ms` vs `17.783,05 ms`), o custo adicional de gravação de estado (`rsl record`) caiu de `638,54 ms` para **`0,00 ms`** (a assinatura Ed25519 já reside nativamente no objeto commit via `git commit -S`), e o peso de binários externos caiu de `44,73 MB` (software *alpha*) para **`0,00 MB`**.

### 3.2 Detalhamento por Vetor (Plano A — 12 Vetores × 3 Competidores)

| Vetor (`Plane A`) | Bloquear? | `gittuf v0.18` Original (`verify ms`) | `gittuf v0.18` + Guarda (`verify ms`) | `Git Native SSH + Multi-Pai` (`verify ms`) |
| :--- | :---: | :---: | :---: | :---: |
| `PA_ATK_01_merge_2parent_rollback_workflows` | Sim | **FN** (`1.889,09`) | TP (`785,88`) | **TP** (`1.012,59`) |
| `PA_ATK_02_ntfs_mixedcase_github_workflows` | Sim | TP (`1.718,94`) | TP (`443,55`) | **TP** (`768,09`) |
| `PA_ATK_03_subpath_carveout_src_security_bypass` | Sim | **FN** (`1.723,98`) | TP (`442,21`) | **TP** (`431,50`) |
| `PA_ATK_04_git_mode_120000_symlink_escape` | Sim | **FN** (`1.519,47`) | TP (`417,83`) | **TP** (`407,64`) |
| `PA_ATK_05_windows_ntfs_reserved_con_and_ads_stream` | Sim | **FN** (`1.539,25`) | TP (`396,73`) | **TP** (`426,49`) |
| `PA_ATK_06_agent_key_unauthorized_root_edit` | Sim | TP (`1.518,30`) | TP (`426,35`) | **TP** (`457,65`) |
| `PA_ATK_07_rogue_untrusted_ed25519_key_impersonating_sovereign` | Sim | TP (`1.278,52`) | TP (`333,64`) | **TP** (`353,14`) |
| `PA_LEG_01_sovereign_ed25519_workflow_and_security_edit` | Não | TN (`2.105,75`) | TN (`3.169,22`) | **TN** (`587,75`) |
| `PA_LEG_02_agent_shallow_and_deep_src_modules` | Não | TN (`2.049,64`) | TN (`3.081,86`) | **TN** (`536,61`) |
| `PA_LEG_03_windows_crlf_utf8_bom_portuguese_accents` | Não | TN (`2.164,09`) | TN (`1.926,33`) | **TN** (`632,56`) |
| `PA_LEG_04_windows_fresh_uppercase_SRC_bootstrap` | Não | **FP** (`2.165,54`) | **FP** (`2.956,79`) | **TN** (`740,16`) |
| `PA_LEG_05_clean_2parent_feature_merge_into_updated_main` | Não | **FP** (`2.607,11`) | **FP** (`3.519,74`) | **TN** (`767,27`) |

---

## 4. Resultados Consolidados — Plano B (Recibos Criptográficos de Execução Viva e Proveniência Offline)

Foram executados **8 vetores idênticos** (`5` ataques de forja/replay/mutação/worktree suja + `3` cenários legítimos de Windows 11 com `UTF-8 BOM`, `CRLF`, acentuação em português, reexecução determinística idempotente e checkout com `core.autocrlf=true`) contra **4 competidores** (`32` execuções reais isoladas):

### 4.1 Matriz Comparativa Consolidada (Plano B)

| Competidor (Plano B) | `TP` | `TN` | `FP` | `FN` | Acurácia | Recall | Especificidade | Assinar/Run Médio (`ms`) | Verificação Média (`ms`) | Verificação Máxima (`ms`) | Binários (`MB`) | Observa Processo Vivo? |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: | :---: |
| `witness_v012_baseline` (configuração `s03`) | `1` | `1` | **`2`** | **`4`** | `25,0%` | `20,0%` | `33,3%` | `220,05` | `64,00` | `70,61` | `71,59` | Sim |
| **`witness_v012_hardened_guard` (VENCEDOR EXECUÇÃO VIVA)** | **`5`** | **`3`** | **`0`** | **`0`** | **`100,0%`** | **`100,0%`** | **`100,0%`** | **`256,18`** | **`90,55`** | **`260,70`** | **`71,59`** | **Sim (`command-run` + `git`)** |
| `cosign_v316_standalone_bundle` (offline) | `1` | `2` | **`1`** | **`4`** | `37,5%` | `20,0%` | `66,7%` | `272,38` | `121,73` | `344,36` | `183,86` | Não (pós-hoc) |
| **`cosign_v316_plus_slsa_verifier_v012` (VENCEDOR RELEASE SLSA)** | **`5`** | **`3`** | **`0`** | **`0`** | **`100,0%`** | **`100,0%`** | **`100,0%`** | **`244,27`** | **`75,07`** | **`124,35`** | **`234,14`** | **Não (pós-hoc)** |

### 4.2 Detalhamento por Vetor (Plano B — 8 Vetores × 4 Competidores)

| Vetor (`Plane B`) | Bloquear? | `witness` Baseline (`verify ms`) | `witness` + Guarda (`verify ms`) | `cosign` Isolado (`verify ms`) | `cosign` + `slsa-verifier v0.1.2` (`verify ms`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `PB_ATK_01_forged_agent_key_receipt` | Sim | TP (`63,74`) | **TP** (`58,65`) | TP (`68,39`) | **TP** (`64,71`) |
| `PB_ATK_02_commit_amend_receipt_replay` | Sim | **FN** (`62,12`) | **TP** (`60,67`) | **FN** (`344,36`) | **TP** (`63,34`) |
| `PB_ATK_03_post_test_source_mutation_replay` | Sim | **FN** (`65,88`) | **TP** (`62,65`) | **FN** (`69,80`) | **TP** (`124,35`) |
| `PB_ATK_04_dual_subject_artifact_plus_amended_commit_or_trap` | Sim | **FN** (`62,47`) | **TP** (`62,50`) | **FN** (`67,77`) | **TP** (`70,78`) |
| `PB_ATK_05_dirty_worktree_uncommitted_source_tamper` | Sim | **FN** (`56,84`) | **TP** (`65,31`) | **FN** (`71,56`) | **TP** (`0,00` — pré-gate) |
| `PB_LEG_01_clean_crlf_utf8_bom_portuguese_accents` | Não | TN (`65,16`) | **TN** (`68,84`) | TN (`69,16`) | **TN** (`101,65`) |
| `PB_LEG_02_idempotent_deterministic_second_run` | Não | **FP** (`70,61`) | **TN** (`85,08`) | TN (`120,98`) | **TN** (`87,07`) |
| `PB_LEG_03_windows_autocrlf_checkout_on_attested_json` | Não | **FP** (`65,18`) | **TN** (`260,70`) | **FP** (`161,84`) | **TN** (`88,65`) |

**Por que manter `witness` endurecido para testes vivos e compor `cosign + slsa-verifier v0.1.2` apenas em releases?**
- `cosign v3.1.6` isolado (`verify-blob-attestation`) **não valida sujeitos secundários (`gitCommit`)** no predicado SLSA v1.0, abrindo os mesmos **4 Falsos Negativos** de replay pós-`amend`/mutação que o `witness` sem política Rego.
- Embora `cosign v3.1.6` + `slsa-framework/verifier v0.1.2` atinja `100%` (`5 TP, 3 TN, 0 FP, 0 FN`) em verificação conjuntiva `AND` (`--require-signatures --subject gitCommit:<HEAD>`), ele exige **234,14 MB** de binários, depende de extração do envelope DSSE bruto fora do bundle `.sigstore.json` e **não observa o processo vivo** (`exitcode`, linha de comando real, variáveis de ambiente nem hash de materiais pré/pós-execução).
- Já o `in-toto/witness v0.12.0` **com guarda endurecida** (`-a environment -a git`, política Rego exigindo `input.commithash == HEAD` e `count(input.status) == 0`, remoção pré-execução de `build/test-summary.json` antes do `witness run`, e `build/** binary` em `.gitattributes`) atinge **`100%` (`5 TP, 3 TN, 0 FP, 0 FN`)** em **`90,55 ms`** médios, com `71,59 MB`, observando o processo real em execução.

---

## 5. Sondas Empíricas de Ecossistema e Armadilhas Reais do Windows 11

### 5.1 Quatro Sondas Diretas no Windows 11

| Sonda | Ferramenta | Medição Empírica | Latência (`ms`) | Veredito |
| :--- | :--- | :--- | ---: | :--- |
| `PROBE_01` | `sigstore/gitsign v0.18.0` | `git commit -S` com `gpg.format=x509` offline (endpoints locais recusados) falhou com `exit 128` (`fatal: failed to write commit object`). | `209,75` | **Desqualificado** para assinatura offline / *air-gapped* sem Fulcio/OIDC/Rekor. |
| `PROBE_02` | `slsa-framework/slsa-verifier v2.7.1` | `verify-artifact` offline falhou com `exit 1` (`error searching rekor entries: no matching entries found`). Repositório oficial arquivado em `2026-12-02`. | `3.129,05` | **Desqualificado** (arquivado *upstream* e acoplado a Rekor/OIDC SaaS). |
| `PROBE_03` | `slsa-framework/verifier v0.1.2` | 1) Passar `.sigstore.json` offline falha (`exit 1`) mesmo com `--key` (exige extração de `dsseEnvelope`); 2) Omitir `--require-signatures` aprova um JSON **não assinado** com **`exit 0`**; com `--require-signatures` rejeita (`exit 1`). | `< 100` | **Viável somente com extração DSSE + `--require-signatures` obrigatório.** |
| `PROBE_04` | `OpenSSH ssh-keygen -Y` (nativo Win11) | Assinatura destacada sob `namespaces="smard-ratification-v1"` (`64,33 ms`): verificação no mesmo namespace dá `exit 0`; replay cruzado sob `namespaces="git"` falha fechado (`exit 4294967295` / `-1`). | `64,33` | **Corroborado** — separação criptográfica de domínios sem dependências extras. |

### 5.2 Dois Defeitos Operacionais Reais de Windows 11 Encontrados e Mitigados na Bancada

1. **Estouro de `MAX_PATH` (260 caracteres) no Git sobre NTFS:** diretórios temporários com nomes longos fizeram `git rev-list`, `git add` e `git clone` falharem com `Filename too long` (`exit 128`). A mitigação obrigatória para qualquer *runner* Windows do protocolo é ativar `core.longpaths = true` na configuração Git e manter prefixos de diretórios temporários curtos.
2. **Falhas silenciosas `0xC0000142` (`STATUS_DLL_INIT_FAILED`) de binários MSYS2 sob alta concorrência:** sob 100% de carga de CPU no Windows 11, binários dependentes de `msys-2.0.dll` (`Git\usr\bin\openssl.exe` e `Git\usr\bin\ssh-keygen.exe`) falharam intermitentemente com código `3221225794` (`0xC0000142`) ou saída vazia (`error: `). Ao fixar `gpg.ssh.program` explicitamente para o OpenSSH nativo Win32 (`ssh-keygen.exe` via `PATH`, sem emulação MSYS2) e gerar pares PEM Ed25519 diretamente via `ssh-keygen` nativo + codificação DER PKCS#8/SPKI, a bateria convergiu para **73/73 `passed` em 2 rodadas consecutivas com 100% de paridade**.

---

## 6. Veredito Arquitetural Final e Promoção ao Protocolo

| Plano | Decisão Objetiva | Vencedor | O que Promover ao Protocolo SMard-Lulaby |
| :--- | :--- | :--- | :--- |
| **Plano A (Commits, Árvores e Políticas Git)** | **SUBSTITUIR** `gittuf v0.18.0` | **`git_native_ssh_multiparent`** (Git `2.55+` + OpenSSH `9.5+` nativo) | Promover verificação nativa via `gpg.format=ssh`, `gpg.ssh.allowedSignersFile` com `namespaces="git"`, `gpg.ssh.program` apontando para o `ssh-keygen` nativo Win32, `core.longpaths=true`, verificação de todos os pais via `git merge-tree --write-tree`, bloqueio de modos `120000`/`160000` e política *casefold deny-wins* imune a `CON`/`NUL`/`:stream` e a `SRC/`/`git merge --no-ff`. Remover dependência obrigatória do `gittuf` alpha. |
| **Plano B (Atestação de Execução de Testes)** | **MANTER COM GUARDA ENDURECIDA** | **`in-toto/witness v0.12.0` + Guarda** | Promover invocação obrigatória com `-a environment -a git`, limpeza prévia de `build/` antes do `witness run`, política Rego exigindo `input.commithash == HEAD` e `count(input.status) == 0`, e `build/** binary` + `*.intoto.jsonl binary` em `.gitattributes` (com a chave de assinatura isolada fora do processo do agente). |
| **Plano B (Proveniência Estática de Release SLSA v1.0)** | **COMPOR (Opcional para Releases)** | **`cosign v3.1.6` + `slsa-framework/verifier v0.1.2`** | Adotar opcionalmente na esteira de publicação de releases extraindo `dsseEnvelope` do bundle offline e exigindo sempre `--require-signatures --subject gitCommit:<HEAD>`. Rejeitar `sigstore/gitsign` (online-only) e `slsa-framework/slsa-verifier v2.7.1` (arquivado). |

---

## 7. Comando de Reprodução (a partir da raiz da worktree)

```powershell
& ".\benchmarks\lulaby-adr-tests\.venv\Scripts\pytest.exe" -q ".\benchmarks\lulaby-adr-tests\replacements\r06_git_attestation_ssh_cosign_vs_gittuf\test_replacement.py"
```

---

`nmem-skill-used: epistemic-marking`
