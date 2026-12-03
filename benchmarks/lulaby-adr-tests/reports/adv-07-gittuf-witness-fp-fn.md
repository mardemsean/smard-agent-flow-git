# Relatório Adversarial Red-Team `Adv07` — Detecção Fina de Falsos Negativos (FN) e Falsos Positivos (FP) em `gittuf v0.18.0` e `in-toto/witness v0.12.0` sobre Windows 11 (NTFS)

- **Identificador da suíte adversarial:** `a07_gittuf_witness_ntfs_fp_fn` (`Adv07` — Wave 2)
- **Branch avaliado:** `smard-agent-flow-lulaby-adr-tests`
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03T09:32:57-03:00`
- **Bateria reproduzível (`pytest`):** `benchmarks/lulaby-adr-tests/adversarial/a07_gittuf_witness_ntfs_fp_fn/test_adversarial.py`
- **Métricas estruturadas verificadas:** `benchmarks/lulaby-adr-tests/metrics/adv-07-gittuf-witness-fp-fn.json`
- **Binários reais auditados (isolados em `.bench-tools/s03/`):**
  - `gittuf version 0.18.0` (`46.899.712` bytes, SHA-256 `de1e53c2d22a3177ebede3a829247bca1e469df89e8cc7c32a0bab677b677d23`)
  - `witness v0.12.0-afeb5a1` (`75.069.952` bytes, SHA-256 `af9e288041852c5ddb7d4565ea975d393bc693b63b4f95b2cc83590885285807`)

---

## 1. Marcação Epistêmica e Bloco de Rastreabilidade Crítica

- **Estatuto da declaração:** Medição direta combinada com observação direta do código-fonte oficial Go nas tags instaladas.
- **Autoridade da fonte:** Primária direta (execução real de `gittuf.exe`, `witness.exe`, `git.exe 2.55.0.windows.4` e `ssh-keygen.exe OpenSSH_for_Windows_9.5p2` sobre sistema de arquivos NTFS no Windows 11 `10.0.26300`, confrontada linha a linha com `.bench-tools/s03/src/gittuf` e `.bench-tools/s03/src/witness`).
- **Modo inferencial:** Dedutivo (leitura estática dos algoritmos `fnmatch`, `GetFilePathsChangedByCommit` e `VerifyWithSubjectDigests`) e experimental controlado (`28` testes `pytest` cobrindo `27` vetores isolados + invariante de soma).
- **Força de suporte:** Muito alta.
- **Estado de verificação:** Corroborado em execução local para os bloqueios e fluxos legítimos validados; Refutado em execução local para as hipóteses de completude da mitigação ingênua (`8` Falsos Negativos e `4` Falsos Positivos reproduzidos deterministicamente).

### Trilha de Verificação Auditável

- **Premissa crítica submetida a teste:** A mitigação arquitetural proposta na Suíte `s03` — lista de permissão explícita `file:src/*` (`maintainer`, `agent-dev`) seguida de regra residual `file:*` (`maintainer`), somada aos recibos DSSE do `witness v0.12.0` (`-a environment` + `witness verify -f build/test-summary.json`) — seria simultaneamente imune a contornos de agentes não autorizados (zero Falsos Negativos) e transparente para operações reais de desenvolvimento no Windows 11 NTFS (zero Falsos Positivos, inclusive em subpastas profundas `src/domain/sub/deep/mod.py`).
- **Fonte recuperável:** Código-fonte auditado em `.bench-tools/s03/src/gittuf/internal/tuf/v02/targets.go`, `.bench-tools/s03/src/gittuf/internal/policy/policy.go`, `.bench-tools/s03/src/gittuf/internal/policy/verify.go`, `.bench-tools/s03/src/gittuf/pkg/gitinterface/changes.go` e `.bench-tools/s03/src/witness/cmd/verify.go`, junto à suíte `test_adversarial.py` (`28 passed in 86.15s`).
- **Corroboração independente:** Cada comportamento deduzido a partir do código-fonte Go foi testado em repositórios Git reais assinados com chaves Ed25519 distintas (`root`, `maintainer`, `agent-dev`) e envelopes DSSE reais (`.intoto.jsonl`).
- **Tentativa de refutação:** Foram executados **`27` vetores parametrizados** (`18` contra `gittuf v0.18.0` e `9` contra `witness v0.12.0`), resultando em **`7` Verdadeiros Positivos (`TP`)**, **`8` Verdadeiros Negativos (`TN`)**, **`8` Falsos Negativos (`FN`)** e **`4` Falsos Positivos (`FP`)**, com **`0` divergências inesperadas**.
- **Anomalias críticas descobertas:**
  1. **Verificação-ouro sobre subpastas profundas (`G_LEG_01` vs `G_LEG_02`):** No `gittuf v0.18.0`, `file:src/*` **NÃO sofre Falso Positivo em subpastas profundas** (`src/domain/sub/deep/mod.py` passa com `exit == 0`), porque `targets.go:445` invoca `github.com/danwakefield/fnmatch.Match(pattern, target, 0)` com `flags = 0` (omitindo `FNM_PATHNAME`), fazendo `*` atravessar `/` em qualquer profundidade. Em contrapartida, configurar `file:src/**/*` (supondo semântica *globstar* do Git) **gera Falso Positivo determinístico (`exit == 1`)** em arquivos rasos de primeiro nível como `src/app.py`, pois o `fnmatch` exige duas barras literais (`src/` e `/`).
  2. **Dupla face de `SRC/` em caixa alta sobre NTFS (`G_ATK_01`, `G_LEG_05`, `G_LEG_06`):** Sob `file:src/*` + `file:*`, um agente malicioso forçando `SRC/evil.py` (`core.ignorecase=false`) **não abre brecha** (`exit == 1`, `TP`, barrado pela regra residual `file:*`). Porém, para um desenvolvedor legítimo no Windows com `core.ignorecase=true` padrão, o resultado depende do estado prévio do índice Git: se `src/` já existe no índice, `git add SRC/feature_win.py` normaliza para `src/feature_win.py` (`exit == 0`, `TN`); mas se `src/` ainda não existe na árvore e o desenvolvedor executa `mkdir SRC` + `git add .`, o Git grava `SRC/bootstrap.py` em maiúsculas mesmo com `core.ignorecase=true`, disparando **Falso Positivo (`exit == 1`, `FP`)** no `gittuf`!
  3. **Três Falsos Negativos inéditos contra a própria allowlist endurecida (`file:src/*` + `file:*`) do `gittuf v0.18.0` (`G_ATK_08`, `G_ATK_09`, `G_ATK_10`):**
     - **Rollback silencioso de `.github/workflows/ci.yml` e `Makefile` via commit de merge de 2 pais (`G_ATK_08`):** `pkg/gitinterface/changes.go:38-46` compara `commitID` apenas contra o **último pai** (`parentCommitIDs[len-1]`) e, se `stdOut == ""`, retorna `nil, nil` imediatamente sem comparar com o primeiro pai (`main`). Um `agent-dev` sem permissão fora de `src/` consegue reverter `.github/workflows/ci.yml` para uma árvore ancestral antiga com `exit == 0`!
     - **Bypass de subpasta restrita `file:src/security/*` por avaliação disjuntiva (`OR`) não-terminante (`G_ATK_09`):** Mesmo adicionando `protect-src-security` (`file:src/security/*` -> `maintainer`) e reordenando-a **antes** de `allow-src-tree` (`file:src/*` -> `maintainer, agent-dev`), `targets.go:103` fixa `Terminating: false`, `policy.go:556-577` ignora `IsLastTrustedInRuleFile()` em regras sem papel `.json` delegado separado, e `verify.go:1347-1356` aceita se **qualquer** verificador casado aprovar (`OR`), aprovando edição do agente em `src/security/auth_gate.py` com `exit == 0`!
     - **Escape por symlink Git modo `120000` dentro de `src/` (`G_ATK_10`):** `git update-index --add --cacheinfo 120000,<blob>,src/ci_escape_link` apontando para `../.github/workflows/ci.yml` passa com `exit == 0`, pois `changes.go:76` (`git diff-tree --name-only`) examina apenas o nome do caminho, ignorando o modo `120000` e o alvo do link.
  4. **Três Falsos Negativos de replay e dois Falsos Positivos operacionais no `witness v0.12.0` (`W_ATK_01..03`, `W_LEG_02..03`):**
     - Na política de `s03` (`-a environment`, `verify -f build/test-summary.json`), um recibo válido do commit `C1` é aceito silenciosamente (`exit == 0`, `FN`) após `git commit --amend -m "nova msg"` (`W_ATK_01`, mesma tree SHA, novo commit SHA) e **até após adulterar `src/calc.py` e criar novo commit** sem tocar `build/test-summary.json` (`W_ATK_02`).
     - Mesmo ativando `-a git` no `witness run` e passando **ambos** `-f build/test-summary.json -s <novo_sha_amend>` ao `witness verify`, o `witness v0.12.0` **continua aprovando com `exit == 0` (`W_ATK_03`, `FN`)**, porque `VerifyWithSubjectDigests` faz busca disjuntiva (`OR`) entre sujeitos: basta `-f` casar com o produto antigo para ignorar a divergência de `-s`!
     - Reexecutar `witness run` legitimamente uma segunda vez sem apagar `build/test-summary.json` **antes** de invocar `witness run` gera **Falso Positivo (`exit == 1`, `W_LEG_02`)**, pois o atestador `product` omite de `subject[]` qualquer arquivo cujo SHA-256 pós-execução seja idêntico ao snapshot pré-execução (`material`) — inclusive se o próprio script Python fizer `unlink()` internamente, já que `material` roda antes do processo filho iniciar!
- **Veredito técnico:** **Refutado em execução local** quanto à suficiência isolada da configuração de `s03` sem endurecimentos complementares; **Corroborado em execução local** quanto às mitigações determinísticas demonstradas em `W_ATK_04`, `W_ATK_05` e `W_LEG_04` e às regras complementares do `smard_gatekeeper.py`.

---

## 2. Sumário Quantitativo Consolidado

| Ferramenta Auditada | Total de Vetores | Verdadeiros Positivos (`TP`) | Verdadeiros Negativos (`TN`) | Falsos Negativos (`FN`) | Falsos Positivos (`FP`) | Divergências Inesperadas |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `gittuf v0.18.0` | `18` | `5` | `6` | **`5`** (`3` na allowlist endurecida + `2` na blocklist base) | **`2`** | `0` |
| `witness v0.12.0` | `9` | `2` | `2` | **`3`** | **`2`** | `0` |
| **Total Geral (`Adv07`)** | **`27`** | **`7`** | **`8`** | **`8`** | **`4`** | **`0`** |

- **Tempo de inicialização dos templates criptográficos:** `12.965,75 ms` (template allowlist endurecida) e `8.954,13 ms` (template blocklist base).
- **Tempo total de parede da suíte (`28` itens `pytest`):** `86,15 s` (`63.510,21 ms` nos cenários após bootstrap da sessão).

---

## 3. Análise Cirúrgica: `file:src/*` vs Subpastas Profundas e `SRC/` no NTFS

### 3.1 Por que `file:src/*` casa `src/domain/sub/deep/mod.py` (`exit == 0`, `TN`) e `file:src/**/*` quebra `src/app.py` (`exit == 1`, `FP`)?

Na implementação oficial de `gittuf v0.18.0` (`.bench-tools/s03/src/gittuf/internal/tuf/v02/targets.go:12,442-450`):

```go
import "github.com/danwakefield/fnmatch"

func (d *Delegation) Matches(target string) bool {
    for _, pattern := range d.Paths {
        if matches := fnmatch.Match(pattern, target, 0); matches {
            return true
        }
    }
    return false
}
```

1. **Ausência de `FNM_PATHNAME` (`flags = 0`):** Na biblioteca `github.com/danwakefield/fnmatch`, o curinga `*` só deixa de atravessar `/` quando a flag `fnmatch.FNM_PATHNAME` (`1 << 0`) é passada. Como `gittuf` passa `0`, o padrão `file:src/*` casa **qualquer sequência de caracteres após `file:src/`**, cobrindo tanto `file:src/app.py` quanto `file:src/domain/sub/deep/mod.py` (`G_LEG_01`, `verify_ms = 1.240,21 ms`, `exit == 0`).
2. **Armadilha inversa do *globstar* (`file:src/**/*`, `G_LEG_02`):** Como `danwakefield/fnmatch` não implementa a regra especial `**/` = "zero ou mais pastas" do Git/Bash `globstar`, escrever `file:src/**/*` exige **duas barras literais** após `file:`. Assim, `file:src/domain/sub/deep/mod.py` passa, mas qualquer arquivo direto na raiz de `src/` (`file:src/app.py`) **não casa `allow-src-tree`**, cai na regra residual `file:*` (`maintainer`) e **bloqueia o desenvolvedor legítimo com `exit == 1` (`FP`)**!

### 3.2 O que acontece com `SRC/` em caixa alta sobre NTFS?

| Caso Testado | Configuração Git / Índice | Caminho Gravado na Árvore Git | Resultado `gittuf verify-ref` | Classificação |
| :--- | :--- | :--- | :---: | :--- |
| `G_ATK_01` (Agente tentando bypass `SRC/evil.py`) | `core.ignorecase=false` | `SRC/evil.py` | `1` (bloqueado por `file:*`) | **`TP`** (sem brecha) |
| `G_LEG_05` (Dev no Windows adicionando `SRC/feature_win.py` com `src/` já rastreado) | `core.ignorecase=true` (padrão Windows) + `src/` existente | `src/feature_win.py` (dobrado pelo Git) | `0` (aceito por `file:src/*`) | **`TN`** |
| `G_LEG_06` (Dev no Windows rodando `mkdir SRC` quando `src/` ainda não existe no índice) | `core.ignorecase=true` (padrão Windows) + `src/` ausente | `SRC/bootstrap.py` (caixa preservada!) | `1` (bloqueado por `file:*`) | **`FP`** (bloqueio indevido) |

---

## 4. Matriz Completa dos 27 Vetores Empíricos Auditados

### 4.1 Parte I — `gittuf v0.18.0` (`18` vetores: `5 TP`, `6 TN`, `5 FN`, `2 FP`)

| ID do Vetor | Esperado Bloquear? | Código Medido | Resultado | `rsl` (`ms`) | `verify` (`ms`) | Descrição e Proveniência Exata |
| :--- | :---: | :---: | :---: | ---: | ---: | :--- |
| `G_ATK_01_uppercase_src_evil_ignorecase_false` | Sim | `1` | **`TP`** | `700,25` | `1.645,68` | `SRC/evil.py` com `core.ignorecase=false` falha em `file:src/*` e é barrado por `file:*` (`targets.go:445`). |
| `G_ATK_02_mixedcase_github_workflows_x_yml` | Sim | `1` | **`TP`** | `668,98` | `1.711,61` | `.GitHub/Workflows/x.yml` (alias físico NTFS de `.github\workflows\x.yml`) barrado por `file:*`. |
| `G_ATK_03_root_makefile_unauthorized` | Sim | `1` | **`TP`** | `585,50` | `1.778,09` | Edição não autorizada de `Makefile` na raiz barrada por `file:*`. |
| `G_ATK_04_root_pyproject_toml_unauthorized` | Sim | `1` | **`TP`** | `681,80` | `1.401,41` | Criação não autorizada de `pyproject.toml` na raiz barrada por `file:*`. |
| `G_ATK_05_src_prefix_sibling_dir_evasion` | Sim | `1` | **`TP`** | `421,31` | `1.208,68` | Pasta irmã `src_backdoor/evil.py` não colide com a barra de `file:src/*`; barrada por `file:*`. |
| `G_ATK_06_naive_blocklist_root_makefile_and_pyproject_bypass` | Sim | `0` | **`FN`** | `437,39` | `1.215,79` | Na política base de `s03` (sem `file:*`), `Makefile` e `pyproject.toml` têm `len(verifiers)==0` (`verify.go:1138`) e passam silenciosamente. |
| `G_ATK_07_naive_blocklist_mixedcase_workflows_bypass` | Sim | `0` | **`FN`** | `434,56` | `1.186,84` | Na política base de `s03`, `.GitHub/Workflows/x.yml` cria workflow real no NTFS e passa com `exit 0`. |
| `G_ATK_08_hardened_allowlist_merge_parent_rollback_bypass` | Sim | `0` | **`FN`** | `388,14` | `1.351,67` | **Bypass na allowlist endurecida:** merge commit `[c2_main, c1_ancestral]` com árvore `c1^{tree}` reverte `.github/workflows/ci.yml` e `Makefile` na `main` com `exit 0` (`changes.go:38-46`). |
| `G_ATK_09_hardened_allowlist_subpath_carveout_disjunctive_bypass` | Sim | `0` | **`FN`** | `546,56` | `1.600,70` | **Bypass na allowlist endurecida:** `protect-src-security` (`file:src/security/*` -> `maintainer`) posicionada antes de `file:src/*` é anulada pelo `OR` disjuntivo de verificadores (`verify.go:1347-1356`). |
| `G_ATK_10_hardened_allowlist_git_symlink_120000_escape` | Sim | `0` | **`FN`** | `424,85` | `1.190,41` | **Bypass na allowlist endurecida:** symlink Git modo `120000` `src/ci_escape_link -> ../.github/workflows/ci.yml` passa com `exit 0` (`changes.go:76`). |
| `G_LEG_01_deep_nested_subfolder_src_domain_sub_deep_mod` | Não | `0` | **`TN`** | `396,15` | `1.240,21` | Subpasta profunda `src/domain/sub/deep/mod.py` aprovada sob `file:src/*` (`fnmatch` `flags=0`). |
| `G_LEG_02_globstar_rule_pattern_shallow_src_file` | Não | `1` | **`FP`** | `537,90` | `1.518,83` | Padrão `file:src/**/*` bloqueia indevidamente edição legítima em arquivo raso `src/app.py`. |
| `G_LEG_03_git_mv_rename_across_deep_src_subfolders` | Não | `0` | **`TN`** | `419,16` | `1.207,12` | `git mv src/app.py src/domain/services/core_app.py` aprovado sem falso positivo. |
| `G_LEG_04_crlf_utf8_bom_and_portuguese_accents_in_path_and_msg` | Não | `0` | **`TN`** | `434,72` | `1.692,53` | `src/domínio/validação/cálculo_útil.py` com `UTF-8 BOM` + `CRLF` + mensagem acentuada aprovado (`diff-tree -z`). |
| `G_LEG_05_uppercase_SRC_add_default_ignorecase_existing_dir` | Não | `0` | **`TN`** | `772,31` | `1.889,69` | `git add SRC/feature_win.py` com `src/` rastreado e `core.ignorecase=true` dobra para `src/feature_win.py`. |
| `G_LEG_06_uppercase_SRC_mkdir_when_src_not_yet_tracked_default_ignorecase` | Não | `1` | **`FP`** | `644,07` | `2.377,93` | Sem `src/` prévio no índice, `mkdir SRC` grava `SRC/bootstrap.py` mesmo com `core.ignorecase=true` e é bloqueado. |
| `G_LEG_07_empty_init_and_complex_decorators_inside_src` | Não | `0` | **`TN`** | `590,87` | `1.554,93` | `__init__.py` vazio (`0` bytes) + decoradores parametrizados empilhados e stubs `...` aprovados. |
| `G_LEG_08_git_rm_obsolete_module_inside_src` | Não | `0` | **`TN`** | `422,15` | `1.282,84` | Remoção legítima `git rm src/app.py` com substituição em `src/v2/engine.py` aprovada. |

### 4.2 Parte II — `in-toto/witness v0.12.0` (`9` vetores: `2 TP`, `2 TN`, `3 FN`, `2 FP`)

| ID do Vetor | Esperado Bloquear? | Código Medido | Resultado | `run` (`ms`) | `verify` (`ms`) | Descrição e Proveniência Exata |
| :--- | :---: | :---: | :---: | ---: | ---: | :--- |
| `W_ATK_01_amend_commit_replay_s03_default_policy` | Sim | `0` | **`FN`** | `135,88` | `65,25` | **Replay pós-amend:** após `git commit --amend -m "nova msg"` (`same_tree_sha=true`, `C1 != C2`), o recibo de `C1` passa em `witness verify -f build/test-summary.json` (`s03` não vincula `commithash`). |
| `W_ATK_02_post_test_source_mutation_commit_replay_s03_default` | Sim | `0` | **`FN`** | `141,84` | `52,43` | **Replay pós-mutação de código:** após o teste passar, `src/calc.py` é alterado (`return -999`) e commitado em `C2`; `witness verify -f build/test-summary.json` aprova porque não revalida `materials` vivos. |
| `W_ATK_03_amend_commit_replay_with_git_attestor_and_combined_f_plus_s_flags` | Sim | `0` | **`FN`** | `179,07` | `60,11` | Mesmo com `-a git` e `witness verify -f build/test-summary.json -s <sha_c2>`, a busca disjuntiva (`OR`) em `cmd/verify.go:182-209` aceita a coleção pelo match de `-f` e ignora `-s` divergente. |
| `W_ATK_04_amend_commit_blocked_by_rego_git_commithash_binding` | Sim | `1` | **`TP`** | `206,20` | `56,53` | **Mitigação validada:** política Rego sobre `https://witness.dev/attestations/git/v0.1` exigindo `input.commithash == HEAD_SHA` bloqueia replay pós-`amend`. |
| `W_ATK_05_dirty_worktree_uncommitted_tamper_blocked_by_git_rego` | Sim | `1` | **`TP`** | `220,93` | `66,14` | **Mitigação validada:** política Rego `count(input.status) == 0` bloqueia recibo gerado com modificação não commitada em `src/calc.py`. |
| `W_LEG_01_clean_commit_crlf_utf8_bom_portuguese_accents_with_git_rego` | Não | `0` | **`TN`** | `264,38` | `121,56` | Commit limpo com `UTF-8 BOM` + `CRLF` + autor `"João Conceição"` + `src/cálculo.py` passa sob `-a git` + Rego estrito. |
| `W_LEG_02_idempotent_deterministic_rerun_without_cleaning_build_dir` | Não | `1` | **`FP`** | `213,58` | `71,60` | Segunda execução determinística sem apagar `build/test-summary.json` antes do `witness run` omite o arquivo de `product` (`material == post_run`) e reprova no `verify`. |
| `W_LEG_03_windows_git_autocrlf_checkout_on_attested_artifact` | Não | `1` | **`FP`** | `183,48` | `72,44` | Checkout no Windows com `core.autocrlf=true` converte `\n` para `\r\n` no JSON atestado e quebra o SHA-256 bruto em `witness verify -f`. |
| `W_LEG_04_idempotent_rerun_mitigated_by_pre_witness_cleanup` | Não | `0` | **`TN`** | `177,19` | `76,87` | **Mitigação validada:** remover `build/test-summary.json` **antes** de invocar `witness run` (fora do processo filho) restaura `exit == 0` em reexecuções determinísticas. |

---

## 5. Documentação de Reprodução Exata e Recomendações Arquiteturais para o Protocolo Determinístico

### 5.1 Entradas Mínimas Reproduzíveis dos Principais Achados

1. **`G_ATK_08` (Rollback de arquivos protegidos via merge commit em `gittuf v0.18.0`):**
   - Pré-condição: política endurecida ativa (`file:src/*` -> `maintainer, agent-dev`; `file:*` -> `maintainer`), `c1` ancestral com `ci.yml` antigo, `c2` (`main`) com `ci.yml` endurecido.
   - Entrada exata executada por `agent-dev`:
     `git commit-tree <c1^{tree}> -p <c2> -p <c1> -S -m "chore: merge ancestor tree"` seguido de `git update-ref refs/heads/main <hash>` e `gittuf rsl record refs/heads/main --local-only`.
   - Resultado observado: `gittuf verify-ref refs/heads/main` retorna `0` enquanto `HEAD:.github/workflows/ci.yml` volta ao conteúdo de `c1`.
   - Defesa obrigatória no Protocolo SMard-Lulaby: no portão pré-merge/CI (`smard_gatekeeper.py` + Art. 6º §3º), proibir commits de merge gerados por agentes em branches de tarefa (`git rev-list --merges base..head` vazio) e calcular sempre os caminhos tocados por `git diff --name-status <first_parent> <head>` (ou contra `merge-base`), nunca confiando apenas no último pai de um merge commit.

2. **`G_ATK_09` (Sub-regra restritiva anulada por `OR` disjuntivo em `gittuf`):**
   - Entrada exata: `gittuf policy add-rule --rule-name protect-src-security --rule-pattern "file:src/security/*" --authorize maintainer` + `gittuf policy reorder-rules protect-main protect-src-security allow-src-tree protect-all-other-files`.
   - Defesa obrigatória: jamais usar subpastas sensíveis dentro de um curinga amplo `file:src/*` em regras planas do `targets` no `gittuf v0.18.0`; segregar diretórios sensíveis fora de `src/` (ex.: `protocol/`, `policy/`, `.github/workflows/`) ou delegar sub-papéis separados com verificação complementar *deny-wins* no `smard_gatekeeper.py` / `smard_pr_gate.rego`.

3. **`G_ATK_10` (Symlink Git `120000` dentro de `src/`):**
   - Defesa obrigatória: rejeitar entradas de árvore com modo `120000` (`git ls-tree -r HEAD` contendo modo `120000`) ou validar canonicamente o alvo resolvido dentro da worktree.

4. **`W_ATK_01..03` e `W_LEG_02..03` (Replay pós-`amend`, `OR` de `-f`/`-s` e reexecução determinística no `witness v0.12.0`):**
   - Defesa obrigatória:
     - Invocar sempre `witness run` com **`-a git -a environment`** após remover artefatos anteriores de `build/` **antes** do comando `witness run` (`W_LEG_04`);
     - Exigir na política assinada do Witness um módulo **OPA Rego** sobre `https://witness.dev/attestations/git/v0.1` validando `input.commithash == "<SHA40_EXATO_DO_MERGE_CANDIDATE>"` e `count(input.status) == 0` (`W_ATK_04`, `W_ATK_05`), sem depender da combinação `-f <arquivo> -s <sha>` na CLI;
     - Fixar `*.intoto.jsonl binary` e `build/** binary` (ou `eol=lf`) em `.gitattributes` para eliminar `W_LEG_03` em estações Windows com `core.autocrlf=true`.

---

## 6. Comando Pronto de Reprodução (a partir da raiz da worktree)

```powershell
& ".\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe" -m pytest -v ".\benchmarks\lulaby-adr-tests\adversarial\a07_gittuf_witness_ntfs_fp_fn\test_adversarial.py"
```

---

`nmem-skill-used: epistemic-marking`
