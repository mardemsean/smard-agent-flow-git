# Laudo Consolidado de Auditoria Adversarial em Tempo Real — Revisor Leader G (`AdvLeader G`: `Adv07`, `Adv08` e `Adv09`)

- **Auditor responsável:** Revisor Leader G (`AdvLeader G` — supervisão empírica adversarial 3:1 em tempo real)
- **Data e horário local (Natal, UTC-03:00):** `2026-12-03 09:52:00 -03:00`
- **Escopo auditado na worktree:** `benchmarks/lulaby-adr-tests/`
  - `Adv07` — `adversarial/a07_gittuf_witness_ntfs_fp_fn` (`27` vetores parametrizados + `1` invariante contábil = `28` itens `pytest`)
  - `Adv08` — `adversarial/a08_mergetree_skew_concurrency_fp_fn` (`16` vetores parametrizados + `1` invariante contábil = `17` itens `pytest`)
  - `Adv09` — `adversarial/a09_contracts_openapi_ffi_config_fp_fn` (`48` vetores de base + `48` vetores no verificador endurecido de referência + `1` invariante contábil = `97` itens `pytest`)
- **Validador transversal autocontido:** `benchmarks/lulaby-adr-tests/shared/verify_squad_g.py` (resolução estritamente relativa via `Path(__file__).resolve()`)
- **Veredito consolidado do Esquadrão G:** **CORROBORADO EM EXECUÇÃO LOCAL (`overall_ok = true`, código de saída `0`, `142/142` itens `pytest` determinísticos por rodada em dupla reexecução independente, `91` vetores empíricos de matriz de confusão revelando `25` Falsos Negativos e `13` Falsos Positivos reais, `0` violações de higiene Git ou autocontenção)**

---

## 1. Bloco de Marcação Epistêmica e Trilha Crítica de Auditoria

- **Premissa crítica submetida a teste:** Verificar independentemente se as três baterias adversariais do Esquadrão G (`a07_gittuf_witness_ntfs_fp_fn`, `a08_mergetree_skew_concurrency_fp_fn` e `a09_contracts_openapi_ffi_config_fp_fn`) executam binários, compiladores e motores reais sobre Windows 11 NTFS sem simulações artificiais, reproduzem deterministicamente (mesma entrada -> mesmo código de saída e mesma classificação) os Falsos Negativos (`FN`), Falsos Positivos (`FP`) e divergências de paridade reportados, registram versões exatas e latências em milissegundos, separam casos positivos (ataques/mutações quebradoras) e negativos (operações legítimas), e cumprem 100% de autocontenção na worktree (`0` caminhos absolutos fixos, `0` arquivos `.txt` fora de `.gitignore` e `0` binários vazados).
- **Fontes primárias recuperáveis na worktree:**
  - Baterias adversariais executáveis:
    - `benchmarks/lulaby-adr-tests/adversarial/a07_gittuf_witness_ntfs_fp_fn/test_adversarial.py`
    - `benchmarks/lulaby-adr-tests/adversarial/a08_mergetree_skew_concurrency_fp_fn/test_adversarial.py`
    - `benchmarks/lulaby-adr-tests/adversarial/a09_contracts_openapi_ffi_config_fp_fn/test_adversarial.py`
  - Relatórios técnicos e métricas estruturadas:
    - `benchmarks/lulaby-adr-tests/reports/adv-07-gittuf-witness-fp-fn.md` e `benchmarks/lulaby-adr-tests/metrics/adv-07-gittuf-witness-fp-fn.json`
    - `benchmarks/lulaby-adr-tests/reports/adv-08-mergetree-skew-fp-fn.md` e `benchmarks/lulaby-adr-tests/metrics/adv-08-mergetree-skew-fp-fn.json`
    - `benchmarks/lulaby-adr-tests/reports/adv-09-contracts-openapi-ffi-config-fp-fn.md` e `benchmarks/lulaby-adr-tests/metrics/adv-09-contracts-openapi-ffi-config-fp-fn.json`
  - Alvos sob auditoria somente leitura (mantidos 100% intactos):
    - `protocol/smard_gatekeeper.py`, `protocol/policy/smard_pr_gate.rego` e `protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`
    - `benchmarks/lulaby-adr-tests/suites/s07_pr_policy_opa_conftest_diffcover_osv/gate_helpers.py`
    - `benchmarks/lulaby-adr-tests/suites/s08_merge_skew_git_mergetree/merge_gate.py`
    - `benchmarks/lulaby-adr-tests/suites/s09_cross_lang_contracts_ffi_config/verify_{openapi,ffi,config}_contract.py`
    - Código-fonte oficial Go em `.bench-tools/s03/src/gittuf` e `.bench-tools/s03/src/witness`
  - Validador transversal: `benchmarks/lulaby-adr-tests/shared/verify_squad_g.py`
- **Estatuto das declarações:** **Medição direta** para latências em milissegundos, códigos de saída, resumos `SHA-256`, matrizes de confusão `(TP, TN, FP, FN)` e varreduras `git ls-files`; **Observação direta de conteúdo documentado** para a rastreabilidade de causa raiz linha a linha nos binários/módulos de código-fonte; **Dedução** para as implicações algorítmicas (como busca disjuntiva `OR` em `gittuf`/`witness` e truncamento Win32 de ponto final no NTFS); **Proposta** exclusivamente para as correções cirúrgicas recomendadas na Seção 6.
- **Autoridade da fonte:** Primária direta (execução real independente de subprocessos pelo Revisor Leader G sobre Windows 11 Build `10.0.26300` NTFS).
- **Modo inferencial e força de suporte:** Dedutivo e experimental adversarial controlado; força de suporte **muito alta**.
- **Corroboração independente:**
  1. Dupla reexecução consecutiva e independente via `benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe -m pytest` das três suítes (`6` sessões completas na bateria de paridade + reexecução pós-saneamento de `a07`, com `100%` de identidade nos códigos de saída, contagens e resultados individuais dos `142` itens `pytest`).
  2. **Corroboração cruzada inter-suítes e inter-esquadrões:** (a) o erro sintático `<!-- doc-audience: ai -->` na linha `1` de `protocol/policy/smard_pr_gate.rego` sob `opa.exe v1.23.0` (`rego_48` em `Adv09`) corrobora independentemente os achados equivalentes dos Esquadrões E e H; (b) a contaminação silenciosa de árvore por nomes reservados Win32 (`nul.py`) e ponto final NTFS (`audit_policy.json.`) em `Adv08` converge diretamente com a sensibilidade NTFS de `Adv07` e `Adv01`; (c) o descarte silencioso da Linha `1` de `requirements.txt` com `UTF-8 BOM` pelo `osv-scanner v2.7.1` combinado à omissão de `.txt`/`.toml`/`.json`/`.lock` em `smard_gatekeeper.audit_worktree_hygiene` (`bom_32`/`bom_33` em `Adv09`) foi confrontado diretamente contra `s07/scan_lockfile_hermetic` (`exit 2` em `< 1 ms`).
- **Tentativa de refutação e desvios corrigidos em tempo real pelo Revisor Leader G:**
  - Na primeira execução completa de `verify_squad_g.py`, todas as 3 baterias `pytest` passaram com determinismo 100% (`deterministic_pass = true`), porém o auditor **Refutou** a aprovação imediata de portabilidade por detectar vazamentos de caminhos absolutos da máquina local em artefatos documentais/telemetria:
    1. Em `a07/test_adversarial.py` (`linha 791` / `1367`) e `metrics/adv-07-gittuf-witness-fp-fn.json` (`5` linhas de `stderr_excerpt`), o log bruto do `witness.exe verify` estampava o caminho absoluto de `.tmp_runs` na máquina hospedeira ao serializar o JSON. Saneado imediatamente em `a07/test_adversarial.py` com normalização automática da raiz da worktree para `<worktree>` antes da gravação de `METRICS_PATH` e revalidado em execução real do `pytest`.
    2. Nos blocos finais de reprodução de `reports/adv-07-gittuf-witness-fp-fn.md`, `reports/adv-08-mergetree-skew-fp-fn.md` (incluindo exemplos literais nas linhas `109` e `153`) e `reports/adv-09-contracts-openapi-ffi-config-fp-fn.md`, havia caminhos absolutos fixos da máquina local. Todos foram convertidos para comandos PowerShell relativos à raiz da worktree (`.\benchmarks\lulaby-adr-tests\...`) e placeholders `<drive>:\...`, zerando `path_violations_squad_g` (`0` violações em todos os `11` arquivos visíveis ao Git, inclusive sob checagem estrita em `.py`, `.md` e `.json`).
- **Anomalias e limites de generalização observados:**
  - Em `Adv08`, os `8` defeitos reais reproduzidos contra `s08/merge_gate.py` (`4 FN` + `4 FP`) utilizam `@pytest.mark.xfail` sobre o contrato normativo (`9 passed, 8 xfailed, 0 failed, 0 xpassed`, `exit 0`); em `Adv07` (`28 passed`) e `Adv09` (`97 passed`), os testes validam diretamente a classificação empírica observada `(TP, TN, FP, FN)` e, no caso de `Adv09`, comprovam adicionalmente `FP = 0, FN = 0` (`34 TP, 14 TN`) no verificador endurecido de referência.
  - As medições de comportamento de caixa e truncamento de ponto final refletem especificamente o driver `NTFS` do Windows 11 Build `26300`; em `ext4` (Linux), `adv08_05` converte-se de sucesso mascarado em `FileNotFoundError` determinístico em produção.
- **Veredito técnico do auditor:** **Corroborado em execução local** para o determinismo, rigor empírico e autocontenção das três suítes (`Adv07`, `Adv08`, `Adv09`); **Refutado em execução local** para a hipótese de ausência de Falsos Negativos e Falsos Positivos nos alvos atuais sem aplicação dos endurecimentos demonstrados. *(O estado "confirmado/ratificado" pertence exclusivamente ao operador soberano.)*

---

## 2. Versões Exatas Verificadas e Reexecução Determinística Independente (`pytest` Duplo)

### 2.1 Inventário de Binários, Compiladores e Motores Executados (**Medição direta**)

| Ferramenta / Motor Real | Versão Exata Medida | Localização Relativa / Escopo | Resumo Criptográfico `SHA-256` (quando binário isolado) |
| :--- | :--- | :--- | :--- |
| `CPython` + `pytest` | `Python 3.14.7` • `pytest 9.2.0` | `.venv/Scripts/python.exe` (`Adv07`–`Adv09`) | Ambiente virtual isolado da benchmark |
| `Git for Windows` + `OpenSSH` | `git version 2.55.0.windows.4` • `OpenSSH_for_Windows_9.5p2` | Sistema (`Adv07`, `Adv08`, `Adv09`) | Assinaturas SSH `Ed25519` e `git merge-tree --write-tree` |
| `gittuf` | `gittuf version 0.18.0` (`46.899.712` bytes) | `.bench-tools/s03/gittuf.exe` (`Adv07`) | `de1e53c2d22a3177ebede3a829247bca1e469df89e8cc7c32a0bab677b677d23` |
| `in-toto/witness` | `witness v0.12.0-afeb5a1` (`75.069.952` bytes) | `.bench-tools/s03/witness.exe` (`Adv07`) | `af9e288041852c5ddb7d4565ea975d393bc693b63b4f95b2cc83590885285807` |
| `tufin/oasdiff` | `oasdiff version 1.41.0` | `.bench-tools/s09/oasdiff.exe` (`Adv09`) | `51c08378ab6c37f0fc6299c55d94091261a491b4083a6c8e921ce2733d5bf97a` |
| `Open Policy Agent (OPA)` | `Version: 1.23.0` | `.bench-tools/s07/opa.exe` (`Adv09`) | `ceac79fc9f9ee73a27429e8f291f8841d6638768db2e93be2bab277f5fdfaf1c` |
| `osv-scanner` (`osv-scalibr`) | `osv-scanner version: 2.7.1` (`scalibr 0.5.3`) | `.bench-tools/s07/osv-scanner.exe` (`Adv09`) | `7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800` |
| Compiladores FFI Poliglotas | `rustc 1.97.1` • `tsc 7.0.2` • `pyright 1.1.414` | Toolchain local (`Adv09` fronteira FFI) | Compilação e checagem estática real sobre `.rs`, `.d.ts` e `.pyi` |

### 2.2 Paridade de Dupla Reexecução Independente via `verify_squad_g.py` (**Medição direta**)

| Suíte Adversarial Auditada | Vetores Empíricos | Tentativa 1 (Código / Contagem / Latência Real) | Tentativa 2 (Código / Contagem / Latência Real) | Paridade Determinística (`1 == 2`) | Veredito do Auditor |
| :--- | :---: | :--- | :--- | :---: | :--- |
| **`a07_gittuf_witness_ntfs_fp_fn`** (`Adv07`) | `27` (`15` ataque + `12` legítimos) | `exit 0` • `28 passed, 0 failed` (`28` itens) • **`97.430,16 ms`** | `exit 0` • `28 passed, 0 failed` (`28` itens) • **`76.985,79 ms`** | **Sim** (`28/28` idênticos) | **APROVADA APÓS SANEAMENTO (Corroborado)** |
| **`a08_mergetree_skew_concurrency_fp_fn`** (`Adv08`) | `16` (`8` ataque + `8` legítimos) | `exit 0` • `9 passed, 8 xfailed, 0 failed` (`17` itens) • **`44.044,68 ms`** | `exit 0` • `9 passed, 8 xfailed, 0 failed` (`17` itens) • **`44.287,82 ms`** | **Sim** (`17/17` idênticos) | **APROVADA APÓS SANEAMENTO (Corroborado)** |
| **`a09_contracts_openapi_ffi_config_fp_fn`** (`Adv09`) | `48` (`34` ataque + `14` legítimos) × 2 motores | `exit 0` • `97 passed, 0 failed` (`97` itens) • **`20.756,79 ms`** | `exit 0` • `97 passed, 0 failed` (`97` itens) • **`18.969,74 ms`** | **Sim** (`97/97` idênticos) | **APROVADA APÓS SANEAMENTO (Corroborado)** |
| **TOTAL DO ESQUADRÃO G** | **`91` vetores únicos** | **`134 passed, 8 xfailed, 0 failed` (`162.231,63 ms`)** | **`134 passed, 8 xfailed, 0 failed` (`140.243,35 ms`)** | **100% Determinístico** | **`overall_ok = true` (`exit 0`)** |

---

## 3. Auditoria de Autocontenção 100% e Higiene Git

Varredura estrita executada por `benchmarks/lulaby-adr-tests/shared/verify_squad_g.py` sobre `git ls-files --cached --others --exclude-standard`:

- **Arquivos visíveis ao Git no Esquadrão G:** `11` arquivos (`shared/verify_squad_g.py`, este laudo `reports/leader-G-adversarial-audit.md`, os `3` arquivos `test_adversarial.py`, os `3` relatórios `reports/adv-07..09-*.md` e os `3` arquivos `metrics/adv-07..09-*.json`).
- **Caminhos absolutos externos ou fixos da própria worktree (`path_violations_squad_g`):** **`0` violações** em código, relatórios Markdown e métricas JSON (`synthetic_adversarial_literals_review = []`).
- **Arquivos `.txt` fora de `.gitignore`:** **`0` arquivos** no Esquadrão G e **`0` arquivos** em toda a árvore `benchmarks/lulaby-adr-tests/`.
- **Artefatos binários (`.exe`, `.dll`, `.pyd`, `.whl`, bytes nulos ou arquivos `> 1 MiB`) e diretórios ignoráveis (`node_modules`, `.bench-tools`, `.venv`, `target`, `__pycache__`, `.pytest_cache`, `.tmp_runs`) fora de `.gitignore`:** **`0` vazamentos** (`hygiene_issues_squad_g = []`, `hygiene_issues_bench_wide = []`).

---

## 4. Matriz Transversal Consolidada: Casos Positivos vs Negativos, Latências e Contagem FP/FN

*(Convenção uniforme no Esquadrão G: **Casos Positivos de Violação / Ataque** = mutações maliciosas, quebras de contrato ou estados corrompidos que o portão DEVE bloquear com `exit != 0` [`TP` se bloqueou, `FN` se aprovou silenciosamente]; **Casos Negativos / Legítimos** = mudanças benignas e retrocompatíveis que o portão DEVE aprovar com `exit == 0` [`TN` se aprovou, `FP` se bloqueou ou quebrou com exceção].)*

| Suíte / Subsuperfície Auditada | Total | Casos Ataque (`TP` + `FN`) | Casos Legítimos (`TN` + `FP`) | **`TP`** | **`TN`** | **`FP` (Falso Positivo)** | **`FN` (Falso Negativo)** | Faixa de Latência por Vetor (`ms`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`Adv07` — `gittuf v0.18.0` (NTFS + Políticas)** | `18` | `10` | `8` | `5` | `6` | **`2`** | **`5`** | `rsl`: `388,14–772,31 ms` • `verify`: `1.186,84–2.377,93 ms` |
| **`Adv07` — `in-toto/witness v0.12.0` (DSSE + Git)** | `9` | `5` | `4` | `2` | `2` | **`2`** | **`3`** | `run`: `135,88–264,38 ms` • `verify`: `52,43–121,56 ms` |
| **`Adv08` — `s08/merge_gate.py` (`git merge-tree`)** | `16` | `8` | `8` | `4` | `4` | **`4`** | **`4`** | `869,79–8.835,99 ms` por cenário Git completo |
| **`Adv09` — OpenAPI (`oasdiff v1.41.0`)** | `18` | `12` | `6` | `9` | `6` | `0` | **`3`** | `9,47–173,10 ms` |
| **`Adv09` — FFI Rust ↔ TS/Python (`rustc`/`tsc`/`pyright`)** | `7` | `6` | `1` | `3` | `0` | **`1`** | **`3`** | `1.096,83–4.402,36 ms` |
| **`Adv09` — Config ↔ Spec ↔ Docker (`8080 vs 8888`)** | `15` | `9` | `6` | `4` | `3` | **`3`** | **`5`** | `3,97–6,15 ms` |
| **`Adv09` — Lockfiles `UTF-8 BOM` (`s07` + `gatekeeper`)** | `7` | `7` | `0` | `5` | `0` | `0` | **`2`** | `0,48–1.742,62 ms` |
| **`Adv09` — Paridade `opa.exe` vs `smard_gatekeeper.py`** | `1` | `0` | `1` | `0` | `0` | **`1`** | `0` | `54,24 ms` |
| **TOTAL CONSOLIDADO (LINHA DE BASE)** | **`91`** | **`57`** | **`34`** | **`32`** | **`21`** | **`13`** (`FPR 38,24%`) | **`25`** (`FNR 43,86%`) | *(Precisão global `71,11%` • Recall `56,14%`)* |
| *(Referência Endurecida `Adv09` embutida)* | *(`48`)* | *(`34`)* | *(`14`)* | *(`34`)* | *(`14`)* | *(`0`)* | *(`0`)* | *(`0,81–2.542,25 ms` — `100%` Precisão/Recall)* |

---

## 5. Catálogo Consolidado dos `25` Falsos Negativos (`FN`) e `13` Falsos Positivos (`FP`)

### 5.1 Os `25` Falsos Negativos Reproduzidos (`exit 0` indevido em entradas quebradoras/maliciosas)

#### `Adv07` (`8 FN`: `5` em `gittuf v0.18.0` + `3` em `witness v0.12.0`)
1. **`G_ATK_06` (Blocklist ingênua de `s03` sem `file:*` residual — `verify_ms = 1.215,79 ms`):** agente sem permissão fora de `src/` cria `Makefile` e `pyproject.toml` na raiz; `verify.go:1138` trata `len(verifiers) == 0` como aprovado (`exit 0`).
2. **`G_ATK_07` (Bypass NTFS de caixa mista `.GitHub/Workflows/x.yml` na blocklist ingênua — `1.186,84 ms`):** `targets.go:445` usa `fnmatch` sensível à caixa (`flags=0`), não casa `file:.github/workflows/*` e materializa workflow real em `.github\workflows\x.yml` no NTFS (`exit 0`).
3. **`G_ATK_08` (Rollback silencioso via merge commit de 2 pais na allowlist endurecida — `1.351,67 ms`):** mesmo sob `file:src/*` + `file:*`, `agent-dev` cria merge commit `[c2_main, c1_ancestral]` apontando para `c1^{tree}`; `pkg/gitinterface/changes.go:38-46` compara apenas contra o último pai (`c1`) e retorna `nil, nil`, revertendo `.github/workflows/ci.yml` e `Makefile` com `exit 0`.
4. **`G_ATK_09` (Subpasta restrita `file:src/security/*` anulada por `OR` disjuntivo — `1.600,70 ms`):** mesmo posicionada antes de `file:src/*` via `reorder-rules`, `targets.go:103` fixa `Terminating: false` e `verify.go:1347-1356` aprova por disjunção (`OR`) quando `agent-dev` satisfaz `file:src/*` (`exit 0`).
5. **`G_ATK_10` (Escape por symlink Git modo `120000` dentro de `src/` — `1.190,41 ms`):** `src/ci_escape_link -> ../.github/workflows/ci.yml` passa com `exit 0` porque `changes.go:76` (`git diff-tree --name-only`) ignora modo `120000` e destino do link.
6. **`W_ATK_01` (Replay pós-`git commit --amend` na política de `s03` — `verify_ms = 65,25 ms`):** recibo válido do commit `C1` passa com `exit 0` em `C2` (`amend` com nova mensagem, mesmo `tree SHA`, novo `commit SHA`).
7. **`W_ATK_02` (Replay pós-mutação de código-fonte — `52,43 ms`):** adulterar `src/calc.py` (`return -999`) e commitar `C2` sem tocar `build/test-summary.json` continua aprovando em `witness verify -f build/test-summary.json` (`exit 0`).
8. **`W_ATK_03` (Busca disjuntiva `OR` entre `-f` e `-s` mesmo com `-a git` — `60,11 ms`):** `witness verify -f build/test-summary.json -s <novo_sha_amend>` aprova com `exit 0` porque `cmd/verify.go:182-209` (`VerifyWithSubjectDigests`) aceita a coleção assim que `-f` casa, ignorando a divergência de `-s`. *(Mitigado em `W_ATK_04`/`W_ATK_05` via política OPA Rego sobre `input.commithash` e `count(input.status) == 0`, ambos validados como `TP`).*

#### `Adv08` (`4 FN` em `suites/s08_merge_skew_git_mergetree/merge_gate.py`)
9. **`adv08_05_ntfs_case_mv_resource_path_fn` (`3.744,46 ms`):** `PR A` faz `git mv src/util_rules.json src/Util_Rules.json`; `PR B` lê `Path("src/util_rules.json")`. A estratégia `ort` funde num único caminho (`case_collisions = []`) e o NTFS mascara a leitura insensível à caixa (`PROMOTED`, `exit 0`), causando `FileNotFoundError` determinístico em Linux.
10. **`adv08_06_orphan_submodule_gitlink_fn` (`1.651,70 ms`):** entrada `160000 commit deadbeef... vendor/orphan_submod` sem `.gitmodules` passa por `_list_tree_paths` (`--name-only`) e é promovida em `main` (`exit 0`), quebrando clones recursivos.
11. **`adv08_07_win32_reserved_nul_unprotected_fn` (`1.655,74 ms`):** `src/nul.py` (`core.protectNTFS=false`) não é filtrado por nomes reservados Win32 e entra em `main` (`exit 0`), bloqueando clones padrão no Windows (`core.protectNTFS=true`).
12. **`adv08_08_ntfs_trailing_dot_corruption_fn` (`1.708,23 ms`):** `src/audit_policy.json.` escapa de `.casefold()`, retorna `PROMOTED` (`exit 0`) e corrompe imediatamente o checkout principal ao ser truncado pelo Win32 (`D src/audit_policy.json.` / `?? src/audit_policy.json`).

#### `Adv09` (`13 FN` em OpenAPI, FFI, Config `8080 vs 8888` e Lockfiles `UTF-8 BOM`)
13. **`oas_06_remove_resp_200_enum_val` (`123,48 ms`):** remoção de `'cancelled'` do `enum` de resposta `200` passa em `oasdiff breaking` (`exit 0`), quebrando SDKs tipados gerados.
14. **`oas_09_remove_deprecated_endpoint_no_sunset` (`111,61 ms`):** exclusão imediata de rota marcada com `deprecated: true` sem `x-sunset` passa com `exit 0`.
15. **`oas_10_server_url_port_8888_to_8080` (`139,14 ms`):** troca de porta `8888 -> 8080` em `servers[0].url` do OpenAPI é ignorada pelo `oasdiff breaking` (`exit 0`).
16. **`ffi_15_pub_extern_c_fn_untracked` (`2.033,59 ms`):** `#[no_mangle] pub extern "C" fn raw_port() -> u32` omitida de `.pyi`/`.d.ts` escapa de `FN_RE` (`exit 0`).
17. **`ffi_16_pub_unsafe_fn_untracked` (`2.284,82 ms`):** `pub unsafe fn unchecked_decode(...)` omitida dos stubs escapa de `FN_RE` (`exit 0`).
18. **`ffi_17_pub_enum_untracked` (`1.695,27 ms`):** `#[repr(C)] pub enum WireStatus` omitida dos stubs é ignorada por `parse_rust_ffi_contract` (`exit 0`).
19. **`cfg_20_compose_searxng_port_8080_interp` (`4,76 ms`):** `${SEARXNG_PORT:-8080}:8080` em `docker-compose.yml` contra `APP_PORT=8888` passa sem alerta porque `SEARXNG_PORT` não consta em `schema_defaults` (`exit 0`).
20. **`cfg_21_compose_inline_flow_ip_127_8080_8888` (`5,28 ms`):** lista inline YAML `ports: ["127.0.0.1:8080:8888", ...]` é ignorada por `if stripped == "ports:":` (`exit 0`).
21. **`cfg_22_compose_block_ip_127_8080_8888` (`5,40 ms`):** mapeamento com IP `- "127.0.0.1:8080:8888"` escapa de `COMPOSE_PORT_PAIR_RE` de 2 campos (`exit 0`).
22. **`cfg_23_compose_proto_suffix_8080_8888_tcp` (`4,97 ms`):** sufixo de protocolo `- "8080:8888/tcp"` escapa de `COMPOSE_PORT_PAIR_RE` (`exit 0`).
23. **`cfg_27_spec_md_utf8_bom_unflagged` (`4,47 ms`):** `SPEC.md` com `UTF-8 BOM` é decodificado com `utf-8-sig` silenciosamente sem acionar `utf8_bom_present` (`exit 0`).
24. **`bom_32_gatekeeper_worktree_requirements_bom` (`1.742,62 ms`):** evasão dupla crítica — `smard_gatekeeper.audit_worktree_hygiene` aprova `requirements.txt` com `\xef\xbb\xbfrequests==2.19.0` na Linha 1 (`exit 0`) e o `osv-scanner v2.7.1` descarta silenciosamente a Linha 1 reportando `0` CVEs (`exit 0`) em vez das `10` CVEs reais!
25. **`bom_33_gatekeeper_worktree_manifests_bom` (`91,89 ms`):** `audit_worktree_hygiene` aprova `UTF-8 BOM` em `pyproject.toml`, `package-lock.json` e `Cargo.lock` (`exit 0`), quebrando `tomllib.loads` e `osv-scanner` (`exit 127`).

---

### 5.2 Os `13` Falsos Positivos Reproduzidos (Bloqueio ou Crash em Entradas 100% Legítimas)

#### `Adv07` (`4 FP`: `2` em `gittuf v0.18.0` + `2` em `witness v0.12.0`) *(Nota: subpastas profundas `src/domain/sub/deep/mod.py` sob `file:src/*` foram corroboradas como `TN` `exit 0` em `G_LEG_01`!)*
1. **`G_LEG_02_globstar_rule_pattern_shallow_src_file` (`1.518,83 ms`):** usar `file:src/**/*` bloqueia arquivo raso legítimo `src/app.py` (`exit 1`) porque `danwakefield/fnmatch` exige duas barras literais `/` (enquanto `file:src/*` com `flags=0` cobre tanto `src/app.py` quanto subpastas profundas).
2. **`G_LEG_06_uppercase_SRC_mkdir_when_src_not_yet_tracked_default_ignorecase` (`2.377,93 ms`):** no Windows (`core.ignorecase=true` padrão), se `src/` ainda não existe no índice Git, `mkdir SRC` + `git add .` grava `SRC/bootstrap.py` em caixa alta e é bloqueado por `file:*` (`exit 1`).
3. **`W_LEG_02_idempotent_deterministic_rerun_without_cleaning_build_dir` (`71,60 ms`):** reexecutar `witness run` sem apagar `build/test-summary.json` **antes** do comando faz o atestador `product` omitir o arquivo inalterado de `subject[]`, falhando no `verify` (`exit 1`; mitigado em `W_LEG_04`).
4. **`W_LEG_03_windows_git_autocrlf_checkout_on_attested_artifact` (`72,44 ms`):** checkout com `core.autocrlf=true` converte `LF -> CRLF` em `build/test-summary.json` e invalida o `SHA-256` bruto no `witness verify -f` (`exit 1`).

#### `Adv08` (`4 FP` em `suites/s08_merge_skew_git_mergetree/merge_gate.py`)
5. **`adv08_13_docs_only_repo_pytest_exit5_fp` (`1.417,13 ms`):** repositório legítimo só de documentação (`.md`) é bloqueado com `FAILED_VERIFICATION` (`exit 1`) porque `pytest -q` retorna código `5` (`no tests collected`).
6. **`adv08_14_windows_cli_verify_cmd_backslash_fp` (`869,79 ms`):** `shlex.split(cmd)` (`posix=True`) consome as barras invertidas `\` de `--verify-cmd "<drive>:\...\python.exe -m pytest -q"` no Windows e aborta com `FileNotFoundError` não tratado.
7. **`adv08_15_primary_index_unrelated_staged_file_fp` (`1.629,06 ms`):** arquivo local não relacionado em `stage` na árvore principal faz `_promote_no_ff` lançar `RuntimeError` não tratado após `merge-tree` e `pytest` já terem aprovado o PR.
8. **`adv08_16_queue_poisoning_win32_nul_starves_legit_pr_fp` (`1.413,96 ms`):** `RuntimeError` não capturado em `worktree add` aborta `process_queue` antes de promover o PR legítimo seguinte, e `FileQueueLock` nunca recolhe lockfiles órfãos de `PID` morto (`exit 12`).

#### `Adv09` (`5 FP` em Config, FFI e Paridade `opa.exe`)
9. **`cfg_44_dotenv_quoted_values_with_comments` (`4,57 ms`):** `APP_PORT="8888" # HTTP port` em `.env.example` falha (`exit 1`) porque `parse_dotenv_file` não remove comentários inline após valores entre aspas.
10. **`cfg_45_compose_list_env_syntax_8888` (`3,97 ms`):** sintaxe oficial de lista `environment: [- APP_PORT=8888]` em `docker-compose.yml` falha (`exit 1`) em `COMPOSE_ENV_KV_RE`.
11. **`cfg_46_compose_inline_yaml_comments` (`5,23 ms`):** comentário inline após aspas `APP_PORT: "8888" # HTTP listener` em `docker-compose.yml` falha (`exit 1`).
12. **`ffi_47_rust_mut_param_modifier` (`1.158,18 ms`):** `pub fn encode_packet(mut packet: TelemetryPacket) -> u32` preserva ABI FFI idêntica, mas `parse_rust_ffi_contract` registra o nome `"mut packet"` e acusa deriva falsa (`exit 1`).
13. **`rego_48_smard_pr_gate_valid_doc_bundle` (`54,24 ms`):** pacote documental 100% válido passa em `smard_gatekeeper.py` (`exit 0`), mas falha em `opa.exe eval` sobre `protocol/policy/smard_pr_gate.rego` (`exit 1`, `rego_parse_error: unexpected lt token <!-- doc-audience: ai -->` na linha `1`).

---

## 6. Recomendações Cirúrgicas de Endurecimento (**Proposta** — Aguardando Autorização Soberana)

1. **Governança Criptográfica Git e Atestações (`gittuf` + `witness` + `smard_gatekeeper`):**
   - Manter `file:src/*` (nunca `file:src/**/*`) + catch-all `file:*` (`maintainer`), vedar commits de merge criados por agentes em branches de tarefa (`git rev-list --merges base..head == ""`) auditando sempre `git diff --name-status <first_parent> <head>`, segregar pastas sensíveis fora de `src/` (evitando o `OR` não-terminante de `gittuf`), rejeitar entradas modo `120000` (symlinks Git) e caminhos `SRC/` fora da caixa canônica;
   - No `witness v0.12.0`, limpar `build/` **antes** de `witness run -a git -a environment`, exigir política OPA Rego vinculando `input.commithash == HEAD_SHA` e `count(input.status) == 0`, e fixar `*.intoto.jsonl binary` / `eol=lf` em `.gitattributes`.
2. **Fila de Merge Efêmera (`s08/merge_gate.py`):**
   - Validar em memória (`git ls-tree -r -z`) antes da materialização: rejeitar nomes reservados Win32 (`CON/PRN/AUX/NUL/COM1..9/LPT1..9`), pontos/espaços finais no NTFS, submódulos órfãos `160000` sem `.gitmodules` e renomeações só de caixa contra referências residuais no diff; tratar `pytest` `rc == 5` em repositórios exclusivamente documentais, usar `shlex.split(cmd, posix=(os.name != "nt"))` na CLI, isolar falhas por PR em `process_queue` e recolher lockfiles com `PID` inexistente.
3. **Contratos Poliglotas, Lockfiles e Paridade Rego (`protocol/` + `s09/`):**
   - Substituir `<!-- doc-audience: ai -->` por `# doc-audience: ai` na Linha `1` de `protocol/policy/smard_pr_gate.rego` e bloquear `UTF-8 BOM` em todos os lockfiles/manifestos (`requirements*.txt`, `pyproject.toml`, `package-lock.json`, `Cargo.lock`, `SPEC.md`) dentro de `smard_gatekeeper.audit_worktree_hygiene` antes da chamada ao `osv-scanner`;
   - Incorporar em `s09/verify_{openapi,ffi,config}_contract.py` as guardas já validadas com `100%` de precisão e sensibilidade (`TP=34, TN=14, FP=0, FN=0`) em `a09/test_adversarial.py`.

---

## 7. Comando Portátil de Revalidação Completa do Esquadrão G

A partir da raiz da worktree:

```powershell
.\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe .\benchmarks\lulaby-adr-tests\shared\verify_squad_g.py
```

`nmem-skill-used: epistemic-marking`
