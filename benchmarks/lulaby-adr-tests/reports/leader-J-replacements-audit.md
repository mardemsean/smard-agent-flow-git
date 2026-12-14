# Laudo de Auditoria Independente — Revisor Leader J (Esquadrão 3:1 sobre Rep04, Rep05 e Rep06)

- **Identificador da auditoria:** `leader-J-replacements-audit` (Wave 3A — Avaliação Empírica de Substitutos no Windows 11)
- **Data e horário local da validação independente (Natal, UTC-03:00):** `2026-12-03 16:22:10 -03:00`
- **Branch auditado:** `smard-agent-flow-lulaby-adr-tests` (base `benchmarks/lulaby-adr-tests/`)
- **Ambiente verificado:** Windows 11 (`10.0.26300`, NTFS), `CPython 3.14.7`, `pytest 9.2.0`, PowerShell `7.6.10`
- **Validador cruzado autocontido:** [verify_squad_j.py](../shared/verify_squad_j.py)
- **Veredito consolidado do Esquadrão J:** **APROVADO (3/3 suítes aprovadas com paridade 100% em dupla execução independente, 0 falhas de higiene Git, 0 vazamentos de caminhos externos e `protocol/*` intacto com `-VerifyOnly` = `exit 0`).**

---

## 1. Bloco de Marcação Epistêmica

| Categoria Epistêmica | Afirmação | Autoridade da Fonte | Modo Inferencial | Força de Suporte | Estado de Verificação |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Medição direta** | A reexecução independente em dupla rodada via `shared/verify_squad_j.py` (`exit 0`, `overall_ok = true`) aprovou **87/87 testes `pytest` por rodada (174/174 no total)** nas 3 suítes do Esquadrão J com **100% de paridade item a item** entre Rodada 1 e Rodada 2: `Rep04` (`8/8` em `150.061,26 ms` e `129.807,11 ms`), `Rep05` (`6/6` em `173.438,90 ms` e `169.161,75 ms`) e `Rep06` (`73/73` em `111.984,17 ms` e `115.864,91 ms`). | Execução independente direta pelo Revisor Leader J em `benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe` (registro consolidado em `.tmp_runs/leader_j_verify_result.json`). | Experimental reproduzido (dupla execução consecutiva sem mocks). | Muito Alta. | **Verificado** |
| **Medição direta** | `pwsh -NoProfile -File protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` retornou **`exit 0`** (`OK_PROTOCOL_DIGESTS_VERIFIED`) e `git diff --name-only` sobre `protocol`, `benchmarks/lulaby-adr-tests/suites`, `benchmarks/lulaby-adr-tests/adversarial` e `.gitattributes` retornou vazio (`0` arquivos modificados). | Execução direta do verificador criptográfico oficial do protocolo e do Git local. | Direto. | Muito Alta. | **Verificado** |
| **Medição direta** | A auditoria pós-execução do `verify_squad_j.py` sobre todos os arquivos visíveis ao Git no Esquadrão J e na bancada inteira registrou: `0` arquivos `.txt`, `0` binários ou pastas proibidas fora de `.gitignore`, `0` caminhos absolutos externos ou fixos da máquina (`path_violations_squad_j = []`), `0` usos de `unittest.mock`/`MagicMock`/`pytest_mock`, e `content_audit.ok = true` nos 3 relatórios. | Varredura estática via `git ls-files --cached --others --exclude-standard` + regex de caminhos/mocks em `shared/verify_squad_j.py`. | Direto. | Muito Alta. | **Verificado** |
| **Observação direta** | Durante a supervisão em tempo real, o `verify_squad_j.py` detectou inicialmente um vazamento transitório de caminho temporário do `pytest` em `metrics/rep-04-traceability-shootout.json` (`15:45:37`); o executor `Rep04` corrigiu o sanitizador `_sanitize_common` em `test_replacement.py` (`15:57:56`), zerando o achado. O Revisor Leader J também ampliou `extract_winner_summary` em `shared/verify_squad_j.py` para capturar `decision_verdict` (`Rep05`) e `architectural_decision_verdicts` (`Rep06`). | Inspeção direta das sondagens de supervisão em tempo real e diff de `shared/verify_squad_j.py`. | Observação direta. | Muito Alta. | **Verificado** |
| **Dedução** | Nenhum motor monolítico externo avaliado no Esquadrão J resolve sozinho todas as invariantes determinísticas do protocolo no Windows 11 NTFS (`UTF-8 BOM`, `CRLF`, nomes reservados `CON`/`NUL`, fluxos alternativos `:stream`, *case-folding*, PowerShell 7 e merges multi-pai); a estratégia tecnicamente ótima é **compor** nos domínios de rastreabilidade (`Rep04`) e âncoras AST (`Rep05`), **substituir** `gittuf` por assinatura SSH nativa + guarda multi-pai no Plano A (`Rep06`), e **manter com guarda endurecida** o `witness` para recibos de execução viva (`Rep06` Plano B). | Síntese dedutiva dos resultados empíricos verificados em `Rep04`, `Rep05` e `Rep06`. | Dedutivo. | Muito Alta. | **Verificado** |
| **Proposta** | Promover ao protocolo (mediante ratificação explícita do operador soberano) o trio vencedor validado pelo Esquadrão J: (1) `throughline 6.1.0` + `verify_bridge_coverage` (`Rep04`), (2) Motor Composto Poliglota de Âncoras AST v3 com promoção das 2 correções de `canonical_python_ast_v3` em `protocol/smard_gatekeeper.py` (`Rep05`), e (3) Git Native SSH Signing + Gate Determinístico Multi-Pai substituindo `gittuf` + `witness v0.12.0` endurecido para execução viva (`Rep06`). | Consolidação arquitetural dos 3 laudos do Esquadrão J. | Prescritivo / arquitetural. | Muito Alta. | **Proposto (aguarda aprovação do operador)** |

---

## 2. Resultado da Reexecução Independente (`verify_squad_j.py` — Dupla Rodada `pytest`)

| Suíte | Relatório / Métrica | Mocks | Conteúdo (`ms`, SPDX, Epistêmico, +/-) | Rodada 1 (`pytest -v`) | Rodada 2 (`pytest -v`) | Paridade Item a Item | Veredito do Líder J |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Rep04** (`r04_traceability_strictdoc_oft_mantra`) | [rep-04-traceability-shootout.md](./rep-04-traceability-shootout.md) / [JSON](../metrics/rep-04-traceability-shootout.json) | `0` | **OK** (`0` desvios) | `8 passed`, `rc=0`, `150.061,26 ms` | `8 passed`, `rc=0`, `129.807,11 ms` | **100%** (`8/8`) | **APROVADA** |
| **Rep05** (`r05_ast_anchor_astgrep_libcst_vs_docguard`) | [rep-05-ast-anchor-shootout.md](./rep-05-ast-anchor-shootout.md) / [JSON](../metrics/rep-05-ast-anchor-shootout.json) | `0` | **OK** (`0` desvios) | `6 passed`, `rc=0`, `173.438,90 ms` | `6 passed`, `rc=0`, `169.161,75 ms` | **100%** (`6/6`) | **APROVADA** |
| **Rep06** (`r06_git_attestation_ssh_cosign_vs_gittuf`) | [rep-06-git-attestation-shootout.md](./rep-06-git-attestation-shootout.md) / [JSON](../metrics/rep-06-git-attestation-shootout.json) | `0` | **OK** (`0` desvios) | `73 passed`, `rc=0`, `111.984,17 ms` | `73 passed`, `rc=0`, `115.864,91 ms` | **100%** (`73/73`) | **APROVADA** |
| **Total Esquadrão J** | **3 relatórios `.md` + 3 métricas `.json`** | **`0`** | **3/3 OK** | **`87 passed`** (`435.484,33 ms`) | **`87 passed`** (`414.833,77 ms`) | **100%** (`87/87`) | **3/3 APROVADAS** |

---

## 3. Auditoria de Higiene Git, Autocontenção e Integridade do Protocolo

1. **Integridade do protocolo congelado (`-VerifyOnly`):**
   - Comando executado: `pwsh -NoProfile -File protocol/Sign-SmardDeterministicProtocol.ps1 -VerifyOnly`
   - Resultado: `exit 0` (`OK_PROTOCOL_DIGESTS_VERIFIED: Todos os 4 alvos, codificacoes/EOL e invariantes da maquina de estados conferem exatamente com RATIFICATION-RECEIPT-PROTOCOL-v1.0.md.`).
   - Caminhos congelados (`protocol/*`, `benchmarks/lulaby-adr-tests/suites/*`, `benchmarks/lulaby-adr-tests/adversarial/*`, `.gitattributes`): `0` arquivos alterados no `git diff --name-only`.
2. **Autocontenção (`Path(__file__).resolve()` e zero vazamentos de caminho):**
   - `path_violations_squad_j`: `0` violações nos 11 arquivos visíveis ao Git do Esquadrão J (e revalidado após a gravação deste laudo).
   - Intervenção observada durante a supervisão: o vazamento inicial de diretório temporário do `pytest` em `metrics/rep-04-traceability-shootout.json` foi resolvido pelo sanitizador `_sanitize_common` antes da conclusão do `Rep04`, e não recorreu nas duas rodadas independentes do Líder J.
3. **Higiene Git pós-`pytest`:**
   - `hygiene_issues_squad_j`: `0` problemas.
   - `hygiene_issues_bench_wide`: `0` problemas.
   - Zero arquivos `.txt`, zero binários (`.exe`, `.dll`, `.whl`, `.jar`, `.zip` etc.) fora de `.gitignore` (todos isolados em `.bench-tools/r04`, `.bench-tools/r05` e `.bench-tools/r06`), zero arquivos > 1 MiB visíveis ao Git, zero itens criados na Área de Trabalho.
4. **Atualização do validador `shared/verify_squad_j.py`:**
   - Adicionadas as chaves `decision_verdict` e `architectural_decision_verdicts` em `extract_winner_summary()` para consolidar automaticamente os vereditos estruturados das 3 suítes (`Rep04`, `Rep05` e `Rep06`) no JSON do validador.

---

## 4. Síntese Comparativa dos Vencedores e Recomendações de Promoção ao Protocolo

| Suíte | Decisão Objetiva | Vencedor Validado (Licença SPDX) | Placar Empírico (`TP/TN/FP/FN`) e Latência | O que Substitui / Descarta | O que Promover ao `protocol/` |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **Rep04** (Rastreabilidade Bidirecional) | **COMPOR** | `throughline 6.1.0` (`Apache-2.0`) + `verify_bridge_coverage` sobre `protocol/smard_gatekeeper.py` | **12/12** (`5 TP, 7 TN, 0 FP, 0 FN`); média `137,734 ms`, mediana `5,349 ms` (6,6× mais rápido na média e 109× na mediana que o fallback endurecido `doc-lattice + tracey`) | Substitui a pilha bruta `doc-lattice 7.4.1` + `tracey 1.4.0` (`6/12`, compilação Rust+MinGW+Vite, deadlock de pipe); descarta `strictdoc 0.33.0` (`7/12`), `OpenFastTrace 4.12.1` (`8/12`, `GPL-3.0-only`, ignora `.ps1`), `doorstop 3.2` (`10/12`, `LGPL-3.0-only`, `1585 ms`), `reqstool 1.1.0` (`6/12`), `sphinx-codelinks 2.2.0` (`6/12`) e `mantra 0.9.0` (stub vazio para texto plano). | Subcomando determinístico `verify_bridge_coverage` em `protocol/smard_gatekeeper.py` (5 superfícies `.py/.ts/.rs/.ps1/.yml`, BOM/CRLF, bloqueio de órfão com saída `1`, guarda NTFS) + `throughline 6.1.0` com normalização de BOM em `throughline.toml`. |
| **Rep05** (Âncoras AST Poliglotas e Trava Doc↔Código) | **COMPOR** | `composite_polyglot_v3`: Python 3.14 `stdlib ast` v3 (`PSF-2.0/MIT`) + `ast-grep 0.51.3` (`MIT`) para TS/Rust + PowerShell `7.6.10` `[Language.Parser]::ParseInput` em lote (`MIT`) + `PyYAML 6.0.4` estrito (`MIT`) + guarda NTFS/prosa SHA-256 | Trilha A (40 casos poliglotas): **40/40** (`23 TP, 17 TN, 0 FP, 0 FN`, `F1 = 100%`, média `32,04 ms`, mediana `0,36 ms`). Trilha B (`Adv04`, 60 vetores Python 3.14): **60/60** (`28 TP, 32 TN, 0 FP, 0 FN`, média `0,3368 ms`). | Descarta `docguard 0.51.0` (`F1 = 30,30%` bruto / `48,65%` com wrapper, `~1500 ms`), `docsync 0.1.10` (`F1 = 51,06%`, `12 FP`), `LibCST 1.9.0` (`5 FP` mesmo canônico, `~10×` mais lento) e `ast-grep` isolado em Python/YAML/PS1. | Promover as 2 correções de `canonical_python_ast_v3` em `protocol/smard_gatekeeper.py` (equivalência de stub `...`/`pass` após docstring — fecha `hash_fp_08`; falha fechada em símbolo não qualificado ambíguo — fecha `hash_fn_09`) + composição `ast-grep 0.51.3` (TS/Rust) + lote `pwsh 7` (`.ps1`) + YAML estrito + ledger dual SHA-256 Doc↔Código. |
| **Rep06** (Governança Git e Atestação Offline) | **SUBSTITUIR** (Plano A) + **MANTER ENDURECIDO / COMPOR** (Plano B) | **Plano A:** `git_native_ssh_multiparent` (Git `2.55.0` + OpenSSH `9.5p2` nativos). **Plano B (execução viva):** `in-toto/witness v0.12.0` (`Apache-2.0`) + guarda endurecida. **Plano B (release SLSA estático):** `cosign v3.1.6` + `slsa-framework/verifier v0.1.2` (`Apache-2.0`). | **Plano A:** **12/12** (`7 TP, 5 TN, 0 FP, 0 FN`), verificação média `593,45 ms` (`3,13×`–`3,15×` mais rápido que `gittuf`, `0 MB` binário extra). **Plano B:** **8/8** (`5 TP, 3 TN, 0 FP, 0 FN`) em `90,55 ms` (`witness` endurecido) e `75,07 ms` (`cosign + slsa-verifier v0.1.2`). | Substitui `gittuf v0.18.0` (`44,73 MB` alpha; `4 FN` e `2 FP` irredutíveis, incluindo o FP inédito em `git merge --no-ff` legítimo); desqualifica `gitsign v0.18.0` (exige OIDC/Fulcio), `slsa-verifier v2.7.1` (arquivado em `2026-12-02` + acoplado ao Rekor) e `cosign` isolado (`4 FN` de replay). | Plano A: assinatura SSH nativa (`gpg.format=ssh`, `allowedSignersFile` com `namespaces="git"`, `gpg.ssh.program` para OpenSSH Win32 nativo, `core.longpaths=true`, verificação multi-pai via `git merge-tree --write-tree`, bloqueio `120000`/`160000`, *casefold deny-wins*). Plano B: `witness` com `-a environment -a git`, limpeza prévia de `build/`, política Rego de `commithash == HEAD` + worktree limpa e `.gitattributes binary`; `cosign + slsa-framework/verifier v0.1.2` (`dsseEnvelope` + `--require-signatures`) opcional para releases. |

---

## 5. Verificação de Reprodutibilidade

Comando único para reexecutar integralmente a auditoria independente do Esquadrão J a partir da raiz da worktree:

```powershell
& ".\benchmarks\lulaby-adr-tests\.venv\Scripts\python.exe" ".\benchmarks\lulaby-adr-tests\shared\verify_squad_j.py"
pwsh -NoProfile -File ".\protocol\Sign-SmardDeterministicProtocol.ps1" -VerifyOnly
```
