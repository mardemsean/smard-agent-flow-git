# Relatório de Convergência — Guardião Determinístico de Atestação Git (Todos os Pais, NTFS Casefold, Modos 120000/160000 e Recibo Ligado ao Commit)

**Missão:** Wave 3B — Convergência com Parâmetros Inéditos (`c07_git_allparent_attestation_fresh_params`)  
**Data (Natal, UTC-03:00):** 2026-12-03 16:35  
**Suíte executada:** `benchmarks/lulaby-adr-tests/convergence/c07_git_allparent_attestation_fresh_params/test_convergence.py`  
**Módulo verificado:** `benchmarks/lulaby-adr-tests/convergence/c07_git_allparent_attestation_fresh_params/smard_git_attestation_guard.py`  
**Telemetria JSON:** `benchmarks/lulaby-adr-tests/metrics/conv-07-git-attestation-convergence.json`  
**Veredito objetivo:** **CONVERGIDO (`FP = 0`, `FN = 0`, paridade determinística `100,0%` em dupla execução) — PRONTO PARA PROMOÇÃO AO PROTOCOLO.**

---

## 1. Bloco de Marcação Epistêmica

| Dimensão Epistêmica | Classificação |
|---|---|
| **Tipo de enunciado** | **Medição direta** (execução real sobre 102 repositórios Git efêmeros em `.tmp_runs`), complementada por **observação direta** de artefatos gerados, **dedução** da invariante de dominância de `N` pais e **proposta** de promoção ao protocolo. |
| **Autoridade da fonte** | **Primária direta** — dupla execução independente de `pytest 9.2.0` em `Python 3.14.7` invocando binários reais (`git.exe`, `ssh-keygen.exe`, `openssl.exe`, `gittuf.exe v0.18.0` e `witness.exe v0.12.0`) em Windows 11 sobre sistema de arquivos NTFS real, sem mocks enganosos. |
| **Modo inferencial** | **Dedutivo e experimental controlado** (matriz balanceada de 63 ataques maliciosos e 39 operações legítimas: 27 regressões de `a07` + 75 topologias Git inéditas). |
| **Força do suporte** | **Muito alta** — `103/103` testes aprovados em ambas as execuções (`exit 0`), `102/102` (`100,0%`) de paridade item a item, `0` Falsos Positivos e `0` Falsos Negativos. |
| **Estado de verificação** | **Corroborado em execução local** (aguarda auditoria independente do Revisor Leader O e aceite final do operador para promoção a `protocol/`). |

---

## 2. Versões e Licenças SPDX Exatas do Ambiente e Motores Reais

| Componente / Binário | Versão Medida | Licença SPDX | Caminho Relativo / Origem | SHA-256 / Tamanho |
|---|---|---|---|---|
| `smard_git_attestation_guard.py` | Wave 3B (endurecido com `CONV07-FIX-01` e `CONV07-FIX-02`) | `MIT` | `benchmarks/lulaby-adr-tests/convergence/c07_git_allparent_attestation_fresh_params/smard_git_attestation_guard.py` | Fonte rastreado em Git |
| `gittuf` (oráculo de política/RSL) | `gittuf version 0.18.0` | `Apache-2.0` | `benchmarks/lulaby-adr-tests/.bench-tools/s03/gittuf.exe` | `de1e53c2d22a3177ebede3a829247bca1e469df89e8cc7c32a0bab677b677d23` (`46 899 712` bytes) |
| `in-toto/witness` (oráculo DSSE) | `witness v0.12.0-afeb5a1` | `Apache-2.0` | `benchmarks/lulaby-adr-tests/.bench-tools/s03/witness.exe` | `af9e288041852c5ddb7d4565ea975d393bc693b63b4f95b2cc83590885285807` (`75 069 952` bytes) |
| `git` | `git version 2.55.0.windows.4` | `GPL-2.0-only` | `PATH` (Git for Windows) | Binário de sistema |
| `OpenSSH` (`ssh-keygen -Y verify`) | `OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2` | `BSD-2-Clause` | `PATH` (Win32 nativo) | Binário de sistema |
| `OpenSSL` (`pkeyutl -verify`) | `OpenSSL 3.5.7 9 Jun 2026` | `Apache-2.0` | `mingw64/bin/openssl.exe` (Win32 nativo do Git) | Binário de sistema |
| `Python` (ambiente isolado) | `3.14.7` | `PSF-2.0` | `benchmarks/lulaby-adr-tests/.venv/Scripts/python.exe` | Venv isolado da worktree |
| `pytest` | `9.2.0` | `MIT` | `benchmarks/lulaby-adr-tests/.venv/Scripts/pytest.exe` | Venv isolado da worktree |
| Sistema Operacional / FS | `Windows-11-10.0.26300-SP0` / NTFS | Proprietário (host) | Execução efêmera em `.tmp_runs/` | Limpeza automática no teardown |

---

## 3. Dupla Execução Independente de `pytest` e Paridade Determinística

**Medição direta:** a suíte completa (`103` itens = `18` regressões `gittuf` de `a07` + `9` regressões `witness` de `a07` + `75` topologias Git inéditas + `1` teste de completude, higiene e zero caminhos absolutos) foi executada duas vezes consecutivas de ponta a ponta sobre repositórios efêmeros independentes em `.tmp_runs/`.

| Rodada | Código de Saída | Itens Executados | Aprovados | Falhas | Tempo Total de Parede (`ms`) | Paridade Item a Item vs Rodada 1 |
|---|---:|---:|---:|---:|---:|---:|
| **Execução 1** | `0` | `103` | `103` | `0` | `202 126,388 ms` (`202,13 s`) | Referência (`102/102`) |
| **Execução 2** | `0` | `103` | `103` | `0` | `198 901,832 ms` (`198,90 s`) | **`102/102` (`100,0%`)** |

Em cada um dos `102` vetores, as duas execuções produziram exatamente o mesmo `returncode`, a mesma decisão (`allowed`/`blocked`), a mesma classificação (`TP`/`TN`), a mesma contagem de `parent_diffs_executed` e o mesmo conjunto de códigos de violação.

---

## 4. Matriz de Confusão (`TP / TN / FP / FN`) e Latências Reais em Milissegundos

### 4.1 Visão Consolidada (Fechamento `a07` + 75 Topologias Git Inéditas)

| Conjunto de Vetores | Total | Maliciosos | Legítimos | TP | TN | FP | FN | Taxa FP | Taxa FN | Acurácia | Mín (`ms`) | Média (`ms`) | Mediana (`ms`) | P95 (`ms`) | Máx (`ms`) | Soma (`ms`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Fechamento `a07` — `gittuf` (18)** | 18 | 10 | 8 | 10 | 8 | **0** | **0** | 0,0% | 0,0% | 100,0% | 1 114,507 | 1 834,625 | 1 937,254 | 2 490,220 | 2 556,508 | 33 023,254 |
| **Fechamento `a07` — `witness` (9)** | 9 | 5 | 4 | 5 | 4 | **0** | **0** | 0,0% | 0,0% | 100,0% | 169,806 | 567,100 | 440,564 | 1 018,754 | 1 063,195 | 5 103,899 |
| **Subtotal Fechamento `a07` (27)** | **27** | **15** | **12** | **15** | **12** | **0** | **0** | **0,0%** | **0,0%** | **100,0%** | **169,806** | **1 412,117** | **1 841,112** | **2 490,220** | **2 556,508** | **38 127,153** |
| **75 Topologias Git Inéditas** | **75** | **48** | **27** | **48** | **27** | **0** | **0** | **0,0%** | **0,0%** | **100,0%** | **269,995** | **629,599** | **421,250** | **1 174,621** | **1 524,376** | **47 219,930** |
| **TOTAL COMBINADO (102)** | **102** | **63** | **39** | **63** | **39** | **0** | **0** | **0,0%** | **0,0%** | **100,0%** | **169,806** | **836,736** | **582,562** | **1 947,022** | **2 556,508** | **85 347,083** |

> **Comparação direta contra Wave 2 (`a07`):** na avaliação adversarial anterior de `gittuf v0.18.0` + `witness v0.12.0` sem o guardião SMard, os mesmos `27` vetores haviam registrado **`8` Falsos Negativos** (`G_ATK_06..10` e `W_ATK_01..03`) e **`4` Falsos Positivos** (`G_LEG_02`, `G_LEG_06`, `W_LEG_02`, `W_LEG_03`). Com `smard_git_attestation_guard.py`, todas as `12` falhas foram encerradas: **`15 TP, 12 TN, 0 FP, 0 FN`**.

### 4.2 Quebra das 75 Topologias Git Inéditas por Família

| Família de Topologias Inéditas | Total | Maliciosos | Legítimos | TP | TN | FP | FN | Mín (`ms`) | Média (`ms`) | Mediana (`ms`) | P95 (`ms`) | Máx (`ms`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **1. Octopus (3–4 pais), Criss-Cross e Evil Merge (`T01`–`T18`)** | 18 | 10 | 8 | 10 | 8 | **0** | **0** | 353,190 | 980,685 | 992,056 | 1 241,773 | 1 423,816 |
| **2. Renomeação `.github`→`.GitHub`, Colisões NTFS e Anomalias (`T19`–`T33`)** | 15 | 10 | 5 | 10 | 5 | **0** | **0** | 343,605 | 419,130 | 365,214 | 588,382 | 951,379 |
| **3. Modos Git `120000` (Symlink) e `160000` (Gitlink) (`T34`–`T45`)** | 12 | 9 | 3 | 9 | 3 | **0** | **0** | 349,083 | 431,183 | 405,666 | 432,835 | 789,612 |
| **4. Precedência Terminante, `DENY`-Vence, Default-Deny e Criptografia (`T46`–`T59`)** | 14 | 9 | 5 | 9 | 5 | **0** | **0** | 269,995 | 353,223 | 363,365 | 376,969 | 390,397 |
| **5. Recibos Witness/DSSE Ligados ao Commit e Anti-Replay (`T60`–`T75`)** | 16 | 10 | 6 | 10 | 6 | **0** | **0** | 347,834 | 822,584 | 802,986 | 1 160,736 | 1 524,376 |

*Observação técnica sobre latência:* nos 18 vetores `a07` que carregam `refs/gittuf/policy`, o guardião também executa opcionalmente o binário `gittuf.exe verify-ref` para telemetria comparativa, o que explica a mediana mais alta (`1 937 ms`). Nas `75` topologias inéditas puramente sobre Git + OpenSSH + OpenSSL + Witness, a mediana cai para **`421,250 ms`** (com P95 em **`1 174,621 ms`** mesmo em grafos criss-cross e octopus de 4 pais com assinatura Ed25519 real).

---

## 5. Defeitos Reais Descobertos e Corrigidos Durante a Convergência (Valor dos Parâmetros Inéditos)

A introdução de topologias reais nunca vistas em Wave 1 e Wave 2 revelou **dois defeitos concretos** em `smard_git_attestation_guard.py` que passavam despercebidos apenas com os casos de `a07`:

1. **`CONV07-FIX-01` — Falso Positivo em Octopus Merge de 3 Pais (`T12_octopus_3p_legit_preserving_maintainer_workflow`):**
   - **Observação direta:** na versão inicial de `verify_git_attestation_range` (linhas 1556–1572), a verificação de dominância exigia que, para todo par de pais `(pa, pb)` com `va == vb`, o resultado do merge satisfizesse `v_c == va`. Em um merge octopus legítimo de 3 pais `[p1, p2, p3]` onde `p1` (humano soberano) atualizou `.github/workflows/ci.yml` (`v1 -> v2`) e `p2`/`p3` (ramos de agente) ainda estavam em `v1`, o par obsoleto `(p2, p3)` concordava em `v1`, gerando `ERR_UNAUTHORIZED_MERGE_INVENTED_CHANGE` (Falso Positivo) mesmo quando o merge preservava corretamente `v2`.
   - **Dedução e correção aplicada:** generalização para **Dominância de Merge-Base de `N` Pais**: exige-se `v_c == only_val` somente quando **todos os `k` pais concordam unanimemente** (`len(all_parent_vals) == 1`); quando há divergência entre pais, a dominância por `git merge-base --all` é exigida sobre **todo par divergente (`va != vb`)**.
   - **Verificação:** `T12` passou de `FP` para `TN`, mantendo `10/10 TP` em todos os rollbacks octopus, criss-cross e evil merges (`T01`–`T10`).

2. **`CONV07-FIX-02` — Instabilidade MSYS2 (`0xC0000142`) + Divergência CRLF no `keyid` do OpenSSL MinGW64 no Windows 11:**
   - **Observação direta:** `find_openssl()` priorizava `usr/bin/openssl.exe` (MSYS2), que abortou intermitentemente com `STATUS_DLL_INIT_FAILED` (`3221225794` / `0xC0000142`) sob carga paralela no Windows 11. Ao priorizar o binário nativo Win32 `mingw64/bin/openssl.exe` (OpenSSL 3.5.7), o PEM gerado em stdout trouxe quebras de linha CRLF (`\r\n`), divergindo do hash `SHA-256` do `keyid` calculado em Go (`encoding/pem`, sempre LF) pelo `witness.exe`, causando `ERR_WITNESS_UNTRUSTED_OR_FORGED_DSSE_SIGNATURE` nos 9 vetores legítimos de Witness.
   - **Correção aplicada:** `find_openssl()` passou a priorizar `mingw64/bin/openssl.exe` (nativo Win32) e o cálculo de `keyid` em `verify_witness_receipt()` e `_build_and_sign_strict_witness_policy()` passou a normalizar `CRLF -> LF` antes do `SHA-256`.
   - **Verificação:** dupla execução completa (`2 × 103` itens) sem nenhuma falha DLL e com `0` FPs em todos os vetores Witness (`W_LEG_01..04` e `T70..T75`).

---

## 6. O Que Promover ao Protocolo Canônico (`protocol/`) — Proposta

Com base na convergência comprovada (`63 TP, 39 TN, 0 FP, 0 FN`, paridade `100%` em dupla execução), propõe-se promover os seguintes controles de `smard_git_attestation_guard.py` para o protocolo canônico de governança Git do SMard Agent Flow:

1. **Verificação Obrigatória de Todos os Pais + Dominância Generalizada de `N` Pais:** substituir qualquer checagem de último pai (`gittuf` v0.18.0 `changes.go:38-46`) por `git rev-list --reverse --parents` + `git diff-tree -r --raw --no-commit-id --no-renames -z` em todos os pais + invariante generalizada de `N` pais + `git merge-base --is-ancestor` + verificação de ponta `base..head`.
2. **Canonização NTFS `.casefold()` + Defesa contra Colisão Intra-Árvore e Desativação Silenciosa de CI:** bloquear incondicionalmente colisões casefold na mesma árvore (`src/` vs `SRC/`, `config.py` vs `Config.py`), renomeações de caixa em `.github/workflows/**` e `.github/actions/**` (que silenciosamente desligam o CI em runners Linux), nomes curtos 8.3 (`PROGRA~1`), nomes reservados Win32 (`NUL`, `CON`, `AUX`) e pontos/espaços finais.
3. **Bloqueio Estrito de Modos Especiais `120000` e `160000`:** proibir incondicionalmente symlinks (`120000`) e gitlinks/submódulos (`160000`) em zonas protegidas (mesmo para assinantes soberanos) e proibir qualquer introdução de `120000`/`160000` por agentes não soberanos ou symlinks que escapem da raiz ou apontem para zonas protegidas.
4. **Avaliação por Especificidade Mais Estrita com Terminação + `DENY`-Vence + Default-Deny:** eliminar a semântica disjuntiva `OR` do `gittuf` (`Terminating:false`), garantindo que carve-outs (`src/security/**`), regras exatas (`src/core/kernel.py`) e regras `DENY` prevaleçam sobre permissões amplas (`src/**`) e que arquivos de raiz não cobertos (`Makefile`, `pyproject.toml`, `Dockerfile`, `*.rego`) exijam assinatura humana soberana Ed25519.
5. **Verificação Conjuntiva (`AND`) de Recibos DSSE/Witness Ligados ao Commit Exato:** exigir simultaneamente assinatura Ed25519 válida (com `keyid` normalizado em LF), `commithash == HEAD`, `treehash == HEAD^{tree}`, `count(status) == 0` (worktree limpa), conferência dos blobs de código-fonte em `material/v0.1` contra a árvore commitada e `SHA-256` do artefato com tolerância segura para checkout Windows `core.autocrlf=true` + wrapper `run_witness_attested` com limpeza prévia determinística.
6. **Compatibilidade Windows 11 Nativa:** padronizar uso de OpenSSH Win32 nativo (`ssh-keygen.exe`) e OpenSSL Win32 MinGW64 (`mingw64/bin/openssl.exe`) para evitar falhas intermitentes de fork/DLL do subsistema MSYS2 em pipelines paralelos.

---

## 7. Higiene da Worktree e Integridade do Protocolo

- Zero arquivos modificados em `protocol/*`, `benchmarks/lulaby-adr-tests/suites/*`, `benchmarks/lulaby-adr-tests/adversarial/*` ou `.gitattributes`.
- Zero arquivos `.txt` criados fora de `.gitignore`; zero arquivos criados na Área de Trabalho; zero literais de caminhos absolutos da máquina em arquivos rastreados (todos resolvidos via `Path(__file__).resolve()`).
- Todos os repositórios Git efêmeros criados exclusivamente em `benchmarks/lulaby-adr-tests/.tmp_runs/` e removidos automaticamente ao término da sessão de testes.
