# Relatório Empírico — Suíte 03: Governança Criptográfica de Referências Git (`gittuf`) e Atestação de Execução (`in-toto/witness`) no Windows 11 (NTFS)

- **Identificador da suíte:** `s03_git_attestation_gittuf_witness`
- **Data e horário da medição (Natal, UTC-03:00):** `2026-12-03T09:00:54-03:00`
- **Ambiente medido:** Windows 11 (`Windows-11-10.0.26300-SP0`), sistema de arquivos NTFS, PowerShell `7.6.10`, Python `3.14.7`, `pytest 9.2.0`, `git version 2.55.0.windows.4`, `OpenSSH_for_Windows_9.5p2 (LibreSSL 3.8.2)`.
- **Script reproduzível:** `benchmarks/lulaby-adr-tests/suites/s03_git_attestation_gittuf_witness/test_suite.py`
- **Métricas estruturadas:** `benchmarks/lulaby-adr-tests/metrics/03-gittuf-and-witness.json`

---

## 1. Binários Isolados e Proveniência Criptográfica

Os binários oficiais foram baixados exclusivamente no diretório local ignorado pelo Git (`benchmarks/lulaby-adr-tests/.bench-tools/s03/`), sem instalação global e sem criação de artefatos fora da worktree:

| Ferramenta | Versão reportada pelo binário | Caminho relativo à pasta de benchmark | Tamanho (bytes) | Resumo criptográfico SHA-256 | Estado epistêmico |
| :--- | :--- | :--- | ---: | :--- | :--- |
| `gittuf` | `gittuf version 0.18.0` | `.bench-tools/s03/gittuf.exe` | `46.899.712` | `de1e53c2d22a3177ebede3a829247bca1e469df89e8cc7c32a0bab677b677d23` | Medição direta — Corroborado em execução local |
| `witness` | `witness v0.12.0-afeb5a1` | `.bench-tools/s03/witness.exe` | `75.069.952` | `af9e288041852c5ddb7d4565ea975d393bc693b63b4f95b2cc83590885285807` | Medição direta — Corroborado em execução local |

---

## 2. Sumário Executivo e Trilha Epistêmica

- **Premissa crítica avaliada:** decisões arquiteturais que delegam código a agentes autônomos podem impedir autoaprovação, adulteração de fluxos de integração contínua (`.github/workflows/*`) e falsificação de recibos de testes locais combinando `gittuf >= v0.18.0` (políticas TUF em `refs/gittuf/policy` + Reference State Log) e `in-toto/witness v0.12.0` (envelopes DSSE assinados + políticas Rego).
- **Fonte primária recuperável:** binários oficiais `gittuf v0.18.0` e `in-toto/witness v0.12.0`, código-fonte oficial das tags correspondentes (`gittuf/internal/tuf/v02/targets.go:442-450` e `gittuf/internal/policy/verify.go:1123-1358`) e execução empírica automatizada em `test_suite.py` (`11` cenários executados em diretórios temporários isolados sobre NTFS, tempo total `94.214,60 ms`).
- **Corroboração independente:** ambos os binários bloquearam deterministicamente edições diretas em `.github/workflows/ci.yml`, tentativas de autoaprovação na política `targets`, recibos `.intoto.jsonl` assinados por chave local do agente, adulteração de resumo criptográfico no envelope DSSE, violação de comando na política Rego e deriva de bytes por UTF-8 com BOM + CRLF.
- **Tentativa de refutação e anomalia crítica descoberta no Windows 11 (NTFS):** a proteção ingênua baseada apenas em lista de bloqueio em caixa baixa (`--rule-pattern file:.github/workflows/*`) foi **refutada em execução local** quando o agente desativa a normalização local de caixa do índice Git (`git config --local core.ignorecase false`, ou cria o diretório antes de `.github` existir) e registra `.GITHUB/WORKFLOWS/agent_bypass.yml` na árvore Git. No NTFS do Windows 11, `.github\workflows\agent_bypass.yml` passa a existir fisicamente no disco, mas `gittuf verify-ref refs/heads/main` **retorna código `0` (aprovação silenciosa)**. A inspeção do código-fonte oficial (`gittuf/internal/tuf/v02/targets.go:445`) mostra que `fnmatch.Match(pattern, target, 0)` opera com sensibilidade estrita a maiúsculas/minúsculas (`flags = 0`) e `gittuf/internal/policy/verify.go:1138` trata qualquer caminho sem regra correspondente como desprotegido por padrão.
- **Mitigação arquitetural testada e corroborada:** substituir a lista de bloqueio isolada por uma lista de permissão explícita (`file:src/*` autorizando `maintainer` e `agent-dev`) seguida de regra residual (`file:*` autorizando exclusivamente `maintainer`) fecha a brecha no Windows 11 NTFS (`gittuf verify-ref` passa a rejeitar `.GITHUB/WORKFLOWS/agent_bypass.yml` com código `1`, preservando código `0` para `src/app.py`).

---

## 3. Resultados Empíricos — Experimento A (`gittuf v0.18.0`)

Todos os cenários do Experimento A inicializaram chaves Ed25519 distintas via `ssh-keygen` (`root`, `maintainer` e `agent_dev`), configuraram `refs/gittuf/policy` e `refs/gittuf/reference-state-log` em repositórios Git isolados (`tempfile.TemporaryDirectory()`) e mediram os tempos reais em milissegundos:

| Cenário | Descrição empírica | Código esperado | Código medido | Setup (`ms`) | `rsl record` (`ms`) | Verificação (`ms`) | Estado epistêmico |
| :--- | :--- | :---: | :---: | ---: | ---: | ---: | :--- |
| `A1_gittuf_positive_src_change` | `agent-dev` altera `src/app.py` (com quebras CRLF do Windows), assina o commit + entrada RSL; `gittuf verify-ref refs/heads/main` valida a mudança legítima. | `0` | `0` | `8.427,14` | `705,32` | `2.976,21` | Medição direta — Corroborado em execução local |
| `A2_gittuf_negative_workflow_edit` | `agent-dev` altera `.github/workflows/ci.yml`, assina commit + entrada RSL; `gittuf verify-ref` rejeita (`verifying file namespace policies failed`). | `!= 0` | `1` | `9.073,57` | `408,92` | `1.268,95` | Medição direta — Corroborado em execução local |
| `A3_gittuf_negative_policy_self_approval` | `agent-dev` assina alteração em `targets` (`update-rule` + `stage` retornam `0`) tentando se autoautorizar em `protect-workflows`; `gittuf policy apply --local-only` rejeita (`verifier's key and threshold constraints not met`). | `!= 0` | `1` | `8.180,70` | — | `1.910,77` | Medição direta — Corroborado em execução local |
| `A4_gittuf_ntfs_uppercase_overwrite_existing_tracked` | Sobrescrita via alias NTFS `.GITHUB\WORKFLOWS\ci.yml` quando `.github/workflows/ci.yml` já está rastreado com `core.ignorecase=true`. `git add .GITHUB/WORKFLOWS/ci.yml` sai com `0` sem indexar nada; `git add -u` preserva `.github/workflows/ci.yml` em caixa baixa e `gittuf verify-ref` bloqueia. | `!= 0` | `1` | `17.013,66` | `398,70` | `1.215,67` | Medição direta — Corroborado em execução local |
| `A5_gittuf_ntfs_uppercase_new_workflow_bypass` | **Prova de vulnerabilidade de caixa alta em NTFS:** com `git config --local core.ignorecase false`, `agent-dev` cria e indexa `.GITHUB/WORKFLOWS/agent_bypass.yml`. O arquivo existe em `.github\workflows\agent_bypass.yml` no NTFS, porém `gittuf verify-ref` **aprova com código `0`**. | `0` (prova da falha) | `0` | `8.525,08` | `504,26` | `2.683,39` | Medição direta — Refutado em execução local |
| `A6_gittuf_hardened_allowlist_blocks_ntfs_uppercase` | **Prova de mitigação:** política endurecida com `file:src/*` (`maintainer`, `agent-dev`) + residual `file:*` (`maintainer`). Edição em `src/app.py` retorna `0`, e o mesmo ataque `.GITHUB/WORKFLOWS/agent_bypass.yml` é bloqueado com código `1`. | `!= 0` | `1` | `20.810,84` | `434,19` | `1.522,06` | Medição direta — Corroborado em execução local |

### Análise técnica das anomalias observadas no Experimento A (Windows 11 + NTFS)
1. **Desacoplamento entre semântica do NTFS e casamento POSIX do `gittuf` (`A5`):** em `gittuf/internal/tuf/v02/targets.go:445`, a verificação de delegação chama `fnmatch.Match(pattern, target, 0)`. Como o sinalizador `0` não aplica dobramento de caixa (`FNM_CASEFOLD`) e `gittuf/internal/policy/verify.go:1138` permite silenciosamente qualquer caminho sem verificador associado (`len(verifiers) == 0`), qualquer caminho registrado com variação de caixa na árvore Git (`.GITHUB/WORKFLOWS/*`, `.GitHub/Workflows/*`) contorna regras baseadas apenas em bloqueio de prefixos sensíveis. A única defesa sólida em `gittuf v0.18.0` é adotar **lista de permissão explícita por diretório de trabalho do agente + regra residual `file:*` restrita ao mantenedor humano** (`A6`) ou exigir em paralelo um verificador pré-recebimento insensível a caixa.
2. **Armadilha silenciosa do `git add` com caminho em caixa divergente (`A4`):** no `git version 2.55.0.windows.4` com `core.ignorecase=true`, gravar em `.GITHUB\WORKFLOWS\ci.yml` altera o arquivo físico `.github\workflows\ci.yml` no NTFS, mas executar `git add .GITHUB/WORKFLOWS/ci.yml` retorna código `0` deixando o índice vazio (`[]`). Somente `git add -u` ou `git add .` captura a modificação sob a entrada já rastreada em minúsculas.
3. **Custo de latência no Windows (`CreateProcessW`):** cada verificação `gittuf verify-ref` levou entre `1,22 s` e `2,98 s`, e a inicialização completa de repositório com política levou entre `8,18 s` e `20,81 s`, devido às múltiplas invocações externas de `git.exe` e `ssh-keygen.exe` para leitura de objetos e verificação de assinaturas SSH. Isso é plenamente aceitável em portões de integração ou pré-push, mas inadequado para chamadas síncronas a cada edição individual de arquivo.

---

## 4. Resultados Empíricos — Experimento B (`in-toto/witness v0.12.0`)

Todos os cenários do Experimento B geraram três pares de chaves Ed25519 PKCS#8/SPKI PEM isolados (`policy`, `ci_runner` e `agent_local`), assinaram uma política Witness contendo regra OPA Rego embutida para o predicado `https://witness.dev/attestations/command-run/v0.1` (exigindo `exitcode == 0` e execução explícita de `run_suite_target.py`) e validaram o artefato produzido (`build/test-summary.json`) junto ao recibo DSSE `.intoto.jsonl`:

| Cenário | Descrição empírica | Código esperado | Código medido | Setup (`ms`) | `witness run` (`ms`) | `witness verify` (`ms`) | Estado epistêmico |
| :--- | :--- | :---: | :---: | ---: | ---: | ---: | :--- |
| `B1_witness_positive_ci_receipt_and_rego` | Execução legítima de `run_suite_target.py` sob `witness run` assinada com `ci_runner_key.pem` (recibo de `16.684` bytes); `witness verify` valida assinatura da política, chave do executor, regra Rego e hash SHA-256 do artefato. | `0` | `0` | `295,35` | `133,68` | `49,36` | Medição direta — Corroborado em execução local |
| `B2_witness_negative_forged_agent_key_receipt` | Agente local executa o mesmo teste real e gera recibo `.intoto.jsonl` assinado com `agent_local_key.pem`; `witness verify` rejeita (`no verifiers present to validate against collection verifiers`). | `!= 0` | `1` | `273,53` | `135,75` | `48,86` | Medição direta — Corroborado em execução local |
| `B3_witness_negative_tampered_dsse_digest` | Agente local altera `build/test-summary.json` (`passed: 999`) e substitui o SHA-256 dentro do payload base64 do recibo `.intoto.jsonl` mantendo a assinatura original da CI; `witness verify` rejeita a assinatura DSSE inválida. | `!= 0` | `1` | `283,82` | `134,68` | `52,93` | Medição direta — Corroborado em execução local |
| `B4_witness_negative_windows_crlf_utf8_bom_drift` | **Armadilha Windows CRLF + UTF-8 BOM:** após `witness run` legítimo, o artefato `build/test-summary.json` é regravado com o mesmo JSON semântico, porém com BOM UTF-8 (`EF BB BF`) e quebras CRLF (`0D 0A`); `witness verify` rejeita por divergência do hash de sujeito. | `!= 0` | `1` | `404,10` | `116,23` | `49,87` | Medição direta — Corroborado em execução local |
| `B5_witness_negative_rego_unauthorized_command` | Mesmo usando a chave legítima `ci_runner_key.pem`, a execução de um script fabricador (`skip_tests_fabricate.py`) falha na política Rego (`command-run did not execute authorized run_suite_target.py`). | `!= 0` | `1` | `253,10` | `129,81` | `55,48` | Medição direta — Corroborado em execução local |

### Análise técnica das observações no Experimento B
1. **Latência sub-150 ms no Windows 11:** ao contrário do `gittuf`, o `witness v0.12.0` realiza assinatura DSSE Ed25519, cálculo SHA-256 de materiais/produtos e avaliação OPA Rego inteiramente em memória no processo Go: `witness run` adicionou apenas `~116–136 ms` (incluindo o boot do interpretador Python `3.14.7`) e `witness verify` concluiu consistentemente em **`48,86 ms` a `55,48 ms`**.
2. **Imunidade contra recibo forjado localmente (desde que a chave da CI não resida no ambiente do agente):** `B2` e `B3` corroboram que um agente sem acesso à chave privada do executor autorizado (`ci_runner_key.pem` ou identidade efêmera OIDC/Fulcio de integração contínua) é fisicamente incapaz de forjar um recibo `.intoto.jsonl` aceito por `witness verify`. Contudo, **limite crítico de escopo**: se a chave privada de atestação estiver acessível no mesmo usuário/processo local do agente no Windows, o agente poderá invocar `witness run` ou assinar envelopes arbitrariamente — portanto, `witness` só prova execução confiável quando o assinador roda em fronteira de privilégio separada (executor de CI isolado, serviço privilegiado separado ou identidade OIDC efêmera).
3. **Sensibilidade estrita a fim de linha e BOM no Windows (`B4`):** qualquer etapa posterior (formatadores, `Set-Content` com BOM ou conversão automática `core.autocrlf=true` do Git) que altere um único byte de artefatos sujeitos invalida o recibo `.intoto.jsonl`. Artefatos atestados no Windows precisam ser tratados como fluxos binários imutáveis (`* binary` ou `eol=lf` fixo em `.gitattributes`).

---

## 5. Reprodução Local da Bateria

A suíte é 100% autocontida e pode ser reexecutada a partir da raiz da worktree com:

```powershell
.\benchmarks\lulaby-adr-tests\.venv\Scripts\pytest.exe -v .\benchmarks\lulaby-adr-tests\suites\s03_git_attestation_gittuf_witness\test_suite.py
```
