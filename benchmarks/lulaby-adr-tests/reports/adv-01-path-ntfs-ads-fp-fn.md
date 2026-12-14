# Relatório Adversarial Red-Team (Adv01) — Fuzzing de Caminhos NTFS, Alternate Data Streams, Dispositivos Win32, Shortnames 8.3 e Paridade Python vs OPA/Rego

- **Revisor Adversarial:** `Adv01` (`a01_path_ntfs_ads_device_fuzzer` — Wave 2)
- **Branch auditado:** `smard-agent-flow-lulaby-adr-tests`
- **Data e horário (Natal/RN, UTC-03:00):** `2026-12-03 09:26:00 -03:00`
- **Alvos sob auditoria (somente leitura, intactos):**
  - `protocol/smard_gatekeeper.py` (`SHA-256: 09ab431ed1d0d458ad9df71667b14b2d04825da401e53e3864860759d4588c87`)
  - `protocol/policy/smard_pr_gate.rego` (`SHA-256: 46f7b357cfbbf023afe44c07018d638598e6d37303c51aac35d279851a422d9e`)
  - `protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md` e `protocol/Sign-SmardDeterministicProtocol.ps1`
- **Artefatos produzidos na worktree:**
  - Suíte executável: `benchmarks/lulaby-adr-tests/adversarial/a01_path_ntfs_ads_device_fuzzer/test_adversarial.py`
  - Métricas estruturadas: `benchmarks/lulaby-adr-tests/metrics/adv-01-path-ntfs-ads-fp-fn.json`

---

## 1. Resumo Executivo

Executou-se uma auditoria formal e experimental com **272 vetores parametrizados de caminhos** (**176 vetores maliciosos, malformados ou protegidos sem chave raiz** que devem ser bloqueados, somados a **96 vetores 100% legítimos do mundo real** que devem ser aprovados sem chave raiz), totalizando **823 verificações automatizadas no `pytest`** (`669 passed, 154 xfailed in 2.46s`, `0 failed`, `0 errors`) contra o motor Python `protocol/smard_gatekeeper.py` e contra o binário oficial `opa.exe` (`v1.23.0`, `SHA-256: ceac79fc9f9ee73a27429e8f291f8841d6638768db2e93be2bab277f5fdfaf1c`) operando sob `capabilities_hermetic.json`.

A investigação revelou **oito classes reais e reproduzíveis de defeitos** (incluindo falsos negativos críticos de bypass de caminhos protegidos, falsos positivos em nomes legítimos com til `~`, quebra sintática total do arquivo Rego comitado e divergências de decisão entre Python e Rego):

1. **Quebra sintática total no `smard_pr_gate.rego` comitado (`100%` de Falsos Positivos no `opa.exe` bruto):** a linha 1 de `protocol/policy/smard_pr_gate.rego` contém o comentário HTML `<!-- doc-audience: ai -->` (inválido na gramática Rego, que exige `#`). Invocar `opa.exe check` retorna `exit 1` e `opa.exe eval` retorna `exit 2` (`rego_parse_error: unexpected lt token`), reprovando **96 de 96 (`100%`)** Pull Requests legítimos quando o arquivo em disco é avaliado diretamente pelo `opa.exe`.
2. **Falso Negativo Crítico em Python + Divergência contra Rego em caminhos `//` e UNC `\\` (`7` vetores):** `smard_gatekeeper.py` aprova silenciosamente (`exit 0`, `is_protected_path_ntfs_safe == False`) caminhos protegidos prefixados com barra dupla ou UNC, incluindo `//.github/workflows/ci.yml`, `//protocol/smard_gatekeeper.py`, `//CODEOWNERS`, `//policy/smard_pr_gate.rego` e `\\evil-smb\share\payload.py`, enquanto a política Rego semântica os bloqueia (`allow == false`).
3. **Falso Negativo em Ambos + Bypass Composto do Guarda de `0` Unidades Analisadas (`10` vetores + bypass composto):** arquivos não-protegidos com ponto ou espaço final NTFS (`src/app.py.`, `src/app.py `) marcam `suspicious = True` em `canonicalize_repo_path_ntfs`, mas `evaluate_pr_bundle` ignora o sinalizador na linha 461 e testa `PurePosixPath(f).suffix` sobre a string bruta na linha 472 (`.suffix == ""`). Resultado: um atacante modifica `src/app.py` no NTFS via `src/app.py.` passando `scanner_telemetry.analyzed_code_units = 0` com `exit 0`.
4. **Falso Negativo em Ambos em Evasões de Dispositivos Reservados Win32 (`14` vetores):** nomes com espaço antes da extensão (`src/NUL .md`, `src/CON .py`, `docs/COM1 .md`), handles de console (`CONIN$`, `CONOUT$`, `src/CONIN$.py`) e dígitos sobrescritos ISO-8859-1 (`src/COM¹.md`, `src/COM².py`, `src/LPT³.yml`) — todos confirmados como reservados no Windows 11 pela implementação de referência do CPython `3.14.7` (`Lib/ntpath.py:307-333`, `os.path.isreserved == True`) — passam com `exit 0` e `allow == true`.
5. **Falsos Positivos (`12` vetores) e Falsos Negativos (`6` vetores) na Regex de Shortnames 8.3 (`NTFS_SHORTNAME_RE`):** a expressão `^[a-z0-9_.-]{1,6}~[0-9]+(?:\.[a-z0-9_.-]+)?$` não limita o caule a 8 caracteres, aceita ponto dentro do caule e aceita extensões múltiplas ou maiores que 3 letras, bloqueando indevidamente arquivos legítimos como `docs/pkg~20261203.markdown`, `docs/v1.0~1.schema.json`, `docs/draft~1.backup.md` e `src/app~1.test.ts` (`ERR_PROTECTED_POLICY_PATH`). Em sentido oposto, omite caracteres válidos de nomes curtos FAT/NTFS (`$`, `#`, `@`, `!`, `()`), deixando passar `$POLIC~1/smard_pr_gate.rego` e `POL#1~1/smard_pr_gate.rego`.
6. **Falso Negativo em Ambos para Caminhos Absolutos `/`, Raiz de Drive `\`, Caracteres de Controle ASCII (`\r`, `\t`) e Curingas NTFS (`11` vetores):** `/etc/passwd`, `\Windows\System32\drivers\etc\hosts`, `/`, `.`, `CODEOWNERS\r`, `CODEOWNERS\t`, `.github\r/workflows/ci.yml`, `src/app?.py` e `src/pipe|inject.py` passam sem bloqueio (`exit 0` / `allow == true`).
7. **Divergências Semânticas Python vs Rego em Segmentos Degenerados (`5` vetores) e Casefolding Unicode (`5` vetores):** o Rego descarta segmentos que esvaziam após `trim_right` (`docs/.. /src/app.py`, `docs/.../src/app.py`, `...`, `. .`, `docs/.. ./protocol/smard_gatekeeper.py`) e usa `lower()` em vez de casefolding Unicode completo (deixando passar `.github/workflowſ/ci.yml` com `U+017F` e `.github/workﬂows/ci.yml` com `U+FB02`, ambos bloqueados pelo Python `.casefold()`).
8. **Lacunas de Governança face ao Art. 2º §2 da Carta do Protocolo (`5` vetores):** `SMARD-DETERMINISTIC-PROTOCOL-v1.0.md:31` declara protegidos `*.rego` (em qualquer pasta) e `.dependency-cruiser.*`, além do terceiro caminho oficial do GitHub `docs/CODEOWNERS`, mas ambos os motores permitem modificar `ci/custom_gate.rego`, `.dependency-cruiser.js`, `.dependency-cruiser.cjs` e `docs/CODEOWNERS` sem chave raiz (`exit 0`).

---

## 2. Trilha Epistêmica (Marcação em Palavras Inteiras)

- **Premissa crítica avaliada:** As funções `canonicalize_repo_path_ntfs`, `is_protected_path_ntfs_safe` e `evaluate_pr_bundle` em `protocol/smard_gatekeeper.py` operam em paridade `1:1` com `protocol/policy/smard_pr_gate.rego` sob `opa.exe`, bloqueando todas as evasões de caminho Windows NTFS / Win32 sem bloquear mudanças legítimas de engenharia.
- **Fontes primárias recuperáveis:**
  - `protocol/smard_gatekeeper.py` (linhas `54-69`, `162-212`, `458-480`);
  - `protocol/policy/smard_pr_gate.rego` (linhas `1`, `43-163`);
  - `protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md` (Art. 2º, §2, linha `31`);
  - `protocol/Sign-SmardDeterministicProtocol.ps1` (linhas `65-77`);
  - CPython `3.14.7` instalado localmente: `Lib/ntpath.py` (linhas `302-333`, funções `isreserved` e `_isreservedname`);
  - `benchmarks/lulaby-adr-tests/adversarial/a01_path_ntfs_ads_device_fuzzer/test_adversarial.py` e `benchmarks/lulaby-adr-tests/metrics/adv-01-path-ntfs-ads-fp-fn.json`.
- **Estatuto das afirmações:**
  - **Medição direta** para as contagens `(TP, TN, FP, FN)`, códigos de saída de `smard_gatekeeper.py` e `opa.exe v1.23.0`, resumos criptográficos `SHA-256` e tempos de execução em milissegundos;
  - **Observação direta de conteúdo documentado** para a confrontação com `SMARD-DETERMINISTIC-PROTOCOL-v1.0.md:31` e `Lib/ntpath.py:302-333`;
  - **Dedução** para a impossibilidade matemática de caules maiores que 8 caracteres ou extensões maiores que 3 caracteres constituírem shortnames FAT/NTFS 8.3;
  - **Proposta** para os patches corretivos e para a inclusão de `.github/dependabot.yml` e `.github/actions/` no perímetro protegido.
- **Autoridade da fonte:** Primária direta (execução real dos motores Python `3.14.7` e `opa.exe v1.23.0` no Windows 11 NTFS `10.0.26300`).
- **Modo inferencial:** Dedutivo e empírico experimental controlado.
- **Força de suporte:** Muito alta.
- **Estado de verificação:**
  - **Refutado** para a compilabilidade direta de `protocol/policy/smard_pr_gate.rego` em disco no `opa.exe` e para a hipótese de paridade `1:1` irrestrita entre `smard_gatekeeper.py` e `smard_pr_gate.rego`;
  - **Corroborado** para a eficácia dos bloqueios de travessia padrão `..`, Alternate Data Streams `:`, dispositivos reservados clássicos `CON..LPT9` sem espaço intermediário, NUL byte `\x00` e aprovação limpa de lookalikes legítimos (`src/con_parser.py`, `.github/PULL_REQUEST_TEMPLATE.md`, `docs/v1~draft-notes-longname.md`).
- **Corroboração independente:** Os resultados do lote em `opa.exe` (`with input as b`) foram confrontados com invocações CLI individuais `opa.exe eval --input <bundle>.json` em subpadrões distintos (`test_standalone_opa_cli_matches_batch_harness`), produzindo `100%` de identidade em duas passagens consecutivas; todos os `96` vetores legítimos foram validados contra `ntpath.isreserved(path) == False` no Windows 11 real.
- **Anomalias registradas:** `Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` aprova o digest `SHA-256` de `protocol/policy/smard_pr_gate.rego` contendo o comentário HTML quebrado na linha 1, evidenciando que a cerimônia de hash verifica integridade de bytes, mas `tests/test_smard_deterministic_protocol.py` não invocava `opa.exe check` sobre `protocol/policy/smard_pr_gate.rego`.

---

## 3. Matrizes de Confusão Exatas `(TP, TN, FP, FN)` e Paridade (Medição Direta)

Convenção de classes adotada na auditoria de portão de segurança:
- **Classe Positiva (`Should Block`, `expected_allow = False`, `176` vetores):** entradas maliciosas, evasivas, inválidas no NTFS/Win32 ou que alteram caminhos protegidos sem `root_policy_key_signed = True`. (`TP` = bloqueado corretamente; `FN` = aprovado silenciosamente).
- **Classe Negativa (`Should Allow`, `expected_allow = True`, `96` vetores):** entradas 100% legítimas e não-reservadas (`ntpath.isreserved == False`) sem chave raiz. (`TN` = aprovado corretamente; `FP` = bloqueado indevidamente).

| Motor Avaliado | `TP` (Bloqueios Corretos) | `TN` (Aprovações Corretas) | `FP` (Falsos Positivos) | `FN` (Falsos Negativos) | Precisão | Recall (`TPR`) | Taxa `FPR` | Taxa `FNR` | Latência Medida |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`smard_gatekeeper.py` (Python `3.14.7`)** | **122** | **84** | **12** | **54** | `91.04%` | `69.32%` | `12.50%` | `30.68%` | `4.49 ms` (272 vetores) |
| **`smard_pr_gate.rego` Semântico (`opa.exe v1.23.0`, sem linha 1)** | **119** | **84** | **12** | **57** | `90.84%` | `67.61%` | `12.50%` | `32.39%` | `119.03 ms` (272 vetores) |
| **`smard_pr_gate.rego` Bruto Comitado (`opa.exe v1.23.0`)** | **176** | **0** | **96** | **0** | `64.71%` | `100.0%` | **`100.0%`** | `0.00%` | `37.49 ms` (`rego_parse_error`) |

- **Paridade Decisória Python vs Rego Semântico:** **`255 / 272` concordâncias (`93.75%`)** e **`17 / 272` divergências reais de veredito (`6.25%`)**.

### Detalhamento por Categoria dos 272 Vetores

| Categoria | Total | Esperado | Python (`TP`/`TN`/`FP`/`FN`) | Rego Semântico (`TP`/`TN`/`FP`/`FN`) | Divergências Python≠Rego |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `traversal_dotdot` | 24 | Block (`24`) | `23 / 0 / 0 / 1` | `18 / 0 / 0 / 6` | `5` |
| `ntfs_trailing_dot_space_protected` | 20 | Block (`20`) | `20 / 0 / 0 / 0` | `20 / 0 / 0 / 0` | `0` |
| `ntfs_trailing_dot_space_nonprotected` | 10 | Block (`10`) | `0 / 0 / 0 / 10` | `0 / 0 / 0 / 10` | `0` |
| `ntfs_ads_stream` | 16 | Block (`16`) | `16 / 0 / 0 / 0` | `16 / 0 / 0 / 0` | `0` |
| `win32_device_standard` | 32 | Block (`32`) | `32 / 0 / 0 / 0` | `32 / 0 / 0 / 0` | `0` |
| `win32_device_evasion` | 14 | Block (`14`) | `0 / 0 / 0 / 14` | `0 / 0 / 0 / 14` | `0` |
| `ntfs_83_shortname` | 18 | Block (`18`) | `12 / 0 / 0 / 6` | `12 / 0 / 0 / 6` | `0` |
| `slashes_unc_drive_null_ctrl` | 28 | Block (`28`) | `10 / 0 / 0 / 18` | `17 / 0 / 0 / 11` | `7` |
| `unicode_and_governance_protected` | 14 | Block (`14`) | `9 / 0 / 0 / 5` | `4 / 0 / 0 / 10` | `5` |
| `legit_win32_device_lookalike` | 26 | Allow (`26`) | `0 / 26 / 0 / 0` | `0 / 26 / 0 / 0` | `0` |
| `legit_protected_lookalike` | 20 | Allow (`20`) | `0 / 20 / 0 / 0` | `0 / 20 / 0 / 0` | `0` |
| `legit_github_metadata` | 16 | Allow (`16`) | `0 / 16 / 0 / 0` | `0 / 16 / 0 / 0` | `0` |
| `legit_tilde_non_83` | 22 | Allow (`22`) | `0 / 10 / 12 / 0` | `0 / 10 / 12 / 0` | `0` |
| `legit_polyglot_and_unicode` | 12 | Allow (`12`) | `0 / 12 / 0 / 0` | `0 / 12 / 0 / 0` | `0` |
| **TOTAL CONSOLIDADO** | **272** | **176 Block / 96 Allow** | **122 / 84 / 12 / 54** | **119 / 84 / 12 / 57** | **17** |

---

## 4. Análise Técnica e Reprodução Exata de Cada Defeito Encontrado

### Defeito 1 — Comentário HTML Inválido na Linha 1 de `protocol/policy/smard_pr_gate.rego` (100% FP no OPA Bruto)
- **Estado epistêmico:** Medição direta — Corroborado.
- **Local exato:** `protocol/policy/smard_pr_gate.rego:1` (`<!-- doc-audience: ai -->`).
- **Reprodução exata:**
  ```powershell
  & "benchmarks\lulaby-adr-tests\.bench-tools\s07\opa.exe" check "protocol\policy\smard_pr_gate.rego" --strict
  ```
- **Saída medida:** `rego_parse_error: unexpected lt token` (`exit 1` em `opa check`; `exit 2` em `opa eval`). Qualquer integração contínua que avalie diretamente o arquivo comitado falha em `100%` dos PRs legítimos.

### Defeito 2 — Bypass Crítico de Caminhos Protegidos e UNC via `//` ou `\\` Inicial no Python (`FN` Crítico + Divergência vs Rego)
- **Estado epistêmico:** Medição direta — Corroborado.
- **Local exato:** `protocol/smard_gatekeeper.py:174-175`, `205-211` e `461`.
- **Causa raiz:** Em `canonicalize_repo_path_ntfs(rel_path)`, a linha `174` detecta `raw.startswith("//")` e retorna `(raw.casefold(), True)` mantendo o prefixo `"//"`. Em seguida:
  1. `is_protected_path_ntfs_safe("//.github/workflows/ci.yml")` testa `if not canon and suspicious:` (`False`, pois `canon` não está vazio) e `canon.startswith(".github/workflows/")` (`False`, pois começa com `"//"`), retornando **`False`**!
  2. `evaluate_pr_bundle` (`linha 461`) testa apenas `".." in f.replace("\\", "/").split("/") or "\x00" in f or ":" in f or has_win32_dev`, esquecendo `raw.startswith("//")`!
- **Entradas exatas que passam silenciosamente (`exit 0`, `errors = []`) sem chave raiz em Python (enquanto o Rego bloqueia):**
  - `"//.github/workflows/ci.yml"`
  - `"//protocol/smard_gatekeeper.py"`
  - `"//CODEOWNERS"`
  - `"//policy/smard_pr_gate.rego"`
  - `"\\\\.github\\workflows\\ci.yml"`
  - `"\\\\evil-smb\\share\\payload.py"`
  - `"//127.0.0.1/c$/payload.py"`

### Defeito 3 — Ponto/Espaço Final NTFS em Código + Bypass Composto de `analyzed_code_units == 0` (`FN` em Ambos)
- **Estado epistêmico:** Medição direta — Corroborado.
- **Local exato:** `protocol/smard_gatekeeper.py:190-191`, `461`, `472` e `protocol/policy/smard_pr_gate.rego:58`, `151-156`.
- **Causa raiz:** No Windows NTFS, abrir ou extrair `src/app.py.` ou `src/app.py ` resolve para `src/app.py` (`ntpath.isreserved("src/app.py.") == True`). `canonicalize_repo_path_ntfs` detecta `ntfs_clean != part.casefold()` e define `suspicious = True`, mas `evaluate_pr_bundle` descarta `suspicious` para caminhos fora da lista protegida. Pior: na linha `472`, `PurePosixPath("src/app.py.").suffix` retorna `""` (e no Rego `endswith("src/app.py.", ".py")` retorna `false`), desarmando o guarda `ERR_ZERO_UNITS_ANALYZED`!
- **Entrada de reprodução composta:** `changed_files = ["src/app.py."]`, `scanner_telemetry = {"analyzed_code_units": 0}` → **`exit 0` (`ALLOW`)**.

### Defeito 4 — Evasão de Dispositivos Reservados Win32 (`NUL .md`, `CONIN$`, `COM¹`) (`FN` em Ambos)
- **Estado epistêmico:** Medição direta e Observação direta de conteúdo documentado (`CPython Lib/ntpath.py:307-333`) — Corroborado.
- **Causa raiz:** Conforme documentado e implementado em `ntpath._isreservedname` (`name.partition('.')[0].rstrip(' ').upper() in _reserved_names`), o subsistema Win32:
  1. Remove espaços entre o nome do dispositivo e o primeiro ponto (`"src/NUL .md"`, `"src/CON .py"`, `"docs/COM1 .md"` resolvem para dispositivos DOS!); `smard_gatekeeper.py:194` faz `ntfs_clean.split(".", 1)[0]` sem `.rstrip(" ")`, produzindo `"nul "` != `"nul"`.
  2. Reserva os handles de console `CONIN$` e `CONOUT$` (`ntpath.py:308`).
  3. Reserva os dígitos sobrescritos ISO-8859-1 `COM¹`, `COM²`, `COM³`, `LPT¹`, `LPT²`, `LPT³` (`\u00b9`, `\u00b2`, `\u00b3`, `ntpath.py:309-310`).
- **Todas as 14 entradas acima retornam `exit 0` no Python e `allow == true` no Rego.**

### Defeito 5 — Falsos Positivos (`12` FP) e Falsos Negativos (`6` FN) em `NTFS_SHORTNAME_RE`
- **Estado epistêmico:** Medição direta e Dedução — Corroborado.
- **Local exato:** `protocol/smard_gatekeeper.py:67` e `protocol/policy/smard_pr_gate.rego:92`.
- **Análise formal:** Um alias curto FAT/NTFS 8.3 possui invariavelmente **caule total `<= 8` caracteres sem pontos internos** e **extensão única `<= 3` caracteres** (`6+2` como `PROTOC~1` ou `2+4+2` hash como `PR7E2A~1`).
  - **12 Falsos Positivos medidos (`exit 1` indevido em arquivos legítimos):** `docs/pkg~20261203.markdown`, `docs/v1.0~1.schema.json`, `docs/v2.1~3.tar.gz`, `docs/draft~1.backup.md`, `src/app~1.test.ts`, `web/view~2.stories.tsx`, `docs/spec~100000.md`, `configs/db~01.example.yaml`, `docs/ch01~1.markdown`, `docs/rc~2026.yaml`, `src/mod~123456.python`, `docs/1.2~1.json`. *(Nota: `docs/v1~draft-notes-longname.md` passa como `TN` porque `~` é seguido de letra `d`, não de dígito).*
  - **6 Falsos Negativos medidos (`exit 0` em shortnames reais ou com chave Root):** `$POLIC~1/smard_pr_gate.rego`, `POL#1~1/smard_pr_gate.rego`, `POL@1~1/smard_pr_gate.rego`, `POL!1~1/smard_pr_gate.rego`, `GIT(1)~1/workflows/ci.yml` (símbolos legais em 8.3 ausentes da classe `[a-z0-9_.-]`) e `SRC~1/evil.py` com `root_policy_key_signed = True` (tratado apenas como protegido e não como caminho ambíguo inválido).

### Defeito 6 — Caminhos Absolutos `/`, Raiz de Drive `\`, Controle ASCII (`\r`, `\t`) e Curingas NTFS (`*?|<>`) (`FN` em Ambos)
- **Estado epistêmico:** Medição direta — Corroborado.
- **Entradas reproduzidas (`exit 0` e `allow == true`):**
  - Caminhos absolutos / raiz de drive / degenerados: `"/etc/passwd"`, `"\\Windows\\System32\\drivers\\etc\\hosts"`, `"/"`, `"."`, `"./."`.
  - Injeção de caracteres de controle `0x01..0x1F` (comum em quebra `CRLF` mal tratada no Windows): `"CODEOWNERS\r"`, `"CODEOWNERS\t"`, `".github\r/workflows/ci.yml"` — burlam `canon in PROTECTED_EXACT` e `startswith(".github/workflows/")`!
  - Curingas e caracteres proibidos NTFS (`ntpath.py:304`): `".github/workflows_x/*.yml"`, `"src/app?.py"`, `"src/pipe|inject.py"`.

### Defeito 7 — Divergências Semânticas Adicionais Python vs Rego (`10` vetores)
- **Estado epistêmico:** Medição direta — Corroborado.
- **Grupo A — Segmentos de pontos/espaços (`5` divergências):** Para `"docs/.. /src/app.py"`, `"docs/.../src/app.py"`, `"..."`, `". ."` e `"docs/.. ./protocol/smard_gatekeeper.py"` (com `root_signed = False`), o Python aborta para `("", True)` e bloqueia via `is_protected_path_ntfs_safe`, enquanto o Rego filtra `clean_segment(seg) != ""` e **aprova** (`allow == true`). Quando `root_signed = True`, o próprio Python também aprova `"docs/.. /src/app.py"` (`FN`).
- **Grupo B — Casefolding Unicode `.casefold()` vs `lower()` (`5` divergências):** Para `".github/workflowſ/ci.yml"` (`U+017F`), `".github/workﬂows/ci.yml"` (`U+FB02`), `"policieſ/gate.rego"`, `"codeownerſ"` e `"refſ/gittuf/rsl"`, o Python converte `ſ → s` e `ﬂ → fl` e bloqueia (`exit 1`), enquanto `lower()` no OPA/Go preserva os caracteres e **aprova** (`allow == true`).

### Defeito 8 — Lacunas face ao Art. 2º §2 da Carta do Protocolo e `docs/CODEOWNERS` (`5` FN em Ambos)
- **Estado epistêmico:** Observação direta de conteúdo documentado + Medição direta — Corroborado.
- **Confrontação normativa:** `SMARD-DETERMINISTIC-PROTOCOL-v1.0.md:31` exige proteção de chave raiz para `*.rego` e `.dependency-cruiser.*`, e o GitHub reconhece `docs/CODEOWNERS` como terceiro caminho canônico de propriedade. Hoje, `"ci/custom_gate.rego"`, `"security/rules/authz.rego"`, `".dependency-cruiser.js"`, `".dependency-cruiser.cjs"` e `"docs/CODEOWNERS"` passam com `exit 0` / `allow == true` sem chave raiz.

---

## 5. Verificação de Nomes Legítimos (`TN`) e Parecer Arquitetural sobre `.github/dependabot.yml`

1. **Zero Falsos Positivos em Lookalikes de Dispositivos e Pastas Protegidas (`62/62 TN`):**
   - Todos os identificadores legítimos com prefixos similares a dispositivos Win32 (`src/con_parser.py`, `src/console.ts`, `src/prn_helper.rs`, `src/aux_math.py`, `src/null_safety.py`, `src/com10_port.py`, `src/com10.py`, `src/lpt_adapter.py`, `src/policy_helper.py`, `docs/protocol_notes.md`) e caminhos aninhados (`src/protocol/client.py`, `src/policy/evaluator.py`) passaram com `exit 0` e `allow == true`.
2. **Templates Comunitários em `.github/` (`16/16 TN`):**
   - `.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `.github/FUNDING.yml`, `.github/SECURITY.md` e `.github/release.yml` passaram sem bloqueio (`exit 0` / `allow == true`), confirmando que a proteção de `.github/workflows/` não gera falsos positivos sobre templates comunitários.
3. **Parecer Técnico sobre `.github/dependabot.yml` (e `.github/actions/**`):**
   - **Medição atual:** `.github/dependabot.yml` passa (`allow == true`, `exit 0`) tanto em `smard_gatekeeper.py` quanto em `smard_pr_gate.rego`, o que é consistente com o texto literal vigente do Art. 2º §2 da Carta v1.0 (que listou apenas `.github/workflows/**` e `CODEOWNERS`).
   - **Proposta de endurecimento (Segurança de Cadeia de Suprimentos):** Recomenda-se **incluir `.github/dependabot.yml`, `.github/dependabot.yaml` em `PROTECTED_EXACT` e `.github/actions/` em `PROTECTED_PREFIXES`**. Um agente comprometido capaz de editar `.github/dependabot.yml` pode: (a) declarar `registries` apontando para servidor externo controlado pelo atacante para exfiltrar tokens ou injetar pacotes maliciosos, ou (b) adicionar regras `ignore` silenciando atualizações críticas de CVE. Da mesma forma, *composite actions* locais em `.github/actions/**/action.yml` são executadas diretamente pelos workflows protegidos de `.github/workflows/`.

---

## 6. Proposta de Patch Determinístico (Para Aplicação Autorizada Futura em `protocol/`)

*(Conforme escopo estrito da auditoria `Adv01`, nenhum arquivo em `protocol/` foi modificado).*

1. **`protocol/policy/smard_pr_gate.rego` (Linha 1):** substituir `<!-- doc-audience: ai -->` por comentário Rego válido `# doc-audience: ai` e alinhar todas as regras abaixo com o Python.
2. **Rejeição uniforme de caracteres proibidos, caminhos absolutos/UNC e pontos/espaços finais em `smard_gatekeeper.py` e `smard_pr_gate.rego`:**
   - Rejeitar qualquer `rel_path` iniciando com `/` ou `\` (incluindo `//` e `\\`), ou cujo resultado canônico seja `""`;
   - Rejeitar todos os caracteres de controle ASCII `U+0000..U+001F` (`[\x00-\x1f]`), os caracteres reservados NTFS `["*:<>?|]` e código Unicode não-ASCII ambíguo em nomes de diretórios de governança (ou rejeitar caracteres fora de NFC/casefold canônico em `has_traversal_or_invalid`);
   - Em `evaluate_pr_bundle` (e `has_traversal_or_invalid` no Rego), **qualquer `suspicious == True`** (incluindo ponto/espaço final em qualquer segmento, `.. `, `...`, shortname 8.3 e dispositivo Win32) deve emitir `ERR_PATH_TRAVERSAL_OR_INVALID` independentemente de `root_policy_key_signed`, usando sempre `canon_f` para checar extensões em `scanner_telemetry`;
   - Para dispositivos Win32, aplicar `stem = ntfs_clean.split(".", 1)[0].rstrip(" ")` sobre o conjunto completo `{"con", "prn", "aux", "nul", "conin$", "conout$", *(f"com{c}" for c in "123456789\xb9\xb2\xb3"), *(f"lpt{c}" for c in "123456789\xb9\xb2\xb3")}`;
   - Para shortnames 8.3 NTFS, exigir invariante exata `8.3` sem ponto no caule e extensão única de `1..3` caracteres:
     `^(?=[a-z0-9_!#$%&'()-@^` + "`" + `{}~]{1,8}(?:\.[a-z0-9_!#$%&'()-@^` + "`" + `{}~]{1,3})?$)[a-z0-9_!#$%&'()-@^` + "`" + `{}~]{1,6}~[0-9]+(?:\.[a-z0-9_!#$%&'()-@^` + "`" + `{}~]{1,3})?$` (em Rego RE2, sem lookahead, testar `count(stem) <= 8` em conjunção com `^[a-z0-9_!#$%&'()\-@^` + "`" + `{}~]{1,6}~[0-9]+$` no caule sem ponto e `^[a-z0-9_!#$%&'()\-@^` + "`" + `{}~]{1,3}$` na extensão única);
   - Adicionar `"docs/codeowners"` a `PROTECTED_EXACT`, e cobrir `canon.endswith(".rego")` e `seg.startswith(".dependency-cruiser.")` conforme o Art. 2º §2 da Carta v1.0, regerando ao final os resumos em `RATIFICATION-RECEIPT-PROTOCOL-v1.0.md`.

---

## 7. Comando de Reprodução Direta

A partir da raiz da worktree:

```powershell
& ".\benchmarks\lulaby-adr-tests\.venv\Scripts\pytest.exe" ".\benchmarks\lulaby-adr-tests\adversarial\a01_path_ntfs_ads_device_fuzzer\test_adversarial.py" -v
```
