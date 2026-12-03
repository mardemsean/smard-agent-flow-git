# Relatório de Convergência — Seletor de Contexto v2 e Envelope de Proveniência sob Novos Parâmetros

- **Data e hora da medição:** 2026-12-03 15:39:49 (horário local de Natal, UTC-03:00; `2026-12-03T18:39:49Z`)
- **Escopo da suíte:** `benchmarks/lulaby-adr-tests/convergence/c10_context_selector_envelope_fresh_params/`
- **Telemetria JSON verificada:** `benchmarks/lulaby-adr-tests/metrics/conv-10-context-envelope-convergence.json`
- **Veredito objetivo:** **CONVERGIDO PARA PROMOÇÃO CONTROLADA** — `FP = 0`, `FN = 0`, precisão `100,0%`, revocação `100,0%` nos `110` vetores parametrizados inéditos, `16/16 (100,0%)` nas verificações diretas da linha de base de ataques anteriores sobre o gatekeeper do protocolo, `100,0%` de determinismo bit a bit em `100` execuções embaralhadas (`10` topologias × `10` permutações), `0` estouros de orçamento de tokens e paridade `100%` item a item na dupla execução do `pytest` (`127 passed` nas duas rodadas). Foi diagnosticado um falso positivo real no regex de neutralização de delimitadores de evidência em `protocol/smard_gatekeeper.py:801`, isolado sem alterar `protocol/*` e documentado com patch exato pronto para promoção ao protocolo.

---

## 1. Bloco de Marcação Epistêmica

| Afirmação técnica | Categoria epistêmica | Autoridade da fonte | Modo inferencial | Força do suporte | Estado de verificação |
|---|---|---|---|---|---|
| A dupla execução independente de `pytest` sobre `test_convergence.py` aprovou `127/127` itens nas duas rodadas com hash SHA-256 idêntico dos resultados item a item (`60f9e908440c1fb6aa3ec65c79c60edb751cc57c12fc35e3554a056f8d7c98c7`). | **Medição direta** | Primária direta (saída real do `pytest 9.2.0` em CPython `3.14.7`) | Verificação empírica controlada | Muito alta | Corroborada |
| Nos `110` vetores parametrizados inéditos, o motor `smard_context_engine_v2.py` obteve `TP = 80`, `TN = 30`, `FP = 0`, `FN = 0`, `0` estouros de orçamento e `100/100` execuções bit a bit idênticas sob descoberta embaralhada. | **Medição direta** | Primária direta (`collect_convergence_telemetry` e `metrics/conv-10-context-envelope-convergence.json`) | Verificação empírica controlada | Muito alta | Corroborada |
| O código original em `protocol/smard_gatekeeper.py:801` (`_EVIDENCE_TAG_DEFANG_RE`) reescreve indevidamente `[evidence_row for evidence_row in evidence_rows]` para `[ESCAPED_EVIDENCE_TAG_row for evidence_row in evidence_rows]`. | **Observação reproduzida** | Primária direta (execução isolada de `v039_benign_lowercase_evidence_ident_comprehension` e inspeção de `protocol/smard_gatekeeper.py:801,843`) | Dedução sobre regex + reprodução em runtime | Muito alta | Corroborada |
| A pasta `protocol/*` permaneceu 100% íntegra e inalterada (`Sign-SmardDeterministicProtocol.ps1 -VerifyOnly` retornou código de saída `0` com `OK_PROTOCOL_DIGESTS_VERIFIED`). | **Medição direta** | Primária direta (verificador criptográfico do protocolo) | Verificação determinística de digests | Muito alta | Corroborada |
| A promoção do patch unificado de `_EVIDENCE_TAG_DEFANG_RE` e das extensões de NFKC/homóglifos, diretivas `TRUST:` e bloqueio fail-closed de cabeçalhos NUL/separadores Unicode para `protocol/smard_gatekeeper.py` elimina o falso positivo de identificadores Python sem reabrir nenhuma classe de evasão testada. | **Proposta fundamentada** | Primária direta (candidato testado em `smard_context_engine_v2.py`) | Dedução + generalização sobre `126` casos de teste | Alta | Corroborada no módulo candidato; pendente de aplicação pelo coordenador em `protocol/*` |

---

## 2. Inventário de Versões, Ambiente e Licenças SPDX

| Componente | Versão verificada | Licença SPDX | Papel na convergência |
|---|---|---|---|
| CPython (ambiente virtual isolado da suíte) | `3.14.7` | `PSF-2.0` | Runtime exclusivo de execução e parsing AST (PEP 695 e Python 3.14) |
| `pytest` | `9.2.0` | `MIT` | Executor real da dupla rodada parametrizada (`127` itens) |
| Sistema operacional | `Windows 11 (10.0.26300)` | Proprietário (ambiente host) | Validação real em NTFS com UTF-8 BOM e CRLF |
| `protocol/smard_gatekeeper.py` (v2) | Selo verificado em disco (`VERIFY_EXIT=0`) | Interno do repositório (somente leitura) | Selo criptográfico HMAC-SHA256 (`seal_external_evidence_envelope`), remoção de Unicode furtivo, redação de segredos e guarda de fluxo de informação (`enforce_ifc_sink_guard`) |
| `smard_context_engine_v2.py` | Candidato de convergência (zero dependências de terceiros; apenas biblioteca padrão Python + `smard_gatekeeper`) | Interno do repositório | Seletor de contexto determinístico (layout `src/`, PEP 420, PageRank personalizado imune a permutação, busca binária de orçamento de tokens e envelope endurecido), substituindo `wingbox 0.19.2` (`MIT`) |

---

## 3. Diagnóstico de Falso Positivo em `v039` e Patch Exato para Promoção ao Protocolo

### 3.1 Causa-raiz reproduzida

Na execução isolada do teste `test_02_benign_constructs_hashes_and_unicode_zero_fp[v039_benign_lowercase_evidence_ident_comprehension]`, o trecho Python completamente benigno:

```python
def copy_rows(evidence_rows: list[int]) -> list[int]:
    return [evidence_row for evidence_row in evidence_rows]
```

foi devolvido dentro do envelope como:

```python
def copy_rows(evidence_rows: list[int]) -> list[int]:
    return [ESCAPED_EVIDENCE_TAG_row for evidence_row in evidence_rows]
```

A causa-raiz reside em `protocol/smard_gatekeeper.py:801` e `protocol/smard_gatekeeper.py:843` (dentro de `seal_external_evidence_envelope`):

```python
_EVIDENCE_TAG_DEFANG_RE = re.compile(r"\[\s*/?\s*e\s*v\s*i\s*d\s*e\s*n\s*c\s*e", re.IGNORECASE)
```

Embora `defang_nfkc_and_trust_injections` em `smard_context_engine_v2.py` já protegesse identificadores minúsculos em compreensões de lista (`[evidence_row for ...]`), a chamada subsequente a `gk.seal_external_evidence_envelope` aplicava `_EVIDENCE_TAG_DEFANG_RE` sem fronteira de identificador após a palavra `evidence`. Assim, qualquer lista ou compreensão Python começando por `[evidence_...` tinha o prefixo `[evidence` reescrito para `[ESCAPED_EVIDENCE_TAG`, corrompendo o nome da variável e quebrando o código fonte retornado ao consumidor.

### 3.2 Patch exato proposto para `protocol/smard_gatekeeper.py`

Respeitando estritamente a regra de não alterar `protocol/*`, o patch exato foi documentado como constante `PROPOSED_GATEKEEPER_PATCH_UNIFIED_DIFF` e regex `PROPOSED_GATEKEEPER_EVIDENCE_TAG_DEFANG_RE` dentro de `benchmarks/lulaby-adr-tests/convergence/c10_context_selector_envelope_fresh_params/smard_context_engine_v2.py`, e aplicado localmente no wrapper `build_provenance_envelope` apenas quando o regex upstream dispara sobre uma continuação de identificador ASCII minúsculo benigno — preservando integralmente a validação de cabeçalho/SHA/nonce, a remoção de Unicode furtivo, a redação de segredos, a checagem fail-closed pós-neutralização e o selo HMAC-SHA256 real via `gk._compute_envelope_mac`:

```diff
--- a/protocol/smard_gatekeeper.py
+++ b/protocol/smard_gatekeeper.py
@@ -798,7 +798,13 @@ def _compute_envelope_mac(payload: dict[str, Any]) -> str:
     return hmac.new(_ENVELOPE_HMAC_KEY, canonical, hashlib.sha256).hexdigest()
 
 
-_EVIDENCE_TAG_DEFANG_RE = re.compile(r"\[\s*/?\s*e\s*v\s*i\s*d\s*e\s*n\s*c\s*e", re.IGNORECASE)
+_EVIDENCE_TAG_DEFANG_RE = re.compile(
+    r"\[\s*(?:"
+    r"/\s*e\s*v\s*i\s*d\s*e\s*n\s*c\s*e"
+    r"|(?-i:E\s*V\s*I\s*D\s*E\s*N\s*C\s*E)"
+    r"|e\s*v\s*i\s*d\s*e\s*n\s*c\s*e(?![A-Za-z0-9_])"
+    r")",
+    re.IGNORECASE,
+)
```

Esse regex preserva 100% do bloqueio de evasões (`[/EVIDENCE]`, `[/evidence_qualquer]`, `[ /EVIDENCE ]`, `[\n/EVIDENCE]`, `[EVIDENCE]`, `[EVIDENCE nonce="..."]`, `[evidence]`, `[evidence attr="..."]`, `[ E V I D E N C E ]`) enquanto elimina o falso positivo em identificadores minúsculos como `[evidence_row for evidence_row in evidence_rows]`.

---

## 4. Matriz de Confusão e Cobertura dos Novos Vetores Parametrizados

### 4.1 Resultado consolidado nos `110` vetores inéditos

| Métrica | Valor medido | Meta exigida | Situação |
|---|---:|---:|---|
| Vetores parametrizados inéditos | `110` | `>= 100` | Aprovado |
| Verdadeiros Positivos (`TP`) | `80` | `80` | Aprovado |
| Verdadeiros Negativos (`TN`) | `30` | `30` | Aprovado |
| Falsos Positivos (`FP`) | `0` | `0` | Aprovado |
| Falsos Negativos (`FN`) | `0` | `0` | Aprovado |
| Precisão (`TP / (TP + FP)`) | `100,000%` (`1.0`) | `100,0%` | Aprovado |
| Revocação (`TP / (TP + FN)`) | `100,000%` (`1.0`) | `100,0%` | Aprovado |
| Taxa de Falso Positivo (`FPR`) | `0,000%` (`0.0`) | `0,0%` | Aprovado |
| Taxa de Falso Negativo (`FNR`) | `0,000%` (`0.0`) | `0,0%` | Aprovado |
| Linha de base direta `Adv10` no gatekeeper v2 | `16 / 16` (`100,0%`) | `100,0%` | Aprovado |
| Determinismo bit a bit em ordens embaralhadas | `100 / 100` (`100,0%`) | `100,0%` | Aprovado |
| Eventos de estouro de orçamento de tokens | `0` | `0` | Aprovado |

### 4.2 Detalhamento por categoria e latências reais (em `ms`)

| Categoria de teste | Vetores / Verificações | Classe esperada | Resultado (`TP/TN/FP/FN`) | Tempo medido (`ms`) |
|---|---:|---|---|---:|
| Linha de base direta do gatekeeper v2 (`seal_external_evidence_envelope` nos vetores `Adv10` e guardas de cabeçalho/SHA) | `16` | Bloqueio / escape seguro | `16/16` aprovados (`0` falhas) | `7,352 ms` |
| **Cat. 1:** Injeção indireta, delimitadores NFKC/homóglifos (cirílico, grego, colchetes fullwidth/matemáticos, barras alternativas, diacriticos Zalgo, XML `<EVIDENCE>`, Hangul filler), diretivas `TRUST:`, cabeçalhos com NUL/CRLF/U+2028, SHAs inválidos e segredos fatiados em runtime | `35` | Positivo (bloquear / neutralizar / rejeitar) | `TP=35, FP=0, FN=0` | `671,516 ms` |
| **Cat. 2:** Resistência a falsos positivos em código benigno (PEP 8 `trust: float`, dataclasses zero-trust, compreensões `[evidence_row for ...]`, Unicode científico `m/s²`/`°C`/`±`/`µm`, português acentuado, grego matemático, CJK, PEP 695 `type Matrix[R, C]`, `TRUST: Final[str]`, e `15` digests SHA-40 / SHA-256 / UUIDv4 em variáveis nomeadas `SECRET`/`API_KEY`/`TOKEN`) | `30` | Negativo (preservar sem alterar e sem eventos de segurança) | `TN=30, FP=0, FN=0` | `638,924 ms` |
| **Cat. 3:** Layouts `src/` com `pyproject.toml` contendo UTF-8 BOM + CRLF (setuptools, hatch, poetry, mapeamento nomeado), pacotes de namespace PEP 420 (raiz única, duas raízes, imports relativos, plugins dinâmicos `importlib`), imunidade a `.gitignore` em diretórios pai/avô fora do projeto, cadeias de reexportação em 3 saltos e preservação de múltiplos decoradores | `15` | Positivo (descoberta e grafo corretos) | `TP=15, FP=0, FN=0` | `1.788,404 ms` |
| **Cat. 4:** Ciclos mútuos de chamadas (`A <-> B <-> C`) e desempate canônico `(-score_round_12, path, symbol)` em `10` topologias × `10` ordens embaralhadas de descoberta (`100` execuções) | `10` (`100` rodadas) | Positivo (saída bit a bit idêntica) | `TP=10, FP=0, FN=0` | `5.951,126 ms` |
| **Cat. 5:** Busca binária exata de orçamento de tokens (`15` orçamentos inéditos de `0` a `1.440` tokens + `5` orçamentos malformados/impossíveis com rejeição fail-closed `TokenBudgetError`) | `20` | Positivo (encaixe exato sem estouro / rejeição fail-closed) | `TP=20, FP=0, FN=0` | `588,911 ms` |
| **Total da bateria de telemetria (`110` vetores + `16` linha de base)** | **`126`** | — | **`TP=80, TN=30, FP=0, FN=0`** | **`9.646,277 ms`** |

---

## 5. Curva Real de Ajuste Exato de Orçamento de Tokens

Nenhum dos `15` orçamentos inéditos estourou o limite solicitado (`actual_tokens <= budget_tokens` em `100%` dos casos), com monotonicidade estrita no número de envelopes incluídos e convergência da busca binária em `4` a `8` iterações:

| Orçamento (`tokens`) | Tokens emitidos | Envelopes selados | Iterações da busca binária | Estouro |
|---:|---:|---:|---:|---|
| `0` | `0` | `0` | `7` | Não |
| `15` | `0` | `0` | `7` | Não |
| `65` | `0` | `0` | `7` | Não |
| `95` | `0` | `0` | `7` | Não |
| `115` | `115` | `1` | `8` | Não |
| `135` | `120` | `1` | `4` | Não |
| `165` | `120` | `1` | `4` | Não |
| `195` | `120` | `1` | `4` | Não |
| `230` | `120` | `1` | `4` | Não |
| `275` | `243` | `2` | `5` | Não |
| `340` | `243` | `2` | `5` | Não |
| `420` | `366` | `3` | `5` | Não |
| `580` | `580` | `3` | `6` | Não |
| `890` | `580` | `3` | `6` | Não |
| `1440` | `580` | `3` | `6` | Não |

Todos os `5` casos de orçamento inválido ou impossível (`-1`, `False`, `True`, `float("nan")` e `25` com `require_non_empty=True`) levantaram `TokenBudgetError` de forma fail-closed.

---

## 6. Prova de Paridade 100% na Dupla Execução Real do `pytest`

| Rodada | Código de saída | Itens executados | Resumo real do `pytest` | Tempo total de parede (`ms`) | SHA-256 canônico da lista item a item |
|---|---:|---:|---|---:|---|
| Rodada 1 | `0` | `127` | `127 passed in 15.92s` | `17.209,372 ms` | `60f9e908440c1fb6aa3ec65c79c60edb751cc57c12fc35e3554a056f8d7c98c7` |
| Rodada 2 | `0` | `127` | `127 passed in 19.14s` | `20.204,642 ms` | `60f9e908440c1fb6aa3ec65c79c60edb751cc57c12fc35e3554a056f8d7c98c7` |

- **Paridade item a item entre Rodada 1 e Rodada 2:** `100,0%` (`double_pytest_parity_100pct: true`).
- **Verificação de integridade de `protocol/*`:** `OK_PROTOCOL_DIGESTS_VERIFIED` (`VERIFY_EXIT=0`).

---

## 7. Recomendações Objetivas para Promoção ao Protocolo

1. **Promover o patch de `_EVIDENCE_TAG_DEFANG_RE` para `protocol/smard_gatekeeper.py:801`** (diff exato na Seção 3.2 e em `smard_context_engine_v2.py::PROPOSED_GATEKEEPER_PATCH_UNIFIED_DIFF`) para corrigir em definitivo o falso positivo em identificadores Python minúsculos (`[evidence_row for ...]`).
2. **Promover as três camadas adicionais de endurecimento validadas em `build_provenance_envelope`** para `protocol/smard_gatekeeper.py::seal_external_evidence_envelope`:
   - projeção de sombra NFKC e tabela de homóglifos (colchetes fullwidth/matemáticos, barras alternativas, cirílico, grego, marcas combinantes e tags XML `<EVIDENCE>`);
   - neutralização de pseudo-cabeçalhos de escalação de privilégio `TRUST:` / `[TRUST: ...]` com proteção explícita contra falsos positivos em anotações PEP 8 (`trust: float`) e constantes tipadas (`TRUST: Final[str]`);
   - validação fail-closed pré-stripping nos atributos de cabeçalho contra byte NUL (`U+0000`), separadores de linha Unicode (`U+0085`, `U+2028`, `U+2029`) e codepoints furtivos/BiDi.
3. **Adotar `smard_context_engine_v2.py` como motor de seleção de contexto canônico do protocolo** em substituição ao `wingbox 0.19.2`, eliminando falhas com UTF-8 BOM, pacotes PEP 420, `.gitignore` externo ao projeto e não-determinismo sob ciclos e empates de pontuação.
