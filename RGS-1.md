# RULLM Gateway Standard v1.0 (RGS-1.0)

Открытая спецификация инструментальной оценки AI API-шлюзов по 4 семействам моделей (`Claude`, `GPT`, `Gemini`, `DeepSeek`).  
Референсная реализация: [`src/rgs1.mjs`](./src/rgs1.mjs) · Публичный рейтинг и авто-листинг: **[RULLM.ORG/methodology/#rgs1](https://rullm.org/methodology/#rgs1)**.

---

## 1. Зачем нужен RGS-1.0

Одинаковые названия моделей у разных релеев часто скрывают радикально разное качество маршрута:
- Отсутствие **Prompt Caching** увеличивает чек кодинг-агента (Claude Code / Codex CLI / OpenCode) в **3–15×** даже при более низкой каталожной цене.
- Поддельные, кэшированные (replayed) или молча вырезаемые подписи **`thinking.signature`** в Claude Opus 5.6 / Fable 5.2 ломают длинные агентные сессии и указывают на подмену модели или пул сторонних IDE-аккаунтов.
- Усечённый OpenAI-совместимый слой без **`/v1/responses`**, ломаный Vision OCR или перегруженные ноды DeepSeek с 503 под нагрузкой не видны по прайсу.

RGS-1.0 оценивает каждое семейство **отдельно по шкале 0–100** воспроизводимыми автоматическими пробами.

---

## 2. Матрица критериев (0–100 баллов на семейство)

### 2.1 Claude (Anthropic · 100 баллов)
| Критерий | Вес | Что проверяется |
|---|---:|---|
| Нативный `/v1/messages` | 15 | Поддержка Anthropic Messages API (при откате на OpenAI compat — 5 баллов + флаг `CLAUDE_NON_NATIVE_PROTOCOL`) |
| **Live-Signed (Opus 5.6 и Fable 5.2)** | **25** | **3-шаговая криптографическая проба** (см. §3): живая подпись на 1-м ходу → неизменённый round-trip на 2-м ходу с уникальной `sig2 !== sig1` → обязательный **HTTP 400** на намеренно испорченной подписи на 3-м ходу |
| Ephemeral Prompt Caching | 25 | Cold → Warm (~5 500+ кириллических токенов, `cache_control: ephemeral`): ≥60% hit = 25, ≥20% = 12, 0% = 0 (`CLAUDE_CACHE_ZERO`) |
| Скрытый System Prompt | 15 | Минимальный запрос `"OK"` должен расходовать ≤80 входных токенов; иначе флаг `HIDDEN_PROMPT_INJECTION` |
| Tool Use | 10 | Корректный вызов `tools` + `tool_choice` |
| 40 KB SSE стрим | 10 | Отправка >40 КБ UTF-8 JSON без 16 КБ-залипания и обрывов потока |

### 2.2 GPT / Codex (OpenAI · 100 баллов)
| Критерий | Вес | Что проверяется |
|---|---:|---|
| Двойной протокол | 25 | Одновременная поддержка `/v1/responses` (Codex CLI) и `/v1/chat/completions` (с авто-фолбэком `max_completion_tokens`) |
| Strict JSON Schema | 20 | `response_format: { type: "json_schema", strict: true }` с точным соблюдением схемы |
| Prompt Caching | 25 | Cold → Warm (`prompt_cache_key` / `cached_tokens`), ≥50% = 25, ≥15% = 12 |
| Скрытый System Prompt | 15 | ≤80 токенов на минимальном `"OK"` |
| SSE Streaming TTFT | 15 | Непустой поток и замер TTFT |

### 2.3 Gemini (Google · 100 баллов)
| Критерий | Вес | Что проверяется |
|---|---:|---|
| Базовый стрим и стабильность | 25 | Непустой SSE-ответ, отсутствие ложных `SAFETY`/пустых ответов, замер TTFT |
| Контекстная игла 40 KB + Кэш | 25 | Поиск случайного кода `RGS-XXXX` внутри ~40 КБ русской спецификации + повторный кэш-хит |
| **Динамический PNG Vision OCR** | **25** | Генерация на лету уникального PNG со случайным 4-значным кодом (без предзаписанных картинок) и проверка точного распознавания цифр |
| Function Calling | 25 | Корректный вызов `tools` без потери `thought_signature` |

### 2.4 DeepSeek (100 баллов)
| Критерий | Вес | Что проверяется |
|---|---:|---|
| Точность RU-логики / `reasoning_content` | 25 | Случайная арифметика на русском + чистый вход (≤100 tok) + фиксация поля `reasoning_content` |
| Prefix Caching | 30 | Cold → Warm (`prompt_cache_hit_tokens` / `cached_tokens`), ≥50% = 30 |
| **3× параллельный burst TTFT** | **25** | 3 одновременных SSE-потока: 3/3 успеха и P95 TTFT < 12s |
| JSON Object Mode | 20 | `response_format: { type: "json_object" }` |

---

## 3. Протокол 3-шаговой проверки Live-Signed (Opus 5.6 / Fable 5.2)

1. **Ход 1 (Свежая подпись)**: отправка уникального расчёта `A * B` с `thinking: { type: "adaptive" }` (или `budget_tokens` на старых поколениях). Проверяется наличие непустой криптографической `thinking.signature` (≥60 символов base64/protobuf).
2. **Ход 2 (Round-trip без правок + анти-реплей)**: блок `content` 1-го хода (включая `thinking` + `sig1`) отправляется назад **байт-в-байт** с задачей `+ C`. Проверяется HTTP 200, точный ответ `A * B + C` и то, что `sig2 !== sig1` (ловит статический пул реплея `CLAUDE_SIGNATURE_REPLAY`).
3. **Ход 3 (Негативная проба с испорченной подписью)**: в `sig1` намеренно искажаются 6 символов. Настоящий апстрим Anthropic **обязан отклонить запрос с HTTP 400/422**. Если прокси возвращает HTTP 200 — значит он молча вырезает `thinking`/`signature` (`CLAUDE_SIGNATURE_STRIPPED`).

---

## 4. Грейды и правила анти-подмены

- **A+ (`Official Verified`)**: итоговый балл ≥ 88, проверено ≥ 2 семейств, **0 флагов** скрытого промпта и **пройдена проверка Live-Signed** (если тестировался Claude).
- **A (`Verified Standard`)**: итоговый балл ≥ 75.
- **B (`Budget / Pool Tier`)**: итоговый балл ≥ 55 (прозрачно маркируется как базовый/пул-маршрут).
- **C / F**: ниже порога 55 или ошибка 402 (недостаточно баланса).
- Обнаружение `HIDDEN_PROMPT_INJECTION` ограничивает итоговый балл сверху на 68; нарушение Live-Signed (`CLAUDE_SIGNATURE_REPLAY` / `CLAUDE_SIGNATURE_STRIPPED` / `CLAUDE_NOT_LIVE_SIGNED`) ограничивает балл на 78 и блокирует грейд `A+`.

---

## 5. English Summary

**RGS-1.0** is an open, zero-dependency benchmark standard for auditing LLM API gateways across **Claude**, **GPT**, **Gemini**, and **DeepSeek**. Highlights include a **3-step cryptographic Live-Signed check** on Claude Opus 5.6 & Fable 5.2 (verifying fresh multi-turn signatures AND requiring HTTP 400 rejection on tampered signatures), **on-the-fly PNG Vision OCR generation** for Gemini, **dual `/v1/responses` + `/v1/chat/completions`** testing for GPT/Codex, and **3× concurrent SSE burst TTFT** testing for DeepSeek.
