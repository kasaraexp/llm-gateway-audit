# llm-gateway-audit

Независимый CLI без внешних зависимостей для проверки **любого AI API-шлюза** за 15 секунд:

1. **Реальный Prompt Caching (Cold → Warm)** — проверяет проброс `cache_control` (`/v1/messages`) и `prompt_cache_key` (`/v1/responses`), измеряет фактический `cache_read` (%) и падение задержки.
2. **Скрытый System Prompt** — отправляет минимальный запрос `"OK"` и ловит прокси, которые тайно подмешивают тысячи входных токенов.
3. **Отпечаток кириллического токенизатора** — прогоняет эталонную русскую спецификацию и выводит точный `input_tokens` + `returnedModel` (помогает выявлять подмену семейства моделей).
4. **Проверка стриминга > 16 КБ (40 КБ JSON + SSE)** — диагностирует сетевой троттлинг ~16 КБ и обрывы длинных потоковых ответов.

> Сравнительная таблица 18 шлюзов РФ и Казахстана с методикой и формой публикации воспроизводимых логов: **[RULLM.ORG/audit/](https://rullm.org/audit/)**

---

## Быстрый старт (Node.js 18+, 0 зависимостей)

```bash
git clone https://github.com/kasaraexp/llm-gateway-audit.git
cd llm-gateway-audit

# 1. Проверка Anthropic Messages (/v1/messages) — Claude Code / DeepSeek
node ./bin/cli.mjs \
  --base-url https://YOUR_GATEWAY/v1 \
  --api-key "$API_KEY" \
  --model deepseek-v4-1-flash \
  --protocol anthropic

# 2. Проверка OpenAI Responses (/v1/responses) — Codex CLI
node ./bin/cli.mjs \
  --base-url https://YOUR_GATEWAY/v1 \
  --api-key "$API_KEY" \
  --model gpt-6.2-sol \
  --protocol responses \
  --markdown --out audit-report.md
```

### Примеры поддерживаемых протоколов

| Протокол (`--protocol`) | Эндпоинт | Поля кэша | Основные клиенты |
|---|---|---|---|
| `anthropic` | `POST /v1/messages` | `cache_control: ephemeral` → `cache_read_input_tokens` | Claude Code, DeepSeek Harness (`dsh`), Anthropic SDK |
| `responses` | `POST /v1/responses` | `prompt_cache_key` → `input_tokens_details.cached_tokens` | OpenAI Codex CLI, OpenAI Responses SDK |
| `openai` | `POST /v1/chat/completions` | `prompt_tokens_details.cached_tokens` / `prompt_cache_hit_tokens` | Cursor, Cline, Aider, n8n, Dify |

---

## Ориентиры из независимого аудита (декабрь 2026)

На эталонном русскоязычном тексте (16× Python-спецификация) разные семейства моделей возвращают разный счётчик токенов:

| Модель | Протокол | Токены (рус. блок) | Ожидаемый Warm hit |
|---|---|---|---|
| `claude-opus-5-5` | `/v1/messages` | ~2 144 | 90–99% |
| `deepseek-v4-1-flash` | `/v1/messages` | ~1 654 | 85–96% |
| `gpt-6.2-sol` | `/v1/responses` | ~1 265 | 90–97% |

Если на повторном запросе `cache_read = 0`, а биллинг списал полную ставку входа — шлюз не пробрасывает Prompt Caching (в кодинг-агентах при 90% кэш-хите это увеличивает чек в 5–15×).

### Полезные ресурсы сообщества

- [Аудит Prompt Caching и защиты от подмены на 18 шлюзах РФ и KZ](https://rullm.org/audit/)
- [Калькулятор бюджета при 90% кэше и «налоге на кириллицу» +54%](https://rullm.org/calculator/)
- [Q&A: почему в Claude и Cursor счёт растёт в 6–7× из-за кириллицы и сломанного кэша](https://rullm.org/qa/claude-kirillitsa-54-prompt-caching/)
- [Q&A: диагностика сетевого троттлинга ~16 КБ на зарубежных хостингах и Cloudflare](https://rullm.org/qa/rossiya-16kb-cloudflare-bez-vpn-api/)
- [Отправить воспроизводимый лог своего шлюза в открытый рейтинг](https://rullm.org/submit/)

---

## English Summary

`llm-gateway-audit` is a zero-dependency MIT CLI for verifying any OpenAI- or Anthropic-compatible LLM gateway:
- Runs a **Cold → Warm Prompt Caching probe** (`/v1/messages`, `/v1/responses`, `/v1/chat/completions`).
- Detects **hidden system prompt injection** via minimal `"OK"` token inspection.
- Tests **>16 KB payload + SSE streaming stability** (~40 KB UTF-8 JSON upload).
- Exports clean Markdown or JSON reports for public gateway audits.

### Testing

```bash
npm test
```

## License

MIT
