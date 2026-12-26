# llm-gateway-audit (v2.0.0 · RGS-1.0)

Независимый open-source CLI (**MIT · 0 зависимостей · Node.js 18+**) и референсная реализация стандарта **[RULLM Gateway Standard v1.0 (RGS-1.0)](./RGS-1.md)** для воспроизводимой проверки **любого AI API-шлюза**:

1. **Claude (Anthropic · 100 баллов)** — нативный `/v1/messages`, **3-шаговая криптографическая проверка живых подписей Live-Signed на Opus 5.6 и Fable 5.2** (свежая `sig1` → round-trip + уникальная `sig2` → обязательный **HTTP 400** на испорченной подписи против реплея и вырезания `thinking`), Ephemeral Prompt Cache, скрытый system prompt, Tool Use и 40 КБ SSE-стрим.
2. **GPT / Codex (OpenAI · 100 баллов)** — двойной протокол `/v1/responses` + `/v1/chat/completions` (с авто-фолбэком `max_completion_tokens`), Strict JSON Schema, Prompt Caching (`prompt_cache_key`), скрытый промпт и SSE TTFT.
3. **Gemini (Google · 100 баллов)** — стабильность стриминга, 40 КБ контекстная игла + кэш, **динамический PNG Vision OCR** (генерация на лету случайного 4-значного PNG без внешних библиотек) и Function Calling.
4. **DeepSeek (100 баллов)** — точность RU-логики и `reasoning_content`, Prefix Cache, **3× параллельный burst TTFT** (ловит перегруженные релеи с 503) и JSON Object Mode.

> Публичный рейтинг, спецификация RGS-1.0 и автоматический листинг шлюзов: **[RULLM.ORG/methodology/#rgs1](https://rullm.org/methodology/#rgs1)** · **[RULLM.ORG/submit/](https://rullm.org/submit/)**

---

## Быстрый старт (Node.js 18+, 0 зависимостей)

```bash
git clone https://github.com/kasaraexp/llm-gateway-audit.git
cd llm-gateway-audit

# 1. Полный 4-семейный бенчмарк RGS-1.0 (авто-выбор моделей из /v1/models)
node ./bin/cli.mjs --rgs1 \
  --base-url https://YOUR_GATEWAY/v1 \
  --api-key "$API_KEY" \
  --markdown --out rgs1-report.md

# 2. Точечная 3-шаговая проверка Live-Signed (живая подпись на лету) для Opus 5.6 или Fable 5.2
node ./bin/cli.mjs --live-sign-only \
  --base-url https://YOUR_GATEWAY/v1 \
  --model claude-opus-5-6 \
  --api-key "$API_KEY"

# 3. Классическая проверка одной модели (Prompt Cache + скрытый промпт + 40 KB SSE)
node ./bin/cli.mjs \
  --base-url https://YOUR_GATEWAY/v1 \
  --api-key "$API_KEY" \
  --model deepseek-v4-1-flash \
  --protocol anthropic
```

### Ручное указание моделей в `--rgs1` (опционально)

```bash
node ./bin/cli.mjs --rgs1 \
  --base-url https://YOUR_GATEWAY/v1 \
  --api-key "$API_KEY" \
  --claude-opus claude-opus-5-6 \
  --claude-fable claude-fable-5-2 \
  --gpt gpt-6.3-astra \
  --gemini gemini-4-hydrogen \
  --deepseek deepseek-v4-1-flash \
  --json
```

---

## Полная методика и авто-листинг

- Подробная спецификация весов и правил анти-подмены: **[RGS-1.md](./RGS-1.md)**
- Методика и сравнение шлюзов на сайте: **[RULLM.ORG/methodology/#rgs1](https://rullm.org/methodology/#rgs1)**
- Аудит Prompt Caching и живой каталог проверенных шлюзов: **[RULLM.ORG/audit/](https://rullm.org/audit/)**
- Подать свой шлюз на автоматический RGS-1 аудит и 30-дневный мониторинг: **[RULLM.ORG/submit/](https://rullm.org/submit/)**

---

## English Summary

`llm-gateway-audit` v2.0.0 is a zero-dependency MIT CLI implementing **RULLM Gateway Standard v1.0 (RGS-1.0)**:
- **Claude**: Native `/v1/messages`, **3-step cryptographic Live-Signed check on Opus 5.6 & Fable 5.2** (detects signature replay pools and proxies that strip thinking blocks), Ephemeral Prompt Caching, hidden prompt injection, Tool Use, and 40 KB SSE stability.
- **GPT / Codex**: Dual `/v1/responses` + `/v1/chat/completions` (`max_completion_tokens` fallback), Strict JSON Schema, Prompt Caching, and SSE TTFT.
- **Gemini**: On-the-fly pure-Node **PNG Vision OCR** (random 4-digit code), 40 KB Russian Needle + Context Caching, Function Calling, and stream stability.
- **DeepSeek**: Reasoning/RU fidelity, Prefix Cache, **3× parallel SSE burst TTFT**, and JSON mode.

### Testing

```bash
npm test
```

## License

MIT
