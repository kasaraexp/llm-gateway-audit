# llm-gateway-audit (v3.0.0 · RGS-2.0)

Независимый open-source CLI (**MIT · 0 зависимостей · Node.js 18+**) и референсная реализация стандарта **[RULLM Gateway Standard v2.0 (RGS-2.0)](./RGS-2.md)** для воспроизводимой проверки **любого AI API-шлюза** на подмену моделей, даунгрейд интеллекта, скрытые системные промпты и фальшивый Prompt Cache — с **1-клик анонимной отправкой отчёта на RULLM.ORG**:

1. **Claude (Anthropic · 100 баллов)** — нативный `/v1/messages`, **3-шаговая криптографическая проверка Live-Signed на Opus 5.6 и Fable 5.2** (`effort: medium` на 2-м ходу → уникальная `sig2 !== sig1` → обязательный **HTTP 400/422** при порче подписи), Ephemeral Prompt Cache, прозрачная классификация префиксов, **динамический анти-даунгрейд IQ-тест**, Tool Use и 40 КБ SSE-стрим.
2. **GPT / Codex (OpenAI · 100 баллов)** — двойной протокол `/v1/responses` + `/v1/chat/completions`, **криптографическая проверка `reasoning.encrypted_content`** (`store: false`), Prompt Caching (`prompt_cache_key`), прозрачный контроль скрытых промптов, **динамический IQ**, Strict JSON Schema и SSE TTFT.
3. **Gemini (Google · 100 баллов)** — стабильность стрима, **контроль системного префикса** (различает `CLEAN`, прозрачный `UPSTREAM_CACHED_PREFIX` по ставке 0.05× и некэшируемую инъекцию `HIDDEN_PROMPT_INJECTION`), 40 КБ контекстная игла + кэш, **динамический PNG Vision OCR** (генерация на лету случайного 4-значного PNG без внешних библиотек), **динамический IQ** и Function Calling.
4. **DeepSeek (100 баллов)** — RU-арифметика и `reasoning_content`, чистый вход, **динамический IQ**, Prefix Cache, **3× параллельный burst TTFT** и JSON Mode.
5. **1-клик отправка отчёта на RULLM.ORG (`--report`)** — публикует обезличенный 4-семейный результат на **[RULLM.ORG/audit/#rgs2-crowd](https://rullm.org/audit/#rgs2-crowd)**. **Ваш API-ключ строго вырезается белым списком полей и НИКОГДА не отправляется.**

---

## Быстрый старт (Node.js 18+, 0 зависимостей)

```bash
git clone https://github.com/kasaraexp/llm-gateway-audit.git
cd llm-gateway-audit

# 1. Полный 4-семейный бенчмарк RGS-2.0 + 1-клик отправка отчёта на rullm.org
node ./bin/cli.mjs --rgs2 \
  --base-url https://YOUR_GATEWAY/v1 \
  --api-key "$API_KEY" \
  --report --region RU-MSK

# 2. Сохранить Markdown / JSON отчёт локально (без отправки)
node ./bin/cli.mjs --rgs2 \
  --base-url https://YOUR_GATEWAY/v1 \
  --api-key "$API_KEY" \
  --markdown --out rgs2-report.md --no-prompt

# 3. Точечная 3-шаговая проверка Live-Signed для Opus 5.6 или Fable 5.2
node ./bin/cli.mjs --live-sign-only \
  --base-url https://YOUR_GATEWAY/v1 \
  --model claude-opus-5-6 \
  --api-key "$API_KEY"

# 4. Запуск без клонирования напрямую с GitHub
npx github:kasaraexp/llm-gateway-audit --rgs2 \
  --base-url https://YOUR_GATEWAY/v1 \
  --api-key "$API_KEY" --report
```

---

## Полная методика, краудсорс-радар и авто-листинг

- Спецификация RGS-2.0 (веса, динамический IQ, 3-уровневый префикс, анти-подмена): **[RGS-2.md](./RGS-2.md)** (предыдущая версия: [RGS-1.md](./RGS-1.md))
- Методика и публичный стандарт: **[RULLM.ORG/methodology/#rgs2](https://rullm.org/methodology/#rgs2)**
- Краудсорс-отчёты сообщества и проверенные шлюзы: **[RULLM.ORG/audit/#rgs2-crowd](https://rullm.org/audit/#rgs2-crowd)**
- Подать свой шлюз на автоматический 30-дневный аудит: **[RULLM.ORG/submit/](https://rullm.org/submit/)**

---

## English Summary

`llm-gateway-audit` v3.0.0 is a zero-dependency MIT CLI implementing **RULLM Gateway Standard v2.0 (RGS-2.0)**:
- **Dynamic Anti-Downgrade IQ Suite** across all 4 families (fresh randomized cognitive-trap math + multi-step state tracking on every run so proxies cannot memorize benchmarks).
- **3-Tier Prompt Prefix Transparency** across Claude, GPT, Gemini, and DeepSeek (clean `<=80 tok`, transparently disclosed `UPSTREAM_CACHED_PREFIX` billed at cache-read rate, or `HIDDEN_PROMPT_INJECTION` red flag).
- **Cryptographic Proof**: 3-step Claude Opus 5.6 & Fable 5.2 **Live-Signed** check (`effort: medium` on Turn 2 + HTTP 400 tamper rejection) AND OpenAI `/v1/responses` **`reasoning.encrypted_content`** verification.
- **1-Click Anonymized Reporting (`--report`)**: upload verified 4-family telemetry to `https://rullm.org/api/rgs/crowd-report` without ever transmitting your API key.

### Testing

```bash
npm test
```

## License

MIT
