# llm-gateway-audit (v4.0.1 · RGS-3.0)

Независимый open-source CLI (**MIT · 0 зависимостей · Node.js 18+**) и референсная реализация стандарта **[RULLM Gateway Standard v3.0 (RGS-3.0)](./RGS-3.md)** для честной и воспроизводимой проверки **любого AI API-шлюза** по 4 универсальным столпам (`35 / 30 / 20 / 15 = 100` баллов) — с **1-клик анонимной отправкой отчёта на RULLM.ORG**:

1. **Подлинность и честный биллинг (`35 баллов`)** — крипто-проверка подлинности (3-шаговый Live-Signed для Claude Opus/Fable, GPT `/v1/responses` `reasoning.encrypted_content`, динамический PNG Vision OCR для Gemini, целостность DeepSeek), **2-шаговая подтверждённая прозрачность префикса** (без ложных красных флагов на холодном старте кэш-пулов 0.05×) и **2-точечный аудит честности биллинга выходных токенов** (ловит накрутку `output_tokens` 1.5×–3× без ложных срабатываний на reasoning-моделях).
2. **Протокол и базовые возможности (`30 баллов`)** — нативные `/v1/messages`, двойной `/v1/responses` + `/v1/chat/completions`, контекстная игла 26–40 КБ, Tool Calling / Strict JSON Schema и **3-задачный динамический анти-даунгрейд IQ-тест** (свежие случайные параметры на каждом прогоне).
3. **Скорость, стриминг и стабильность (`20 баллов`)** — 40 КБ UTF-8 SSE без залипания на 16 КБ и зомби-keepalive, TTFT, реальная скорость генерации **`tok/s`** и 3× параллельный burst.
4. **Prompt Cache и липкость сессии (`15 баллов`)** — **3-ходовая липкая сессия (`Cold → Warm 1 → Warm 2`)** с заголовком `X-Session-ID`, `prompt_cache_key` и `cache_control: ephemeral`. Справедливо различает **Sticky Cache (15/15)**, **Multi-Account Pool Cache (11/15, без красного флага)** и отсутствие кэша **(0/15, макс. 85 = грейд A)**.
5. **Инкрементальный режим `--family` (~40% дешевле)** — можно перепроверить одно семейство (например, `--family deepseek` за <$0.01) без полного прогона Claude/GPT.

---

## Быстрый старт (Node.js 18+, 0 зависимостей)

```bash
git clone https://github.com/kasaraexp/llm-gateway-audit.git
cd llm-gateway-audit

# 1. Полный 4-семейный аудит RGS-3.0 + 1-клик отправка отчёта на rullm.org
node ./bin/cli.mjs --rgs3 \
  --base-url https://YOUR_GATEWAY/v1 \
  --api-key "$API_KEY" \
  --report --region RU-MSK

# 2. Быстрый точечный аудит одного семейства (например, только DeepSeek)
node ./bin/cli.mjs --rgs3 --family deepseek \
  --base-url https://YOUR_GATEWAY/v1 \
  --api-key "$API_KEY" --no-prompt

# 3. Сохранить Markdown / JSON отчёт локально (без отправки)
node ./bin/cli.mjs --rgs3 \
  --base-url https://YOUR_GATEWAY/v1 \
  --api-key "$API_KEY" \
  --markdown --out rgs3-report.md --no-prompt

# 4. Точечная 3-шаговая проверка Live-Signed для Opus 5.6 или Fable 5.2
node ./bin/cli.mjs --live-sign-only \
  --base-url https://YOUR_GATEWAY/v1 \
  --model claude-opus-5-6 \
  --api-key "$API_KEY"

# 5. Запуск напрямую с GitHub (без клонирования)
npx github:kasaraexp/llm-gateway-audit --rgs3 \
  --base-url https://YOUR_GATEWAY/v1 \
  --api-key "$API_KEY" --report
```

> Предыдущие режимы `--rgs2`, `--rgs1` и одномодельный `--model <id>` сохранены полностью обратно совместимыми.

---

## Полная методика, краудсорс-радар и авто-листинг

- Спецификация RGS-3.0 (4 столпа, липкость кэша, 2-шаговый префикс, аудит биллинга токенов): **[RGS-3.md](./RGS-3.md)** (архив: [RGS-2.md](./RGS-2.md), [RGS-1.md](./RGS-1.md))
- Методика и публичный стандарт: **[RULLM.ORG/methodology/#rgs3](https://rullm.org/methodology/#rgs3)**
- Краудсорс-отчёты сообщества и проверенные шлюзы: **[RULLM.ORG/audit/#rgs3-crowd](https://rullm.org/audit/#rgs3-crowd)**
- Подать свой шлюз на автоматический 30-дневный аудит: **[RULLM.ORG/submit/](https://rullm.org/submit/)**

---

## English Summary

`llm-gateway-audit` v4.0.0 implements **RULLM Gateway Standard v3.0 (RGS-3.0)**:
- **4 Universal Pillars (`35 / 30 / 20 / 15`)** separating authenticity/billing purity from multi-account cache topology.
- **3-Turn Sticky Session Cache (`Cold → Warm 1 → Warm 2`)** sending `X-Session-ID` + `prompt_cache_key` + Anthropic `cache_control`: Sticky (`15/15`), Multi-Account Pool (`11/15`, no red flag), Partial (`5/15`), or None (`0/15`).
- **2-Shot Confirmed Prompt Prefix Transparency** (eliminates cold-start false positives on cached-prefix pools) and **2-Point Output Token Billing Honesty** (catches linear token-count inflation without penalizing reasoning models).
- **3-Task Randomized Anti-Downgrade IQ**, **40 KB SSE + real `tok/s`**, and **`--family`** incremental mode.
- **1-Click Anonymized Reporting (`--report`)**: API keys are stripped by a strict field whitelist and NEVER transmitted.

### Testing

```bash
npm test
```

## License

MIT
