# RULLM Gateway Standard v3.0 (RGS-3.0)

**Version:** `RGS-3.0` (`llm-gateway-audit` v4.0.1) · **License:** MIT · **Dependencies:** Zero (pure Node.js 18+)

RGS-3.0 is an open, reproducible technical benchmark for evaluating third-party AI API gateways across 4 frontier model families (**Claude**, **GPT / Codex**, **Gemini**, **DeepSeek**).

---

## Why RGS-3.0? (Key Improvements Over RGS-2.0)

1. **Separates Authenticity / Cheating from Infrastructure Topology**:
   - Real-world multi-account relays load-balance requests across upstream key pools to maintain uptime and high concurrency. Under RGS-2.0, a single un-sticky cold→warm cache miss cost −20 to −25 points, punishing honest multi-key gateways almost as harshly as model-spoofing relays.
   - RGS-3.0 restructures every family into **4 universal pillars (`35 / 30 / 20 / 15 = 100 pts`)** and evaluates caching via a **3-turn Sticky Session (`Cold → Warm 1 → Warm 2`)** sending standard agent affinity signals (`X-Session-ID`, `prompt_cache_key`, Anthropic `cache_control: ephemeral`).
2. **2-Shot Confirmed Prompt Prefix Transparency**:
   - Eliminates cold-start false positives on upstream pools that carry a cached prefix (billed at ~0.05× cache-read rate). If Turn 1 exceeds the clean token threshold without cache hit, RGS-3.0 automatically runs a Turn 2 confirmation before deciding between `UPSTREAM_CACHED_PREFIX` (−2 pt disclosure, no red flag) and `HIDDEN_UNCACHED_INJECTION` (hard red flag).
3. **2-Point Output Token Billing Honesty Check**:
   - Catches dishonest proxies that inflate `output_tokens` / `completion_tokens` multipliers (1.5×–3×), while using a two-point slope test (`Δreported / Δestimated`) so honest reasoning models with unreported fixed thinking tokens are never falsely penalized.
4. **3-Task Randomized Anti-Downgrade IQ Suite**:
   - Adds a 3rd fresh parameterized task (`parity_rule_deduction`) alongside `cognitive_trap_math` and `ledger_state_tracking`, eliminating single-blip noise while still flagging `0/3` as `INTELLIGENCE_DEGRADED`.
5. **Real Streamed Throughput (`tok/s`) + Incremental `--family` Mode (~40% Cheaper)**:
   - Measures real streamed output tokens/sec alongside TTFT and 40 KB anti-16KB DPI checks, merges large-payload probes, and adds `--family claude|gpt|gemini|deepseek` for sub-cent single-channel re-audits.

---

## Four Universal Pillars (100 pts per Family)

| Pillar | Weight | What It Measures |
|---|---:|---|
| **1. Authenticity & Billing Purity** | **35 pts** | Cryptographic identity proof (20 pts: Claude 3-step Live-Signed / GPT `reasoning.encrypted_content` / Gemini dynamic PNG OCR / DeepSeek reasoning fidelity) · 2-shot Prompt Prefix Transparency (8 pts) · 2-point Output Token Billing Honesty (7 pts) |
| **2. Protocol & Core Capability** | **30 pts** | Native endpoints / 40 KB Needle (10 pts) · 3-task randomized Anti-Downgrade IQ (12 pts: `3/3=12`, `2/3=9`, `1/3=4`, `0/3=0 + Red Flag`) · Tool Calling / Strict JSON Schema / JSON Mode (8 pts) |
| **3. Speed, Streaming & Reliability** | **20 pts** | 40 KB UTF-8 anti-16KB / anti-zombie SSE stream (10 pts; DeepSeek 6 pts + 3× parallel burst 6 pts) · TTFT tiers + Output Throughput `tok/s` (10 pts; DeepSeek 8 pts) |
| **4. Prompt Cache & Session Stickiness** | **15 pts** | 3-turn Sticky Session (`Cold → Warm 1 → Warm 2` with `X-Session-ID` + `prompt_cache_key`): **Sticky** (both warm turns `≥40%` & peak `≥60%`) = **15/15** · **Multi-Account Pool** (`max≥25% || avg≥15%`) = **11/15** · **Partial** (`>0%`) = **5/15** · **None** (`0%`) = **0/15** (never a cheating red flag) |

---

## Hard Cheating Red Flags vs Informational Topology

Only **verified cheating or severe model substitution** triggers a Hard Red Flag that caps the composite score at **≤ 72** and blocks Grades **A+** and **A**:

1. `MODEL_SIGNATURE_TAMPERED` / `CLAUDE_SIGNATURE_STRIPPED` / `CLAUDE_SIGNATURE_REPLAY` / `CLAUDE_SIGNATURE_BROKEN_ROUNDTRIP` / `CLAUDE_NOT_LIVE_SIGNED`
2. `HIDDEN_UNCACHED_INJECTION` (confirmed uncached extra input tokens across 2 consecutive minimal requests)
3. `TOKEN_BILLING_INFLATED` (confirmed linear output token multiplier across 40-word and 80-word probes)
4. `INTELLIGENCE_DEGRADED` (`0/3` randomized anti-downgrade reasoning tasks)

**Never a Red Flag**:
- Multi-account pool caching (`cacheMode: 'pool'`, 11/15 pts)
- Zero cache pass-through (`cacheMode: 'none'`, 0/15 pts — max score 85 → Grade A, cannot earn A+)
- Disclosed `UPSTREAM_CACHED_PREFIX` (confirmed ≥80% cached at cache-read rate, 6/8 pts)

---

## Grades & Objective Capability Badges

| Grade | Tier | Requirements |
|---|---|---|
| **A+** | `official_verified` | Composite `≥ 88`, Authenticity pillar avg `≥ 32 / 35`, `≥ 2` families tested, `0` Cheating Red Flags |
| **A** | `verified_production` | Composite `≥ 78`, `0` Cheating Red Flags |
| **B** | `standard_pool` | Composite `≥ 60` (or capped `≤ 72` due to Cheating Red Flag) |
| **C** | `below_threshold` | Composite `< 60` |
| **F** | `failed` | Unreachable or `HTTP 402` insufficient credit |

**Independent Capability Badges**:
- `authentic_model`: Authenticity avg `≥ 30/35`, Claude Live-Signed not failed, 0 cheating red flags
- `honest_billing`: No uncached prompt injection and no output token billing inflation
- `sticky_cache` / `pool_cache`: Verified cache topology across tested families
- `zero_16kb_stall`: All tested families passed the 40 KB UTF-8 SSE stream check without stall or zombie keepalives

---

## Quick CLI Reference

```bash
# Full 4-family RGS-3.0 audit + 1-click anonymized report to rullm.org
node ./bin/cli.mjs --rgs3 --base-url https://YOUR_GATEWAY/v1 --api-key "$API_KEY" --report --region RU-MSK

# Fast single-family incremental audit (e.g. DeepSeek only, <$0.01)
node ./bin/cli.mjs --rgs3 --family deepseek --base-url https://YOUR_GATEWAY/v1 --api-key "$API_KEY"

# Export JSON / Markdown locally without uploading
node ./bin/cli.mjs --rgs3 --base-url https://YOUR_GATEWAY/v1 --api-key "$API_KEY" --markdown --out rgs3.md --no-prompt
```
