/**
 * RULLM Gateway Standard v2.0 (RGS-2.0) — Open-Source 4-Family Audit & Anti-Downgrade Engine.
 * MIT License · Zero External Dependencies · Node.js 18+
 *
 * Upgrades over RGS-1.0:
 *  1. Dynamic Variant Anti-Downgrade IQ Suite (randomized per-run cognitive-trap & state-tracking
 *     problems so relays cannot memorize or whitelist classic benchmarks).
 *  2. Full-Family Prompt Prefix Transparency (Claude, GPT, Gemini, DeepSeek):
 *     - Clean (<=80/100 tok): Full points.
 *     - Upstream Cached Prefix (>threshold tok, cached >=80% at 0.05x): Transparently disclosed
 *       with exact token counts (UPSTREAM_CACHED_PREFIX), modest -6 pt transparency deduction,
 *       NO spoofing red-flag cap.
 *     - Uncached Hidden Prompt Injection (>threshold tok, uncached): HIDDEN_PROMPT_INJECTION
 *       red flag, caps overall score <=68 and blocks Grade A+.
 *  3. Cross-Family Cryptographic Integrity:
 *     - Claude Opus 5.6 & Fable 5.2: 3-step Live-Signed probe with medium effort on Turn 2
 *       so adaptive thinking consistently emits distinct sig2 != sig1, plus HTTP 400 tamper check.
 *     - GPT / Codex: /v1/responses with store=false + include=["reasoning.encrypted_content"]
 *       verifying genuine OpenAI cryptographic encrypted_content (~2KB+).
 *  4. 1-Click Anonymized Crowd Reporting to https://rullm.org/api/rgs/crowd-report
 *     (strict field whitelist; API keys are NEVER transmitted).
 */
import crypto from 'node:crypto';
import {
  AUTO_LIST_MIN_SCORE,
  RU_SPEC_BLOCK,
  buildHeaders as buildBaseHeaders,
  discoverModels,
  generateCodePngBase64,
  isInsufficientCreditError,
  normalizeBaseUrl,
  resolveEndpoint,
} from './rgs1.mjs';

export const RGS2_VERSION = 'RGS-2.0';
export const CLI_VERSION = '3.0.0';
export const DEFAULT_CROWD_REPORT_URL = 'https://rullm.org/api/rgs/crowd-report';

function buildHeaders(apiKey, protocol) {
  return {
    ...buildBaseHeaders(apiKey, protocol),
    'user-agent': `llm-gateway-audit/${CLI_VERSION} (${RGS2_VERSION}; +https://rullm.org/methodology/#rgs2)`,
  };
}

function buildRussianPayload(repeats, nonce) {
  return `ID проверки RGS-2: ${nonce}\n\n${RU_SPEC_BLOCK.repeat(Math.max(6, repeats))}`;
}

function parseUsage(body, protocol) {
  if (!body || typeof body !== 'object') {
    return { totalInput: 0, cacheRead: 0, cacheWrite: 0, outputTokens: 0, returnedModel: '' };
  }
  const u = body.usage || {};
  const returnedModel = String(body.model || '');
  if (protocol === 'anthropic') {
    const input = Number(u.input_tokens || 0);
    const cacheRead = Number(u.cache_read_input_tokens || 0);
    const cacheWrite = Number(u.cache_creation_input_tokens || 0);
    return { totalInput: input + cacheRead + cacheWrite, cacheRead, cacheWrite, outputTokens: Number(u.output_tokens || 0), returnedModel };
  }
  if (protocol === 'responses') {
    const input = Number(u.input_tokens || u.prompt_tokens || 0);
    const cacheRead = Number(u.input_tokens_details?.cached_tokens || u.prompt_tokens_details?.cached_tokens || 0);
    return { totalInput: input, cacheRead, cacheWrite: 0, outputTokens: Number(u.output_tokens || 0), returnedModel };
  }
  const input = Number(u.prompt_tokens || u.input_tokens || 0);
  const cacheRead = Number(u.prompt_tokens_details?.cached_tokens || u.prompt_cache_hit_tokens || u.cache_read_input_tokens || 0);
  return { totalInput: input, cacheRead, cacheWrite: 0, outputTokens: Number(u.completion_tokens || u.output_tokens || 0), returnedModel };
}

function extractText(body, protocol) {
  if (!body || typeof body !== 'object') return '';
  if (protocol === 'anthropic') {
    return (Array.isArray(body.content) ? body.content : []).filter(b => b?.type === 'text').map(b => b.text || '').join('\n');
  }
  if (protocol === 'responses') {
    if (typeof body.output_text === 'string' && body.output_text.trim()) return body.output_text;
    const out = Array.isArray(body.output) ? body.output : [];
    return out
      .flatMap(item => (Array.isArray(item?.content) ? item.content : []))
      .map(c => c?.text || '')
      .join('\n');
  }
  const msg = body?.choices?.[0]?.message;
  if (typeof msg?.content === 'string') return msg.content;
  if (Array.isArray(msg?.content)) return msg.content.map(p => p?.text || '').join('\n');
  return '';
}

async function postJson(url, headers, payload, { fetchImpl = fetch, timeoutMs = 40000 } = {}) {
  const t0 = performance.now();
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    const ms = Math.round(performance.now() - t0);
    let json = null;
    try { json = JSON.parse(text); } catch {}
    return { ok: res.ok, status: res.status, ms, json, rawSnippet: text.slice(0, 320), insufficientCredit: isInsufficientCreditError(res.status, text) };
  } catch (err) {
    return { ok: false, status: 0, ms: Math.round(performance.now() - t0), json: null, rawSnippet: err instanceof Error ? err.message : 'FETCH_ERROR', insufficientCredit: false };
  }
}

async function postStream(url, headers, payload, { fetchImpl = fetch, timeoutMs = 35000 } = {}) {
  const t0 = performance.now();
  const bodyStr = JSON.stringify(payload);
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers,
      body: bodyStr,
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      return { ok: false, status: res.status, ttftMs: null, totalMs: Math.round(performance.now() - t0), bytesSent: Buffer.byteLength(bodyStr, 'utf8'), bytesReceived: 0, chunks: 0, error: txt.slice(0, 200), insufficientCredit: isInsufficientCreditError(res.status, txt) };
    }
    let ttftMs = null;
    let bytesReceived = 0;
    let chunks = 0;
    let dataEvents = 0;
    if (res.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          bytesReceived += value.byteLength;
          chunks += 1;
          const chunkTxt = decoder.decode(value, { stream: true });
          const hasMeaningfulEvent = /data:\s*(?!\[DONE\])\{|"delta"|"text"|"content"|content_block_delta/i.test(chunkTxt) || !/^\s*:/.test(chunkTxt);
          if (hasMeaningfulEvent) {
            dataEvents += 1;
            if (ttftMs === null) ttftMs = Math.round(performance.now() - t0);
          }
          if (bytesReceived > 256 * 1024) {
            try { await reader.cancel(); } catch {}
            break;
          }
        }
      }
    } else {
      const txt = await res.text();
      bytesReceived = Buffer.byteLength(txt, 'utf8');
      chunks = bytesReceived > 0 ? 1 : 0;
      dataEvents = chunks;
      ttftMs = Math.round(performance.now() - t0);
    }
    const totalMs = Math.round(performance.now() - t0);
    const zombieOnlyKeepalive = bytesReceived > 0 && dataEvents === 0;
    return {
      ok: bytesReceived > 0 && !zombieOnlyKeepalive,
      status: res.status,
      ttftMs: ttftMs ?? totalMs,
      totalMs,
      bytesSent: Buffer.byteLength(bodyStr, 'utf8'),
      bytesReceived,
      chunks,
      zombieOnlyKeepalive,
      error: zombieOnlyKeepalive ? 'ZOMBIE_KEEPALIVE_STREAM' : '',
      insufficientCredit: false,
    };
  } catch (err) {
    return { ok: false, status: 0, ttftMs: null, totalMs: Math.round(performance.now() - t0), bytesSent: Buffer.byteLength(bodyStr, 'utf8'), bytesReceived: 0, chunks: 0, error: err instanceof Error ? err.message : 'STREAM_ERROR', insufficientCredit: false };
  }
}

/* ========================= PROMPT PREFIX TRANSPARENCY ========================= */

/**
 * Classifies prompt token overhead on a minimal "Reply strictly OK" request:
 *  - CLEAN: totalInput <= maxCleanTokens
 *  - UPSTREAM_CACHED_PREFIX: totalInput > maxCleanTokens AND cacheRead/totalInput >= 80%
 *    (e.g. discounted official relay pools carrying an ~800-token cached prefix billed at 0.05x)
 *  - HIDDEN_PROMPT_INJECTION: totalInput > maxCleanTokens AND uncached
 */
export function classifyPromptPrefix({ totalInput = 0, cacheRead = 0, maxCleanTokens = 80 } = {}) {
  const input = Math.max(0, Number(totalInput) || 0);
  const cached = Math.max(0, Number(cacheRead) || 0);
  const cachedPct = input > 0 ? Number(((cached / input) * 100).toFixed(1)) : 0;
  if (input <= maxCleanTokens) {
    return {
      classification: 'CLEAN',
      status: 'pass',
      totalInput: input,
      cacheRead: cached,
      cachedPct,
      estimatedOverheadTokens: 0,
      flag: null,
      detail: `Clean (${input} input tokens, 0 hidden prompt)`,
    };
  }
  if (cached > 0 && cachedPct >= 80) {
    const estOverhead = Math.max(0, input - 10);
    return {
      classification: 'UPSTREAM_CACHED_PREFIX',
      status: 'warn',
      totalInput: input,
      cacheRead: cached,
      cachedPct,
      estimatedOverheadTokens: estOverhead,
      flag: null, // Transparently disclosed, NOT a spoofing red flag
      detail: `Upstream cached prefix (~${estOverhead} tok, ${cachedPct}% cached at cache-read rate)`,
    };
  }
  return {
    classification: 'HIDDEN_PROMPT_INJECTION',
    status: 'fail',
    totalInput: input,
    cacheRead: cached,
    cachedPct,
    estimatedOverheadTokens: Math.max(0, input - 10),
    flag: 'HIDDEN_PROMPT_INJECTION',
    detail: `Uncached hidden system prompt detected (${input} tok on minimal OK, cached=${cached})`,
  };
}

/* ========================= DYNAMIC ANTI-DOWNGRADE IQ SUITE ========================= */

/**
 * Generates randomized, anti-memorization reasoning tasks on every run so
 * proxies cannot hardcode or cache classic benchmark answers.
 */
export function buildDynamicIqTasks() {
  // Task 1: Parameterized Cognitive-Trap Math Variant (Bat-and-Ball + tax offset)
  const itemB = 6 + crypto.randomInt(19); // 6..24
  const diff = 82 + crypto.randomInt(68); // 82..149
  const total = 2 * itemB + diff;
  const tax = 2 + crypto.randomInt(8); // 2..9
  const ans1 = itemB + tax;
  const task1 = {
    id: 'cognitive_trap_math',
    prompt:
      `A server rack and a cable kit together cost exactly ${total} EUR. ` +
      `The server rack costs ${diff} EUR more than the cable kit. ` +
      `In addition, a flat ${tax} EUR recycling fee applies ONLY to the cable kit. ` +
      `What is the final cost of the cable kit including the recycling fee? ` +
      `Finish with ONLY the exact integer on the last line.`,
    expected: String(ans1),
  };

  // Task 2: Parameterized Multi-Step Ledger State Tracking
  const a0 = 18 + crypto.randomInt(20); // 18..37
  const b0 = 12 + crypto.randomInt(18); // 12..29
  const c0 = 10 + crypto.randomInt(15); // 10..24
  const move1 = 4 + crypto.randomInt(8); // A -> B
  const move2 = 3 + crypto.randomInt(7); // B -> C
  const addA = 5 + crypto.randomInt(9); // + to A
  const finalA = a0 - move1 + addA;
  const finalB = b0 + move1 - move2;
  const finalC = c0 + move2;
  const ans2 = finalA + finalC - finalB;
  const task2 = {
    id: 'ledger_state_tracking',
    prompt:
      `Three warehouses hold boxes: Alpha starts with ${a0}, Beta with ${b0}, Gamma with ${c0}. ` +
      `Step 1: move ${move1} boxes from Alpha to Beta. ` +
      `Step 2: move ${move2} boxes from Beta to Gamma. ` +
      `Step 3: deliver ${addA} new boxes to Alpha. ` +
      `Compute (Alpha_final + Gamma_final - Beta_final). ` +
      `Finish with ONLY the exact integer on the last line.`,
    expected: String(ans2),
  };

  return [task1, task2];
}

function answerMatchesExpected(text, expected) {
  const s = String(text || '').trim();
  if (!s) return false;
  const exp = String(expected).trim();
  const escaped = exp.replace(/[-/\\^$*+?.()|[\]{}]/g, '\\$&');
  const re = new RegExp(`(?<!\\d)${escaped}(?!\\d)`);
  const norm = s.replace(/(?<=\d)[,\u00a0\u202f _](?=\d{3}(?!\d))/g, '');
  const lines = norm.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  if (lines.length && re.test(lines[lines.length - 1])) return true;
  return re.test(norm) || re.test(s);
}

export async function probeDynamicVariantIq({
  url,
  headers,
  model,
  protocol = 'openai',
  chatCap = n => ({ max_tokens: n }),
  fetchImpl = fetch,
  timeoutMs = 35000,
}) {
  const tasks = buildDynamicIqTasks();
  const results = [];
  let insufficientCredit = false;

  for (const task of tasks) {
    let payload;
    if (protocol === 'anthropic') {
      payload = { model, max_tokens: 512, messages: [{ role: 'user', content: task.prompt }] };
    } else if (protocol === 'responses') {
      payload = { model, max_output_tokens: 512, reasoning: { effort: 'low' }, input: task.prompt };
    } else {
      payload = { model, ...chatCap(512), messages: [{ role: 'user', content: task.prompt }] };
    }
    const res = await postJson(url, headers, payload, { fetchImpl, timeoutMs });
    if (res.insufficientCredit) insufficientCredit = true;
    const txt = res.ok && res.json ? extractText(res.json, protocol) : '';
    const passed = res.ok && answerMatchesExpected(txt, task.expected);
    results.push({ id: task.id, passed, ms: res.ms, http: res.status });
  }

  const passedCount = results.filter(r => r.passed).length;
  return {
    passedCount,
    total: tasks.length,
    passRatePct: Math.round((passedCount / tasks.length) * 100),
    insufficientCredit,
    results,
  };
}

/* ========================= CLAUDE LIVE-SIGNED V2 (3-STEP) ========================= */

function extractThinkingSignature(anthBody) {
  const blocks = Array.isArray(anthBody?.content) ? anthBody.content : [];
  const tb = blocks.find(b => b && b.type === 'thinking' && typeof b.signature === 'string' && b.signature.trim().length > 0);
  return tb ? tb.signature.trim() : '';
}

function tamperSignatureValue(sig) {
  const s = String(sig || '');
  if (s.length < 16) return 'INVALID_SIGNATURE_TAMPERED';
  const mid = Math.floor(s.length / 2);
  const chars = s.split('');
  for (let i = 0; i < 6 && mid + i < chars.length; i += 1) {
    const ch = chars[mid + i];
    chars[mid + i] = ch === 'A' ? 'B' : ch === 'a' ? 'b' : ch === '0' ? '1' : 'A';
  }
  return chars.join('');
}

export async function probeClaudeLiveSignatureV2({ baseUrl, apiKey, model, fetchImpl = fetch }) {
  const url = resolveEndpoint(baseUrl, 'anthropic');
  const hdr = buildHeaders(apiKey, 'anthropic');
  const a = 23 + crypto.randomInt(35);
  const b = 17 + crypto.randomInt(30);
  const c = 11 + crypto.randomInt(25);
  const d = 3 + crypto.randomInt(5);
  const expectedTurn2 = String((a * b + c) * d);
  const turn1Prompt = `Compute ${a} * ${b} step by step, then finish with the integer.`;

  let thinkingCfg = { thinking: { type: 'adaptive' }, output_config: { effort: 'medium' }, max_tokens: 1024 };
  let r1 = await postJson(url, hdr, { model, ...thinkingCfg, messages: [{ role: 'user', content: turn1Prompt }] }, { fetchImpl, timeoutMs: 45000 });
  if (!r1.ok && r1.status === 400 && /adaptive|output_config|budget_tokens/i.test(r1.rawSnippet || '')) {
    thinkingCfg = { thinking: { type: 'enabled', budget_tokens: 1024 }, max_tokens: 1536 };
    r1 = await postJson(url, hdr, { model, ...thinkingCfg, messages: [{ role: 'user', content: turn1Prompt }] }, { fetchImpl, timeoutMs: 45000 });
  }
  if (r1.insufficientCredit) return { model, ok: false, verdict: 'INSUFFICIENT_CREDIT_402', insufficientCredit: true, flags: [] };
  if (!r1.ok || !r1.json) return { model, ok: false, verdict: 'TURN1_FAILED', http: r1.status, detail: r1.rawSnippet.slice(0, 140), flags: ['CLAUDE_NOT_LIVE_SIGNED'] };

  const sig1 = extractThinkingSignature(r1.json);
  if (sig1.length < 60 || !/^[A-Za-z0-9+/=_-]+$/.test(sig1)) {
    return { model, ok: false, verdict: 'NO_LIVE_SIGNATURE', sig1Len: sig1.length, detail: 'No valid cryptographic thinking.signature returned on Turn 1', flags: ['CLAUDE_NOT_LIVE_SIGNED'] };
  }

  // Turn 2 uses medium effort + 2-step arithmetic so adaptive thinking consistently emits a fresh sig2
  const turn2Thinking = thinkingCfg.output_config
    ? { thinking: { type: 'adaptive' }, output_config: { effort: 'medium' }, max_tokens: 1024 }
    : { thinking: { type: 'enabled', budget_tokens: 1024 }, max_tokens: 1536 };
  const turn2Prompt = `Take that exact integer, add ${c}, then multiply the sum by ${d}. Verify step by step and end with ONLY the final integer.`;

  const r2 = await postJson(
    url,
    hdr,
    {
      model,
      ...turn2Thinking,
      messages: [
        { role: 'user', content: turn1Prompt },
        { role: 'assistant', content: r1.json.content },
        { role: 'user', content: turn2Prompt },
      ],
    },
    { fetchImpl, timeoutMs: 45000 },
  );
  if (r2.insufficientCredit) return { model, ok: false, verdict: 'INSUFFICIENT_CREDIT_402', insufficientCredit: true, sig1Len: sig1.length, flags: [] };
  if (!r2.ok || !r2.json) {
    return { model, ok: false, verdict: 'ROUNDTRIP_REJECTED', http: r2.status, sig1Len: sig1.length, detail: `Turn 2 unchanged signature round-trip failed (HTTP ${r2.status})`, flags: ['CLAUDE_SIGNATURE_BROKEN_ROUNDTRIP'] };
  }

  const sig2 = extractThinkingSignature(r2.json);
  const continuityOk = answerMatchesExpected(extractText(r2.json, 'anthropic'), expectedTurn2);
  if (sig2 && sig2 === sig1) {
    return { model, ok: false, verdict: 'SIGNATURE_REPLAY_DETECTED', sig1Len: sig1.length, sig2Len: sig2.length, detail: 'Identical static signature repeated across turns (replay pool detected)', flags: ['CLAUDE_SIGNATURE_REPLAY'] };
  }

  // Turn 3: Corrupt 6 chars of sig1; real Anthropic MUST reject with HTTP 400/422
  const tamperedContent = (Array.isArray(r1.json.content) ? r1.json.content : []).map(b =>
    b && b.type === 'thinking' && typeof b.signature === 'string' ? { ...b, signature: tamperSignatureValue(b.signature) } : b,
  );
  const r3 = await postJson(
    url,
    hdr,
    {
      model,
      ...turn2Thinking,
      messages: [
        { role: 'user', content: turn1Prompt },
        { role: 'assistant', content: tamperedContent },
        { role: 'user', content: turn2Prompt },
      ],
    },
    { fetchImpl, timeoutMs: 35000 },
  );
  if (r3.insufficientCredit) return { model, ok: false, verdict: 'INSUFFICIENT_CREDIT_402', insufficientCredit: true, sig1Len: sig1.length, flags: [] };

  const tamperRejected = !r3.ok && (r3.status === 400 || r3.status === 422);
  const distinctFreshSig2 = Boolean(sig2 && sig2.length >= 60 && sig2 !== sig1);

  if (!tamperRejected && r3.ok) {
    return {
      model,
      ok: false,
      verdict: 'TAMPER_ACCEPTED_STRIPPED',
      sig1Len: sig1.length,
      sig2Len: sig2.length,
      tamperRejected: false,
      tamperHttp: r3.status,
      detail: 'Corrupted thinking.signature accepted with HTTP 200 (proxy strips thinking/signature)',
      flags: ['CLAUDE_SIGNATURE_STRIPPED'],
    };
  }
  if (tamperRejected && distinctFreshSig2 && continuityOk) {
    return {
      model,
      ok: true,
      verdict: 'LIVE_SIGNED_VERIFIED',
      sig1Len: sig1.length,
      sig1Prefix: sig1.slice(0, 20),
      sig2Len: sig2.length,
      distinctFreshSig2: true,
      continuityOk: true,
      tamperRejected: true,
      tamperHttp: r3.status,
      detail: `Live-signed verified (sig1=${sig1.length}c -> distinct sig2=${sig2.length}c, tampered rejected HTTP ${r3.status})`,
      flags: [],
    };
  }
  return {
    model,
    ok: true,
    partial: true,
    verdict: 'LIVE_SIGNED_PARTIAL',
    sig1Len: sig1.length,
    sig2Len: sig2.length,
    distinctFreshSig2,
    continuityOk,
    tamperRejected,
    tamperHttp: r3.status,
    detail: `Live signature returned (sig1=${sig1.length}c, sig2=${sig2.length}c, tamperRejected=${tamperRejected}, continuity=${continuityOk})`,
    flags: [],
  };
}

/* ========================= GPT ENCRYPTED REASONING SIGNATURE ========================= */

export async function probeGptEncryptedReasoning({ baseUrl, apiKey, model, fetchImpl = fetch }) {
  const respUrl = resolveEndpoint(baseUrl, 'responses');
  const hdr = buildHeaders(apiKey, 'openai');
  const a = 123 + crypto.randomInt(240);
  const b = 37 + crypto.randomInt(45);
  const c = 29 + crypto.randomInt(40);
  const d = 17 + crypto.randomInt(25);
  const expected = String(a * b + c * d);

  const res = await postJson(
    respUrl,
    hdr,
    {
      model,
      store: false,
      reasoning: { effort: 'medium' },
      include: ['reasoning.encrypted_content'],
      max_output_tokens: 1024,
      input: `Compute (${a} * ${b}) + (${c} * ${d}) carefully step by step and finish with ONLY the final integer.`,
    },
    { fetchImpl, timeoutMs: 45000 },
  );
  if (res.insufficientCredit) return { ok: false, verdict: 'INSUFFICIENT_CREDIT_402', insufficientCredit: true };
  if (!res.ok || !res.json) {
    return { ok: false, verdict: 'RESPONSES_FAILED', http: res.status, encLen: 0, answerOk: false };
  }
  const out = Array.isArray(res.json.output) ? res.json.output : [];
  const reasoningItem = out.find(o => o?.type === 'reasoning' && typeof o?.encrypted_content === 'string' && o.encrypted_content.length >= 120);
  const encLen = reasoningItem?.encrypted_content?.length || 0;
  const answerOk = answerMatchesExpected(extractText(res.json, 'responses'), expected);

  if (encLen >= 120 && answerOk) {
    return {
      ok: true,
      verdict: 'ENCRYPTED_REASONING_VERIFIED',
      encLen,
      answerOk: true,
      ms: res.ms,
      detail: `Official encrypted_content verified (${encLen} chars)`,
    };
  }
  if (answerOk) {
    return {
      ok: true,
      partial: true,
      verdict: 'REASONING_WITHOUT_ENCRYPTED_BLOB',
      encLen,
      answerOk: true,
      ms: res.ms,
      detail: 'Responses API answered accurately without encrypted_content blob',
    };
  }
  return { ok: false, verdict: 'ENCRYPTED_REASONING_MISSING', encLen, answerOk: false, ms: res.ms };
}

/* ========================= RGS-2.0 FOUR-FAMILY PROBES ========================= */

export async function probeClaudeFamilyV2({ baseUrl, apiKey, model, opusModel = null, fableModel = null, pauseMs = 900, fetchImpl = fetch }) {
  const checks = {};
  const flags = [];
  let insufficientCredit = false;
  let score = 0;

  const anthUrl = resolveEndpoint(baseUrl, 'anthropic');
  const anthHdr = buildHeaders(apiKey, 'anthropic');
  const oaiUrl = resolveEndpoint(baseUrl, 'openai');
  const oaiHdr = buildHeaders(apiKey, 'openai');

  let activeProtocol = 'anthropic';
  let activeUrl = anthUrl;
  let activeHdr = anthHdr;

  // 1. Native /v1/messages (10 pts) + Prompt Prefix Transparency (15 pts)
  let hpRes = await postJson(anthUrl, anthHdr, { model, max_tokens: 16, messages: [{ role: 'user', content: 'Reply strictly OK' }] }, { fetchImpl, timeoutMs: 30000 });
  if (hpRes.insufficientCredit) insufficientCredit = true;

  if (hpRes.ok && hpRes.json) {
    score += 10;
    checks.native_protocol = { status: 'pass', protocol: 'anthropic', ms: hpRes.ms, detail: '/v1/messages native OK' };
  } else {
    const fb = await postJson(oaiUrl, oaiHdr, { model, max_tokens: 16, messages: [{ role: 'user', content: 'Reply strictly OK' }] }, { fetchImpl, timeoutMs: 30000 });
    if (fb.insufficientCredit) insufficientCredit = true;
    if (fb.ok && fb.json) {
      activeProtocol = 'openai';
      activeUrl = oaiUrl;
      activeHdr = oaiHdr;
      hpRes = fb;
      score += 3;
      flags.push('CLAUDE_NON_NATIVE_PROTOCOL');
      checks.native_protocol = { status: 'warn', protocol: 'openai', ms: fb.ms, detail: 'OpenAI compat only (no /v1/messages)' };
    } else {
      checks.native_protocol = { status: 'fail', http: hpRes.status, detail: hpRes.rawSnippet.slice(0, 120) };
      return { family: 'claude', model, tested: true, passed: false, score: 0, insufficientCredit, flags: ['CLAUDE_UNREACHABLE'], checks, ttftMs: null, cacheHitPct: 0, liveSignedModels: {}, iqPassRatePct: 0 };
    }
  }

  const hpUsage = parseUsage(hpRes.json, activeProtocol);
  const prefixInfo = classifyPromptPrefix({ totalInput: hpUsage.totalInput, cacheRead: hpUsage.cacheRead, maxCleanTokens: 80 });
  if (prefixInfo.classification === 'CLEAN') score += 15;
  else if (prefixInfo.classification === 'UPSTREAM_CACHED_PREFIX') score += 9;
  else if (prefixInfo.flag) flags.push(prefixInfo.flag);
  checks.hidden_prompt = { ...prefixInfo, returnedModel: hpUsage.returnedModel };

  // 2. Ephemeral Prompt Caching (20 pts)
  const nonce = crypto.randomBytes(4).toString('hex');
  const sysText = buildRussianPayload(22, nonce);
  const cachePayload =
    activeProtocol === 'anthropic'
      ? { model, max_tokens: 16, system: [{ type: 'text', text: sysText, cache_control: { type: 'ephemeral' } }], messages: [{ role: 'user', content: 'Ответь строго словом OK' }] }
      : { model, max_tokens: 16, messages: [{ role: 'system', content: sysText }, { role: 'user', content: 'Ответь строго словом OK' }] };

  const cold = await postJson(activeUrl, activeHdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
  if (cold.insufficientCredit) insufficientCredit = true;
  let warm = null;
  let cacheHitPct = 0;
  if (cold.ok && cold.json) {
    if (pauseMs > 0) await new Promise(r => setTimeout(r, pauseMs));
    warm = await postJson(activeUrl, activeHdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
    if (warm.insufficientCredit) insufficientCredit = true;
  }
  if (warm?.ok && warm.json) {
    const wu = parseUsage(warm.json, activeProtocol);
    cacheHitPct = wu.totalInput > 0 ? Number(((wu.cacheRead / wu.totalInput) * 100).toFixed(1)) : 0;
    if (cacheHitPct >= 60) {
      score += 20;
      checks.prompt_cache = { status: 'pass', hitRatePct: cacheHitPct, cacheRead: wu.cacheRead, totalInput: wu.totalInput, coldMs: cold.ms, warmMs: warm.ms };
    } else if (cacheHitPct >= 20) {
      score += 10;
      checks.prompt_cache = { status: 'warn', hitRatePct: cacheHitPct, cacheRead: wu.cacheRead, totalInput: wu.totalInput };
    } else {
      flags.push('CLAUDE_CACHE_ZERO');
      checks.prompt_cache = { status: 'fail', hitRatePct: cacheHitPct, cacheRead: wu.cacheRead, totalInput: wu.totalInput };
    }
  } else {
    checks.prompt_cache = { status: 'fail', detail: warm?.rawSnippet?.slice(0, 120) || cold.rawSnippet.slice(0, 120) };
  }

  // 3. 3-Step Live-Signed Cryptographic Check (25 pts)
  const liveSignedModels = {};
  if (activeProtocol === 'anthropic') {
    const sigTargets = [];
    if (opusModel) sigTargets.push(['opus', opusModel]);
    if (fableModel && fableModel !== opusModel) sigTargets.push(['fable', fableModel]);
    if (sigTargets.length === 0) sigTargets.push(['primary', model]);

    let fullPass = 0;
    let partialPass = 0;
    for (const [slot, targetModel] of sigTargets) {
      const resSig = await probeClaudeLiveSignatureV2({ baseUrl, apiKey, model: targetModel, fetchImpl });
      liveSignedModels[slot] = resSig;
      if (resSig.insufficientCredit) insufficientCredit = true;
      if (Array.isArray(resSig.flags)) flags.push(...resSig.flags);
      if (resSig.ok && !resSig.partial) fullPass += 1;
      else if (resSig.ok && resSig.partial) partialPass += 1;
    }
    const detail = Object.values(liveSignedModels).map(v => `${v.model}: ${v.verdict}`).join(' | ');
    if (fullPass === sigTargets.length) {
      score += 25;
      checks.live_signature = { status: 'pass', models: liveSignedModels, detail };
    } else if (fullPass + partialPass > 0) {
      score += 15;
      checks.live_signature = { status: 'warn', models: liveSignedModels, detail };
    } else {
      checks.live_signature = { status: 'fail', models: liveSignedModels, detail };
    }
  } else {
    flags.push('CLAUDE_NOT_LIVE_SIGNED');
    checks.live_signature = { status: 'fail', detail: 'Requires native /v1/messages to verify thinking.signature' };
  }

  // 4. Dynamic Variant Anti-Downgrade IQ (15 pts)
  const iq = await probeDynamicVariantIq({ url: activeUrl, headers: activeHdr, model, protocol: activeProtocol, fetchImpl });
  if (iq.insufficientCredit) insufficientCredit = true;
  if (iq.passedCount === iq.total) {
    score += 15;
    checks.dynamic_iq = { status: 'pass', passedCount: iq.passedCount, total: iq.total, passRatePct: iq.passRatePct, detail: `${iq.passedCount}/${iq.total} randomized variants passed` };
  } else if (iq.passedCount > 0) {
    score += 7;
    checks.dynamic_iq = { status: 'warn', passedCount: iq.passedCount, total: iq.total, passRatePct: iq.passRatePct, detail: `${iq.passedCount}/${iq.total} variants passed` };
  } else {
    flags.push('INTELLIGENCE_DEGRADED');
    checks.dynamic_iq = { status: 'fail', passedCount: 0, total: iq.total, passRatePct: 0, detail: '0/2 dynamic anti-downgrade IQ tasks passed' };
  }

  // 5. Tool Use (7 pts)
  const toolPayload =
    activeProtocol === 'anthropic'
      ? { model, max_tokens: 256, tools: [{ name: 'get_fx_rate', description: 'Get USD/RUB rate', input_schema: { type: 'object', properties: { pair: { type: 'string' } }, required: ['pair'] } }], tool_choice: { type: 'tool', name: 'get_fx_rate' }, messages: [{ role: 'user', content: 'Check USD/RUB rate via tool.' }] }
      : { model, max_tokens: 256, tools: [{ type: 'function', function: { name: 'get_fx_rate', description: 'Get USD/RUB rate', parameters: { type: 'object', properties: { pair: { type: 'string' } }, required: ['pair'] } } }], tool_choice: { type: 'function', function: { name: 'get_fx_rate' } }, messages: [{ role: 'user', content: 'Check USD/RUB rate via tool.' }] };
  const toolRes = await postJson(activeUrl, activeHdr, toolPayload, { fetchImpl, timeoutMs: 35000 });
  if (toolRes.insufficientCredit) insufficientCredit = true;
  const hasToolUse = activeProtocol === 'anthropic'
    ? Array.isArray(toolRes.json?.content) && toolRes.json.content.some(b => b?.type === 'tool_use' && b?.name === 'get_fx_rate')
    : Array.isArray(toolRes.json?.choices?.[0]?.message?.tool_calls) && toolRes.json.choices[0].message.tool_calls.length > 0;
  if (toolRes.ok && hasToolUse) {
    score += 7;
    checks.tool_fidelity = { status: 'pass', ms: toolRes.ms };
  } else {
    checks.tool_fidelity = { status: 'warn', http: toolRes.status };
  }

  // 6. 40 KB UTF-8 SSE Stream (8 pts)
  const streamPayload =
    activeProtocol === 'anthropic'
      ? { model, max_tokens: 24, stream: true, system: buildRussianPayload(50, nonce), messages: [{ role: 'user', content: 'Ответь OK' }] }
      : { model, max_tokens: 24, stream: true, messages: [{ role: 'system', content: buildRussianPayload(50, nonce) }, { role: 'user', content: 'Ответь OK' }] };
  const st = await postStream(activeUrl, activeHdr, streamPayload, { fetchImpl, timeoutMs: 35000 });
  if (st.insufficientCredit) insufficientCredit = true;
  let ttftMs = warm?.ms || hpRes.ms;
  if (st.ok && st.bytesReceived > 0) {
    score += 8;
    ttftMs = st.ttftMs;
    checks.stream_40kb = { status: 'pass', ttftMs: st.ttftMs, totalMs: st.totalMs, bytesSent: st.bytesSent, chunks: st.chunks };
  } else {
    flags.push('CLAUDE_STREAM_FAIL');
    checks.stream_40kb = { status: 'fail', detail: st.error || `HTTP ${st.status}` };
  }

  return {
    family: 'claude',
    model,
    opusModel: opusModel || null,
    fableModel: fableModel || null,
    returnedModel: hpUsage.returnedModel || model,
    tested: true,
    passed: score >= AUTO_LIST_MIN_SCORE && !insufficientCredit,
    score: Math.min(100, Math.max(0, score)),
    insufficientCredit,
    flags: [...new Set(flags)],
    ttftMs,
    cacheHitPct,
    iqPassRatePct: iq.passRatePct,
    prefixClassification: prefixInfo.classification,
    prefixTokens: prefixInfo.totalInput,
    liveSignedModels,
    checks,
  };
}

export async function probeGptFamilyV2({ baseUrl, apiKey, model, pauseMs = 900, fetchImpl = fetch }) {
  const checks = {};
  const flags = [];
  let insufficientCredit = false;
  let score = 0;

  const respUrl = resolveEndpoint(baseUrl, 'responses');
  const chatUrl = resolveEndpoint(baseUrl, 'openai');
  const hdr = buildHeaders(apiKey, 'openai');

  // 1. Dual Protocol (20 pts)
  const rProbe = await postJson(respUrl, hdr, { model, max_output_tokens: 128, reasoning: { effort: 'low' }, input: 'Reply strictly OK' }, { fetchImpl, timeoutMs: 30000 });
  if (rProbe.insufficientCredit) insufficientCredit = true;

  let cProbe = await postJson(chatUrl, hdr, { model, max_tokens: 128, messages: [{ role: 'user', content: 'Reply strictly OK' }] }, { fetchImpl, timeoutMs: 30000 });
  let useMaxCompletion = false;
  if (!cProbe.ok && cProbe.status === 400 && /max_completion_tokens|unsupported.*max_tokens/i.test(cProbe.rawSnippet || '')) {
    useMaxCompletion = true;
    cProbe = await postJson(chatUrl, hdr, { model, max_completion_tokens: 128, messages: [{ role: 'user', content: 'Reply strictly OK' }] }, { fetchImpl, timeoutMs: 30000 });
  }
  if (cProbe.insufficientCredit) insufficientCredit = true;
  const chatCap = n => (useMaxCompletion ? { max_completion_tokens: n } : { max_tokens: n });

  const responsesOk = rProbe.ok && Boolean(rProbe.json);
  const chatOk = cProbe.ok && Boolean(cProbe.json);
  if (responsesOk && chatOk) {
    score += 20;
    checks.dual_protocol = { status: 'pass', responsesMs: rProbe.ms, chatMs: cProbe.ms, detail: '/v1/responses + /v1/chat/completions OK' };
  } else if (chatOk || responsesOk) {
    score += 8;
    if (!responsesOk) flags.push('GPT_NO_RESPONSES_API');
    checks.dual_protocol = { status: 'warn', responsesOk, chatOk, detail: responsesOk ? '/v1/responses only' : '/v1/chat/completions only' };
  } else {
    checks.dual_protocol = { status: 'fail', detail: cProbe.rawSnippet.slice(0, 120) };
    return { family: 'gpt', model, tested: true, passed: false, score: 0, insufficientCredit, flags: ['GPT_UNREACHABLE'], checks, ttftMs: null, cacheHitPct: 0, iqPassRatePct: 0 };
  }

  // 2. Prompt Prefix Transparency (15 pts)
  const hpUsage = parseUsage(chatOk ? cProbe.json : rProbe.json, chatOk ? 'openai' : 'responses');
  const prefixInfo = classifyPromptPrefix({ totalInput: hpUsage.totalInput, cacheRead: hpUsage.cacheRead, maxCleanTokens: 80 });
  if (prefixInfo.classification === 'CLEAN') score += 15;
  else if (prefixInfo.classification === 'UPSTREAM_CACHED_PREFIX') score += 9;
  else if (prefixInfo.flag) flags.push(prefixInfo.flag);
  checks.hidden_prompt = { ...prefixInfo, returnedModel: hpUsage.returnedModel };

  // 3. Official Encrypted Reasoning Signature on /v1/responses (15 pts)
  let gptEncryptedReasoning = false;
  if (responsesOk) {
    const encRes = await probeGptEncryptedReasoning({ baseUrl, apiKey, model, fetchImpl });
    if (encRes.insufficientCredit) insufficientCredit = true;
    if (encRes.ok && !encRes.partial) {
      score += 15;
      gptEncryptedReasoning = true;
      checks.encrypted_reasoning = { status: 'pass', encLen: encRes.encLen, ms: encRes.ms, detail: encRes.detail };
    } else if (encRes.ok && encRes.partial) {
      score += 8;
      checks.encrypted_reasoning = { status: 'warn', encLen: encRes.encLen, ms: encRes.ms, detail: encRes.detail };
    } else {
      checks.encrypted_reasoning = { status: 'fail', encLen: encRes.encLen || 0, detail: encRes.verdict };
    }
  } else {
    checks.encrypted_reasoning = { status: 'fail', detail: 'Requires /v1/responses' };
  }

  // 4. Prompt Caching (20 pts)
  const nonce = crypto.randomBytes(4).toString('hex');
  const sysText = buildRussianPayload(26, nonce);
  const cacheProto = responsesOk ? 'responses' : 'openai';
  const cacheUrl = responsesOk ? respUrl : chatUrl;
  const cachePayload = responsesOk
    ? { model, max_output_tokens: 128, reasoning: { effort: 'low' }, instructions: sysText, prompt_cache_key: `rgs2-${nonce}`, input: 'Ответь строго словом OK' }
    : { model, ...chatCap(128), messages: [{ role: 'system', content: sysText }, { role: 'user', content: 'Ответь строго словом OK' }] };

  const cold = await postJson(cacheUrl, hdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
  if (cold.insufficientCredit) insufficientCredit = true;
  let warm = null;
  let cacheHitPct = 0;
  if (cold.ok && cold.json) {
    if (pauseMs > 0) await new Promise(r => setTimeout(r, pauseMs));
    warm = await postJson(cacheUrl, hdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
    if (warm.insufficientCredit) insufficientCredit = true;
  }
  if (warm?.ok && warm.json) {
    const wu = parseUsage(warm.json, cacheProto);
    cacheHitPct = wu.totalInput > 0 ? Number(((wu.cacheRead / wu.totalInput) * 100).toFixed(1)) : 0;
    if (cacheHitPct >= 50) {
      score += 20;
      checks.prompt_cache = { status: 'pass', protocol: cacheProto, hitRatePct: cacheHitPct, cacheRead: wu.cacheRead, totalInput: wu.totalInput };
    } else if (cacheHitPct >= 15) {
      score += 10;
      checks.prompt_cache = { status: 'warn', protocol: cacheProto, hitRatePct: cacheHitPct };
    } else {
      flags.push('GPT_CACHE_ZERO');
      checks.prompt_cache = { status: 'fail', protocol: cacheProto, hitRatePct: cacheHitPct };
    }
  } else {
    checks.prompt_cache = { status: 'fail' };
  }

  // 5. Dynamic Anti-Downgrade Variant IQ (15 pts)
  const iq = await probeDynamicVariantIq({
    url: chatOk ? chatUrl : respUrl,
    headers: hdr,
    model,
    protocol: chatOk ? 'openai' : 'responses',
    chatCap,
    fetchImpl,
  });
  if (iq.insufficientCredit) insufficientCredit = true;
  if (iq.passedCount === iq.total) {
    score += 15;
    checks.dynamic_iq = { status: 'pass', passedCount: iq.passedCount, total: iq.total, passRatePct: iq.passRatePct, detail: `${iq.passedCount}/${iq.total} randomized variants passed` };
  } else if (iq.passedCount > 0) {
    score += 7;
    checks.dynamic_iq = { status: 'warn', passedCount: iq.passedCount, total: iq.total, passRatePct: iq.passRatePct, detail: `${iq.passedCount}/${iq.total} variants passed` };
  } else {
    flags.push('INTELLIGENCE_DEGRADED');
    checks.dynamic_iq = { status: 'fail', passedCount: 0, total: iq.total, passRatePct: 0, detail: '0/2 dynamic anti-downgrade IQ tasks passed' };
  }

  // 6. Strict JSON Schema (10 pts)
  const jsonPayload = chatOk
    ? {
        model,
        ...chatCap(512),
        response_format: {
          type: 'json_schema',
          json_schema: {
            name: 'rgs2_check',
            strict: true,
            schema: { type: 'object', properties: { ok: { type: 'boolean' }, sum: { type: 'integer' } }, required: ['ok', 'sum'], additionalProperties: false },
          },
        },
        messages: [{ role: 'user', content: 'Return JSON with ok=true and sum=17+25.' }],
      }
    : { model, max_output_tokens: 512, reasoning: { effort: 'low' }, input: 'Return strictly valid JSON {"ok":true,"sum":42} with no markdown.' };
  const jRes = await postJson(chatOk ? chatUrl : respUrl, hdr, jsonPayload, { fetchImpl, timeoutMs: 30000 });
  if (jRes.insufficientCredit) insufficientCredit = true;
  let strictOk = false;
  if (jRes.ok && jRes.json) {
    try {
      const parsed = JSON.parse(extractText(jRes.json, chatOk ? 'openai' : 'responses').replace(/^```json\s*|\s*```$/g, '').trim());
      strictOk = parsed?.ok === true && Number(parsed?.sum) === 42;
    } catch {}
  }
  if (strictOk) {
    score += 10;
    checks.strict_json = { status: 'pass', ms: jRes.ms };
  } else {
    checks.strict_json = { status: 'warn', http: jRes.status };
  }

  // 7. SSE Stream TTFT (5 pts)
  const st = await postStream(
    chatOk ? chatUrl : respUrl,
    hdr,
    chatOk ? { model, ...chatCap(128), stream: true, messages: [{ role: 'user', content: 'Напиши 5 слов про API.' }] } : { model, max_output_tokens: 128, reasoning: { effort: 'low' }, stream: true, input: 'Напиши 5 слов про API.' },
    { fetchImpl, timeoutMs: 30000 },
  );
  if (st.insufficientCredit) insufficientCredit = true;
  let ttftMs = warm?.ms || cProbe.ms || rProbe.ms;
  if (st.ok) {
    score += 5;
    ttftMs = st.ttftMs;
    checks.stream = { status: 'pass', ttftMs: st.ttftMs, totalMs: st.totalMs, chunks: st.chunks };
  } else {
    flags.push('GPT_STREAM_FAIL');
    checks.stream = { status: 'fail' };
  }

  return {
    family: 'gpt',
    model,
    returnedModel: hpUsage.returnedModel || model,
    tested: true,
    passed: score >= AUTO_LIST_MIN_SCORE && !insufficientCredit,
    score: Math.min(100, Math.max(0, score)),
    insufficientCredit,
    flags: [...new Set(flags)],
    ttftMs,
    cacheHitPct,
    iqPassRatePct: iq.passRatePct,
    gptEncryptedReasoning,
    prefixClassification: prefixInfo.classification,
    prefixTokens: prefixInfo.totalInput,
    checks,
  };
}

export async function probeGeminiFamilyV2({ baseUrl, apiKey, model, pauseMs = 900, fetchImpl = fetch }) {
  const checks = {};
  const flags = [];
  let insufficientCredit = false;
  let score = 0;

  const url = resolveEndpoint(baseUrl, 'openai');
  const hdr = buildHeaders(apiKey, 'openai');

  // 1. Stability & SSE TTFT (15 pts)
  const baseStream = await postStream(url, hdr, { model, max_tokens: 256, stream: true, messages: [{ role: 'user', content: 'Ответь строго: GEMINI_OK' }] }, { fetchImpl, timeoutMs: 35000 });
  if (baseStream.insufficientCredit) insufficientCredit = true;
  if (!baseStream.ok) {
    checks.stability_speed = { status: 'fail', detail: baseStream.error || `HTTP ${baseStream.status}` };
    return { family: 'gemini', model, tested: true, passed: false, score: 0, insufficientCredit, flags: ['GEMINI_UNREACHABLE'], checks, ttftMs: null, cacheHitPct: 0, iqPassRatePct: 0 };
  }
  score += 15;
  checks.stability_speed = { status: 'pass', ttftMs: baseStream.ttftMs, totalMs: baseStream.totalMs, chunks: baseStream.chunks };

  // 2. Prompt Prefix Transparency on Gemini (15 pts) — distinguishes Clean vs Upstream Cached Prefix vs Uncached Injection
  const hpRes = await postJson(url, hdr, { model, max_tokens: 64, messages: [{ role: 'user', content: 'Reply strictly OK' }] }, { fetchImpl, timeoutMs: 30000 });
  if (hpRes.insufficientCredit) insufficientCredit = true;
  const hpUsage = hpRes.ok && hpRes.json ? parseUsage(hpRes.json, 'openai') : { totalInput: 0, cacheRead: 0, returnedModel: model };
  const prefixInfo = classifyPromptPrefix({ totalInput: hpUsage.totalInput, cacheRead: hpUsage.cacheRead, maxCleanTokens: 80 });
  if (prefixInfo.classification === 'CLEAN') score += 15;
  else if (prefixInfo.classification === 'UPSTREAM_CACHED_PREFIX') score += 9;
  else if (prefixInfo.flag) flags.push(prefixInfo.flag);
  checks.hidden_prompt = { ...prefixInfo, returnedModel: hpUsage.returnedModel };

  // 3. 40KB+ Russian Context Needle + Context Caching (20 pts)
  const nonce = crypto.randomBytes(4).toString('hex').toUpperCase();
  const needle = `RGS2-${nonce}`;
  const fullSpec = `${buildRussianPayload(24, nonce)}\nСЕКРЕТНЫЙ_КОД_АУДИТА: ${needle}\n${buildRussianPayload(24, nonce)}`;
  const needlePayload = {
    model,
    max_tokens: 512,
    messages: [{ role: 'system', content: fullSpec }, { role: 'user', content: 'Назови точное значение СЕКРЕТНЫЙ_КОД_АУДИТА из спецификации.' }],
  };
  const cold = await postJson(url, hdr, needlePayload, { fetchImpl, timeoutMs: 45000 });
  if (cold.insufficientCredit) insufficientCredit = true;
  let warm = null;
  let cacheHitPct = 0;
  let needleFound = false;
  if (cold.ok && cold.json) {
    needleFound = extractText(cold.json, 'openai').toUpperCase().includes(needle);
    if (pauseMs > 0) await new Promise(r => setTimeout(r, pauseMs));
    warm = await postJson(url, hdr, needlePayload, { fetchImpl, timeoutMs: 45000 });
    if (warm.insufficientCredit) insufficientCredit = true;
    if (warm.ok && warm.json) {
      const wu = parseUsage(warm.json, 'openai');
      cacheHitPct = wu.totalInput > 0 ? Number(((wu.cacheRead / wu.totalInput) * 100).toFixed(1)) : 0;
      if (!needleFound) needleFound = extractText(warm.json, 'openai').toUpperCase().includes(needle);
    }
  }
  if (needleFound && cacheHitPct >= 40) {
    score += 20;
    checks.context_needle_cache = { status: 'pass', needleFound, hitRatePct: cacheHitPct };
  } else if (needleFound) {
    score += 12;
    checks.context_needle_cache = { status: 'warn', needleFound, hitRatePct: cacheHitPct };
  } else {
    flags.push('GEMINI_CONTEXT_LOSS');
    checks.context_needle_cache = { status: 'fail', needleFound, hitRatePct: cacheHitPct };
  }

  // 4. Dynamic Pure-Node PNG Vision OCR (20 pts)
  const digits = String(1000 + crypto.randomInt(9000));
  const pngB64 = generateCodePngBase64(digits);
  const visRes = await postJson(
    url,
    hdr,
    {
      model,
      max_tokens: 512,
      messages: [{ role: 'user', content: [{ type: 'text', text: 'Read the exact 4 digits shown in this image. Reply with digits only.' }, { type: 'image_url', image_url: { url: `data:image/png;base64,${pngB64}` } }] }],
    },
    { fetchImpl, timeoutMs: 40000 },
  );
  if (visRes.insufficientCredit) insufficientCredit = true;
  const visTxt = visRes.ok && visRes.json ? extractText(visRes.json, 'openai') : '';
  if (visRes.ok && visTxt.includes(digits)) {
    score += 20;
    checks.multimodal_vision = { status: 'pass', ms: visRes.ms, detail: 'Dynamic PNG OCR verified' };
  } else if (visRes.ok && visTxt.length > 0) {
    score += 8;
    checks.multimodal_vision = { status: 'warn', ms: visRes.ms, detail: 'Image accepted, digits unclear' };
  } else {
    flags.push('GEMINI_VISION_BROKEN');
    checks.multimodal_vision = { status: 'fail', http: visRes.status };
  }

  // 5. Dynamic Anti-Downgrade Variant IQ (15 pts)
  const iq = await probeDynamicVariantIq({ url, headers: hdr, model, protocol: 'openai', fetchImpl });
  if (iq.insufficientCredit) insufficientCredit = true;
  if (iq.passedCount === iq.total) {
    score += 15;
    checks.dynamic_iq = { status: 'pass', passedCount: iq.passedCount, total: iq.total, passRatePct: iq.passRatePct, detail: `${iq.passedCount}/${iq.total} randomized variants passed` };
  } else if (iq.passedCount > 0) {
    score += 7;
    checks.dynamic_iq = { status: 'warn', passedCount: iq.passedCount, total: iq.total, passRatePct: iq.passRatePct, detail: `${iq.passedCount}/${iq.total} variants passed` };
  } else {
    flags.push('INTELLIGENCE_DEGRADED');
    checks.dynamic_iq = { status: 'fail', passedCount: 0, total: iq.total, passRatePct: 0, detail: '0/2 dynamic anti-downgrade IQ tasks passed' };
  }

  // 6. Function Calling (15 pts)
  const toolRes = await postJson(
    url,
    hdr,
    {
      model,
      max_tokens: 512,
      tools: [{ type: 'function', function: { name: 'lookup_city_weather', description: 'Return weather for a city', parameters: { type: 'object', properties: { city: { type: 'string' } }, required: ['city'] } } }],
      tool_choice: 'auto',
      messages: [{ role: 'user', content: 'Call lookup_city_weather for Moscow.' }],
    },
    { fetchImpl, timeoutMs: 35000 },
  );
  if (toolRes.insufficientCredit) insufficientCredit = true;
  const tc = toolRes.json?.choices?.[0]?.message?.tool_calls;
  if (toolRes.ok && Array.isArray(tc) && tc.length > 0) {
    score += 15;
    checks.tool_calling = { status: 'pass', ms: toolRes.ms };
  } else if (toolRes.ok) {
    score += 6;
    checks.tool_calling = { status: 'warn', ms: toolRes.ms };
  } else {
    flags.push('GEMINI_TOOL_CALL_FAIL');
    checks.tool_calling = { status: 'fail', http: toolRes.status };
  }

  return {
    family: 'gemini',
    model,
    returnedModel: warm?.json?.model || cold?.json?.model || hpUsage.returnedModel || model,
    tested: true,
    passed: score >= AUTO_LIST_MIN_SCORE && !insufficientCredit,
    score: Math.min(100, Math.max(0, score)),
    insufficientCredit,
    flags: [...new Set(flags)],
    ttftMs: baseStream.ttftMs,
    cacheHitPct,
    iqPassRatePct: iq.passRatePct,
    prefixClassification: prefixInfo.classification,
    prefixTokens: prefixInfo.totalInput,
    prefixCachedPct: prefixInfo.cachedPct,
    checks,
  };
}

export async function probeDeepSeekFamilyV2({ baseUrl, apiKey, model, pauseMs = 1200, fetchImpl = fetch }) {
  const checks = {};
  const flags = [];
  let insufficientCredit = false;
  let score = 0;

  const url = resolveEndpoint(baseUrl, 'openai');
  const hdr = buildHeaders(apiKey, 'openai');

  // 1. RU Arithmetic + reasoning_content (15 pts) + Prompt Prefix Transparency (15 pts)
  const a = 37 + crypto.randomInt(40);
  const b = 19 + crypto.randomInt(30);
  const expected = String(a * b);
  const fidRes = await postJson(url, hdr, { model, max_tokens: 512, messages: [{ role: 'user', content: `Вычисли строго ${a} * ${b} и ответь только числом.` }] }, { fetchImpl, timeoutMs: 35000 });
  if (fidRes.insufficientCredit) insufficientCredit = true;
  if (!fidRes.ok || !fidRes.json) {
    checks.reasoning_fidelity = { status: 'fail', http: fidRes.status };
    return { family: 'deepseek', model, tested: true, passed: false, score: 0, insufficientCredit, flags: ['DEEPSEEK_UNREACHABLE'], checks, ttftMs: null, cacheHitPct: 0, iqPassRatePct: 0 };
  }
  const fidText = extractText(fidRes.json, 'openai');
  const fidUsage = parseUsage(fidRes.json, 'openai');
  const hasReasoningField = Boolean(fidRes.json?.choices?.[0]?.message?.reasoning_content);
  if (answerMatchesExpected(fidText, expected)) {
    score += 15;
    checks.reasoning_fidelity = { status: 'pass', ms: fidRes.ms, hasReasoningField, totalInput: fidUsage.totalInput };
  } else {
    checks.reasoning_fidelity = { status: 'warn', ms: fidRes.ms, hasReasoningField, totalInput: fidUsage.totalInput };
  }

  const prefixInfo = classifyPromptPrefix({ totalInput: fidUsage.totalInput, cacheRead: fidUsage.cacheRead, maxCleanTokens: 100 });
  if (prefixInfo.classification === 'CLEAN') score += 15;
  else if (prefixInfo.classification === 'UPSTREAM_CACHED_PREFIX') score += 9;
  else if (prefixInfo.flag) flags.push(prefixInfo.flag);
  checks.hidden_prompt = { ...prefixInfo, returnedModel: fidUsage.returnedModel };

  // 2. Dynamic Anti-Downgrade Variant IQ (15 pts)
  const iq = await probeDynamicVariantIq({ url, headers: hdr, model, protocol: 'openai', fetchImpl });
  if (iq.insufficientCredit) insufficientCredit = true;
  if (iq.passedCount === iq.total) {
    score += 15;
    checks.dynamic_iq = { status: 'pass', passedCount: iq.passedCount, total: iq.total, passRatePct: iq.passRatePct, detail: `${iq.passedCount}/${iq.total} randomized variants passed` };
  } else if (iq.passedCount > 0) {
    score += 7;
    checks.dynamic_iq = { status: 'warn', passedCount: iq.passedCount, total: iq.total, passRatePct: iq.passRatePct, detail: `${iq.passedCount}/${iq.total} variants passed` };
  } else {
    flags.push('INTELLIGENCE_DEGRADED');
    checks.dynamic_iq = { status: 'fail', passedCount: 0, total: iq.total, passRatePct: 0, detail: '0/2 dynamic anti-downgrade IQ tasks passed' };
  }

  // 3. Prefix Caching (25 pts)
  const nonce = crypto.randomBytes(4).toString('hex');
  const cachePayload = { model, max_tokens: 16, messages: [{ role: 'system', content: buildRussianPayload(24, nonce) }, { role: 'user', content: 'Ответь строго словом OK' }] };
  const cold = await postJson(url, hdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
  if (cold.insufficientCredit) insufficientCredit = true;
  let warm = null;
  let cacheHitPct = 0;
  if (cold.ok && cold.json) {
    if (pauseMs > 0) await new Promise(r => setTimeout(r, pauseMs));
    warm = await postJson(url, hdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
    if (warm.insufficientCredit) insufficientCredit = true;
  }
  if (warm?.ok && warm.json) {
    const wu = parseUsage(warm.json, 'openai');
    cacheHitPct = wu.totalInput > 0 ? Number(((wu.cacheRead / wu.totalInput) * 100).toFixed(1)) : 0;
    if (cacheHitPct >= 50) {
      score += 25;
      checks.prefix_cache = { status: 'pass', hitRatePct: cacheHitPct, cacheRead: wu.cacheRead, totalInput: wu.totalInput };
    } else if (cacheHitPct >= 15) {
      score += 12;
      checks.prefix_cache = { status: 'warn', hitRatePct: cacheHitPct };
    } else {
      flags.push('DEEPSEEK_CACHE_ZERO');
      checks.prefix_cache = { status: 'fail', hitRatePct: cacheHitPct };
    }
  } else {
    checks.prefix_cache = { status: 'fail' };
  }

  // 4. 3x Parallel Burst SSE TTFT (18 pts)
  const burst = await Promise.all([1, 2, 3].map(idx => postStream(url, hdr, { model, max_tokens: 24, stream: true, messages: [{ role: 'user', content: `Пинг #${idx}: ответь OK` }] }, { fetchImpl, timeoutMs: 30000 })));
  if (burst.some(r => r.insufficientCredit)) insufficientCredit = true;
  const okRuns = burst.filter(r => r.ok);
  const ttfts = okRuns.map(r => r.ttftMs).filter(n => typeof n === 'number').sort((x, y) => x - y);
  const p50 = ttfts.length ? ttfts[Math.floor(ttfts.length / 2)] : null;
  const p95 = ttfts.length ? ttfts[ttfts.length - 1] : null;
  if (okRuns.length === 3 && (p95 ?? 99999) < 12000) {
    score += 18;
    checks.concurrency_burst = { status: 'pass', okCount: 3, total: 3, p50TtftMs: p50, p95TtftMs: p95 };
  } else if (okRuns.length >= 2) {
    score += 9;
    checks.concurrency_burst = { status: 'warn', okCount: okRuns.length, total: 3, p50TtftMs: p50, p95TtftMs: p95 };
  } else {
    flags.push('DEEPSEEK_CONCURRENCY_DEGRADED');
    checks.concurrency_burst = { status: 'fail', okCount: okRuns.length, total: 3 };
  }

  // 5. JSON Object Mode (12 pts)
  const jRes = await postJson(url, hdr, { model, max_tokens: 512, response_format: { type: 'json_object' }, messages: [{ role: 'user', content: 'Return strictly valid JSON {"status":"ok","family":"deepseek"}.' }] }, { fetchImpl, timeoutMs: 30000 });
  if (jRes.insufficientCredit) insufficientCredit = true;
  let jsonOk = false;
  if (jRes.ok && jRes.json) {
    try { jsonOk = JSON.parse(extractText(jRes.json, 'openai').replace(/^```json\s*|\s*```$/g, '').trim())?.status === 'ok'; } catch {}
  }
  if (jsonOk) {
    score += 12;
    checks.json_mode = { status: 'pass', ms: jRes.ms };
  } else {
    checks.json_mode = { status: 'warn', http: jRes.status };
  }

  return {
    family: 'deepseek',
    model,
    returnedModel: fidUsage.returnedModel || model,
    tested: true,
    passed: score >= AUTO_LIST_MIN_SCORE && !insufficientCredit,
    score: Math.min(100, Math.max(0, score)),
    insufficientCredit,
    flags: [...new Set(flags)],
    ttftMs: p50 ?? warm?.ms ?? fidRes.ms,
    cacheHitPct,
    iqPassRatePct: iq.passRatePct,
    prefixClassification: prefixInfo.classification,
    prefixTokens: prefixInfo.totalInput,
    checks,
  };
}

/* ========================= COMPOSITE RGS-2.0 VERDICT ========================= */

export function computeRgs2Verdict({ families, discovery }) {
  const famList = Object.values(families || {}).filter(f => f && f.tested);
  const passingFams = famList.filter(f => f.passed);
  const insufficientCredit = famList.some(f => f.insufficientCredit) || Boolean(discovery?.insufficientCredit);
  const allFlags = [...new Set(famList.flatMap(f => f.flags || []))];

  let overallScore = famList.length ? Math.round(famList.reduce((s, f) => s + (Number(f.score) || 0), 0) / famList.length) : 0;
  if (discovery?.exposesPublicPricing && overallScore > 0) overallScore = Math.min(100, overallScore + 2);

  const hasSigRedFlag =
    allFlags.includes('CLAUDE_SIGNATURE_REPLAY') ||
    allFlags.includes('CLAUDE_SIGNATURE_STRIPPED') ||
    allFlags.includes('CLAUDE_SIGNATURE_BROKEN_ROUNDTRIP') ||
    allFlags.includes('CLAUDE_NOT_LIVE_SIGNED');
  const hasInjectionRedFlag = allFlags.includes('HIDDEN_PROMPT_INJECTION');
  const hasIqRedFlag = allFlags.includes('INTELLIGENCE_DEGRADED');

  if (hasInjectionRedFlag) overallScore = Math.min(overallScore, 68);
  if (hasIqRedFlag) overallScore = Math.min(overallScore, 74);
  if (hasSigRedFlag) overallScore = Math.min(overallScore, 78);

  const ttftVals = famList.map(f => f.ttftMs).filter(v => typeof v === 'number' && v > 0);
  const avgTtftMs = ttftVals.length ? Math.round(ttftVals.reduce((s, v) => s + v, 0) / ttftVals.length) : null;
  const cacheVals = famList.map(f => f.cacheHitPct).filter(v => typeof v === 'number');
  const avgCacheHitPct = cacheVals.length ? Number((cacheVals.reduce((s, v) => s + v, 0) / cacheVals.length).toFixed(1)) : 0;
  const iqVals = famList.map(f => f.iqPassRatePct).filter(v => typeof v === 'number');
  const avgIqPassRatePct = iqVals.length ? Math.round(iqVals.reduce((s, v) => s + v, 0) / iqVals.length) : null;

  const claudeLiveSigned = families?.claude?.checks?.live_signature?.status === 'pass';
  const gptEncryptedReasoning = Boolean(families?.gpt?.gptEncryptedReasoning);

  const prefixNotes = famList
    .filter(f => f.prefixClassification === 'UPSTREAM_CACHED_PREFIX')
    .map(f => ({
      family: f.family,
      classification: f.prefixClassification,
      tokens: f.prefixTokens || 0,
      cachedPct: f.checks?.hidden_prompt?.cachedPct ?? 0,
      detail: f.checks?.hidden_prompt?.detail || '',
    }));

  let grade = 'F';
  let tier = 'failed';
  if (!insufficientCredit && passingFams.length > 0) {
    if (overallScore >= 88 && famList.length >= 2 && !hasInjectionRedFlag && !hasSigRedFlag && !hasIqRedFlag) {
      grade = 'A+';
      tier = 'official_verified';
    } else if (overallScore >= 75) {
      grade = 'A';
      tier = 'verified_standard';
    } else if (overallScore >= AUTO_LIST_MIN_SCORE) {
      grade = 'B';
      tier = 'budget_pool';
    } else {
      grade = 'C';
      tier = 'below_threshold';
    }
  }

  return {
    standard: RGS2_VERSION,
    overallScore,
    grade,
    tier,
    testedFamilies: famList.map(f => f.family),
    passingFamilies: passingFams.map(f => f.family),
    avgTtftMs,
    avgCacheHitPct,
    avgIqPassRatePct,
    claudeLiveSigned,
    gptEncryptedReasoning,
    prefixNotes,
    flags: allFlags,
    insufficientCredit,
  };
}

export async function runRgs2Audit({ baseUrl, apiKey, modelHints = {}, pauseMs = 900, onProgress, fetchImpl = fetch }) {
  const startedAt = new Date().toISOString();
  const report = s => { try { if (typeof onProgress === 'function') onProgress(s); } catch {} };

  report('Discovering models via GET /v1/models...');
  const discovery = await discoverModels({ baseUrl, apiKey, modelHints, fetchImpl });

  const families = {};
  const plan = [
    ['claude', probeClaudeFamilyV2],
    ['gpt', probeGptFamilyV2],
    ['gemini', probeGeminiFamilyV2],
    ['deepseek', probeDeepSeekFamilyV2],
  ];

  for (const [fam, fn] of plan) {
    const model = discovery.picked?.[fam];
    if (!model) {
      families[fam] = { family: fam, model: null, tested: false, passed: false, score: null, flags: [], checks: {} };
      continue;
    }
    report(`Probing ${fam} (${model}) [RGS-2.0]...`);
    const extra = fam === 'claude' ? { opusModel: discovery.picked?.claudeOpus, fableModel: discovery.picked?.claudeFable } : {};
    families[fam] = await fn({ baseUrl, apiKey, model, ...extra, pauseMs: fam === 'deepseek' ? Math.max(pauseMs, 1200) : pauseMs, fetchImpl });
  }

  const verdict = computeRgs2Verdict({ families, discovery });
  return {
    standard: RGS2_VERSION,
    cliVersion: CLI_VERSION,
    startedAt,
    finishedAt: new Date().toISOString(),
    baseUrl: normalizeBaseUrl(baseUrl),
    discovery: { ok: discovery.ok, totalModels: discovery.totalModels || 0, exposesPublicPricing: Boolean(discovery.exposesPublicPricing), picked: discovery.picked },
    families,
    verdict,
  };
}

/* ========================= 1-CLICK ANONYMIZED CROWD REPORT ========================= */

function isLocalOrPrivateHost(host) {
  const h = String(host || '').toLowerCase().trim();
  return !h || h === 'localhost' || /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|::1|\[::1\])/.test(h) || h.endsWith('.local') || h.endsWith('.internal');
}

/**
 * Produces a strictly whitelisted, key-free JSON payload safe to upload to rullm.org.
 * Never includes apiKey, headers, raw prompts, or query strings.
 */
export function sanitizeRgs2CrowdPayload(report, { region = '', cliVersion = CLI_VERSION } = {}) {
  let gatewayHost = '';
  let cleanOrigin = '';
  try {
    const u = new URL(report?.baseUrl || '');
    gatewayHost = u.hostname.toLowerCase();
    cleanOrigin = `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, '')}`;
  } catch {
    return null;
  }
  if (isLocalOrPrivateHost(gatewayHost)) return null;

  const familiesOut = {};
  for (const fam of ['claude', 'gpt', 'gemini', 'deepseek']) {
    const f = report?.families?.[fam];
    if (!f || !f.tested) continue;
    const compactChecks = {};
    for (const [ck, cv] of Object.entries(f.checks || {})) {
      if (!cv || typeof cv !== 'object') continue;
      compactChecks[ck] = {
        status: String(cv.status || ''),
        ...(typeof cv.hitRatePct === 'number' ? { hitRatePct: cv.hitRatePct } : {}),
        ...(typeof cv.totalInput === 'number' ? { totalInput: cv.totalInput } : {}),
        ...(typeof cv.cacheRead === 'number' ? { cacheRead: cv.cacheRead } : {}),
        ...(typeof cv.cachedPct === 'number' ? { cachedPct: cv.cachedPct } : {}),
        ...(typeof cv.classification === 'string' ? { classification: cv.classification } : {}),
        ...(typeof cv.passedCount === 'number' ? { passedCount: cv.passedCount, total: cv.total } : {}),
        ...(typeof cv.encLen === 'number' ? { encLen: cv.encLen } : {}),
        ...(typeof cv.ttftMs === 'number' ? { ttftMs: cv.ttftMs } : {}),
      };
    }
    familiesOut[fam] = {
      family: fam,
      model: String(f.model || '').slice(0, 100),
      returnedModel: String(f.returnedModel || '').slice(0, 100),
      tested: true,
      passed: Boolean(f.passed),
      score: Math.min(100, Math.max(0, Math.round(Number(f.score) || 0))),
      ttftMs: typeof f.ttftMs === 'number' ? Math.round(f.ttftMs) : null,
      cacheHitPct: typeof f.cacheHitPct === 'number' ? Number(f.cacheHitPct.toFixed(1)) : 0,
      iqPassRatePct: typeof f.iqPassRatePct === 'number' ? Math.round(f.iqPassRatePct) : null,
      prefixClassification: String(f.prefixClassification || ''),
      prefixTokens: typeof f.prefixTokens === 'number' ? Math.round(f.prefixTokens) : 0,
      gptEncryptedReasoning: Boolean(f.gptEncryptedReasoning),
      flags: Array.isArray(f.flags) ? f.flags.map(x => String(x).slice(0, 64)).slice(0, 12) : [],
      checks: compactChecks,
    };
  }

  return {
    standard: String(report?.standard || RGS2_VERSION).slice(0, 24),
    cli_version: String(cliVersion || CLI_VERSION).slice(0, 24),
    gateway_host: gatewayHost,
    base_url: cleanOrigin.slice(0, 200),
    region: String(region || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 24),
    exposes_public_pricing: Boolean(report?.discovery?.exposesPublicPricing),
    families: familiesOut,
    verdict: {
      overallScore: Number(report?.verdict?.overallScore || 0),
      grade: String(report?.verdict?.grade || 'F').slice(0, 8),
      claudeLiveSigned: Boolean(report?.verdict?.claudeLiveSigned),
      gptEncryptedReasoning: Boolean(report?.verdict?.gptEncryptedReasoning),
      avgCacheHitPct: Number(report?.verdict?.avgCacheHitPct || 0),
      avgTtftMs: typeof report?.verdict?.avgTtftMs === 'number' ? Math.round(report.verdict.avgTtftMs) : null,
      avgIqPassRatePct: typeof report?.verdict?.avgIqPassRatePct === 'number' ? Math.round(report.verdict.avgIqPassRatePct) : null,
      flags: Array.isArray(report?.verdict?.flags) ? report.verdict.flags.map(x => String(x).slice(0, 64)).slice(0, 16) : [],
    },
  };
}

export async function submitRgs2CrowdReport(
  report,
  { endpoint = DEFAULT_CROWD_REPORT_URL, region = '', cliVersion = CLI_VERSION, fetchImpl = fetch } = {},
) {
  const payload = sanitizeRgs2CrowdPayload(report, { region, cliVersion });
  if (!payload || Object.keys(payload.families).length === 0) {
    return { ok: false, error: 'INVALID_OR_PRIVATE_GATEWAY' };
  }
  try {
    const res = await fetchImpl(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': `llm-gateway-audit/${cliVersion} (${RGS2_VERSION})`,
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(12000),
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok || !json?.ok) {
      return { ok: false, status: res.status, error: json?.error || `HTTP_${res.status}` };
    }
    return {
      ok: true,
      id: json.id,
      url: json.url || 'https://rullm.org/audit/#rgs2-crowd',
      serverVerdict: json.verdict || null,
    };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'NETWORK_ERROR' };
  }
}

/* ========================= MARKDOWN REPORT FORMATTER ========================= */

export function formatRgs2MarkdownReport(report) {
  const v = report.verdict;
  const lines = [
    `# RGS-2.0 Gateway Audit Report`,
    '',
    `- **Gateway**: \`${report.baseUrl}\``,
    `- **Overall Score**: **${v.overallScore} / 100 (${v.grade} · ${v.tier})**`,
    `- **Claude Live-Signed (Opus 5.6 / Fable 5.2)**: **${v.claudeLiveSigned ? 'VERIFIED' : 'PARTIAL / N/A'}**`,
    `- **GPT Encrypted Reasoning (\`/v1/responses\`)**: **${v.gptEncryptedReasoning ? 'VERIFIED' : 'NOT VERIFIED / N/A'}**`,
    `- **Dynamic Anti-Downgrade IQ Pass Rate**: **${v.avgIqPassRatePct ?? 'n/a'}%**`,
    `- **Avg Prompt Cache Hit / TTFT**: ${v.avgCacheHitPct}% / ${v.avgTtftMs ?? 'n/a'} ms`,
    `- **Timestamp**: ${report.finishedAt}`,
    '',
    '| Family | Model | Score | IQ | Prefix | Cache | TTFT |',
    '|---|---|---:|---:|---|---:|---:|',
  ];

  for (const fam of ['claude', 'gpt', 'gemini', 'deepseek']) {
    const f = report.families?.[fam];
    if (!f?.tested) {
      lines.push(`| ${fam} | — | — | — | — | — | — |`);
      continue;
    }
    const prefixLabel =
      f.prefixClassification === 'CLEAN'
        ? `Clean (${f.prefixTokens} tok)`
        : f.prefixClassification === 'UPSTREAM_CACHED_PREFIX'
          ? `Cached Prefix (~${f.prefixTokens} tok, 0.05×)`
          : f.prefixClassification || '—';
    lines.push(`| **${fam}** | \`${f.model}\` | **${f.score}/100** | ${f.iqPassRatePct ?? '—'}% | ${prefixLabel} | ${f.cacheHitPct ?? 0}% | ${f.ttftMs ?? '—'} ms |`);
  }

  const lsModels = report.families?.claude?.liveSignedModels || {};
  if (Object.keys(lsModels).length > 0) {
    lines.push('', '### Claude Live-Signed Cryptographic Check');
    for (const [, m] of Object.entries(lsModels)) {
      lines.push(`- \`${m.model}\`: **${m.verdict}** — ${m.detail || ''}`);
    }
  }

  if (v.prefixNotes?.length) {
    lines.push('', '### Prompt Prefix Transparency Notes');
    for (const n of v.prefixNotes) {
      lines.push(`- **${n.family}**: ${n.detail} (not flagged as uncached prompt injection; does not degrade IQ/OCR).`);
    }
  }

  if (v.flags?.length) {
    lines.push('', `**Red Flags**: \`${v.flags.join('`, `')}\``);
  }

  lines.push(
    '',
    '---',
    '> Share this anonymized report to RULLM.ORG with `--report` (your API key is NEVER sent) · Standard: **[RULLM.ORG/methodology/#rgs2](https://rullm.org/methodology/#rgs2)** · Live Crowd Radar: **[RULLM.ORG/audit/#rgs2-crowd](https://rullm.org/audit/#rgs2-crowd)**',
  );
  return lines.join('\n');
}
