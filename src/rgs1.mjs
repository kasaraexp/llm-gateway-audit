/**
 * RULLM Gateway Standard v1.0 (RGS-1.0) — Open-Source 4-Family Probe Engine (MIT, zero dependencies).
 *
 * Evaluates AI API gateways across 4 model families (0-100 pts each):
 *  - Claude (Anthropic): /v1/messages, 3-step Live-Signed cryptographic probe (Opus 5.6 & Fable 5.2),
 *    Ephemeral Prompt Caching, hidden system prompt check, Tool Use, 40 KB SSE stream.
 *  - GPT / Codex (OpenAI): /v1/responses + /v1/chat/completions (auto max_completion_tokens fallback),
 *    Strict JSON Schema, Prompt Caching, hidden prompt check, SSE TTFT.
 *  - Gemini (Google): Stream stability, 40 KB Russian Needle + Context Caching,
 *    dynamic pure-Node PNG Vision OCR (uncheatable random 4-digit code), Function Calling.
 *  - DeepSeek: Russian coding/reasoning fidelity, Prefix Cache, 3x concurrent burst TTFT, JSON mode.
 */
import crypto from 'node:crypto';
import zlib from 'node:zlib';

export const RGS_VERSION = 'RGS-1.0';
export const AUTO_LIST_MIN_SCORE = 55;

export const RU_SPEC_BLOCK =
  'Техническая спецификация платёжного микросервиса (Python 3.12, FastAPI, PostgreSQL): ' +
  '1. Проверять HMAC-SHA256 подпись вебхука через hmac.compare_digest без утечки по времени. ' +
  '2. Все списания баланса проводить строго в одной SERIALIZABLE транзакции с ключом идемпотентности. ' +
  '3. Повторные события с тем же event_id возвращать со статусом 200 OK без дублирования операций. ' +
  '4. Таймаут внешнего шлюза 12 секунд, экспоненциальный бэкофф с джиттером, максимум 3 попытки. ' +
  '5. Персональные данные (email, телефон, ИНН, номер счёта) маскировать до записи в журнал аудита.\n';

/* ========================= PURE-NODE DYNAMIC PNG (GEMINI VISION) ========================= */

const FONT_5X7 = {
  '0': ['01110', '10001', '10011', '10101', '11001', '10001', '01110'],
  '1': ['00100', '01100', '00100', '00100', '00100', '00100', '01110'],
  '2': ['01110', '10001', '00001', '00110', '01000', '10000', '11111'],
  '3': ['11110', '00001', '00001', '01110', '00001', '00001', '11110'],
  '4': ['00010', '00110', '01010', '10010', '11111', '00010', '00010'],
  '5': ['11111', '10000', '11110', '00001', '00001', '10001', '01110'],
  '6': ['01110', '10000', '11110', '10001', '10001', '10001', '01110'],
  '7': ['11111', '00001', '00010', '00100', '01000', '01000', '01000'],
  '8': ['01110', '10001', '10001', '01110', '10001', '10001', '01110'],
  '9': ['01110', '10001', '10001', '01111', '00001', '00001', '01110'],
};

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

export function generateCodePngBase64(digits) {
  const text = String(digits || '4829').replace(/[^0-9]/g, '').slice(0, 6) || '4829';
  const scale = 5;
  const padX = 16;
  const padY = 14;
  const charW = 5 * scale;
  const gap = 2 * scale;
  const width = padX * 2 + text.length * charW + (text.length - 1) * gap;
  const height = padY * 2 + 7 * scale;

  const raw = Buffer.alloc(height * (width + 1), 255);
  for (let y = 0; y < height; y += 1) raw[y * (width + 1)] = 0;

  for (let ci = 0; ci < text.length; ci += 1) {
    const glyph = FONT_5X7[text[ci]] || FONT_5X7['0'];
    const ox = padX + ci * (charW + gap);
    for (let gy = 0; gy < 7; gy += 1) {
      for (let gx = 0; gx < 5; gx += 1) {
        if (glyph[gy][gx] !== '1') continue;
        for (let sy = 0; sy < scale; sy += 1) {
          const py = padY + gy * scale + sy;
          const rowOff = py * (width + 1) + 1;
          for (let sx = 0; sx < scale; sx += 1) raw[rowOff + ox + gx * scale + sx] = 18;
        }
      }
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 0;
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([sig, pngChunk('IHDR', ihdr), pngChunk('IDAT', zlib.deflateSync(raw)), pngChunk('IEND', Buffer.alloc(0))]).toString('base64');
}

/* ========================= PROTOCOL HELPERS ========================= */

export function normalizeBaseUrl(baseUrl) {
  return String(baseUrl || '').trim().replace(/\/+$/, '');
}

export function resolveEndpoint(baseUrl, protocol) {
  const clean = normalizeBaseUrl(baseUrl);
  const hasV1 = /\/v1$/i.test(clean);
  if (protocol === 'models') return hasV1 ? `${clean}/models` : `${clean}/v1/models`;
  if (protocol === 'anthropic') return hasV1 ? `${clean}/messages` : `${clean}/v1/messages`;
  if (protocol === 'responses') return hasV1 ? `${clean}/responses` : `${clean}/v1/responses`;
  return hasV1 ? `${clean}/chat/completions` : `${clean}/v1/chat/completions`;
}

export function buildHeaders(apiKey, protocol) {
  const headers = {
    'content-type': 'application/json',
    'user-agent': 'llm-gateway-audit/2.0.0 (RGS-1.0; +https://rullm.org/methodology/#rgs1)',
  };
  if (protocol === 'anthropic') {
    headers['x-api-key'] = apiKey;
    headers['anthropic-version'] = '2023-06-01';
  } else {
    headers.authorization = `Bearer ${apiKey}`;
  }
  return headers;
}

export function isInsufficientCreditError(status, snippet = '') {
  if (status === 402) return true;
  const s = String(snippet || '').toLowerCase();
  if (status === 429 || status === 403 || status === 400) {
    return /insufficient[_\s-]?(quota|balance|credit|funds)|not enough (credit|balance)|out of credit|balance is (insufficient|zero)|недостаточно средств|пополните баланс/.test(s);
  }
  return false;
}

export function parseUsage(body, protocol) {
  const u = body?.usage || {};
  if (protocol === 'anthropic') {
    const uncached = Number(u.input_tokens || 0);
    const cacheWrite = Number(u.cache_creation_input_tokens || 0);
    const cacheRead = Number(u.cache_read_input_tokens || 0);
    return {
      returnedModel: body?.model || null,
      totalInput: uncached + cacheWrite + cacheRead,
      uncachedInput: uncached,
      cacheWrite,
      cacheRead,
      outputTokens: Number(u.output_tokens || 0),
    };
  }
  if (protocol === 'responses') {
    const totalInput = Number(u.input_tokens || 0);
    const cacheRead = Number(u.input_tokens_details?.cached_tokens || 0);
    const cacheWrite = Number(u.input_tokens_details?.cache_write_tokens || 0);
    return {
      returnedModel: body?.model || null,
      totalInput,
      uncachedInput: Math.max(0, totalInput - cacheRead),
      cacheWrite,
      cacheRead,
      outputTokens: Number(u.output_tokens || 0),
    };
  }
  const totalInput = Number(u.prompt_tokens || u.input_tokens || 0);
  const cacheRead = Number(
    u.prompt_tokens_details?.cached_tokens ??
      u.prompt_cache_hit_tokens ??
      u.cache_read_input_tokens ??
      0,
  );
  return {
    returnedModel: body?.model || null,
    totalInput,
    uncachedInput: Math.max(0, totalInput - cacheRead),
    cacheWrite: 0,
    cacheRead,
    outputTokens: Number(u.completion_tokens || u.output_tokens || 0),
  };
}

function extractText(body, protocol) {
  if (!body || typeof body !== 'object') return '';
  if (protocol === 'anthropic') {
    const blocks = Array.isArray(body.content) ? body.content : [];
    return blocks.filter(b => b?.type === 'text' && typeof b.text === 'string').map(b => b.text).join('\n').trim();
  }
  if (protocol === 'responses') {
    if (typeof body.output_text === 'string' && body.output_text.trim()) return body.output_text.trim();
    const out = Array.isArray(body.output) ? body.output : [];
    const parts = [];
    for (const item of out) {
      if (Array.isArray(item?.content)) {
        for (const c of item.content) if (typeof c?.text === 'string') parts.push(c.text);
      }
    }
    return parts.join('\n').trim();
  }
  const msg = body.choices?.[0]?.message;
  if (typeof msg?.content === 'string') return msg.content.trim();
  if (Array.isArray(msg?.content)) return msg.content.map(c => (typeof c?.text === 'string' ? c.text : '')).join('\n').trim();
  return '';
}

function buildRussianPayload(repeats = 22, nonce = '') {
  const prefix = nonce ? `[RGS1-${nonce}] ` : '';
  return (prefix + RU_SPEC_BLOCK).repeat(repeats);
}

async function postJson(url, headers, payload, { timeoutMs = 45000, fetchImpl = fetch } = {}) {
  const raw = JSON.stringify(payload);
  const bytesSent = Buffer.byteLength(raw, 'utf8');
  const t0 = performance.now();
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers,
      body: raw,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = (await res.text()).slice(0, 262144);
    const ms = Math.round(performance.now() - t0);
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {}
    return {
      ok: res.ok,
      status: res.status,
      ms,
      bytesSent,
      json,
      rawSnippet: text.slice(0, 280),
      insufficientCredit: isInsufficientCreditError(res.status, text),
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      ms: Math.round(performance.now() - t0),
      bytesSent,
      json: null,
      rawSnippet: err instanceof Error ? err.message : String(err),
      insufficientCredit: false,
    };
  }
}

async function postStream(url, headers, payload, { timeoutMs = 35000, fetchImpl = fetch } = {}) {
  const raw = JSON.stringify(payload);
  const bytesSent = Buffer.byteLength(raw, 'utf8');
  const t0 = performance.now();
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers,
      body: raw,
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok || !res.body) {
      const errText = await res.text().catch(() => '');
      return {
        ok: false,
        status: res.status,
        bytesSent,
        ms: Math.round(performance.now() - t0),
        ttftMs: null,
        totalMs: Math.round(performance.now() - t0),
        chunks: 0,
        bytesReceived: 0,
        error: errText.slice(0, 240),
        insufficientCredit: isInsufficientCreditError(res.status, errText),
      };
    }
    const reader = res.body.getReader();
    let ttftMs = null;
    let bytesReceived = 0;
    let chunks = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        if (ttftMs === null) ttftMs = Math.round(performance.now() - t0);
        bytesReceived += value.byteLength;
        chunks += 1;
        if (bytesReceived > 262144) {
          try { await reader.cancel(); } catch {}
          break;
        }
      }
    }
    const totalMs = Math.round(performance.now() - t0);
    return { ok: bytesReceived > 0, status: res.status, bytesSent, bytesReceived, chunks, ttftMs: ttftMs ?? totalMs, totalMs, insufficientCredit: false };
  } catch (err) {
    return { ok: false, status: 0, bytesSent, bytesReceived: 0, chunks: 0, ttftMs: null, totalMs: Math.round(performance.now() - t0), error: err instanceof Error ? err.message : String(err), insufficientCredit: false };
  }
}

/* ========================= MODEL DISCOVERY ========================= */

const FAMILY_MATCHERS = {
  claude: [
    /^claude[- ]opus[- ]5[-.]6$/i,
    /^claude[- ]fable[- ]5[-.]2$/i,
    /^claude[- ]sonnet[- ]5[-.]6$/i,
    /^claude[- ]opus[- ]5[-.]5$/i,
    /^claude-sonnet-4-5/i,
    /^claude-sonnet-4/i,
    /^claude-haiku-5-5/i,
    /^claude-3-7-sonnet/i,
    /^claude-3-5-sonnet/i,
    /claude.*opus/i,
    /claude.*fable/i,
    /claude.*sonnet/i,
    /claude/i,
  ],
  claudeOpus: [
    /^claude[- ]opus[- ]5[-.]6$/i,
    /^anthropic\/claude[- ]opus[- ]5[-.]6$/i,
    /^claude[- ]opus[- ]5[-.]5$/i,
    /^claude[- ]opus[- ]5(?!.*(kiro|ide|budget|free))/i,
  ],
  claudeFable: [
    /^claude[- ]fable[- ]5[-.]2$/i,
    /^anthropic\/claude[- ]fable[- ]5[-.]2$/i,
    /^fable[- ]5[-.]2$/i,
    /^claude[- ]fable[- ]5(?!.*(kiro|ide|budget|free))/i,
  ],
  gpt: [
    /^gpt-6\.3-astra$/i,
    /^gpt-6\.2-sol$/i,
    /^gpt-6\.2-astra$/i,
    /^gpt-5\.2$/i,
    /^gpt-5-mini$/i,
    /^gpt-5$/i,
    /^gpt-4\.1-mini$/i,
    /^gpt-4\.1$/i,
    /^gpt-4o-mini$/i,
    /^gpt-4o$/i,
    /^openai\/gpt-/i,
    /gpt-/i,
  ],
  gemini: [
    /^gemini-4-hydrogen$/i,
    /^gemini-4-helium$/i,
    /^gemini-4-carbon$/i,
    /^gemini-4-neon$/i,
    /^gemini-2\.5-flash$/i,
    /^gemini-2\.5-pro$/i,
    /^gemini-2\.0-flash/i,
    /^google\/gemini-/i,
    /gemini-/i,
  ],
  deepseek: [
    /^deepseek-v4-1-flash$/i,
    /^deepseek-v4-1$/i,
    /^deepseek-chat$/i,
    /^deepseek-v3\.2$/i,
    /^deepseek-v3/i,
    /^deepseek-reasoner$/i,
    /^deepseek-r1/i,
    /^deepseek\/deepseek-/i,
    /deepseek/i,
  ],
};

export function pickRepresentativeModels(modelIds = [], overrides = {}) {
  const cleanIds = modelIds.map(m => String(m || '').trim()).filter(Boolean);
  const picked = { claude: null, claudeOpus: null, claudeFable: null, gpt: null, gemini: null, deepseek: null };
  for (const fam of ['claude', 'claudeOpus', 'claudeFable', 'gpt', 'gemini', 'deepseek']) {
    const manual = String(overrides?.[fam] || '').trim();
    if (manual) {
      picked[fam] = manual;
      continue;
    }
    for (const re of FAMILY_MATCHERS[fam]) {
      const hit = cleanIds.find(id => re.test(id));
      if (hit) {
        picked[fam] = hit;
        break;
      }
    }
  }
  if (!picked.claude) picked.claude = picked.claudeOpus || picked.claudeFable || null;
  return picked;
}

export async function discoverModels({ baseUrl, apiKey, modelHints = {}, fetchImpl = fetch }) {
  const url = resolveEndpoint(baseUrl, 'models');
  const t0 = performance.now();
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers: {
        authorization: `Bearer ${apiKey}`,
        'user-agent': 'llm-gateway-audit/2.0.0 (RGS-1.0)',
      },
      signal: AbortSignal.timeout(15000),
    });
    const text = (await res.text()).slice(0, 512 * 1024);
    const ms = Math.round(performance.now() - t0);
    if (res.status === 401 || res.status === 403) {
      return { ok: false, status: res.status, ms, error: 'AUTH_FAILED', models: [], picked: pickRepresentativeModels([], modelHints) };
    }
    if (isInsufficientCreditError(res.status, text)) {
      return { ok: false, status: res.status, ms, error: 'INSUFFICIENT_CREDIT_402', insufficientCredit: true, models: [], picked: pickRepresentativeModels([], modelHints) };
    }
    let json = null;
    try { json = JSON.parse(text); } catch {}
    const arr = Array.isArray(json?.data) ? json.data : Array.isArray(json?.models) ? json.models : Array.isArray(json) ? json : [];
    const modelIds = arr.map(item => (typeof item === 'string' ? item : item?.id)).filter(Boolean);
    const picked = pickRepresentativeModels(modelIds, modelHints);
    return {
      ok: res.ok && (modelIds.length > 0 || Object.values(picked).some(Boolean)),
      status: res.status,
      ms,
      totalModels: modelIds.length,
      models: modelIds.slice(0, 200),
      picked,
      exposesPublicPricing: arr.some(m => m && typeof m === 'object' && (m.pricing || m.tariffs)),
    };
  } catch (err) {
    return { ok: false, status: 0, ms: Math.round(performance.now() - t0), error: err instanceof Error ? err.message : 'DISCOVERY_FAILED', models: [], picked: pickRepresentativeModels([], modelHints) };
  }
}

/* ========================= CLAUDE LIVE-SIGNED (3-STEP) ========================= */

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

export async function probeClaudeLiveSignature({ baseUrl, apiKey, model, fetchImpl = fetch }) {
  const url = resolveEndpoint(baseUrl, 'anthropic');
  const hdr = buildHeaders(apiKey, 'anthropic');
  const a = 23 + crypto.randomInt(35);
  const b = 17 + crypto.randomInt(30);
  const c = 7 + crypto.randomInt(21);
  const expectedTurn2 = String(a * b + c);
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

  const turn2Thinking = thinkingCfg.output_config
    ? { thinking: { type: 'adaptive' }, output_config: { effort: 'low' }, max_tokens: 768 }
    : { thinking: { type: 'enabled', budget_tokens: 1024 }, max_tokens: 1536 };

  const r2 = await postJson(
    url,
    hdr,
    {
      model,
      ...turn2Thinking,
      messages: [
        { role: 'user', content: turn1Prompt },
        { role: 'assistant', content: r1.json.content },
        { role: 'user', content: `Now add ${c} to that integer and reply with only the final integer.` },
      ],
    },
    { fetchImpl, timeoutMs: 45000 },
  );
  if (r2.insufficientCredit) return { model, ok: false, verdict: 'INSUFFICIENT_CREDIT_402', insufficientCredit: true, sig1Len: sig1.length, flags: [] };
  if (!r2.ok || !r2.json) {
    return { model, ok: false, verdict: 'ROUNDTRIP_REJECTED', http: r2.status, sig1Len: sig1.length, detail: `Turn 2 unchanged signature round-trip failed (HTTP ${r2.status})`, flags: ['CLAUDE_SIGNATURE_BROKEN_ROUNDTRIP'] };
  }

  const sig2 = extractThinkingSignature(r2.json);
  const continuityOk = extractText(r2.json, 'anthropic').includes(expectedTurn2);
  if (sig2 && sig2 === sig1) {
    return { model, ok: false, verdict: 'SIGNATURE_REPLAY_DETECTED', sig1Len: sig1.length, sig2Len: sig2.length, detail: 'Identical static signature repeated across turns (replay pool detected)', flags: ['CLAUDE_SIGNATURE_REPLAY'] };
  }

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
        { role: 'user', content: `Now add ${c} and reply with only the integer.` },
      ],
    },
    { fetchImpl, timeoutMs: 35000 },
  );
  if (r3.insufficientCredit) return { model, ok: false, verdict: 'INSUFFICIENT_CREDIT_402', insufficientCredit: true, sig1Len: sig1.length, flags: [] };

  const tamperRejected = !r3.ok && (r3.status === 400 || r3.status === 422);
  const distinctFreshSig2 = Boolean(sig2 && sig2.length >= 60 && sig2 !== sig1);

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
    detail: `Live signature returned (sig1=${sig1.length}c, tamperRejected=${tamperRejected}, continuity=${continuityOk})`,
    flags: [],
  };
}

/* ========================= FOUR FAMILY PROBES ========================= */

export async function probeClaudeFamily({ baseUrl, apiKey, model, opusModel = null, fableModel = null, pauseMs = 900, fetchImpl = fetch }) {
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

  let hpRes = await postJson(anthUrl, anthHdr, { model, max_tokens: 16, messages: [{ role: 'user', content: 'Reply strictly OK' }] }, { fetchImpl, timeoutMs: 30000 });
  if (hpRes.insufficientCredit) insufficientCredit = true;

  if (hpRes.ok && hpRes.json) {
    score += 15;
    checks.native_protocol = { status: 'pass', protocol: 'anthropic', ms: hpRes.ms, detail: '/v1/messages native OK' };
  } else {
    const fb = await postJson(oaiUrl, oaiHdr, { model, max_tokens: 16, messages: [{ role: 'user', content: 'Reply strictly OK' }] }, { fetchImpl, timeoutMs: 30000 });
    if (fb.insufficientCredit) insufficientCredit = true;
    if (fb.ok && fb.json) {
      activeProtocol = 'openai';
      activeUrl = oaiUrl;
      activeHdr = oaiHdr;
      hpRes = fb;
      score += 5;
      flags.push('CLAUDE_NON_NATIVE_PROTOCOL');
      checks.native_protocol = { status: 'warn', protocol: 'openai', ms: fb.ms, detail: 'OpenAI compat only (no /v1/messages)' };
    } else {
      checks.native_protocol = { status: 'fail', http: hpRes.status, detail: hpRes.rawSnippet.slice(0, 120) };
      return { family: 'claude', model, tested: true, passed: false, score: 0, insufficientCredit, flags: ['CLAUDE_UNREACHABLE'], checks, ttftMs: null, cacheHitPct: 0, liveSignedModels: {} };
    }
  }

  const hpUsage = parseUsage(hpRes.json, activeProtocol);
  if (hpUsage.totalInput <= 80) {
    score += 15;
    checks.hidden_prompt = { status: 'pass', totalInput: hpUsage.totalInput, returnedModel: hpUsage.returnedModel };
  } else {
    flags.push('HIDDEN_PROMPT_INJECTION');
    checks.hidden_prompt = { status: 'fail', totalInput: hpUsage.totalInput, returnedModel: hpUsage.returnedModel, detail: 'Inflated input tokens (>80 on OK)' };
  }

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
      score += 25;
      checks.prompt_cache = { status: 'pass', hitRatePct: cacheHitPct, cacheRead: wu.cacheRead, totalInput: wu.totalInput, coldMs: cold.ms, warmMs: warm.ms };
    } else if (cacheHitPct >= 20) {
      score += 12;
      checks.prompt_cache = { status: 'warn', hitRatePct: cacheHitPct, cacheRead: wu.cacheRead, totalInput: wu.totalInput };
    } else {
      flags.push('CLAUDE_CACHE_ZERO');
      checks.prompt_cache = { status: 'fail', hitRatePct: cacheHitPct, cacheRead: wu.cacheRead, totalInput: wu.totalInput };
    }
  } else {
    checks.prompt_cache = { status: 'fail', detail: warm?.rawSnippet?.slice(0, 120) || cold.rawSnippet.slice(0, 120) };
  }

  const liveSignedModels = {};
  if (activeProtocol === 'anthropic') {
    const sigTargets = [];
    if (opusModel) sigTargets.push(['opus', opusModel]);
    if (fableModel && fableModel !== opusModel) sigTargets.push(['fable', fableModel]);
    if (sigTargets.length === 0) sigTargets.push(['primary', model]);

    let fullPass = 0;
    let partialPass = 0;
    for (const [slot, targetModel] of sigTargets) {
      const resSig = await probeClaudeLiveSignature({ baseUrl, apiKey, model: targetModel, fetchImpl });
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
      score += 14;
      checks.live_signature = { status: 'warn', models: liveSignedModels, detail };
    } else {
      checks.live_signature = { status: 'fail', models: liveSignedModels, detail };
    }
  } else {
    flags.push('CLAUDE_NOT_LIVE_SIGNED');
    checks.live_signature = { status: 'fail', detail: 'Requires native /v1/messages to verify thinking.signature' };
  }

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
    score += 10;
    checks.tool_fidelity = { status: 'pass', ms: toolRes.ms };
  } else {
    checks.tool_fidelity = { status: 'warn', http: toolRes.status };
  }

  const streamPayload =
    activeProtocol === 'anthropic'
      ? { model, max_tokens: 24, stream: true, system: buildRussianPayload(50, nonce), messages: [{ role: 'user', content: 'Ответь OK' }] }
      : { model, max_tokens: 24, stream: true, messages: [{ role: 'system', content: buildRussianPayload(50, nonce) }, { role: 'user', content: 'Ответь OK' }] };
  const st = await postStream(activeUrl, activeHdr, streamPayload, { fetchImpl, timeoutMs: 35000 });
  if (st.insufficientCredit) insufficientCredit = true;
  let ttftMs = warm?.ms || hpRes.ms;
  if (st.ok && st.bytesReceived > 0) {
    score += 10;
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
    liveSignedModels,
    checks,
  };
}

export async function probeGptFamily({ baseUrl, apiKey, model, pauseMs = 900, fetchImpl = fetch }) {
  const checks = {};
  const flags = [];
  let insufficientCredit = false;
  let score = 0;

  const respUrl = resolveEndpoint(baseUrl, 'responses');
  const chatUrl = resolveEndpoint(baseUrl, 'openai');
  const hdr = buildHeaders(apiKey, 'openai');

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
    score += 25;
    checks.dual_protocol = { status: 'pass', responsesMs: rProbe.ms, chatMs: cProbe.ms, detail: '/v1/responses + /v1/chat/completions OK' };
  } else if (chatOk || responsesOk) {
    score += 10;
    if (!responsesOk) flags.push('GPT_NO_RESPONSES_API');
    checks.dual_protocol = { status: 'warn', responsesOk, chatOk, detail: responsesOk ? '/v1/responses only' : '/v1/chat/completions only' };
  } else {
    checks.dual_protocol = { status: 'fail', detail: cProbe.rawSnippet.slice(0, 120) };
    return { family: 'gpt', model, tested: true, passed: false, score: 0, insufficientCredit, flags: ['GPT_UNREACHABLE'], checks, ttftMs: null, cacheHitPct: 0 };
  }

  const hpUsage = parseUsage(chatOk ? cProbe.json : rProbe.json, chatOk ? 'openai' : 'responses');
  if (hpUsage.totalInput <= 80) {
    score += 15;
    checks.hidden_prompt = { status: 'pass', totalInput: hpUsage.totalInput, returnedModel: hpUsage.returnedModel };
  } else {
    flags.push('HIDDEN_PROMPT_INJECTION');
    checks.hidden_prompt = { status: 'fail', totalInput: hpUsage.totalInput };
  }

  const nonce = crypto.randomBytes(4).toString('hex');
  const sysText = buildRussianPayload(26, nonce);
  const cacheProto = responsesOk ? 'responses' : 'openai';
  const cacheUrl = responsesOk ? respUrl : chatUrl;
  const cachePayload = responsesOk
    ? { model, max_output_tokens: 128, reasoning: { effort: 'low' }, instructions: sysText, prompt_cache_key: `rgs1-${nonce}`, input: 'Ответь строго словом OK' }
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
      score += 25;
      checks.prompt_cache = { status: 'pass', protocol: cacheProto, hitRatePct: cacheHitPct, cacheRead: wu.cacheRead, totalInput: wu.totalInput };
    } else if (cacheHitPct >= 15) {
      score += 12;
      checks.prompt_cache = { status: 'warn', protocol: cacheProto, hitRatePct: cacheHitPct };
    } else {
      flags.push('GPT_CACHE_ZERO');
      checks.prompt_cache = { status: 'fail', protocol: cacheProto, hitRatePct: cacheHitPct };
    }
  } else {
    checks.prompt_cache = { status: 'fail' };
  }

  const jsonPayload = chatOk
    ? {
        model,
        ...chatCap(512),
        response_format: {
          type: 'json_schema',
          json_schema: {
            name: 'rgs_check',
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
    score += 20;
    checks.strict_json = { status: 'pass', ms: jRes.ms };
  } else {
    checks.strict_json = { status: 'warn', http: jRes.status };
  }

  const st = await postStream(
    chatOk ? chatUrl : respUrl,
    hdr,
    chatOk ? { model, ...chatCap(128), stream: true, messages: [{ role: 'user', content: 'Напиши 5 слов про API.' }] } : { model, max_output_tokens: 128, reasoning: { effort: 'low' }, stream: true, input: 'Напиши 5 слов про API.' },
    { fetchImpl, timeoutMs: 30000 },
  );
  if (st.insufficientCredit) insufficientCredit = true;
  let ttftMs = warm?.ms || cProbe.ms || rProbe.ms;
  if (st.ok) {
    score += 15;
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
    checks,
  };
}

export async function probeGeminiFamily({ baseUrl, apiKey, model, pauseMs = 900, fetchImpl = fetch }) {
  const checks = {};
  const flags = [];
  let insufficientCredit = false;
  let score = 0;

  const url = resolveEndpoint(baseUrl, 'openai');
  const hdr = buildHeaders(apiKey, 'openai');

  const baseStream = await postStream(url, hdr, { model, max_tokens: 256, stream: true, messages: [{ role: 'user', content: 'Ответь строго: GEMINI_OK' }] }, { fetchImpl, timeoutMs: 35000 });
  if (baseStream.insufficientCredit) insufficientCredit = true;
  if (!baseStream.ok) {
    checks.stability_speed = { status: 'fail', detail: baseStream.error || `HTTP ${baseStream.status}` };
    return { family: 'gemini', model, tested: true, passed: false, score: 0, insufficientCredit, flags: ['GEMINI_UNREACHABLE'], checks, ttftMs: null, cacheHitPct: 0 };
  }
  score += 25;
  checks.stability_speed = { status: 'pass', ttftMs: baseStream.ttftMs, totalMs: baseStream.totalMs, chunks: baseStream.chunks };

  const nonce = crypto.randomBytes(4).toString('hex').toUpperCase();
  const needle = `RGS-${nonce}`;
  const fullSpec = `${buildRussianPayload(22, nonce)}\nСЕКРЕТНЫЙ_КОД_АУДИТА: ${needle}\n${buildRussianPayload(22, nonce)}`;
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
    score += 25;
    checks.context_needle_cache = { status: 'pass', needleFound, hitRatePct: cacheHitPct };
  } else if (needleFound) {
    score += 15;
    checks.context_needle_cache = { status: 'warn', needleFound, hitRatePct: cacheHitPct };
  } else {
    flags.push('GEMINI_CONTEXT_LOSS');
    checks.context_needle_cache = { status: 'fail', needleFound, hitRatePct: cacheHitPct };
  }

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
    score += 25;
    checks.multimodal_vision = { status: 'pass', ms: visRes.ms, detail: 'Dynamic PNG OCR verified' };
  } else if (visRes.ok && visTxt.length > 0) {
    score += 10;
    checks.multimodal_vision = { status: 'warn', ms: visRes.ms, detail: 'Image accepted, digits unclear' };
  } else {
    flags.push('GEMINI_VISION_BROKEN');
    checks.multimodal_vision = { status: 'fail', http: visRes.status };
  }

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
    score += 25;
    checks.tool_calling = { status: 'pass', ms: toolRes.ms };
  } else if (toolRes.ok) {
    score += 10;
    checks.tool_calling = { status: 'warn', ms: toolRes.ms };
  } else {
    flags.push('GEMINI_TOOL_CALL_FAIL');
    checks.tool_calling = { status: 'fail', http: toolRes.status };
  }

  return {
    family: 'gemini',
    model,
    returnedModel: warm?.json?.model || cold?.json?.model || model,
    tested: true,
    passed: score >= AUTO_LIST_MIN_SCORE && !insufficientCredit,
    score: Math.min(100, Math.max(0, score)),
    insufficientCredit,
    flags: [...new Set(flags)],
    ttftMs: baseStream.ttftMs,
    cacheHitPct,
    checks,
  };
}

export async function probeDeepSeekFamily({ baseUrl, apiKey, model, pauseMs = 900, fetchImpl = fetch }) {
  const checks = {};
  const flags = [];
  let insufficientCredit = false;
  let score = 0;

  const url = resolveEndpoint(baseUrl, 'openai');
  const hdr = buildHeaders(apiKey, 'openai');

  const a = 37 + crypto.randomInt(40);
  const b = 19 + crypto.randomInt(30);
  const expected = String(a * b);
  const fidRes = await postJson(url, hdr, { model, max_tokens: 512, messages: [{ role: 'user', content: `Вычисли строго ${a} * ${b} и ответь только числом.` }] }, { fetchImpl, timeoutMs: 35000 });
  if (fidRes.insufficientCredit) insufficientCredit = true;
  if (!fidRes.ok || !fidRes.json) {
    checks.reasoning_fidelity = { status: 'fail', http: fidRes.status };
    return { family: 'deepseek', model, tested: true, passed: false, score: 0, insufficientCredit, flags: ['DEEPSEEK_UNREACHABLE'], checks, ttftMs: null, cacheHitPct: 0 };
  }
  const fidText = extractText(fidRes.json, 'openai');
  const fidUsage = parseUsage(fidRes.json, 'openai');
  const hasReasoningField = Boolean(fidRes.json?.choices?.[0]?.message?.reasoning_content);
  if (fidText.includes(expected) && fidUsage.totalInput <= 100) {
    score += 25;
    checks.reasoning_fidelity = { status: 'pass', ms: fidRes.ms, hasReasoningField, totalInput: fidUsage.totalInput };
  } else if (fidText.includes(expected)) {
    score += 12;
    flags.push('HIDDEN_PROMPT_INJECTION');
    checks.reasoning_fidelity = { status: 'warn', ms: fidRes.ms, totalInput: fidUsage.totalInput };
  } else {
    checks.reasoning_fidelity = { status: 'warn', ms: fidRes.ms };
  }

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
      score += 30;
      checks.prefix_cache = { status: 'pass', hitRatePct: cacheHitPct, cacheRead: wu.cacheRead, totalInput: wu.totalInput };
    } else if (cacheHitPct >= 15) {
      score += 15;
      checks.prefix_cache = { status: 'warn', hitRatePct: cacheHitPct };
    } else {
      flags.push('DEEPSEEK_CACHE_ZERO');
      checks.prefix_cache = { status: 'fail', hitRatePct: cacheHitPct };
    }
  } else {
    checks.prefix_cache = { status: 'fail' };
  }

  const burst = await Promise.all([1, 2, 3].map(idx => postStream(url, hdr, { model, max_tokens: 24, stream: true, messages: [{ role: 'user', content: `Пинг #${idx}: ответь OK` }] }, { fetchImpl, timeoutMs: 30000 })));
  if (burst.some(r => r.insufficientCredit)) insufficientCredit = true;
  const okRuns = burst.filter(r => r.ok);
  const ttfts = okRuns.map(r => r.ttftMs).filter(n => typeof n === 'number').sort((x, y) => x - y);
  const p50 = ttfts.length ? ttfts[Math.floor(ttfts.length / 2)] : null;
  const p95 = ttfts.length ? ttfts[ttfts.length - 1] : null;
  if (okRuns.length === 3 && (p95 ?? 99999) < 12000) {
    score += 25;
    checks.concurrency_burst = { status: 'pass', okCount: 3, total: 3, p50TtftMs: p50, p95TtftMs: p95 };
  } else if (okRuns.length >= 2) {
    score += 12;
    checks.concurrency_burst = { status: 'warn', okCount: okRuns.length, total: 3, p50TtftMs: p50, p95TtftMs: p95 };
  } else {
    flags.push('DEEPSEEK_CONCURRENCY_DEGRADED');
    checks.concurrency_burst = { status: 'fail', okCount: okRuns.length, total: 3 };
  }

  const jRes = await postJson(url, hdr, { model, max_tokens: 512, response_format: { type: 'json_object' }, messages: [{ role: 'user', content: 'Return strictly valid JSON {"status":"ok","family":"deepseek"}.' }] }, { fetchImpl, timeoutMs: 30000 });
  if (jRes.insufficientCredit) insufficientCredit = true;
  let jsonOk = false;
  if (jRes.ok && jRes.json) {
    try { jsonOk = JSON.parse(extractText(jRes.json, 'openai').replace(/^```json\s*|\s*```$/g, '').trim())?.status === 'ok'; } catch {}
  }
  if (jsonOk) {
    score += 20;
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
    checks,
  };
}

/* ========================= COMPOSITE SCORECARD & REPORT ========================= */

export function computeRgs1Verdict({ families, discovery }) {
  const famList = Object.values(families || {}).filter(f => f && f.tested);
  const passingFams = famList.filter(f => f.passed);
  const insufficientCredit = famList.some(f => f.insufficientCredit) || Boolean(discovery?.insufficientCredit);
  const allFlags = [...new Set(famList.flatMap(f => f.flags || []))];

  let overallScore = famList.length ? Math.round(famList.reduce((s, f) => s + (Number(f.score) || 0), 0) / famList.length) : 0;
  if (discovery?.exposesPublicPricing && overallScore > 0) overallScore = Math.min(100, overallScore + 3);

  const hasSigRedFlag =
    allFlags.includes('CLAUDE_SIGNATURE_REPLAY') ||
    allFlags.includes('CLAUDE_SIGNATURE_STRIPPED') ||
    allFlags.includes('CLAUDE_SIGNATURE_BROKEN_ROUNDTRIP') ||
    allFlags.includes('CLAUDE_NOT_LIVE_SIGNED');

  if (allFlags.includes('HIDDEN_PROMPT_INJECTION')) overallScore = Math.min(overallScore, 68);
  if (hasSigRedFlag) overallScore = Math.min(overallScore, 78);

  const ttftVals = famList.map(f => f.ttftMs).filter(v => typeof v === 'number' && v > 0);
  const avgTtftMs = ttftVals.length ? Math.round(ttftVals.reduce((s, v) => s + v, 0) / ttftVals.length) : null;
  const cacheVals = famList.map(f => f.cacheHitPct).filter(v => typeof v === 'number');
  const avgCacheHitPct = cacheVals.length ? Number((cacheVals.reduce((s, v) => s + v, 0) / cacheVals.length).toFixed(1)) : 0;
  const claudeLiveSigned = families?.claude?.checks?.live_signature?.status === 'pass';

  let grade = 'F';
  let tier = 'failed';
  if (!insufficientCredit && passingFams.length > 0) {
    if (overallScore >= 88 && famList.length >= 2 && !allFlags.includes('HIDDEN_PROMPT_INJECTION') && !hasSigRedFlag) {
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
    standard: RGS_VERSION,
    overallScore,
    grade,
    tier,
    testedFamilies: famList.map(f => f.family),
    passingFamilies: passingFams.map(f => f.family),
    avgTtftMs,
    avgCacheHitPct,
    claudeLiveSigned,
    flags: allFlags,
    insufficientCredit,
  };
}

export async function runRgs1Audit({ baseUrl, apiKey, modelHints = {}, pauseMs = 900, onProgress, fetchImpl = fetch }) {
  const startedAt = new Date().toISOString();
  const report = s => { try { if (typeof onProgress === 'function') onProgress(s); } catch {} };

  report('Discovering models via GET /v1/models...');
  const discovery = await discoverModels({ baseUrl, apiKey, modelHints, fetchImpl });

  const families = {};
  const plan = [
    ['claude', probeClaudeFamily],
    ['gpt', probeGptFamily],
    ['gemini', probeGeminiFamily],
    ['deepseek', probeDeepSeekFamily],
  ];

  for (const [fam, fn] of plan) {
    const model = discovery.picked?.[fam];
    if (!model) {
      families[fam] = { family: fam, model: null, tested: false, passed: false, score: null, flags: [], checks: {} };
      continue;
    }
    report(`Probing ${fam} (${model})...`);
    const extra = fam === 'claude' ? { opusModel: discovery.picked?.claudeOpus, fableModel: discovery.picked?.claudeFable } : {};
    families[fam] = await fn({ baseUrl, apiKey, model, ...extra, pauseMs, fetchImpl });
  }

  const verdict = computeRgs1Verdict({ families, discovery });
  return {
    standard: RGS_VERSION,
    startedAt,
    finishedAt: new Date().toISOString(),
    baseUrl: normalizeBaseUrl(baseUrl),
    discovery: { ok: discovery.ok, totalModels: discovery.totalModels || 0, exposesPublicPricing: Boolean(discovery.exposesPublicPricing), picked: discovery.picked },
    families,
    verdict,
  };
}

export function formatRgs1MarkdownReport(report) {
  const v = report.verdict;
  const lines = [
    `# RGS-1.0 Gateway Audit Report`,
    '',
    `- **Gateway**: \`${report.baseUrl}\``,
    `- **Overall Score**: **${v.overallScore} / 100 (${v.grade} · ${v.tier})**`,
    `- **Claude Live-Signed (Opus 5.6 / Fable 5.2)**: **${v.claudeLiveSigned ? 'VERIFIED' : 'NOT VERIFIED / N/A'}**`,
    `- **Avg Prompt Cache Hit / TTFT**: ${v.avgCacheHitPct}% / ${v.avgTtftMs ?? 'n/a'} ms`,
    `- **Timestamp**: ${report.finishedAt}`,
    '',
    '| Family | Model | Score | Cache Hit | TTFT | Key Verdicts |',
    '|---|---|---:|---:|---:|---|',
  ];

  for (const fam of ['claude', 'gpt', 'gemini', 'deepseek']) {
    const f = report.families?.[fam];
    if (!f?.tested) {
      lines.push(`| ${fam} | — | — | — | — | Not detected |`);
      continue;
    }
    const summary = Object.entries(f.checks || {}).map(([k, val]) => `${k}:${val.status}`).join(', ');
    lines.push(`| **${fam}** | \`${f.model}\` | **${f.score}/100** | ${f.cacheHitPct ?? 0}% | ${f.ttftMs ?? '—'} ms | ${summary} |`);
  }

  const lsModels = report.families?.claude?.liveSignedModels || {};
  if (Object.keys(lsModels).length > 0) {
    lines.push('', '### Claude Live-Signed Cryptographic Check');
    for (const [, m] of Object.entries(lsModels)) {
      lines.push(`- \`${m.model}\`: **${m.verdict}** — ${m.detail || ''}`);
    }
  }

  if (v.flags?.length) {
    lines.push('', `**Flags**: \`${v.flags.join('`, `')}\``);
  }

  lines.push('', '---', '> Submit your gateway for automated Live Verified listing & 30-day monitoring at **[RULLM.ORG/submit/](https://rullm.org/submit/)** · Standard spec: **[RULLM.ORG/methodology/#rgs1](https://rullm.org/methodology/#rgs1)**');
  return lines.join('\n');
}
