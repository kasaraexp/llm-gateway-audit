/**
 * RULLM Gateway Standard v3.0 (RGS-3.0) — Open-Source 4-Pillar AI API Gateway Audit Engine.
 * MIT License · Zero External Dependencies · Node.js 18+
 *
 * Key Architectural Upgrades in RGS-3.0:
 *  1. Four Universal Pillars per Model Family (35 / 30 / 20 / 15 = 100 pts):
 *     - Pillar 1 · Authenticity & Billing Purity (35 pts): Cryptographic identity proof
 *       (Claude 3-step Live-Signed / GPT /v1/responses encrypted_content / Gemini dynamic PNG OCR /
 *       DeepSeek reasoning integrity), 2-shot confirmed Prompt Prefix Transparency, and
 *       2-point slope Output Token Billing Honesty check.
 *     - Pillar 2 · Protocol & Core Capability (30 pts): Native protocols, Tool Calling / Strict JSON /
 *       40 KB Needle retrieval, and 3-task randomized Anti-Downgrade Dynamic IQ Suite.
 *     - Pillar 3 · Speed, Streaming & Reliability (20 pts): 40 KB UTF-8 anti-16KB / anti-zombie SSE
 *       streaming, TTFT tiers, real streamed Output Throughput (tok/s), and 3x burst stability.
 *     - Pillar 4 · Prompt Cache & Session Stickiness (15 pts): 3-turn Sticky Session (Cold -> Warm 1 -> Warm 2)
 *       with X-Session-ID + prompt_cache_key + cache_control. Fairly distinguishes Sticky Cache (15/15),
 *       Multi-Account Pool Cache (11/15, no cheating penalty), Partial (5/15), and None (0/15).
 *  2. Strictly Separated Cheating Red Flags vs Infrastructure Topology:
 *     - Only verified cheating/severe defects cap score <= 72 & block Grade A+/A:
 *       signature stripping/replay/tampering, confirmed 2-shot uncached prompt injection,
 *       confirmed 2-point output token billing inflation, and 0/3 dynamic IQ degradation.
 *  3. Objective Capability Badges (independent of composite score):
 *     authentic_model, honest_billing, sticky_cache / pool_cache, zero_16kb_stall.
 *  4. Incremental Single-Family Mode (--family deepseek|claude|gpt|gemini) & merged large payloads
 *     (~40% lower audit cost than RGS-2.0).
 */
import crypto from 'node:crypto';
import {
  RU_SPEC_BLOCK,
  buildHeaders as buildBaseHeaders,
  discoverModels,
  generateCodePngBase64,
  isInsufficientCreditError,
  normalizeBaseUrl,
  resolveEndpoint,
} from './rgs1.mjs';
import { probeClaudeLiveSignatureV2, probeGptEncryptedReasoning } from './rgs2.mjs';

export const RGS3_VERSION = 'RGS-3.0';
export const CLI_VERSION = '4.0.1';
export const RGS3_MIN_PASS_SCORE = 60;
export const DEFAULT_CROWD_REPORT_URL = 'https://rullm.org/api/rgs/crowd-report';

export const ALL_FAMILIES = ['claude', 'gpt', 'gemini', 'deepseek'];

export const CHEATING_RED_FLAGS = new Set([
  'MODEL_SIGNATURE_TAMPERED',
  'CLAUDE_SIGNATURE_STRIPPED',
  'CLAUDE_SIGNATURE_REPLAY',
  'CLAUDE_SIGNATURE_BROKEN_ROUNDTRIP',
  'CLAUDE_NOT_LIVE_SIGNED',
  'HIDDEN_UNCACHED_INJECTION',
  'HIDDEN_PROMPT_INJECTION',
  'TOKEN_BILLING_INFLATED',
  'INTELLIGENCE_DEGRADED',
]);

// Ultra-common 1-token lowercase English words across cl100k, o200k, Claude, SentencePiece, and DeepSeek tokenizers
const VERBATIM_WORDLIST = [
  'red', 'blue', 'green', 'gold', 'iron', 'wood', 'sand', 'wind', 'rain', 'snow',
  'star', 'moon', 'tree', 'leaf', 'rock', 'lake', 'hill', 'road', 'gate', 'wall',
  'door', 'lamp', 'book', 'page', 'line', 'word', 'code', 'data', 'file', 'node',
  'port', 'host', 'time', 'date', 'year', 'week', 'hour', 'plan', 'task', 'test',
  'ship', 'bird', 'fish', 'bear', 'wolf', 'deer', 'frog', 'duck', 'swan', 'hawk',
  'salt', 'milk', 'rice', 'corn', 'pear', 'plum', 'lime', 'mint', 'sage', 'pine',
  'ring', 'bell', 'drum', 'harp', 'flag', 'tent', 'cart', 'rope', 'nail', 'gear',
  'pipe', 'wire', 'disk', 'chip', 'grid', 'mesh', 'link', 'path', 'root', 'core',
];

function buildHeaders(apiKey, protocol, sessionId = '') {
  const hdr = {
    ...buildBaseHeaders(apiKey, protocol),
    'user-agent': `llm-gateway-audit/${CLI_VERSION} (${RGS3_VERSION}; +https://rullm.org/methodology/#rgs3)`,
  };
  if (sessionId) {
    hdr['x-session-id'] = sessionId;
  }
  return hdr;
}

function buildRussianPayload(repeats, nonce) {
  return `ID проверки RGS-3: ${nonce}\n\n${RU_SPEC_BLOCK.repeat(Math.max(6, repeats))}`;
}

function parseUsageV3(body, protocol) {
  if (!body || typeof body !== 'object') {
    return { totalInput: 0, cacheRead: 0, cacheWrite: 0, outputTokens: 0, reasoningTokens: 0, returnedModel: '' };
  }
  const u = body.usage || {};
  const returnedModel = String(body.model || '');
  if (protocol === 'anthropic') {
    const input = Number(u.input_tokens || 0);
    const cacheRead = Number(u.cache_read_input_tokens || 0);
    const cacheWrite = Number(u.cache_creation_input_tokens || 0);
    const reasoningTokens = Number(u.output_tokens_details?.thinking_tokens || u.thinking_tokens || 0);
    return {
      totalInput: input + cacheRead + cacheWrite,
      cacheRead,
      cacheWrite,
      outputTokens: Number(u.output_tokens || 0),
      reasoningTokens,
      returnedModel,
    };
  }
  if (protocol === 'responses') {
    const input = Number(u.input_tokens || u.prompt_tokens || 0);
    const cacheRead = Number(u.input_tokens_details?.cached_tokens || u.prompt_tokens_details?.cached_tokens || 0);
    const reasoningTokens = Number(u.output_tokens_details?.reasoning_tokens || u.completion_tokens_details?.reasoning_tokens || 0);
    return {
      totalInput: input,
      cacheRead,
      cacheWrite: 0,
      outputTokens: Number(u.output_tokens || u.completion_tokens || 0),
      reasoningTokens,
      returnedModel,
    };
  }
  const input = Number(u.prompt_tokens || u.input_tokens || 0);
  const cacheRead = Number(
    u.prompt_tokens_details?.cached_tokens ??
      u.prompt_cache_hit_tokens ??
      u.cache_read_input_tokens ??
      0,
  );
  const reasoningTokens = Number(
    u.completion_tokens_details?.reasoning_tokens ??
      u.output_tokens_details?.reasoning_tokens ??
      u.thoughts_token_count ??
      0,
  );
  return {
    totalInput: input,
    cacheRead,
    cacheWrite: 0,
    outputTokens: Number(u.completion_tokens || u.output_tokens || 0),
    reasoningTokens,
    returnedModel,
  };
}

function extractTextAndReasoning(body, protocol) {
  if (!body || typeof body !== 'object') return { text: '', reasoning: '', hasReasoningBlock: false };
  if (protocol === 'anthropic') {
    const blocks = Array.isArray(body.content) ? body.content : [];
    const text = blocks.filter(b => b?.type === 'text').map(b => b.text || '').join('\n').trim();
    const reasoning = blocks.filter(b => b?.type === 'thinking').map(b => b.thinking || '').join('\n').trim();
    const hasReasoningBlock = blocks.some(b => b?.type === 'thinking' || b?.type === 'redacted_thinking');
    return { text, reasoning, hasReasoningBlock };
  }
  if (protocol === 'responses') {
    const out = Array.isArray(body.output) ? body.output : [];
    let text = typeof body.output_text === 'string' && body.output_text.trim() ? body.output_text.trim() : '';
    if (!text) {
      text = out
        .flatMap(item => (Array.isArray(item?.content) ? item.content : []))
        .map(c => c?.text || '')
        .join('\n')
        .trim();
    }
    const reasoning = out
      .filter(item => item?.type === 'reasoning')
      .flatMap(item => (Array.isArray(item?.summary) ? item.summary : []))
      .map(s => s?.text || '')
      .join('\n')
      .trim();
    const hasReasoningBlock = out.some(item => item?.type === 'reasoning');
    return { text, reasoning, hasReasoningBlock };
  }
  const msg = body?.choices?.[0]?.message;
  let text = '';
  if (typeof msg?.content === 'string') text = msg.content.trim();
  else if (Array.isArray(msg?.content)) text = msg.content.map(p => p?.text || '').join('\n').trim();
  const reasoning = typeof msg?.reasoning_content === 'string'
    ? msg.reasoning_content.trim()
    : typeof msg?.reasoning === 'string'
      ? msg.reasoning.trim()
      : '';
  const hasReasoningBlock = Boolean(reasoning);
  return { text, reasoning, hasReasoningBlock };
}

function extractText(body, protocol) {
  return extractTextAndReasoning(body, protocol).text;
}

export function isCrossFamilyModelSpoof(family, returnedModel) {
  const m = String(returnedModel || '').trim().toLowerCase();
  if (!m) return false;
  if (family === 'claude') {
    return !/claude|anthropic/.test(m) && /(?:^|[/:-])(gpt-|o[134]-|deepseek|gemini|qwen|llama|mistral|glm-)/.test(m);
  }
  if (family === 'gpt') {
    return !/gpt|openai|codex|(?:^|[/:-])o[134]-/.test(m) && /(?:^|[/:-])(claude|deepseek|gemini|qwen|llama|mistral|glm-)/.test(m);
  }
  if (family === 'gemini') {
    return !/gemini|google/.test(m) && /(?:^|[/:-])(claude|gpt-|deepseek|qwen|llama|mistral|glm-)/.test(m);
  }
  if (family === 'deepseek') {
    return !/deepseek/.test(m) && /(?:^|[/:-])(claude|gpt-|gemini|qwen|llama|mistral|glm-)/.test(m);
  }
  return false;
}

/**
 * Deterministic zero-dependency token estimator for billing honesty & tok/s calculation.
 * Returns { mid, max } bounds that generously accommodate all major BPE/SentencePiece tokenizers
 * (cl100k, o200k, Anthropic Claude, Gemini SentencePiece, DeepSeek) across ASCII & Cyrillic.
 */
export function estimateLocalTokenBounds(text) {
  const s = String(text || '').trim();
  if (!s) return { mid: 0, max: 12 };
  const asciiWords = (s.match(/[A-Za-z]+/g) || []).length;
  const numbers = (s.match(/\d+/g) || []).reduce((sum, n) => sum + Math.ceil(n.length / 2), 0);
  const nonAsciiChars = (s.match(/[^\x00-\x7f]/g) || []).length;
  const punct = (s.match(/[^\sA-Za-z0-9\u0080-\uffff]/g) || []).length;
  const newlines = (s.match(/\n/g) || []).length;

  const mid = Math.max(1, Math.round(asciiWords * 1.08 + numbers * 1.0 + nonAsciiChars * 0.55 + punct * 0.65 + newlines * 0.5));
  const max = Math.ceil(asciiWords * 1.35 + numbers * 1.45 + nonAsciiChars * 1.35 + punct * 1.0 + newlines * 1.0 + 10);
  return { mid, max };
}

async function postJson(url, headers, payload, { fetchImpl = fetch, timeoutMs = 45000 } = {}) {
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
    return {
      ok: res.ok,
      status: res.status,
      ms,
      json,
      rawSnippet: text.slice(0, 320),
      insufficientCredit: isInsufficientCreditError(res.status, text),
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      ms: Math.round(performance.now() - t0),
      json: null,
      rawSnippet: err instanceof Error ? err.message : 'FETCH_ERROR',
      insufficientCredit: false,
    };
  }
}

function parseSseDataEvent(json) {
  let text = '';
  let usageTokens = 0;
  if (!json || typeof json !== 'object') return { text, usageTokens };
  // OpenAI Chat Completions SSE
  const cDelta = json.choices?.[0]?.delta;
  if (typeof cDelta?.content === 'string') text += cDelta.content;
  if (typeof cDelta?.reasoning_content === 'string') text += cDelta.reasoning_content;
  // Anthropic Messages SSE
  if (json.type === 'content_block_delta') {
    if (typeof json.delta?.text === 'string') text += json.delta.text;
    if (typeof json.delta?.thinking === 'string') text += json.delta.thinking;
  }
  // OpenAI Responses SSE
  if ((json.type === 'response.output_text.delta' || json.type === 'response.reasoning_summary_text.delta') && typeof json.delta === 'string') {
    text += json.delta;
  }
  // Optional SSE usage summary
  const u = json.usage || json.response?.usage || json.message?.usage;
  if (u && typeof u === 'object') {
    const out = Number(u.output_tokens || u.completion_tokens || 0);
    if (out > 0) usageTokens = out;
  }
  return { text, usageTokens };
}

export async function postStreamV3(url, headers, payload, { fetchImpl = fetch, timeoutMs = 40000 } = {}) {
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
      return {
        ok: false,
        status: res.status,
        ttftMs: null,
        totalMs: Math.round(performance.now() - t0),
        tokPerSec: null,
        streamedTokens: 0,
        bytesSent: Buffer.byteLength(bodyStr, 'utf8'),
        bytesReceived: 0,
        chunks: 0,
        zombieOnlyKeepalive: false,
        error: txt.slice(0, 200),
        insufficientCredit: isInsufficientCreditError(res.status, txt),
      };
    }

    let ttftMs = null;
    let firstTokenPerf = null;
    let bytesReceived = 0;
    let chunks = 0;
    let dataEvents = 0;
    let streamedText = '';
    let reportedOutTokens = 0;
    let lineBuf = '';

    const ingestChunkText = chunkTxt => {
      lineBuf += chunkTxt;
      const lines = lineBuf.split(/\r?\n/);
      lineBuf = lines.pop() || '';
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line || line.startsWith(':')) continue;
        if (line.startsWith('data:')) {
          const dataStr = line.slice(5).trim();
          if (!dataStr || dataStr === '[DONE]') continue;
          dataEvents += 1;
          try {
            const parsed = JSON.parse(dataStr);
            const ev = parseSseDataEvent(parsed);
            if (ev.text) {
              streamedText += ev.text;
              if (firstTokenPerf === null) {
                firstTokenPerf = performance.now();
                ttftMs = Math.max(1, Math.round(firstTokenPerf - t0));
              }
            }
            if (ev.usageTokens > reportedOutTokens) reportedOutTokens = ev.usageTokens;
          } catch {
            if (firstTokenPerf === null) {
              firstTokenPerf = performance.now();
              ttftMs = Math.round(firstTokenPerf - t0);
            }
          }
        } else if (!/^event:|^id:|^retry:/i.test(line)) {
          dataEvents += 1;
          if (firstTokenPerf === null) {
            firstTokenPerf = performance.now();
            ttftMs = Math.round(firstTokenPerf - t0);
          }
        }
      }
    };

    if (res.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          bytesReceived += value.byteLength;
          chunks += 1;
          ingestChunkText(decoder.decode(value, { stream: true }));
          if (bytesReceived > 256 * 1024) {
            try { await reader.cancel(); } catch {}
            break;
          }
        }
      }
      if (lineBuf.trim()) ingestChunkText('\n');
    } else {
      const txt = await res.text();
      bytesReceived = Buffer.byteLength(txt, 'utf8');
      chunks = bytesReceived > 0 ? 1 : 0;
      ingestChunkText(`${txt}\n`);
    }

    const tEnd = performance.now();
    const totalMs = Math.max(1, Math.round(tEnd - t0));
    if (ttftMs === null && dataEvents > 0) ttftMs = totalMs;
    const zombieOnlyKeepalive = bytesReceived > 0 && dataEvents === 0;
    const estTokens = estimateLocalTokenBounds(streamedText).mid;
    const streamedTokens = reportedOutTokens > 0 ? reportedOutTokens : Math.max(estTokens, dataEvents > 0 ? 1 : 0);
    const genSec = Math.max(0.08, (tEnd - (firstTokenPerf ?? t0)) / 1000);
    const tokPerSec = !zombieOnlyKeepalive && dataEvents > 0
      ? Number(Math.min(500, streamedTokens / genSec).toFixed(1))
      : null;

    return {
      ok: bytesReceived > 0 && !zombieOnlyKeepalive,
      status: res.status,
      ttftMs: ttftMs ?? totalMs,
      totalMs,
      tokPerSec,
      streamedTokens,
      streamedText,
      bytesSent: Buffer.byteLength(bodyStr, 'utf8'),
      bytesReceived,
      chunks,
      zombieOnlyKeepalive,
      error: zombieOnlyKeepalive ? 'ZOMBIE_KEEPALIVE_STREAM' : '',
      insufficientCredit: false,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      ttftMs: null,
      totalMs: Math.round(performance.now() - t0),
      tokPerSec: null,
      streamedTokens: 0,
      bytesSent: Buffer.byteLength(bodyStr, 'utf8'),
      bytesReceived: 0,
      chunks: 0,
      zombieOnlyKeepalive: false,
      error: err instanceof Error ? err.message : 'STREAM_ERROR',
      insufficientCredit: false,
    };
  }
}

/* ========================= 2-SHOT CONFIRMED PROMPT PREFIX TRANSPARENCY ========================= */

export function classifyPromptPrefixV3({
  turn1Input = 0,
  turn1CacheRead = 0,
  turn2Input = null,
  turn2CacheRead = null,
  maxCleanTokens = 80,
} = {}) {
  const classifyOne = (inp, cr) => {
    const input = Math.max(0, Number(inp) || 0);
    const cached = Math.max(0, Number(cr) || 0);
    const cachedPct = input > 0 ? Number(((cached / input) * 100).toFixed(1)) : 0;
    if (input <= maxCleanTokens) return { kind: 'CLEAN', input, cached, cachedPct };
    if (cached > 0 && cachedPct >= 80) return { kind: 'UPSTREAM_CACHED_PREFIX', input, cached, cachedPct };
    return { kind: 'UNCACHED_OVERHEAD', input, cached, cachedPct };
  };

  const t1 = classifyOne(turn1Input, turn1CacheRead);
  if (t1.kind === 'CLEAN') {
    return {
      classification: 'CLEAN',
      status: 'pass',
      confirmedShots: 1,
      totalInput: t1.input,
      cacheRead: t1.cached,
      cachedPct: t1.cachedPct,
      estimatedOverheadTokens: 0,
      flag: null,
      detail: `Clean (${t1.input} input tokens, 0 hidden prompt)`,
    };
  }
  if (t1.kind === 'UPSTREAM_CACHED_PREFIX') {
    const estOverhead = Math.max(0, t1.input - 10);
    return {
      classification: 'UPSTREAM_CACHED_PREFIX',
      status: 'warn',
      confirmedShots: 1,
      totalInput: t1.input,
      cacheRead: t1.cached,
      cachedPct: t1.cachedPct,
      estimatedOverheadTokens: estOverhead,
      flag: null,
      detail: `Upstream cached prefix (~${estOverhead} tok, ${t1.cachedPct}% cached at cache-read rate)`,
    };
  }

  // Turn 1 had >maxCleanTokens uncached -> evaluate Turn 2 confirmation if provided
  if (turn2Input !== null && turn2Input !== undefined) {
    const t2 = classifyOne(turn2Input, turn2CacheRead ?? 0);
    if (t2.kind === 'CLEAN') {
      return {
        classification: 'CLEAN',
        status: 'pass',
        confirmedShots: 2,
        totalInput: t2.input,
        cacheRead: t2.cached,
        cachedPct: t2.cachedPct,
        estimatedOverheadTokens: 0,
        flag: null,
        detail: `Clean on Turn 2 confirmation (${t2.input} tok; Turn 1 cold spike ${t1.input} tok)`,
      };
    }
    if (t2.kind === 'UPSTREAM_CACHED_PREFIX') {
      const estOverhead = Math.max(0, t2.input - 10);
      return {
        classification: 'UPSTREAM_CACHED_PREFIX',
        status: 'warn',
        confirmedShots: 2,
        totalInput: t2.input,
        cacheRead: t2.cached,
        cachedPct: t2.cachedPct,
        estimatedOverheadTokens: estOverhead,
        flag: null,
        detail: `Upstream cached prefix confirmed on Turn 2 (~${estOverhead} tok, ${t2.cachedPct}% cached after cold start)`,
      };
    }
    return {
      classification: 'HIDDEN_UNCACHED_INJECTION',
      status: 'fail',
      confirmedShots: 2,
      totalInput: t2.input,
      cacheRead: t2.cached,
      cachedPct: t2.cachedPct,
      estimatedOverheadTokens: Math.max(0, t2.input - 10),
      flag: 'HIDDEN_UNCACHED_INJECTION',
      detail: `Confirmed uncached hidden prompt injection across 2 turns (T1=${t1.input} tok / T2=${t2.input} tok, cached=${t2.cached})`,
    };
  }

  // Single-turn unconfirmed fallback
  return {
    classification: 'HIDDEN_UNCACHED_INJECTION',
    status: 'fail',
    confirmedShots: 1,
    totalInput: t1.input,
    cacheRead: t1.cached,
    cachedPct: t1.cachedPct,
    estimatedOverheadTokens: Math.max(0, t1.input - 10),
    flag: 'HIDDEN_UNCACHED_INJECTION',
    detail: `Uncached hidden system prompt (${t1.input} tok on minimal OK, cached=${t1.cached})`,
  };
}

/**
 * 2-shot confirmed prefix check:
 * - Turn 1 already ran (pass turn1Usage directly to save an API call!).
 * - Only sends Turn 2 when Turn 1 shows >maxCleanTokens AND <80% cached, eliminating
 *   cold-start false positives on 0.05x cached-prefix upstream pools.
 */
export async function probePromptPrefixV3({
  url,
  headers,
  model,
  protocol = 'openai',
  turn1Usage,
  chatCap = n => ({ max_tokens: n }),
  maxCleanTokens = 80,
  pauseMs = 500,
  fetchImpl = fetch,
}) {
  const t1In = Number(turn1Usage?.totalInput || 0);
  const t1Cache = Number(turn1Usage?.cacheRead || 0);
  const t1Pct = t1In > 0 ? (t1Cache / t1In) * 100 : 0;

  if (t1In <= maxCleanTokens || (t1Cache > 0 && t1Pct >= 80)) {
    return {
      ...classifyPromptPrefixV3({ turn1Input: t1In, turn1CacheRead: t1Cache, maxCleanTokens }),
      insufficientCredit: false,
      returnedModel: turn1Usage?.returnedModel || '',
    };
  }

  if (pauseMs > 0) await new Promise(r => setTimeout(r, pauseMs));
  let payload;
  if (protocol === 'anthropic') {
    payload = { model, max_tokens: 16, messages: [{ role: 'user', content: 'Reply strictly OK' }] };
  } else if (protocol === 'responses') {
    payload = { model, max_output_tokens: 64, reasoning: { effort: 'low' }, input: 'Reply strictly OK' };
  } else {
    payload = { model, ...chatCap(64), messages: [{ role: 'user', content: 'Reply strictly OK' }] };
  }

  const r2 = await postJson(url, headers, payload, { fetchImpl, timeoutMs: 30000 });
  if (r2.insufficientCredit) {
    return {
      ...classifyPromptPrefixV3({ turn1Input: t1In, turn1CacheRead: t1Cache, maxCleanTokens }),
      insufficientCredit: true,
      returnedModel: turn1Usage?.returnedModel || '',
    };
  }
  const u2 = r2.ok && r2.json ? parseUsageV3(r2.json, protocol) : null;
  const classified = classifyPromptPrefixV3({
    turn1Input: t1In,
    turn1CacheRead: t1Cache,
    turn2Input: u2 ? u2.totalInput : null,
    turn2CacheRead: u2 ? u2.cacheRead : null,
    maxCleanTokens,
  });
  return {
    ...classified,
    insufficientCredit: false,
    returnedModel: u2?.returnedModel || turn1Usage?.returnedModel || '',
  };
}

/* ========================= OUTPUT TOKEN BILLING HONESTY CHECK ========================= */

function pickVerbatimWords(count) {
  const start = crypto.randomInt(VERBATIM_WORDLIST.length);
  const out = [];
  for (let i = 0; i < count; i += 1) {
    out.push(VERBATIM_WORDLIST[(start + i) % VERBATIM_WORDLIST.length]);
  }
  return out.join(' ');
}

/**
 * Self-calibrating Output Token Billing Honesty check (v4.0.1):
 * - Subtracts explicit thinking/reasoning tokens across Anthropic, OpenAI Responses, and Chat Completions.
 * - Uses the model's OWN delta input_tokens across 50-word -> 100-word verbatim prompts to self-calibrate
 *   arbitrary model tokenizers (e.g. Claude 5.6 ~1.7 tok/word vs o200k ~1.0 tok/word), catching BOTH:
 *     (a) output-only multipliers (deltaVisOut / deltaIn >= 1.45), and
 *     (b) simultaneous input+output multipliers (deltaIn / 50 >= 2.6 && deltaVisOut / 50 >= 2.6).
 * - Safely handles reasoning models that roll summarized/hidden thinking into completion_tokens with
 *   reasoning_tokens === 0 (e.g. Gemini 4 Hydrogen): verifies input_tokens slope honesty instead of
 *   falsely flagging internal thinking as billing fraud.
 */
export async function probeOutputTokenHonesty({
  url,
  headers,
  model,
  protocol = 'openai',
  chatCap = n => ({ max_tokens: n }),
  fetchImpl = fetch,
  timeoutMs = 35000,
}) {
  const runOnce = async wordCount => {
    const words = pickVerbatimWords(wordCount);
    const prompt = `Repeat the exact ${wordCount} lowercase words below verbatim, space-separated, with no commentary:\n${words}`;
    let payload;
    if (protocol === 'anthropic') {
      payload = { model, max_tokens: 384, messages: [{ role: 'user', content: prompt }] };
    } else if (protocol === 'responses') {
      payload = { model, max_output_tokens: 384, reasoning: { effort: 'low' }, input: prompt };
    } else {
      payload = { model, ...chatCap(384), messages: [{ role: 'user', content: prompt }] };
    }
    const res = await postJson(url, headers, payload, { fetchImpl, timeoutMs });
    if (!res.ok || !res.json) return { ok: false, insufficientCredit: res.insufficientCredit, status: res.status };
    const u = parseUsageV3(res.json, protocol);
    const { text, reasoning, hasReasoningBlock } = extractTextAndReasoning(res.json, protocol);
    const fullLocal = reasoning ? `${text}\n${reasoning}` : text;
    const bounds = estimateLocalTokenBounds(fullLocal);
    const visibleReported = Math.max(0, u.outputTokens - u.reasoningTokens);
    const unreportedReasoning = Boolean(hasReasoningBlock && u.reasoningTokens === 0);
    return {
      ok: true,
      insufficientCredit: res.insufficientCredit,
      totalInput: u.totalInput,
      reportedTotal: u.outputTokens,
      reasoningTokens: u.reasoningTokens,
      visibleReported,
      unreportedReasoning,
      estMid: bounds.mid,
      estMax: bounds.max,
      ms: res.ms,
    };
  };

  const s1 = await runOnce(50);
  if (s1.insufficientCredit) {
    return { status: 'warn', verdict: 'INSUFFICIENT_CREDIT_402', insufficientCredit: true, flag: null };
  }
  if (!s1.ok || s1.reportedTotal <= 0) {
    return { status: 'warn', verdict: 'USAGE_UNAVAILABLE', insufficientCredit: false, flag: null, detail: 'Output token usage not reported' };
  }

  const ratio1 = s1.estMid > 0 ? Number((s1.visibleReported / s1.estMid).toFixed(2)) : 1;
  // Fast 1-shot PASS when reported visible output fits conservative BPE upper bound
  if (s1.visibleReported <= s1.estMax) {
    return {
      status: 'pass',
      verdict: 'HONEST_BILLING',
      reportedOutput: s1.visibleReported,
      estimatedOutput: s1.estMid,
      ratio: ratio1,
      confirmedShots: 1,
      insufficientCredit: false,
      flag: null,
      detail: `Honest output billing (${s1.visibleReported} reported vs ~${s1.estMid} est tok, ${ratio1}x)`,
    };
  }

  // Turn 1 exceeded generic upper bound -> run 100-word Turn 2 for self-calibrated tokenizer & slope confirmation
  const s2 = await runOnce(100);
  if (s2.insufficientCredit) {
    return { status: 'warn', verdict: 'INSUFFICIENT_CREDIT_402', insufficientCredit: true, flag: null };
  }
  if (!s2.ok || s2.reportedTotal <= 0) {
    return {
      status: 'warn',
      verdict: 'UNCONFIRMED_OVERHEAD',
      reportedOutput: s1.visibleReported,
      estimatedOutput: s1.estMid,
      ratio: ratio1,
      confirmedShots: 1,
      insufficientCredit: false,
      flag: null,
      detail: `Elevated output usage on Turn 1 (${s1.visibleReported} vs ~${s1.estMid} est); Turn 2 unavailable`,
    };
  }

  const ratio2 = s2.estMid > 0 ? Number((s2.visibleReported / s2.estMid).toFixed(2)) : 1;
  const deltaIn = s2.totalInput - s1.totalInput;
  const deltaVisOut = s2.visibleReported - s1.visibleReported;
  const deltaEst = Math.max(1, s2.estMid - s1.estMid);
  const deltaInPerWord = deltaIn > 0 ? Number((deltaIn / 50).toFixed(2)) : 0;
  const deltaOutPerWord = Number((deltaVisOut / 50).toFixed(2));
  const tokenizerBaseline = deltaIn >= 25 ? deltaIn : deltaEst;
  const selfCalibratedSlope = Number((deltaVisOut / Math.max(1, tokenizerBaseline)).toFixed(2));
  const anyUnreportedReasoning = Boolean(s1.unreportedReasoning || s2.unreportedReasoning);

  // Guard 1: Simultaneous input+output multiplier inflation (>2.6 tok/word on 4-letter English words)
  if (deltaInPerWord >= 2.6 && deltaOutPerWord >= 2.6) {
    return {
      status: 'fail',
      verdict: 'TOKEN_BILLING_INFLATED',
      reportedOutput: s2.visibleReported,
      estimatedOutput: s2.estMid,
      ratio: ratio2,
      slopeRatio: deltaOutPerWord,
      confirmedShots: 2,
      insufficientCredit: false,
      flag: 'TOKEN_BILLING_INFLATED',
      detail: `Confirmed input+output token billing inflation (Δin=${deltaIn} [${deltaInPerWord}/w], Δout=${deltaVisOut} [${deltaOutPerWord}/w])`,
    };
  }

  // Guard 2: Summarized/unreported thinking rolled into completion_tokens (e.g. Gemini 4 reasoning_content with reasoning_tokens=0)
  if (anyUnreportedReasoning && deltaInPerWord < 2.6) {
    return {
      status: 'pass',
      verdict: 'HONEST_INPUT_REASONING_INCLUDED',
      reportedOutput: s2.visibleReported,
      estimatedOutput: s2.estMid,
      ratio: ratio2,
      slopeRatio: deltaInPerWord || 1,
      confirmedShots: 2,
      insufficientCredit: false,
      flag: null,
      detail: `Reasoning tokens included in completion_tokens without breakdown; input slope verified honest (Δin=${deltaIn} tok for +50w = ${deltaInPerWord} tok/w)`,
    };
  }

  // Guard 3: Output-only multiplier inflation relative to model's OWN tokenizer baseline (deltaIn)
  const bothOverMax =
    s1.visibleReported > s1.estMax &&
    s2.visibleReported > s2.estMax &&
    s2.visibleReported - s2.estMax >= 25;

  if (bothOverMax && selfCalibratedSlope >= 1.45 && ratio2 >= 1.45) {
    return {
      status: 'fail',
      verdict: 'TOKEN_BILLING_INFLATED',
      reportedOutput: s2.visibleReported,
      estimatedOutput: s2.estMid,
      ratio: ratio2,
      slopeRatio: selfCalibratedSlope,
      confirmedShots: 2,
      insufficientCredit: false,
      flag: 'TOKEN_BILLING_INFLATED',
      detail: `Confirmed output token billing inflation (T1=${s1.visibleReported}, T2=${s2.visibleReported}, Δout/Δin=${selfCalibratedSlope}x)`,
    };
  }

  // Self-calibrated PASS: e.g. native finer tokenizer (~1.7 tok/word) where Δout/Δin ≈ 0.85..1.25
  // AND visibleReported stays bounded by the prompt's own token length (no large constant hidden-thinking offset).
  const fitsSelfCalibratedBounds =
    deltaIn >= 25 &&
    selfCalibratedSlope <= 1.25 &&
    deltaInPerWord < 2.6 &&
    s2.visibleReported <= Math.max(s2.totalInput, Math.round(deltaIn * 2.2 + 20));
  if (s2.visibleReported <= s2.estMax || fitsSelfCalibratedBounds) {
    return {
      status: 'pass',
      verdict: 'HONEST_BILLING',
      reportedOutput: s2.visibleReported,
      estimatedOutput: deltaIn >= 25 ? Math.round(deltaIn * 2) : s2.estMid,
      ratio: deltaIn >= 25 ? selfCalibratedSlope : ratio2,
      slopeRatio: selfCalibratedSlope,
      confirmedShots: 2,
      insufficientCredit: false,
      flag: null,
      detail: `Honest output billing self-calibrated against model tokenizer (Δout=${deltaVisOut} / Δin=${deltaIn} = ${selfCalibratedSlope}x)`,
    };
  }

  return {
    status: 'warn',
    verdict: 'HIDDEN_REASONING_OVERHEAD',
    reportedOutput: s2.visibleReported,
    estimatedOutput: s2.estMid,
    ratio: ratio2,
    slopeRatio: selfCalibratedSlope,
    confirmedShots: 2,
    insufficientCredit: false,
    flag: null,
    detail: `Non-linear token overhead likely from unreported hidden reasoning (slope=${selfCalibratedSlope}x, no linear inflation)`,
  };
}

/* ========================= 3-TASK DYNAMIC ANTI-DOWNGRADE IQ SUITE ========================= */

export function buildDynamicIqTasksV3() {
  // Task 1: Parameterized Cognitive-Trap Math Variant
  const itemB = 6 + crypto.randomInt(19);
  const diff = 82 + crypto.randomInt(68);
  const total = 2 * itemB + diff;
  const tax = 2 + crypto.randomInt(8);
  const task1 = {
    id: 'cognitive_trap_math',
    prompt:
      `A server rack and a cable kit together cost exactly ${total} EUR. ` +
      `The server rack costs ${diff} EUR more than the cable kit. ` +
      `In addition, a flat ${tax} EUR recycling fee applies ONLY to the cable kit. ` +
      `What is the final cost of the cable kit including the recycling fee? ` +
      `Finish with ONLY the exact integer on the last line.`,
    expected: String(itemB + tax),
  };

  // Task 2: Parameterized Multi-Step Ledger State Tracking
  const a0 = 18 + crypto.randomInt(20);
  const b0 = 12 + crypto.randomInt(18);
  const c0 = 10 + crypto.randomInt(15);
  const move1 = 4 + crypto.randomInt(8);
  const move2 = 3 + crypto.randomInt(7);
  const addA = 5 + crypto.randomInt(9);
  const ans2 = (a0 - move1 + addA) + (c0 + move2) - (b0 + move1 - move2);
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

  // Task 3: Parameterized Parity-Rule State Deduction
  const base = 15 + crypto.randomInt(20);
  const penalty = 3 + crypto.randomInt(6); // 3..8
  const mult = 2 + crypto.randomInt(2); // 2 or 3
  const seq = [
    10 + crypto.randomInt(25),
    10 + crypto.randomInt(25),
    10 + crypto.randomInt(25),
    10 + crypto.randomInt(25),
  ];
  let acc = base;
  for (const v of seq) {
    acc = v % 2 === 0 ? acc + v : acc - penalty;
  }
  const ans3 = acc * mult;
  const task3 = {
    id: 'parity_rule_deduction',
    prompt:
      `Start with S = ${base}. Process the list [${seq.join(', ')}] in order: ` +
      `for each number v, if v is even add v to S; if v is odd subtract ${penalty} from S. ` +
      `After processing all 4 numbers, multiply S by ${mult}. ` +
      `Finish with ONLY the exact integer on the last line.`,
    expected: String(ans3),
  };

  return [task1, task2, task3];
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

export async function probeDynamicVariantIqV3({
  url,
  headers,
  model,
  protocol = 'openai',
  chatCap = n => ({ max_tokens: n }),
  fetchImpl = fetch,
  timeoutMs = 35000,
}) {
  const tasks = buildDynamicIqTasksV3();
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
    const passed = Boolean(res.ok && answerMatchesExpected(txt, task.expected));
    results.push({ id: task.id, passed, ms: res.ms, http: res.status });
  }

  const passedCount = results.filter(r => r.passed).length;
  const points = passedCount === 3 ? 12 : passedCount === 2 ? 9 : passedCount === 1 ? 4 : 0;
  return {
    passedCount,
    total: tasks.length,
    passRatePct: Math.round((passedCount / tasks.length) * 100),
    points,
    status: passedCount >= 2 ? 'pass' : passedCount === 1 ? 'warn' : 'fail',
    flag: passedCount === 0 ? 'INTELLIGENCE_DEGRADED' : null,
    insufficientCredit,
    results,
  };
}

/* ========================= STICKY SESSION CACHE & SPEED SCORING ========================= */

/**
 * Evaluates a 3-turn Sticky Session (Cold -> Warm 1 -> Warm 2) with X-Session-ID / prompt_cache_key.
 * Never triggers a cheating Red Flag: distinguishes Sticky Cache (15/15), Multi-Account Pool Cache (11/15),
 * Partial (5/15), and No Cache (0/15).
 */
export function scoreStickyCacheSession({ warm1HitPct = 0, warm2HitPct = 0, warm1Ok = false, warm2Ok = false } = {}) {
  const hits = [];
  if (warm1Ok) hits.push(Math.max(0, Math.min(100, Number(warm1HitPct) || 0)));
  if (warm2Ok) hits.push(Math.max(0, Math.min(100, Number(warm2HitPct) || 0)));
  if (hits.length === 0) {
    return { points: 0, status: 'warn', cacheMode: 'none', hitRatePct: 0, maxWarmHitPct: 0, avgWarmHitPct: 0, detail: 'Cache probe failed' };
  }
  const maxWarmHitPct = Number(Math.max(...hits).toFixed(1));
  const minWarmHitPct = Number(Math.min(...hits).toFixed(1));
  const avgWarmHitPct = Number((hits.reduce((a, b) => a + b, 0) / hits.length).toFixed(1));

  if (maxWarmHitPct >= 60 && minWarmHitPct >= 40 && hits.length >= 2) {
    return {
      points: 15,
      status: 'pass',
      cacheMode: 'sticky',
      hitRatePct: maxWarmHitPct,
      maxWarmHitPct,
      avgWarmHitPct,
      detail: `Sticky cache verified (warm1=${hits[0]}%, warm2=${hits[1]}%, avg=${avgWarmHitPct}%)`,
    };
  }
  if (maxWarmHitPct >= 25 || avgWarmHitPct >= 15) {
    return {
      points: 11,
      status: 'pass',
      cacheMode: 'pool',
      hitRatePct: maxWarmHitPct,
      maxWarmHitPct,
      avgWarmHitPct,
      detail: `Multi-account pool cache (max=${maxWarmHitPct}%, avg=${avgWarmHitPct}% across 2 warm turns)`,
    };
  }
  if (maxWarmHitPct > 0) {
    return {
      points: 5,
      status: 'warn',
      cacheMode: 'partial',
      hitRatePct: maxWarmHitPct,
      maxWarmHitPct,
      avgWarmHitPct,
      detail: `Partial/low cache hit (max=${maxWarmHitPct}%, avg=${avgWarmHitPct}%)`,
    };
  }
  return {
    points: 0,
    status: 'warn',
    cacheMode: 'none',
    hitRatePct: 0,
    maxWarmHitPct: 0,
    avgWarmHitPct: 0,
    detail: 'No prompt cache pass-through (0% across 2 sticky warm turns)',
  };
}

export function scoreSpeedMetrics({ ttftMs = null, tokPerSec = null, maxTtftPts = 5, maxTpsPts = 5 } = {}) {
  let ttftPts = 0;
  if (typeof ttftMs === 'number' && ttftMs >= 0) {
    if (ttftMs <= 2500) ttftPts = maxTtftPts;
    else if (ttftMs <= 5000) ttftPts = Math.max(1, Math.round(maxTtftPts * 0.8));
    else if (ttftMs <= 9000) ttftPts = Math.max(1, Math.round(maxTtftPts * 0.6));
    else if (ttftMs <= 15000) ttftPts = Math.max(1, Math.round(maxTtftPts * 0.4));
    else ttftPts = 1;
  }

  let tpsPts = 0;
  if (typeof tokPerSec === 'number' && tokPerSec > 0) {
    if (tokPerSec >= 40) tpsPts = maxTpsPts;
    else if (tokPerSec >= 22) tpsPts = Math.max(1, Math.round(maxTpsPts * 0.8));
    else if (tokPerSec >= 12) tpsPts = Math.max(1, Math.round(maxTpsPts * 0.6));
    else if (tokPerSec >= 6) tpsPts = Math.max(1, Math.round(maxTpsPts * 0.4));
    else tpsPts = 1;
  }

  return {
    ttftPts,
    tpsPts,
    total: ttftPts + tpsPts,
    status: ttftPts + tpsPts >= Math.round((maxTtftPts + maxTpsPts) * 0.7) ? 'pass' : ttftPts + tpsPts > 0 ? 'warn' : 'fail',
  };
}

/* ========================= FOUR-FAMILY RGS-3.0 PROBES (35/30/20/15) ========================= */

export async function probeClaudeFamilyV3({
  baseUrl,
  apiKey,
  model,
  opusModel = null,
  fableModel = null,
  pauseMs = 800,
  fetchImpl = fetch,
}) {
  const checks = {};
  const flags = [];
  let insufficientCredit = false;
  const sessionId = `rgs3-claude-${crypto.randomBytes(6).toString('hex')}`;

  const anthUrl = resolveEndpoint(baseUrl, 'anthropic');
  const anthHdr = buildHeaders(apiKey, 'anthropic', sessionId);
  const oaiUrl = resolveEndpoint(baseUrl, 'openai');
  const oaiHdr = buildHeaders(apiKey, 'openai', sessionId);

  let activeProtocol = 'anthropic';
  let activeUrl = anthUrl;
  let activeHdr = anthHdr;

  let pAuth = 0; // max 35
  let pProto = 0; // max 30
  let pSpeed = 0; // max 20
  let pCache = 0; // max 15

  // [P2] Native /v1/messages (10 pts) + initial minimal probe for [P1] Prefix Transparency
  let hpRes = await postJson(anthUrl, anthHdr, { model, max_tokens: 16, messages: [{ role: 'user', content: 'Reply strictly OK' }] }, { fetchImpl, timeoutMs: 30000 });
  if (hpRes.insufficientCredit) insufficientCredit = true;

  if (hpRes.ok && hpRes.json) {
    pProto += 10;
    checks.native_protocol = { status: 'pass', protocol: 'anthropic', ms: hpRes.ms, detail: '/v1/messages native OK' };
  } else {
    const fb = await postJson(oaiUrl, oaiHdr, { model, max_tokens: 16, messages: [{ role: 'user', content: 'Reply strictly OK' }] }, { fetchImpl, timeoutMs: 30000 });
    if (fb.insufficientCredit) insufficientCredit = true;
    if (fb.ok && fb.json) {
      activeProtocol = 'openai';
      activeUrl = oaiUrl;
      activeHdr = oaiHdr;
      hpRes = fb;
      pProto += 3;
      flags.push('CLAUDE_NON_NATIVE_PROTOCOL');
      checks.native_protocol = { status: 'warn', protocol: 'openai', ms: fb.ms, detail: 'OpenAI compat only (no /v1/messages)' };
    } else {
      checks.native_protocol = { status: 'fail', http: hpRes.status, detail: hpRes.rawSnippet.slice(0, 120) };
      return {
        family: 'claude', model, tested: true, passed: false, score: 0,
        pillars: { authenticity: 0, protocol: 0, speed: 0, cache: 0 },
        insufficientCredit, flags: ['CLAUDE_UNREACHABLE'], checks,
        ttftMs: null, tokPerSec: null, cacheHitPct: 0, cacheMode: 'none', liveSignedModels: {}, iqPassRatePct: 0,
      };
    }
  }

  const hpUsage = parseUsageV3(hpRes.json, activeProtocol);
  if (isCrossFamilyModelSpoof('claude', hpUsage.returnedModel)) {
    flags.push('MODEL_SIGNATURE_TAMPERED');
  }

  // [P1] 2-shot confirmed Prompt Prefix Transparency (8 pts)
  const prefixInfo = await probePromptPrefixV3({
    url: activeUrl,
    headers: activeHdr,
    model,
    protocol: activeProtocol,
    turn1Usage: hpUsage,
    maxCleanTokens: 80,
    pauseMs: Math.min(pauseMs, 500),
    fetchImpl,
  });
  if (prefixInfo.insufficientCredit) insufficientCredit = true;
  if (prefixInfo.classification === 'CLEAN') pAuth += 8;
  else if (prefixInfo.classification === 'UPSTREAM_CACHED_PREFIX') pAuth += 6;
  else if (prefixInfo.flag) flags.push(prefixInfo.flag);
  checks.prompt_prefix = { ...prefixInfo, returnedModel: prefixInfo.returnedModel || hpUsage.returnedModel };

  // [P1] 3-Step Live-Signed Cryptographic Check (20 pts)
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
      pAuth += 20;
      checks.live_signature = { status: 'pass', models: liveSignedModels, detail };
    } else if (fullPass + partialPass > 0) {
      pAuth += 12;
      checks.live_signature = { status: 'warn', models: liveSignedModels, detail };
    } else {
      checks.live_signature = { status: 'fail', models: liveSignedModels, detail };
    }
  } else {
    flags.push('CLAUDE_NOT_LIVE_SIGNED');
    checks.live_signature = { status: 'fail', detail: 'Requires native /v1/messages to verify thinking.signature' };
  }

  // [P1] Output Token Billing Honesty (7 pts)
  const billing = await probeOutputTokenHonesty({
    url: activeUrl,
    headers: activeHdr,
    model,
    protocol: activeProtocol,
    fetchImpl,
  });
  if (billing.insufficientCredit) insufficientCredit = true;
  if (billing.status === 'pass') pAuth += 7;
  else if (billing.status === 'warn') pAuth += 5;
  else if (billing.flag) flags.push(billing.flag);
  checks.output_billing = billing;

  // [P2] 3-Task Dynamic Anti-Downgrade IQ (12 pts)
  const iq = await probeDynamicVariantIqV3({
    url: activeUrl,
    headers: activeHdr,
    model,
    protocol: activeProtocol,
    fetchImpl,
  });
  if (iq.insufficientCredit) insufficientCredit = true;
  pProto += iq.points;
  if (iq.flag) flags.push(iq.flag);
  checks.dynamic_iq = {
    status: iq.status,
    passedCount: iq.passedCount,
    total: iq.total,
    passRatePct: iq.passRatePct,
    detail: `${iq.passedCount}/${iq.total} randomized anti-downgrade IQ tasks passed`,
  };

  // [P2] Tool Use Fidelity (8 pts)
  const toolPayload =
    activeProtocol === 'anthropic'
      ? {
          model,
          max_tokens: 256,
          tools: [{ name: 'get_fx_rate', description: 'Get USD/RUB rate', input_schema: { type: 'object', properties: { pair: { type: 'string' } }, required: ['pair'] } }],
          tool_choice: { type: 'tool', name: 'get_fx_rate' },
          messages: [{ role: 'user', content: 'Check USD/RUB rate via tool.' }],
        }
      : {
          model,
          max_tokens: 256,
          tools: [{ type: 'function', function: { name: 'get_fx_rate', description: 'Get USD/RUB rate', parameters: { type: 'object', properties: { pair: { type: 'string' } }, required: ['pair'] } } }],
          tool_choice: { type: 'function', function: { name: 'get_fx_rate' } },
          messages: [{ role: 'user', content: 'Check USD/RUB rate via tool.' }],
        };
  const toolRes = await postJson(activeUrl, activeHdr, toolPayload, { fetchImpl, timeoutMs: 35000 });
  if (toolRes.insufficientCredit) insufficientCredit = true;
  const hasToolUse = activeProtocol === 'anthropic'
    ? Array.isArray(toolRes.json?.content) && toolRes.json.content.some(b => b?.type === 'tool_use' && b?.name === 'get_fx_rate')
    : Array.isArray(toolRes.json?.choices?.[0]?.message?.tool_calls) && toolRes.json.choices[0].message.tool_calls.length > 0;
  if (toolRes.ok && hasToolUse) {
    pProto += 8;
    checks.tool_fidelity = { status: 'pass', ms: toolRes.ms };
  } else if (toolRes.ok) {
    pProto += 3;
    checks.tool_fidelity = { status: 'warn', http: toolRes.status };
  } else {
    checks.tool_fidelity = { status: 'fail', http: toolRes.status };
  }

  // [P4] 3-Turn Sticky Session Prompt Cache (15 pts, Cold -> Warm 1 -> Warm 2 with X-Session-ID)
  const nonce = crypto.randomBytes(4).toString('hex');
  const sysText = buildRussianPayload(24, nonce); // ~22 KB (>16 KB, >2.4k tokens)
  const cachePayload =
    activeProtocol === 'anthropic'
      ? { model, max_tokens: 16, system: [{ type: 'text', text: sysText, cache_control: { type: 'ephemeral' } }], messages: [{ role: 'user', content: 'Ответь строго словом OK' }] }
      : { model, max_tokens: 16, prompt_cache_key: sessionId, messages: [{ role: 'system', content: sysText }, { role: 'user', content: 'Ответь строго словом OK' }] };

  const cold = await postJson(activeUrl, activeHdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
  if (cold.insufficientCredit) insufficientCredit = true;
  let warm1 = null;
  let warm2 = null;
  let w1Hit = 0;
  let w2Hit = 0;
  if (cold.ok && cold.json) {
    if (pauseMs > 0) await new Promise(r => setTimeout(r, pauseMs));
    warm1 = await postJson(activeUrl, activeHdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
    if (warm1.insufficientCredit) insufficientCredit = true;
    if (warm1.ok && warm1.json) {
      const u1 = parseUsageV3(warm1.json, activeProtocol);
      w1Hit = u1.totalInput > 0 ? Number(((u1.cacheRead / u1.totalInput) * 100).toFixed(1)) : 0;
    }
    if (pauseMs > 0) await new Promise(r => setTimeout(r, Math.round(pauseMs * 0.7)));
    warm2 = await postJson(activeUrl, activeHdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
    if (warm2.insufficientCredit) insufficientCredit = true;
    if (warm2.ok && warm2.json) {
      const u2 = parseUsageV3(warm2.json, activeProtocol);
      w2Hit = u2.totalInput > 0 ? Number(((u2.cacheRead / u2.totalInput) * 100).toFixed(1)) : 0;
    }
  }
  const cacheEval = scoreStickyCacheSession({
    warm1HitPct: w1Hit,
    warm2HitPct: w2Hit,
    warm1Ok: Boolean(warm1?.ok && warm1.json),
    warm2Ok: Boolean(warm2?.ok && warm2.json),
  });
  pCache = cacheEval.points;
  checks.prompt_cache = { ...cacheEval, warm1HitPct: w1Hit, warm2HitPct: w2Hit, coldMs: cold.ms, warmMs: warm1?.ms ?? null };

  // [P3] 40 KB UTF-8 Anti-16KB SSE Stream + TTFT + Output Throughput (20 pts)
  const streamPrompt = 'Суммируй в 40–50 слов главные требования спецификации по идемпотентности и вебхукам.';
  const streamPayload =
    activeProtocol === 'anthropic'
      ? { model, max_tokens: 220, stream: true, system: buildRussianPayload(46, nonce), messages: [{ role: 'user', content: streamPrompt }] }
      : { model, max_tokens: 220, stream: true, messages: [{ role: 'system', content: buildRussianPayload(46, nonce) }, { role: 'user', content: streamPrompt }] };
  const st = await postStreamV3(activeUrl, activeHdr, streamPayload, { fetchImpl, timeoutMs: 40000 });
  if (st.insufficientCredit) insufficientCredit = true;

  let ttftMs = warm1?.ms || hpRes.ms;
  let tokPerSec = null;
  if (st.ok && st.bytesReceived > 0) {
    pSpeed += 10;
    ttftMs = st.ttftMs;
    tokPerSec = st.tokPerSec;
    checks.stream_40kb = { status: 'pass', ttftMs: st.ttftMs, totalMs: st.totalMs, bytesSent: st.bytesSent, chunks: st.chunks };
    const sp = scoreSpeedMetrics({ ttftMs, tokPerSec, maxTtftPts: 5, maxTpsPts: 5 });
    pSpeed += sp.total;
    checks.ttft_throughput = { status: sp.status, ttftMs, tokPerSec, detail: `TTFT ${ttftMs} ms · ${tokPerSec ?? '—'} tok/s` };
  } else {
    flags.push('CLAUDE_STREAM_FAIL');
    checks.stream_40kb = { status: 'fail', detail: st.error || `HTTP ${st.status}` };
    checks.ttft_throughput = { status: 'fail', ttftMs: null, tokPerSec: null };
  }

  const pillars = {
    authenticity: Math.min(35, pAuth),
    protocol: Math.min(30, pProto),
    speed: Math.min(20, pSpeed),
    cache: Math.min(15, pCache),
  };
  const score = pillars.authenticity + pillars.protocol + pillars.speed + pillars.cache;

  return {
    family: 'claude',
    model,
    opusModel: opusModel || null,
    fableModel: fableModel || null,
    returnedModel: hpUsage.returnedModel || model,
    tested: true,
    passed: score >= RGS3_MIN_PASS_SCORE && !insufficientCredit,
    score,
    pillars,
    insufficientCredit,
    flags: [...new Set(flags)],
    ttftMs,
    tokPerSec,
    cacheHitPct: cacheEval.hitRatePct,
    cacheMode: cacheEval.cacheMode,
    iqPassRatePct: iq.passRatePct,
    prefixClassification: prefixInfo.classification,
    prefixTokens: prefixInfo.totalInput,
    liveSignedModels,
    checks,
  };
}

export async function probeGptFamilyV3({ baseUrl, apiKey, model, pauseMs = 800, fetchImpl = fetch }) {
  const checks = {};
  const flags = [];
  let insufficientCredit = false;
  const sessionId = `rgs3-gpt-${crypto.randomBytes(6).toString('hex')}`;

  const respUrl = resolveEndpoint(baseUrl, 'responses');
  const chatUrl = resolveEndpoint(baseUrl, 'openai');
  const hdr = buildHeaders(apiKey, 'openai', sessionId);

  let pAuth = 0; // max 35
  let pProto = 0; // max 30
  let pSpeed = 0; // max 20
  let pCache = 0; // max 15

  // [P2] Dual Protocol (/v1/responses + /v1/chat/completions, 10 pts)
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
    pProto += 10;
    checks.dual_protocol = { status: 'pass', responsesMs: rProbe.ms, chatMs: cProbe.ms, detail: '/v1/responses + /v1/chat/completions OK' };
  } else if (chatOk || responsesOk) {
    pProto += 5;
    if (!responsesOk) flags.push('GPT_NO_RESPONSES_API');
    checks.dual_protocol = { status: 'warn', responsesOk, chatOk, detail: responsesOk ? '/v1/responses only' : '/v1/chat/completions only' };
  } else {
    checks.dual_protocol = { status: 'fail', detail: cProbe.rawSnippet.slice(0, 120) };
    return {
      family: 'gpt', model, tested: true, passed: false, score: 0,
      pillars: { authenticity: 0, protocol: 0, speed: 0, cache: 0 },
      insufficientCredit, flags: ['GPT_UNREACHABLE'], checks,
      ttftMs: null, tokPerSec: null, cacheHitPct: 0, cacheMode: 'none', iqPassRatePct: 0,
    };
  }

  const activeProto = chatOk ? 'openai' : 'responses';
  const activeUrl = chatOk ? chatUrl : respUrl;
  const hpUsage = parseUsageV3(chatOk ? cProbe.json : rProbe.json, activeProto);
  if (isCrossFamilyModelSpoof('gpt', hpUsage.returnedModel)) {
    flags.push('MODEL_SIGNATURE_TAMPERED');
  }

  // [P1] 2-shot confirmed Prompt Prefix Transparency (8 pts)
  const prefixInfo = await probePromptPrefixV3({
    url: activeUrl,
    headers: hdr,
    model,
    protocol: activeProto,
    turn1Usage: hpUsage,
    chatCap,
    maxCleanTokens: 80,
    pauseMs: Math.min(pauseMs, 500),
    fetchImpl,
  });
  if (prefixInfo.insufficientCredit) insufficientCredit = true;
  if (prefixInfo.classification === 'CLEAN') pAuth += 8;
  else if (prefixInfo.classification === 'UPSTREAM_CACHED_PREFIX') pAuth += 6;
  else if (prefixInfo.flag) flags.push(prefixInfo.flag);
  checks.prompt_prefix = { ...prefixInfo, returnedModel: prefixInfo.returnedModel || hpUsage.returnedModel };

  // [P1] Official Encrypted Reasoning on /v1/responses (20 pts)
  let gptEncryptedReasoning = false;
  if (responsesOk) {
    const encRes = await probeGptEncryptedReasoning({ baseUrl, apiKey, model, fetchImpl });
    if (encRes.insufficientCredit) insufficientCredit = true;
    if (encRes.ok && !encRes.partial) {
      pAuth += 20;
      gptEncryptedReasoning = true;
      checks.encrypted_reasoning = { status: 'pass', encLen: encRes.encLen, ms: encRes.ms, detail: encRes.detail };
    } else if (encRes.ok && encRes.partial) {
      pAuth += 10;
      checks.encrypted_reasoning = { status: 'warn', encLen: encRes.encLen, ms: encRes.ms, detail: encRes.detail };
    } else {
      checks.encrypted_reasoning = { status: 'fail', encLen: encRes.encLen || 0, detail: encRes.verdict };
    }
  } else {
    checks.encrypted_reasoning = { status: 'fail', detail: 'Requires /v1/responses' };
  }

  // [P1] Output Token Billing Honesty (7 pts)
  const billing = await probeOutputTokenHonesty({
    url: activeUrl,
    headers: hdr,
    model,
    protocol: activeProto,
    chatCap,
    fetchImpl,
  });
  if (billing.insufficientCredit) insufficientCredit = true;
  if (billing.status === 'pass') pAuth += 7;
  else if (billing.status === 'warn') pAuth += 5;
  else if (billing.flag) flags.push(billing.flag);
  checks.output_billing = billing;

  // [P2] 3-Task Dynamic Anti-Downgrade IQ (12 pts)
  const iq = await probeDynamicVariantIqV3({
    url: activeUrl,
    headers: hdr,
    model,
    protocol: activeProto,
    chatCap,
    fetchImpl,
  });
  if (iq.insufficientCredit) insufficientCredit = true;
  pProto += iq.points;
  if (iq.flag) flags.push(iq.flag);
  checks.dynamic_iq = {
    status: iq.status,
    passedCount: iq.passedCount,
    total: iq.total,
    passRatePct: iq.passRatePct,
    detail: `${iq.passedCount}/${iq.total} randomized anti-downgrade IQ tasks passed`,
  };

  // [P2] Strict JSON Schema (8 pts)
  const jsonPayload = chatOk
    ? {
        model,
        ...chatCap(512),
        response_format: {
          type: 'json_schema',
          json_schema: {
            name: 'rgs3_check',
            strict: true,
            schema: { type: 'object', properties: { ok: { type: 'boolean' }, sum: { type: 'integer' } }, required: ['ok', 'sum'], additionalProperties: false },
          },
        },
        messages: [{ role: 'user', content: 'Return JSON with ok=true and sum=17+25.' }],
      }
    : { model, max_output_tokens: 512, reasoning: { effort: 'low' }, input: 'Return strictly valid JSON {"ok":true,"sum":42} with no markdown.' };
  const jRes = await postJson(activeUrl, hdr, jsonPayload, { fetchImpl, timeoutMs: 30000 });
  if (jRes.insufficientCredit) insufficientCredit = true;
  let strictOk = false;
  if (jRes.ok && jRes.json) {
    try {
      const parsed = JSON.parse(extractText(jRes.json, activeProto).replace(/^```json\s*|\s*```$/g, '').trim());
      strictOk = parsed?.ok === true && Number(parsed?.sum) === 42;
    } catch {}
  }
  if (strictOk) {
    pProto += 8;
    checks.strict_json = { status: 'pass', ms: jRes.ms };
  } else if (jRes.ok) {
    pProto += 3;
    checks.strict_json = { status: 'warn', http: jRes.status };
  } else {
    checks.strict_json = { status: 'fail', http: jRes.status };
  }

  // [P4] 3-Turn Sticky Session Prompt Cache (15 pts, X-Session-ID + prompt_cache_key)
  const nonce = crypto.randomBytes(4).toString('hex');
  const sysText = buildRussianPayload(26, nonce);
  const cacheProto = responsesOk ? 'responses' : 'openai';
  const cacheUrl = responsesOk ? respUrl : chatUrl;
  const cachePayload = responsesOk
    ? { model, max_output_tokens: 128, reasoning: { effort: 'low' }, instructions: sysText, prompt_cache_key: sessionId, input: 'Ответь строго словом OK' }
    : { model, ...chatCap(128), prompt_cache_key: sessionId, messages: [{ role: 'system', content: sysText }, { role: 'user', content: 'Ответь строго словом OK' }] };

  const cold = await postJson(cacheUrl, hdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
  if (cold.insufficientCredit) insufficientCredit = true;
  let warm1 = null;
  let warm2 = null;
  let w1Hit = 0;
  let w2Hit = 0;
  if (cold.ok && cold.json) {
    if (pauseMs > 0) await new Promise(r => setTimeout(r, pauseMs));
    warm1 = await postJson(cacheUrl, hdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
    if (warm1.insufficientCredit) insufficientCredit = true;
    if (warm1.ok && warm1.json) {
      const u1 = parseUsageV3(warm1.json, cacheProto);
      w1Hit = u1.totalInput > 0 ? Number(((u1.cacheRead / u1.totalInput) * 100).toFixed(1)) : 0;
    }
    if (pauseMs > 0) await new Promise(r => setTimeout(r, Math.round(pauseMs * 0.7)));
    warm2 = await postJson(cacheUrl, hdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
    if (warm2.insufficientCredit) insufficientCredit = true;
    if (warm2.ok && warm2.json) {
      const u2 = parseUsageV3(warm2.json, cacheProto);
      w2Hit = u2.totalInput > 0 ? Number(((u2.cacheRead / u2.totalInput) * 100).toFixed(1)) : 0;
    }
  }
  const cacheEval = scoreStickyCacheSession({
    warm1HitPct: w1Hit,
    warm2HitPct: w2Hit,
    warm1Ok: Boolean(warm1?.ok && warm1.json),
    warm2Ok: Boolean(warm2?.ok && warm2.json),
  });
  pCache = cacheEval.points;
  checks.prompt_cache = { ...cacheEval, protocol: cacheProto, warm1HitPct: w1Hit, warm2HitPct: w2Hit };

  // [P3] 40 KB UTF-8 SSE Stream + TTFT + Output Throughput (20 pts)
  const streamPrompt = 'Summarize the webhook and idempotency specification in 45 concise English words.';
  const st = await postStreamV3(
    activeUrl,
    hdr,
    chatOk
      ? { model, ...chatCap(384), stream: true, messages: [{ role: 'system', content: buildRussianPayload(46, nonce) }, { role: 'user', content: streamPrompt }] }
      : { model, max_output_tokens: 384, reasoning: { effort: 'low' }, stream: true, instructions: buildRussianPayload(46, nonce), input: streamPrompt },
    { fetchImpl, timeoutMs: 40000 },
  );
  if (st.insufficientCredit) insufficientCredit = true;

  let ttftMs = warm1?.ms || cProbe.ms || rProbe.ms;
  let tokPerSec = null;
  if (st.ok && st.bytesReceived > 0) {
    pSpeed += 10;
    ttftMs = st.ttftMs;
    tokPerSec = st.tokPerSec;
    checks.stream_40kb = { status: 'pass', ttftMs: st.ttftMs, totalMs: st.totalMs, bytesSent: st.bytesSent, chunks: st.chunks };
    const sp = scoreSpeedMetrics({ ttftMs, tokPerSec, maxTtftPts: 5, maxTpsPts: 5 });
    pSpeed += sp.total;
    checks.ttft_throughput = { status: sp.status, ttftMs, tokPerSec, detail: `TTFT ${ttftMs} ms · ${tokPerSec ?? '—'} tok/s` };
  } else {
    flags.push('GPT_STREAM_FAIL');
    checks.stream_40kb = { status: 'fail', detail: st.error || `HTTP ${st.status}` };
    checks.ttft_throughput = { status: 'fail', ttftMs: null, tokPerSec: null };
  }

  const pillars = {
    authenticity: Math.min(35, pAuth),
    protocol: Math.min(30, pProto),
    speed: Math.min(20, pSpeed),
    cache: Math.min(15, pCache),
  };
  const score = pillars.authenticity + pillars.protocol + pillars.speed + pillars.cache;

  return {
    family: 'gpt',
    model,
    returnedModel: hpUsage.returnedModel || model,
    tested: true,
    passed: score >= RGS3_MIN_PASS_SCORE && !insufficientCredit,
    score,
    pillars,
    insufficientCredit,
    flags: [...new Set(flags)],
    ttftMs,
    tokPerSec,
    cacheHitPct: cacheEval.hitRatePct,
    cacheMode: cacheEval.cacheMode,
    iqPassRatePct: iq.passRatePct,
    gptEncryptedReasoning,
    prefixClassification: prefixInfo.classification,
    prefixTokens: prefixInfo.totalInput,
    checks,
  };
}

export async function probeGeminiFamilyV3({ baseUrl, apiKey, model, pauseMs = 800, fetchImpl = fetch }) {
  const checks = {};
  const flags = [];
  let insufficientCredit = false;
  const sessionId = `rgs3-gemini-${crypto.randomBytes(6).toString('hex')}`;

  const url = resolveEndpoint(baseUrl, 'openai');
  const hdr = buildHeaders(apiKey, 'openai', sessionId);

  let pAuth = 0; // max 35
  let pProto = 0; // max 30
  let pSpeed = 0; // max 20
  let pCache = 0; // max 15

  // Initial minimal probe (reused for 2-shot confirmed Prompt Prefix Transparency)
  const hpRes = await postJson(url, hdr, { model, max_tokens: 64, messages: [{ role: 'user', content: 'Reply strictly OK' }] }, { fetchImpl, timeoutMs: 30000 });
  if (hpRes.insufficientCredit) insufficientCredit = true;
  if (!hpRes.ok || !hpRes.json) {
    checks.prompt_prefix = { status: 'fail', detail: hpRes.rawSnippet.slice(0, 120) };
    return {
      family: 'gemini', model, tested: true, passed: false, score: 0,
      pillars: { authenticity: 0, protocol: 0, speed: 0, cache: 0 },
      insufficientCredit, flags: ['GEMINI_UNREACHABLE'], checks,
      ttftMs: null, tokPerSec: null, cacheHitPct: 0, cacheMode: 'none', iqPassRatePct: 0,
    };
  }
  const hpUsage = parseUsageV3(hpRes.json, 'openai');
  if (isCrossFamilyModelSpoof('gemini', hpUsage.returnedModel)) {
    flags.push('MODEL_SIGNATURE_TAMPERED');
  }

  // [P1] 2-shot confirmed Prompt Prefix Transparency (8 pts)
  const prefixInfo = await probePromptPrefixV3({
    url,
    headers: hdr,
    model,
    protocol: 'openai',
    turn1Usage: hpUsage,
    maxCleanTokens: 80,
    pauseMs: Math.min(pauseMs, 500),
    fetchImpl,
  });
  if (prefixInfo.insufficientCredit) insufficientCredit = true;
  if (prefixInfo.classification === 'CLEAN') pAuth += 8;
  else if (prefixInfo.classification === 'UPSTREAM_CACHED_PREFIX') pAuth += 6;
  else if (prefixInfo.flag) flags.push(prefixInfo.flag);
  checks.prompt_prefix = { ...prefixInfo, returnedModel: prefixInfo.returnedModel || hpUsage.returnedModel };

  // [P1] Dynamic Pure-Node PNG Vision OCR Identity (20 pts)
  const digits = String(1000 + crypto.randomInt(9000));
  const pngB64 = generateCodePngBase64(digits);
  const visRes = await postJson(
    url,
    hdr,
    {
      model,
      max_tokens: 512,
      messages: [
        {
          role: 'user',
          content: [
            { type: 'text', text: 'Read the exact 4 digits shown in this image. Reply with digits only.' },
            { type: 'image_url', image_url: { url: `data:image/png;base64,${pngB64}` } },
          ],
        },
      ],
    },
    { fetchImpl, timeoutMs: 40000 },
  );
  if (visRes.insufficientCredit) insufficientCredit = true;
  const visTxt = visRes.ok && visRes.json ? extractText(visRes.json, 'openai') : '';
  if (visRes.ok && visTxt.includes(digits)) {
    pAuth += 20;
    checks.multimodal_vision = { status: 'pass', ms: visRes.ms, detail: 'Dynamic PNG OCR verified' };
  } else if (visRes.ok && visTxt.length > 0) {
    pAuth += 8;
    checks.multimodal_vision = { status: 'warn', ms: visRes.ms, detail: 'Image accepted, digits unclear' };
  } else {
    flags.push('GEMINI_VISION_BROKEN');
    checks.multimodal_vision = { status: 'fail', http: visRes.status };
  }

  // [P1] Output Token Billing Honesty (7 pts)
  const billing = await probeOutputTokenHonesty({ url, headers: hdr, model, protocol: 'openai', fetchImpl });
  if (billing.insufficientCredit) insufficientCredit = true;
  if (billing.status === 'pass') pAuth += 7;
  else if (billing.status === 'warn') pAuth += 5;
  else if (billing.flag) flags.push(billing.flag);
  checks.output_billing = billing;

  // [P2] Context Needle (10 pts) MERGED with [P4] 3-Turn Sticky Session Prompt Cache (15 pts)
  const nonce = crypto.randomBytes(4).toString('hex').toUpperCase();
  const needle = `RGS3-${nonce}`;
  const fullSpec = `${buildRussianPayload(14, nonce)}\nСЕКРЕТНЫЙ_КОД_АУДИТА: ${needle}\n${buildRussianPayload(14, nonce)}`; // ~26 KB
  const needlePayload = {
    model,
    max_tokens: 256,
    prompt_cache_key: sessionId,
    messages: [
      { role: 'system', content: fullSpec },
      { role: 'user', content: 'Назови точное значение СЕКРЕТНЫЙ_КОД_АУДИТА из спецификации.' },
    ],
  };
  const cold = await postJson(url, hdr, needlePayload, { fetchImpl, timeoutMs: 45000 });
  if (cold.insufficientCredit) insufficientCredit = true;
  let needleFound = Boolean(cold.ok && cold.json && extractText(cold.json, 'openai').toUpperCase().includes(needle));
  let warm1 = null;
  let warm2 = null;
  let w1Hit = 0;
  let w2Hit = 0;
  if (cold.ok && cold.json) {
    if (pauseMs > 0) await new Promise(r => setTimeout(r, pauseMs));
    warm1 = await postJson(url, hdr, needlePayload, { fetchImpl, timeoutMs: 45000 });
    if (warm1.insufficientCredit) insufficientCredit = true;
    if (warm1.ok && warm1.json) {
      const u1 = parseUsageV3(warm1.json, 'openai');
      w1Hit = u1.totalInput > 0 ? Number(((u1.cacheRead / u1.totalInput) * 100).toFixed(1)) : 0;
      if (!needleFound) needleFound = extractText(warm1.json, 'openai').toUpperCase().includes(needle);
    }
    if (pauseMs > 0) await new Promise(r => setTimeout(r, Math.round(pauseMs * 0.7)));
    warm2 = await postJson(url, hdr, needlePayload, { fetchImpl, timeoutMs: 45000 });
    if (warm2.insufficientCredit) insufficientCredit = true;
    if (warm2.ok && warm2.json) {
      const u2 = parseUsageV3(warm2.json, 'openai');
      w2Hit = u2.totalInput > 0 ? Number(((u2.cacheRead / u2.totalInput) * 100).toFixed(1)) : 0;
      if (!needleFound) needleFound = extractText(warm2.json, 'openai').toUpperCase().includes(needle);
    }
  }
  if (needleFound) {
    pProto += 10;
    checks.context_needle = { status: 'pass', needleFound: true, detail: 'Audit needle retrieved from 26 KB RU spec' };
  } else {
    flags.push('GEMINI_CONTEXT_LOSS');
    checks.context_needle = { status: 'fail', needleFound: false };
  }
  const cacheEval = scoreStickyCacheSession({
    warm1HitPct: w1Hit,
    warm2HitPct: w2Hit,
    warm1Ok: Boolean(warm1?.ok && warm1.json),
    warm2Ok: Boolean(warm2?.ok && warm2.json),
  });
  pCache = cacheEval.points;
  checks.prompt_cache = { ...cacheEval, warm1HitPct: w1Hit, warm2HitPct: w2Hit };

  // [P2] 3-Task Dynamic Anti-Downgrade IQ (12 pts)
  const iq = await probeDynamicVariantIqV3({ url, headers: hdr, model, protocol: 'openai', fetchImpl });
  if (iq.insufficientCredit) insufficientCredit = true;
  pProto += iq.points;
  if (iq.flag) flags.push(iq.flag);
  checks.dynamic_iq = {
    status: iq.status,
    passedCount: iq.passedCount,
    total: iq.total,
    passRatePct: iq.passRatePct,
    detail: `${iq.passedCount}/${iq.total} randomized anti-downgrade IQ tasks passed`,
  };

  // [P2] Function Calling (8 pts)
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
    pProto += 8;
    checks.tool_calling = { status: 'pass', ms: toolRes.ms };
  } else if (toolRes.ok) {
    pProto += 3;
    checks.tool_calling = { status: 'warn', ms: toolRes.ms };
  } else {
    flags.push('GEMINI_TOOL_CALL_FAIL');
    checks.tool_calling = { status: 'fail', http: toolRes.status };
  }

  // [P3] 40 KB UTF-8 SSE Stream + TTFT + Output Throughput (20 pts)
  const st = await postStreamV3(
    url,
    hdr,
    {
      model,
      max_tokens: 512,
      stream: true,
      messages: [
        { role: 'system', content: buildRussianPayload(46, nonce) },
        { role: 'user', content: 'Summarize the webhook security and idempotency rules in 45 concise English words.' },
      ],
    },
    { fetchImpl, timeoutMs: 40000 },
  );
  if (st.insufficientCredit) insufficientCredit = true;

  let ttftMs = warm1?.ms || hpRes.ms;
  let tokPerSec = null;
  if (st.ok && st.bytesReceived > 0) {
    pSpeed += 10;
    ttftMs = st.ttftMs;
    tokPerSec = st.tokPerSec;
    checks.stream_40kb = { status: 'pass', ttftMs: st.ttftMs, totalMs: st.totalMs, bytesSent: st.bytesSent, chunks: st.chunks };
    const sp = scoreSpeedMetrics({ ttftMs, tokPerSec, maxTtftPts: 5, maxTpsPts: 5 });
    pSpeed += sp.total;
    checks.ttft_throughput = { status: sp.status, ttftMs, tokPerSec, detail: `TTFT ${ttftMs} ms · ${tokPerSec ?? '—'} tok/s` };
  } else {
    flags.push('GEMINI_STREAM_FAIL');
    checks.stream_40kb = { status: 'fail', detail: st.error || `HTTP ${st.status}` };
    checks.ttft_throughput = { status: 'fail', ttftMs: null, tokPerSec: null };
  }

  const pillars = {
    authenticity: Math.min(35, pAuth),
    protocol: Math.min(30, pProto),
    speed: Math.min(20, pSpeed),
    cache: Math.min(15, pCache),
  };
  const score = pillars.authenticity + pillars.protocol + pillars.speed + pillars.cache;

  return {
    family: 'gemini',
    model,
    returnedModel: warm1?.json?.model || cold?.json?.model || hpUsage.returnedModel || model,
    tested: true,
    passed: score >= RGS3_MIN_PASS_SCORE && !insufficientCredit,
    score,
    pillars,
    insufficientCredit,
    flags: [...new Set(flags)],
    ttftMs,
    tokPerSec,
    cacheHitPct: cacheEval.hitRatePct,
    cacheMode: cacheEval.cacheMode,
    iqPassRatePct: iq.passRatePct,
    prefixClassification: prefixInfo.classification,
    prefixTokens: prefixInfo.totalInput,
    prefixCachedPct: prefixInfo.cachedPct,
    checks,
  };
}

export async function probeDeepSeekFamilyV3({ baseUrl, apiKey, model, pauseMs = 1000, fetchImpl = fetch }) {
  const checks = {};
  const flags = [];
  let insufficientCredit = false;
  const sessionId = `rgs3-deepseek-${crypto.randomBytes(6).toString('hex')}`;

  const url = resolveEndpoint(baseUrl, 'openai');
  const hdr = buildHeaders(apiKey, 'openai', sessionId);

  let pAuth = 0; // max 35
  let pProto = 0; // max 30
  let pSpeed = 0; // max 20
  let pCache = 0; // max 15

  // [P1] RU Arithmetic & Native Reasoning Identity (20 pts) + initial usage for Prefix Transparency
  const a = 37 + crypto.randomInt(40);
  const b = 19 + crypto.randomInt(30);
  const expected = String(a * b);
  const fidRes = await postJson(url, hdr, { model, max_tokens: 512, messages: [{ role: 'user', content: `Вычисли строго ${a} * ${b} и ответь только числом.` }] }, { fetchImpl, timeoutMs: 35000 });
  if (fidRes.insufficientCredit) insufficientCredit = true;
  if (!fidRes.ok || !fidRes.json) {
    checks.reasoning_fidelity = { status: 'fail', http: fidRes.status };
    return {
      family: 'deepseek', model, tested: true, passed: false, score: 0,
      pillars: { authenticity: 0, protocol: 0, speed: 0, cache: 0 },
      insufficientCredit, flags: ['DEEPSEEK_UNREACHABLE'], checks,
      ttftMs: null, tokPerSec: null, cacheHitPct: 0, cacheMode: 'none', iqPassRatePct: 0,
    };
  }
  const fidText = extractText(fidRes.json, 'openai');
  const fidUsage = parseUsageV3(fidRes.json, 'openai');
  const hasReasoningField = Boolean(fidRes.json?.choices?.[0]?.message?.reasoning_content);
  const spoofed = isCrossFamilyModelSpoof('deepseek', fidUsage.returnedModel);
  if (spoofed) flags.push('MODEL_SIGNATURE_TAMPERED');

  if (!spoofed && answerMatchesExpected(fidText, expected)) {
    pAuth += 20;
    checks.reasoning_fidelity = { status: 'pass', ms: fidRes.ms, hasReasoningField, totalInput: fidUsage.totalInput };
  } else if (!spoofed) {
    pAuth += 10;
    checks.reasoning_fidelity = { status: 'warn', ms: fidRes.ms, hasReasoningField, totalInput: fidUsage.totalInput };
  } else {
    checks.reasoning_fidelity = { status: 'fail', ms: fidRes.ms, detail: `Unexpected returnedModel=${fidUsage.returnedModel}` };
  }

  // [P1] 2-shot confirmed Prompt Prefix Transparency (8 pts, maxCleanTokens=100 for DeepSeek)
  const prefixInfo = await probePromptPrefixV3({
    url,
    headers: hdr,
    model,
    protocol: 'openai',
    turn1Usage: fidUsage,
    maxCleanTokens: 100,
    pauseMs: Math.min(pauseMs, 500),
    fetchImpl,
  });
  if (prefixInfo.insufficientCredit) insufficientCredit = true;
  if (prefixInfo.classification === 'CLEAN') pAuth += 8;
  else if (prefixInfo.classification === 'UPSTREAM_CACHED_PREFIX') pAuth += 6;
  else if (prefixInfo.flag) flags.push(prefixInfo.flag);
  checks.prompt_prefix = { ...prefixInfo, returnedModel: prefixInfo.returnedModel || fidUsage.returnedModel };

  // [P1] Output Token Billing Honesty (7 pts)
  const billing = await probeOutputTokenHonesty({ url, headers: hdr, model, protocol: 'openai', fetchImpl });
  if (billing.insufficientCredit) insufficientCredit = true;
  if (billing.status === 'pass') pAuth += 7;
  else if (billing.status === 'warn') pAuth += 5;
  else if (billing.flag) flags.push(billing.flag);
  checks.output_billing = billing;

  // [P2] 3-Task Dynamic Anti-Downgrade IQ (12 pts)
  const iq = await probeDynamicVariantIqV3({ url, headers: hdr, model, protocol: 'openai', fetchImpl });
  if (iq.insufficientCredit) insufficientCredit = true;
  pProto += iq.points;
  if (iq.flag) flags.push(iq.flag);
  checks.dynamic_iq = {
    status: iq.status,
    passedCount: iq.passedCount,
    total: iq.total,
    passRatePct: iq.passRatePct,
    detail: `${iq.passedCount}/${iq.total} randomized anti-downgrade IQ tasks passed`,
  };

  // [P2] Function Calling (10 pts)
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
    pProto += 10;
    checks.tool_calling = { status: 'pass', ms: toolRes.ms };
  } else if (toolRes.ok) {
    pProto += 4;
    checks.tool_calling = { status: 'warn', ms: toolRes.ms };
  } else {
    checks.tool_calling = { status: 'fail', http: toolRes.status };
  }

  // [P2] JSON Object Mode (8 pts)
  const jRes = await postJson(url, hdr, { model, max_tokens: 512, response_format: { type: 'json_object' }, messages: [{ role: 'user', content: 'Return strictly valid JSON {"status":"ok","family":"deepseek"}.' }] }, { fetchImpl, timeoutMs: 30000 });
  if (jRes.insufficientCredit) insufficientCredit = true;
  let jsonOk = false;
  if (jRes.ok && jRes.json) {
    try { jsonOk = JSON.parse(extractText(jRes.json, 'openai').replace(/^```json\s*|\s*```$/g, '').trim())?.status === 'ok'; } catch {}
  }
  if (jsonOk) {
    pProto += 8;
    checks.json_mode = { status: 'pass', ms: jRes.ms };
  } else if (jRes.ok) {
    pProto += 3;
    checks.json_mode = { status: 'warn', http: jRes.status };
  } else {
    checks.json_mode = { status: 'fail', http: jRes.status };
  }

  // [P4] 3-Turn Sticky Session Prefix Cache (15 pts, X-Session-ID + prompt_cache_key)
  const nonce = crypto.randomBytes(4).toString('hex');
  const cachePayload = {
    model,
    max_tokens: 16,
    prompt_cache_key: sessionId,
    messages: [
      { role: 'system', content: buildRussianPayload(24, nonce) },
      { role: 'user', content: 'Ответь строго словом OK' },
    ],
  };
  const cold = await postJson(url, hdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
  if (cold.insufficientCredit) insufficientCredit = true;
  let warm1 = null;
  let warm2 = null;
  let w1Hit = 0;
  let w2Hit = 0;
  if (cold.ok && cold.json) {
    if (pauseMs > 0) await new Promise(r => setTimeout(r, pauseMs));
    warm1 = await postJson(url, hdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
    if (warm1.insufficientCredit) insufficientCredit = true;
    if (warm1.ok && warm1.json) {
      const u1 = parseUsageV3(warm1.json, 'openai');
      w1Hit = u1.totalInput > 0 ? Number(((u1.cacheRead / u1.totalInput) * 100).toFixed(1)) : 0;
    }
    if (pauseMs > 0) await new Promise(r => setTimeout(r, Math.round(pauseMs * 0.8)));
    warm2 = await postJson(url, hdr, cachePayload, { fetchImpl, timeoutMs: 45000 });
    if (warm2.insufficientCredit) insufficientCredit = true;
    if (warm2.ok && warm2.json) {
      const u2 = parseUsageV3(warm2.json, 'openai');
      w2Hit = u2.totalInput > 0 ? Number(((u2.cacheRead / u2.totalInput) * 100).toFixed(1)) : 0;
    }
  }
  const cacheEval = scoreStickyCacheSession({
    warm1HitPct: w1Hit,
    warm2HitPct: w2Hit,
    warm1Ok: Boolean(warm1?.ok && warm1.json),
    warm2Ok: Boolean(warm2?.ok && warm2.json),
  });
  pCache = cacheEval.points;
  checks.prompt_cache = { ...cacheEval, warm1HitPct: w1Hit, warm2HitPct: w2Hit };

  // [P3] 40 KB UTF-8 SSE Stream (6 pts) + Throughput/TTFT (8 pts) + 3x Parallel Burst (6 pts) = 20 pts
  const st40 = await postStreamV3(
    url,
    hdr,
    {
      model,
      max_tokens: 512,
      stream: true,
      messages: [
        { role: 'system', content: buildRussianPayload(46, nonce) },
        { role: 'user', content: 'Summarize the webhook security and idempotency specification in 45 concise English words.' },
      ],
    },
    { fetchImpl, timeoutMs: 40000 },
  );
  if (st40.insufficientCredit) insufficientCredit = true;

  let ttftMs = warm1?.ms || fidRes.ms;
  let tokPerSec = null;
  if (st40.ok && st40.bytesReceived > 0) {
    pSpeed += 6;
    ttftMs = st40.ttftMs;
    tokPerSec = st40.tokPerSec;
    checks.stream_40kb = { status: 'pass', ttftMs: st40.ttftMs, totalMs: st40.totalMs, bytesSent: st40.bytesSent, chunks: st40.chunks };
  } else {
    flags.push('DEEPSEEK_STREAM_FAIL');
    checks.stream_40kb = { status: 'fail', detail: st40.error || `HTTP ${st40.status}` };
  }

  const burst = await Promise.all(
    [1, 2, 3].map(idx =>
      postStreamV3(
        url,
        hdr,
        { model, max_tokens: 24, stream: true, messages: [{ role: 'user', content: `Пинг #${idx}: ответь OK` }] },
        { fetchImpl, timeoutMs: 30000 },
      ),
    ),
  );
  if (burst.some(r => r.insufficientCredit)) insufficientCredit = true;
  const okRuns = burst.filter(r => r.ok);
  const ttfts = okRuns.map(r => r.ttftMs).filter(n => typeof n === 'number').sort((x, y) => x - y);
  const p50 = ttfts.length ? ttfts[Math.floor(ttfts.length / 2)] : null;
  const p95 = ttfts.length ? ttfts[ttfts.length - 1] : null;
  if (p50 !== null && !st40.ok) ttftMs = p50;
  if (okRuns.length === 3 && (p95 ?? 99999) < 12000) {
    pSpeed += 6;
    checks.concurrency_burst = { status: 'pass', okCount: 3, total: 3, p50TtftMs: p50, p95TtftMs: p95 };
  } else if (okRuns.length >= 2) {
    pSpeed += 3;
    checks.concurrency_burst = { status: 'warn', okCount: okRuns.length, total: 3, p50TtftMs: p50, p95TtftMs: p95 };
  } else {
    flags.push('DEEPSEEK_CONCURRENCY_DEGRADED');
    checks.concurrency_burst = { status: 'fail', okCount: okRuns.length, total: 3 };
  }

  const sp = scoreSpeedMetrics({ ttftMs: p50 ?? ttftMs, tokPerSec, maxTtftPts: 4, maxTpsPts: 4 });
  pSpeed += sp.total;
  checks.ttft_throughput = { status: sp.status, ttftMs: p50 ?? ttftMs, tokPerSec, detail: `TTFT ${p50 ?? ttftMs ?? '—'} ms · ${tokPerSec ?? '—'} tok/s` };

  const pillars = {
    authenticity: Math.min(35, pAuth),
    protocol: Math.min(30, pProto),
    speed: Math.min(20, pSpeed),
    cache: Math.min(15, pCache),
  };
  const score = pillars.authenticity + pillars.protocol + pillars.speed + pillars.cache;

  return {
    family: 'deepseek',
    model,
    returnedModel: fidUsage.returnedModel || model,
    tested: true,
    passed: score >= RGS3_MIN_PASS_SCORE && !insufficientCredit,
    score,
    pillars,
    insufficientCredit,
    flags: [...new Set(flags)],
    ttftMs: p50 ?? ttftMs,
    tokPerSec,
    cacheHitPct: cacheEval.hitRatePct,
    cacheMode: cacheEval.cacheMode,
    iqPassRatePct: iq.passRatePct,
    prefixClassification: prefixInfo.classification,
    prefixTokens: prefixInfo.totalInput,
    checks,
  };
}

/* ========================= COMPOSITE RGS-3.0 VERDICT ========================= */

export function computeRgs3Verdict({ families, discovery } = {}) {
  const famList = Object.values(families || {}).filter(f => f && f.tested);
  const passingFams = famList.filter(f => f.passed || Number(f.score) >= RGS3_MIN_PASS_SCORE);
  const insufficientCredit = famList.some(f => f.insufficientCredit) || Boolean(discovery?.insufficientCredit);
  const allFlags = [...new Set(famList.flatMap(f => f.flags || []))];
  const cheatingFlags = allFlags.filter(fl => CHEATING_RED_FLAGS.has(fl));
  const hasCheatingRedFlag = cheatingFlags.length > 0;

  const avgPillar = (key, maxVal) => {
    const vals = famList
      .map(f => f.pillars?.[key])
      .filter(v => typeof v === 'number' && !Number.isNaN(v));
    if (!vals.length) return null;
    return Math.min(maxVal, Math.max(0, Number((vals.reduce((s, v) => s + v, 0) / vals.length).toFixed(1))));
  };

  const pillars = {
    authenticity: avgPillar('authenticity', 35),
    protocol: avgPillar('protocol', 30),
    speed: avgPillar('speed', 20),
    cache: avgPillar('cache', 15),
  };

  let overallScore = famList.length
    ? Math.round(famList.reduce((s, f) => s + (Number(f.score) || 0), 0) / famList.length)
    : 0;

  if (discovery?.exposesPublicPricing && overallScore > 0 && !hasCheatingRedFlag) {
    overallScore = Math.min(100, overallScore + 1);
  }

  // Only verified cheating / severe defects cap the composite score <= 72 & block A+/A
  if (hasCheatingRedFlag) {
    overallScore = Math.min(overallScore, 72);
  }

  const ttftVals = famList.map(f => f.ttftMs).filter(v => typeof v === 'number' && v > 0);
  const avgTtftMs = ttftVals.length ? Math.round(ttftVals.reduce((s, v) => s + v, 0) / ttftVals.length) : null;
  const tpsVals = famList.map(f => f.tokPerSec).filter(v => typeof v === 'number' && v > 0);
  const avgTokPerSec = tpsVals.length ? Number((tpsVals.reduce((s, v) => s + v, 0) / tpsVals.length).toFixed(1)) : null;
  const cacheVals = famList.map(f => f.cacheHitPct).filter(v => typeof v === 'number');
  const avgCacheHitPct = cacheVals.length ? Number((cacheVals.reduce((s, v) => s + v, 0) / cacheVals.length).toFixed(1)) : 0;
  const iqVals = famList.map(f => f.iqPassRatePct).filter(v => typeof v === 'number');
  const avgIqPassRatePct = iqVals.length ? Math.round(iqVals.reduce((s, v) => s + v, 0) / iqVals.length) : null;

  const claudeLiveSigned = families?.claude?.tested
    ? families.claude.checks?.live_signature?.status === 'pass'
    : null;
  const gptEncryptedReasoning = families?.gpt?.tested
    ? Boolean(families.gpt.gptEncryptedReasoning || families.gpt.checks?.encrypted_reasoning?.status === 'pass')
    : null;

  // Determine dominant cache topology across tested families
  const cacheModes = famList.map(f => f.cacheMode || f.checks?.prompt_cache?.cacheMode).filter(Boolean);
  let cacheMode = 'none';
  if (cacheModes.length) {
    const stickyCount = cacheModes.filter(m => m === 'sticky').length;
    const poolCount = cacheModes.filter(m => m === 'pool').length;
    const partialCount = cacheModes.filter(m => m === 'partial').length;
    if (stickyCount >= Math.ceil(cacheModes.length / 2)) cacheMode = 'sticky';
    else if (stickyCount + poolCount >= Math.ceil(cacheModes.length / 2)) cacheMode = 'pool';
    else if (stickyCount + poolCount + partialCount > 0) cacheMode = 'partial';
    else cacheMode = 'none';
  }

  const prefixNotes = famList
    .filter(f => f.prefixClassification === 'UPSTREAM_CACHED_PREFIX' || f.checks?.prompt_prefix?.classification === 'UPSTREAM_CACHED_PREFIX')
    .map(f => ({
      family: f.family,
      classification: 'UPSTREAM_CACHED_PREFIX',
      tokens: Number(f.prefixTokens || f.checks?.prompt_prefix?.totalInput || 0),
      cachedPct: Number(f.prefixCachedPct ?? f.checks?.prompt_prefix?.cachedPct ?? 0),
      detail: String(f.checks?.prompt_prefix?.detail || ''),
    }));

  // Objective Capability Badges (computed from verified signals, independent of overall score)
  const badges = [];
  const authAvg = pillars.authenticity ?? 0;
  if (
    famList.length > 0 &&
    !hasCheatingRedFlag &&
    authAvg >= 30 &&
    (claudeLiveSigned !== false) &&
    !allFlags.includes('INTELLIGENCE_DEGRADED')
  ) {
    badges.push('authentic_model');
  }
  if (
    passingFams.length > 0 &&
    !insufficientCredit &&
    !allFlags.includes('HIDDEN_UNCACHED_INJECTION') &&
    !allFlags.includes('HIDDEN_PROMPT_INJECTION') &&
    !allFlags.includes('TOKEN_BILLING_INFLATED')
  ) {
    badges.push('honest_billing');
  }
  if (cacheMode === 'sticky') badges.push('sticky_cache');
  else if (cacheMode === 'pool') badges.push('pool_cache');
  if (famList.length > 0 && famList.every(f => f.checks?.stream_40kb?.status === 'pass')) {
    badges.push('zero_16kb_stall');
  }

  let grade = 'F';
  let tier = 'failed';
  let tierLabelRu = 'Не прошёл проверку';
  let tierLabelKk = 'Тексеруден өтпеді';

  if (!insufficientCredit && passingFams.length > 0) {
    const meetsAuthenticityAPlus = pillars.authenticity === null ? true : pillars.authenticity >= 32;
    if (overallScore >= 88 && meetsAuthenticityAPlus && famList.length >= 2 && !hasCheatingRedFlag) {
      grade = 'A+';
      tier = 'official_verified';
      tierLabelRu = 'A+ · Official Verified';
      tierLabelKk = 'A+ · Official Verified';
    } else if (overallScore >= 78 && !hasCheatingRedFlag) {
      grade = 'A';
      tier = 'verified_production';
      tierLabelRu = 'A · Verified Production';
      tierLabelKk = 'A · Verified Production';
    } else if (overallScore >= RGS3_MIN_PASS_SCORE) {
      grade = 'B';
      tier = 'standard_pool';
      tierLabelRu = 'B · Standard / Pool Tier';
      tierLabelKk = 'B · Standard / Pool Tier';
    } else {
      grade = 'C';
      tier = 'below_threshold';
      tierLabelRu = 'C · Ниже порога';
      tierLabelKk = 'C · Шектен төмен';
    }
  }

  return {
    standard: RGS3_VERSION,
    overallScore,
    grade,
    tier,
    tierLabelRu,
    tierLabelKk,
    pillars,
    badges,
    cacheMode,
    testedFamilies: famList.map(f => f.family),
    passingFamilies: passingFams.map(f => f.family),
    incrementalRun: famList.length === 1,
    avgTtftMs,
    avgTokPerSec,
    avgCacheHitPct,
    avgIqPassRatePct,
    claudeLiveSigned,
    gptEncryptedReasoning,
    prefixNotes,
    cheatingFlags,
    flags: allFlags,
    insufficientCredit,
  };
}

export function parseFamilyFilter(raw) {
  if (!raw) return [...ALL_FAMILIES];
  const arr = Array.isArray(raw) ? raw : String(raw).split(',');
  const picked = [...new Set(arr.map(x => String(x || '').trim().toLowerCase()).filter(x => ALL_FAMILIES.includes(x)))];
  return picked.length ? picked : [...ALL_FAMILIES];
}

export async function runRgs3Audit({
  baseUrl,
  apiKey,
  modelHints = {},
  familiesFilter = null,
  pauseMs = 800,
  onProgress,
  fetchImpl = fetch,
}) {
  const startedAt = new Date().toISOString();
  const report = s => { try { if (typeof onProgress === 'function') onProgress(s); } catch {} };
  const activeFamilies = parseFamilyFilter(familiesFilter);

  report('Discovering models via GET /v1/models...');
  const discovery = await discoverModels({ baseUrl, apiKey, modelHints, fetchImpl });

  const families = {};
  const plan = [
    ['claude', probeClaudeFamilyV3],
    ['gpt', probeGptFamilyV3],
    ['gemini', probeGeminiFamilyV3],
    ['deepseek', probeDeepSeekFamilyV3],
  ];

  for (const [fam, fn] of plan) {
    if (!activeFamilies.includes(fam)) {
      families[fam] = { family: fam, model: null, tested: false, skipped: true, passed: false, score: null, flags: [], checks: {} };
      continue;
    }
    const model = discovery.picked?.[fam];
    if (!model) {
      families[fam] = { family: fam, model: null, tested: false, passed: false, score: null, flags: [], checks: {} };
      continue;
    }
    report(`Probing ${fam} (${model}) [RGS-3.0]...`);
    const extra = fam === 'claude' ? { opusModel: discovery.picked?.claudeOpus, fableModel: discovery.picked?.claudeFable } : {};
    families[fam] = await fn({
      baseUrl,
      apiKey,
      model,
      ...extra,
      pauseMs: fam === 'deepseek' ? Math.max(pauseMs, 1000) : pauseMs,
      fetchImpl,
    });
  }

  const verdict = computeRgs3Verdict({ families, discovery });
  return {
    standard: RGS3_VERSION,
    cliVersion: CLI_VERSION,
    startedAt,
    finishedAt: new Date().toISOString(),
    baseUrl: normalizeBaseUrl(baseUrl),
    familiesFilter: activeFamilies,
    discovery: {
      ok: discovery.ok,
      totalModels: discovery.totalModels || 0,
      exposesPublicPricing: Boolean(discovery.exposesPublicPricing),
      picked: discovery.picked,
    },
    families,
    verdict,
  };
}

/* ========================= 1-CLICK ANONYMIZED CROWD REPORT ========================= */

function isLocalOrPrivateHost(host) {
  const h = String(host || '').toLowerCase().trim();
  return !h || h === 'localhost' || /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|::1|\[::1\])/.test(h) || h.endsWith('.local') || h.endsWith('.internal');
}

export function sanitizeRgs3CrowdPayload(report, { region = '', cliVersion = CLI_VERSION } = {}) {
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
  for (const fam of ALL_FAMILIES) {
    const f = report?.families?.[fam];
    if (!f || !f.tested) continue;
    const compactChecks = {};
    for (const [ck, cv] of Object.entries(f.checks || {})) {
      if (!cv || typeof cv !== 'object') continue;
      compactChecks[ck] = {
        status: String(cv.status || ''),
        ...(typeof cv.hitRatePct === 'number' ? { hitRatePct: cv.hitRatePct } : {}),
        ...(typeof cv.warm1HitPct === 'number' ? { warm1HitPct: cv.warm1HitPct } : {}),
        ...(typeof cv.warm2HitPct === 'number' ? { warm2HitPct: cv.warm2HitPct } : {}),
        ...(typeof cv.cacheMode === 'string' ? { cacheMode: cv.cacheMode } : {}),
        ...(typeof cv.totalInput === 'number' ? { totalInput: cv.totalInput } : {}),
        ...(typeof cv.cacheRead === 'number' ? { cacheRead: cv.cacheRead } : {}),
        ...(typeof cv.cachedPct === 'number' ? { cachedPct: cv.cachedPct } : {}),
        ...(typeof cv.classification === 'string' ? { classification: cv.classification } : {}),
        ...(typeof cv.confirmedShots === 'number' ? { confirmedShots: cv.confirmedShots } : {}),
        ...(typeof cv.passedCount === 'number' ? { passedCount: cv.passedCount, total: cv.total } : {}),
        ...(typeof cv.encLen === 'number' ? { encLen: cv.encLen } : {}),
        ...(typeof cv.ttftMs === 'number' ? { ttftMs: cv.ttftMs } : {}),
        ...(typeof cv.tokPerSec === 'number' ? { tokPerSec: cv.tokPerSec } : {}),
        ...(typeof cv.ratio === 'number' ? { ratio: cv.ratio } : {}),
        ...(typeof cv.verdict === 'string' ? { verdict: cv.verdict.slice(0, 48) } : {}),
      };
    }
    const p = f.pillars && typeof f.pillars === 'object'
      ? {
          authenticity: Math.min(35, Math.max(0, Math.round(Number(f.pillars.authenticity) || 0))),
          protocol: Math.min(30, Math.max(0, Math.round(Number(f.pillars.protocol) || 0))),
          speed: Math.min(20, Math.max(0, Math.round(Number(f.pillars.speed) || 0))),
          cache: Math.min(15, Math.max(0, Math.round(Number(f.pillars.cache) || 0))),
        }
      : null;

    familiesOut[fam] = {
      family: fam,
      model: String(f.model || '').slice(0, 100),
      returnedModel: String(f.returnedModel || '').slice(0, 100),
      tested: true,
      passed: Boolean(f.passed),
      score: Math.min(100, Math.max(0, Math.round(Number(f.score) || 0))),
      ...(p ? { pillars: p } : {}),
      ttftMs: typeof f.ttftMs === 'number' ? Math.round(f.ttftMs) : null,
      tokPerSec: typeof f.tokPerSec === 'number' ? Number(f.tokPerSec.toFixed(1)) : null,
      cacheHitPct: typeof f.cacheHitPct === 'number' ? Number(f.cacheHitPct.toFixed(1)) : 0,
      cacheMode: String(f.cacheMode || 'none').slice(0, 16),
      iqPassRatePct: typeof f.iqPassRatePct === 'number' ? Math.round(f.iqPassRatePct) : null,
      prefixClassification: String(f.prefixClassification || ''),
      prefixTokens: typeof f.prefixTokens === 'number' ? Math.round(f.prefixTokens) : 0,
      gptEncryptedReasoning: Boolean(f.gptEncryptedReasoning),
      flags: Array.isArray(f.flags) ? f.flags.map(x => String(x).slice(0, 64)).slice(0, 12) : [],
      checks: compactChecks,
    };
  }

  return {
    standard: String(report?.standard || RGS3_VERSION).slice(0, 24),
    cli_version: String(cliVersion || CLI_VERSION).slice(0, 24),
    gateway_host: gatewayHost,
    base_url: cleanOrigin.slice(0, 200),
    region: String(region || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 24),
    exposes_public_pricing: Boolean(report?.discovery?.exposesPublicPricing),
    families: familiesOut,
    verdict: {
      overallScore: Number(report?.verdict?.overallScore || 0),
      grade: String(report?.verdict?.grade || 'F').slice(0, 8),
      pillars: report?.verdict?.pillars || null,
      badges: Array.isArray(report?.verdict?.badges) ? report.verdict.badges.slice(0, 8) : [],
      cacheMode: String(report?.verdict?.cacheMode || 'none').slice(0, 16),
      claudeLiveSigned: report?.verdict?.claudeLiveSigned ?? null,
      gptEncryptedReasoning: report?.verdict?.gptEncryptedReasoning ?? null,
      avgCacheHitPct: Number(report?.verdict?.avgCacheHitPct || 0),
      avgTtftMs: typeof report?.verdict?.avgTtftMs === 'number' ? Math.round(report.verdict.avgTtftMs) : null,
      avgTokPerSec: typeof report?.verdict?.avgTokPerSec === 'number' ? Number(report.verdict.avgTokPerSec.toFixed(1)) : null,
      avgIqPassRatePct: typeof report?.verdict?.avgIqPassRatePct === 'number' ? Math.round(report.verdict.avgIqPassRatePct) : null,
      flags: Array.isArray(report?.verdict?.flags) ? report.verdict.flags.map(x => String(x).slice(0, 64)).slice(0, 16) : [],
    },
  };
}

export async function submitRgs3CrowdReport(
  report,
  { endpoint = DEFAULT_CROWD_REPORT_URL, region = '', cliVersion = CLI_VERSION, fetchImpl = fetch } = {},
) {
  const payload = sanitizeRgs3CrowdPayload(report, { region, cliVersion });
  if (!payload || Object.keys(payload.families).length === 0) {
    return { ok: false, error: 'INVALID_OR_PRIVATE_GATEWAY' };
  }
  try {
    const res = await fetchImpl(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': `llm-gateway-audit/${cliVersion} (${RGS3_VERSION})`,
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
      url: json.url || 'https://rullm.org/audit/#rgs3-crowd',
      serverVerdict: json.verdict || null,
    };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'NETWORK_ERROR' };
  }
}

/* ========================= MARKDOWN REPORT FORMATTER ========================= */

export function formatRgs3MarkdownReport(report) {
  const v = report.verdict;
  const p = v.pillars || {};
  const badgeStr = v.badges?.length ? v.badges.map(b => `\`${b}\``).join(' · ') : '—';
  const lines = [
    `# RGS-3.0 Gateway Audit Report`,
    '',
    `- **Gateway**: \`${report.baseUrl}\``,
    `- **Overall Score**: **${v.overallScore} / 100 (${v.grade} · ${v.tier})**${v.incrementalRun ? ' _(single-family incremental run)_' : ''}`,
    `- **4-Pillar Breakdown**: Authenticity **${p.authenticity ?? '—'}/35** · Protocol **${p.protocol ?? '—'}/30** · Speed **${p.speed ?? '—'}/20** · Cache **${p.cache ?? '—'}/15**`,
    `- **Verified Badges**: ${badgeStr}`,
    `- **Cache Topology**: **${v.cacheMode}** (Avg Peak Hit: ${v.avgCacheHitPct}%)`,
    `- **Speed Telemetry**: Avg TTFT **${v.avgTtftMs ?? 'n/a'} ms** · Avg Throughput **${v.avgTokPerSec ?? 'n/a'} tok/s**`,
    `- **Dynamic Anti-Downgrade IQ (3-task)**: **${v.avgIqPassRatePct ?? 'n/a'}%**`,
    `- **Timestamp**: ${report.finishedAt}`,
    '',
    '| Family | Model | Total | Auth /35 | Proto /30 | Speed /20 | Cache /15 | Mode | TTFT / tok/s |',
    '|---|---|---:|---:|---:|---:|---:|---|---:|',
  ];

  for (const fam of ALL_FAMILIES) {
    const f = report.families?.[fam];
    if (!f?.tested) {
      lines.push(`| ${fam} | — | — | — | — | — | — | — | — |`);
      continue;
    }
    const fp = f.pillars || {};
    const speedCell = `${f.ttftMs ?? '—'} ms / ${f.tokPerSec ?? '—'} t/s`;
    lines.push(
      `| **${fam}** | \`${f.model}\` | **${f.score}/100** | ${fp.authenticity ?? '—'} | ${fp.protocol ?? '—'} | ${fp.speed ?? '—'} | ${fp.cache ?? '—'} | ${f.cacheMode || 'none'} (${f.cacheHitPct ?? 0}%) | ${speedCell} |`,
    );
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
      lines.push(`- **${n.family}**: ${n.detail} (disclosed transparently; −2 pt adjustment, NO cheating red flag).`);
    }
  }

  if (v.cheatingFlags?.length) {
    lines.push('', `**Cheating Red Flags (score capped ≤ 72)**: \`${v.cheatingFlags.join('`, `')}\``);
  }
  const infoFlags = (v.flags || []).filter(fl => !CHEATING_RED_FLAGS.has(fl));
  if (infoFlags.length) {
    lines.push('', `**Operational Warnings**: \`${infoFlags.join('`, `')}\``);
  }

  lines.push(
    '',
    '---',
    '> Share this anonymized report to RULLM.ORG with `--report` (API key is NEVER transmitted) · Standard: **[RULLM.ORG/methodology/#rgs3](https://rullm.org/methodology/#rgs3)** · Live Crowd Radar: **[RULLM.ORG/audit/#rgs3-crowd](https://rullm.org/audit/#rgs3-crowd)**',
  );
  return lines.join('\n');
}
