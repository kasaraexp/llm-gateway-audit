import crypto from 'node:crypto';

export const RU_SPEC_BLOCK =
  'Техническая спецификация платёжного микросервиса (Python 3.12, FastAPI, PostgreSQL): ' +
  '1. Проверять HMAC-SHA256 подпись вебхука через hmac.compare_digest без утечки по времени. ' +
  '2. Все списания баланса проводить строго в одной SERIALIZABLE транзакции с ключом идемпотентности. ' +
  '3. Повторные события с тем же event_id возвращать со статусом 200 OK без дублирования операций. ' +
  '4. Таймаут внешнего шлюза 12 секунд, экспоненциальный бэкофф с джиттером, максимум 3 попытки. ' +
  '5. Персональные данные (email, телефон, ИНН, номер счёта) маскировать до записи в журнал аудита.\n';

export function buildRussianPayload(repeats = 20, nonce = '') {
  const prefix = nonce ? `[AUDIT-${nonce}] ` : '';
  return (prefix + RU_SPEC_BLOCK).repeat(repeats);
}

export function normalizeBaseUrl(baseUrl) {
  return String(baseUrl || '').trim().replace(/\/+$/, '');
}

export function resolveEndpoint(baseUrl, protocol) {
  const clean = normalizeBaseUrl(baseUrl);
  const hasV1 = /\/v1$/i.test(clean);
  if (protocol === 'anthropic') return hasV1 ? `${clean}/messages` : `${clean}/v1/messages`;
  if (protocol === 'responses') return hasV1 ? `${clean}/responses` : `${clean}/v1/responses`;
  return hasV1 ? `${clean}/chat/completions` : `${clean}/v1/chat/completions`;
}

export function buildHeaders(apiKey, protocol) {
  const headers = { 'content-type': 'application/json' };
  if (protocol === 'anthropic') {
    headers['x-api-key'] = apiKey;
    headers['anthropic-version'] = '2023-06-01';
  } else {
    headers['authorization'] = `Bearer ${apiKey}`;
  }
  return headers;
}

export function buildRequestBody({ protocol, model, systemText, userText, maxTokens = 24, cacheKey, stream = false }) {
  if (protocol === 'anthropic') {
    return {
      model,
      max_tokens: maxTokens,
      ...(stream ? { stream: true } : {}),
      ...(systemText
        ? { system: [{ type: 'text', text: systemText, cache_control: { type: 'ephemeral' } }] }
        : {}),
      messages: [{ role: 'user', content: userText }],
    };
  }
  if (protocol === 'responses') {
    return {
      model,
      max_output_tokens: Math.max(16, maxTokens),
      ...(stream ? { stream: true } : {}),
      ...(systemText ? { instructions: systemText } : {}),
      ...(cacheKey ? { prompt_cache_key: cacheKey } : {}),
      input: userText,
    };
  }
  const messages = [];
  if (systemText) messages.push({ role: 'system', content: systemText });
  messages.push({ role: 'user', content: userText });
  return {
    model,
    max_tokens: maxTokens,
    ...(stream ? { stream: true } : {}),
    messages,
  };
}

export function parseUsage(body, protocol) {
  const u = body?.usage || {};
  if (protocol === 'anthropic') {
    const uncached = Number(u.input_tokens || 0);
    const cacheWrite = Number(u.cache_creation_input_tokens || 0);
    const cacheRead = Number(u.cache_read_input_tokens || 0);
    const totalInput = uncached + cacheWrite + cacheRead;
    return {
      returnedModel: body?.model || null,
      totalInput,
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

async function postJson(url, headers, payload, timeoutMs = 45000, fetchImpl = fetch) {
  const raw = JSON.stringify(payload);
  const bytesSent = Buffer.byteLength(raw, 'utf8');
  const t0 = performance.now();
  const res = await fetchImpl(url, {
    method: 'POST',
    headers,
    body: raw,
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await res.text();
  const ms = Math.round(performance.now() - t0);
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { ok: res.ok, status: res.status, ms, bytesSent, json, rawSnippet: text.slice(0, 260) };
}

export async function probeHiddenSystemPrompt({ baseUrl, apiKey, model, protocol, timeoutMs = 30000, fetchImpl = fetch }) {
  const url = resolveEndpoint(baseUrl, protocol);
  const headers = buildHeaders(apiKey, protocol);
  const payload = buildRequestBody({ protocol, model, userText: 'OK', maxTokens: 16 });
  const r = await postJson(url, headers, payload, timeoutMs, fetchImpl);
  if (!r.ok || !r.json) {
    return { ok: false, status: r.status, ms: r.ms, error: r.rawSnippet };
  }
  const usage = parseUsage(r.json, protocol);
  const suspiciousInjection = usage.totalInput > 80;
  return {
    ok: true,
    status: r.status,
    ms: r.ms,
    returnedModel: usage.returnedModel,
    totalInput: usage.totalInput,
    suspiciousInjection,
    verdict: suspiciousInjection ? 'WARN_HIDDEN_PROMPT' : 'CLEAN',
  };
}

export async function probePromptCache({
  baseUrl,
  apiKey,
  model,
  protocol,
  repeats = 24,
  pauseMs = 1200,
  timeoutMs = 60000,
  fetchImpl = fetch,
}) {
  const url = resolveEndpoint(baseUrl, protocol);
  const headers = buildHeaders(apiKey, protocol);
  const nonce = crypto.randomBytes(4).toString('hex');
  const systemText = buildRussianPayload(repeats, nonce);
  const cacheKey = `audit-${nonce}`;

  const payload = buildRequestBody({
    protocol,
    model,
    systemText,
    userText: 'Ответь строго словом OK',
    maxTokens: 16,
    cacheKey,
  });

  const cold = await postJson(url, headers, payload, timeoutMs, fetchImpl);
  if (!cold.ok || !cold.json) {
    return { ok: false, stage: 'cold', status: cold.status, ms: cold.ms, error: cold.rawSnippet };
  }
  if (pauseMs > 0) await new Promise(r => setTimeout(r, pauseMs));

  const warm = await postJson(url, headers, payload, timeoutMs, fetchImpl);
  if (!warm.ok || !warm.json) {
    return { ok: false, stage: 'warm', status: warm.status, ms: warm.ms, error: warm.rawSnippet };
  }

  const coldUsage = parseUsage(cold.json, protocol);
  const warmUsage = parseUsage(warm.json, protocol);
  const hitRatePct = warmUsage.totalInput > 0 ? Number(((warmUsage.cacheRead / warmUsage.totalInput) * 100).toFixed(1)) : 0;
  const cacheVerified = warmUsage.cacheRead > 0 && hitRatePct >= 50;

  return {
    ok: true,
    protocol,
    endpoint: url,
    requestedModel: model,
    returnedModel: warmUsage.returnedModel || coldUsage.returnedModel,
    coldMs: cold.ms,
    warmMs: warm.ms,
    cold: coldUsage,
    warm: warmUsage,
    hitRatePct,
    cacheVerified,
    verdict: cacheVerified ? 'CACHE_PASS' : 'CACHE_ZERO',
  };
}

export async function probeLargePayload16KB({
  baseUrl,
  apiKey,
  model,
  protocol,
  targetKb = 40,
  timeoutMs = 25000,
  fetchImpl = fetch,
}) {
  const url = resolveEndpoint(baseUrl, protocol);
  const headers = buildHeaders(apiKey, protocol);
  const blockBytes = Buffer.byteLength(RU_SPEC_BLOCK, 'utf8');
  const repeats = Math.max(10, Math.ceil((targetKb * 1024) / blockBytes));
  const payload = buildRequestBody({
    protocol,
    model,
    systemText: buildRussianPayload(repeats),
    userText: 'Reply strictly OK',
    maxTokens: 16,
    stream: true,
  });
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
      return { ok: false, status: res.status, bytesSent, ms: Math.round(performance.now() - t0), error: errText.slice(0, 220) };
    }
    const reader = res.body.getReader();
    let ttftMs = null;
    let bytesReceived = 0;
    let chunks = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (ttftMs === null) ttftMs = Math.round(performance.now() - t0);
      bytesReceived += value?.byteLength || 0;
      chunks += 1;
    }
    const totalMs = Math.round(performance.now() - t0);
    return {
      ok: true,
      status: res.status,
      bytesSent,
      bytesReceived,
      chunks,
      ttftMs: ttftMs ?? totalMs,
      totalMs,
      verdict: bytesReceived > 0 ? 'STREAM_OK' : 'EMPTY_STREAM',
    };
  } catch (err) {
    return {
      ok: false,
      bytesSent,
      ms: Math.round(performance.now() - t0),
      verdict: 'TIMEOUT_OR_16KB_STALL',
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function formatMarkdownReport(report) {
  const lines = [
    `# LLM Gateway Audit Report`,
    '',
    `- **Gateway**: \`${report.baseUrl}\``,
    `- **Protocol**: \`${report.protocol}\` (\`${report.endpoint}\`)`,
    `- **Requested / Returned Model**: \`${report.model}\` → \`${report.cache?.returnedModel || report.hiddenPrompt?.returnedModel || 'n/a'}\``,
    `- **Timestamp**: ${report.timestamp}`,
    '',
    '| Check | Result | Measured Details |',
    '|---|---|---|',
  ];

  if (report.hiddenPrompt) {
    const hp = report.hiddenPrompt;
    lines.push(
      `| Hidden System Prompt ("OK") | **${hp.verdict || 'ERR'}** | ${hp.ok ? `input_tokens=${hp.totalInput} (${hp.ms} ms)` : `HTTP ${hp.status}: ${hp.error}`} |`,
    );
  }

  if (report.cache) {
    const c = report.cache;
    lines.push(
      `| Prompt Caching (Cold → Warm) | **${c.verdict || 'ERR'}** | ${
        c.ok
          ? `hit=${c.hitRatePct}% (${c.warm.cacheRead}/${c.warm.totalInput}), latency ${c.coldMs}ms → ${c.warmMs}ms`
          : `HTTP ${c.status} (${c.stage}): ${c.error}`
      } |`,
    );
  }

  if (report.largePayload) {
    const lp = report.largePayload;
    lines.push(
      `| >16 KB Payload + SSE Stream | **${lp.verdict || 'ERR'}** | ${
        lp.ok
          ? `sent=${(lp.bytesSent / 1024).toFixed(1)} KB, recv=${lp.bytesReceived} B, TTFT=${lp.ttftMs}ms, total=${lp.totalMs}ms`
          : `sent=${(lp.bytesSent / 1024).toFixed(1)} KB, err=${lp.error}`
      } |`,
    );
  }

  lines.push(
    '',
    '---',
    '> Compare 18 RU/CIS AI API gateways & submit reproducible audit logs at **[RULLM.ORG/audit/](https://rullm.org/audit/)**. ',
  );
  return lines.join('\n');
}
