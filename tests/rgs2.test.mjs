import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDynamicIqTasks,
  classifyPromptPrefix,
  formatRgs2MarkdownReport,
  runRgs2Audit,
  sanitizeRgs2CrowdPayload,
  submitRgs2CrowdReport,
} from '../src/rgs2.mjs';

function solveDynamicPrompt(text) {
  const s = String(text || '');
  // Cognitive trap math variant: total, diff, tax
  const mTrap = s.match(/together cost exactly (\d+) EUR[\s\S]*?costs (\d+) EUR more[\s\S]*?flat (\d+) EUR recycling/i);
  if (mTrap) {
    const total = Number(mTrap[1]);
    const diff = Number(mTrap[2]);
    const tax = Number(mTrap[3]);
    return String((total - diff) / 2 + tax);
  }
  // Ledger state tracking variant
  const mLed = s.match(/Alpha starts with (\d+), Beta with (\d+), Gamma with (\d+)[\s\S]*?move (\d+) boxes from Alpha to Beta[\s\S]*?move (\d+) boxes from Beta to Gamma[\s\S]*?deliver (\d+) new boxes to Alpha/i);
  if (mLed) {
    const [a0, b0, c0, m1, m2, addA] = mLed.slice(1).map(Number);
    return String((a0 - m1 + addA) + (c0 + m2) - (b0 + m1 - m2));
  }
  return null;
}

test('classifyPromptPrefix distinguishes CLEAN, UPSTREAM_CACHED_PREFIX, and HIDDEN_PROMPT_INJECTION', () => {
  const clean = classifyPromptPrefix({ totalInput: 16, cacheRead: 0 });
  assert.equal(clean.classification, 'CLEAN');
  assert.equal(clean.status, 'pass');
  assert.equal(clean.flag, null);

  const cached = classifyPromptPrefix({ totalInput: 816, cacheRead: 816 });
  assert.equal(cached.classification, 'UPSTREAM_CACHED_PREFIX');
  assert.equal(cached.status, 'warn');
  assert.equal(cached.flag, null);
  assert.equal(cached.cachedPct, 100);

  const injected = classifyPromptPrefix({ totalInput: 450, cacheRead: 0 });
  assert.equal(injected.classification, 'HIDDEN_PROMPT_INJECTION');
  assert.equal(injected.status, 'fail');
  assert.equal(injected.flag, 'HIDDEN_PROMPT_INJECTION');
});

test('buildDynamicIqTasks produces fresh randomized tasks each call', () => {
  const t1 = buildDynamicIqTasks();
  const t2 = buildDynamicIqTasks();
  assert.equal(t1.length, 2);
  assert.equal(solveDynamicPrompt(t1[0].prompt), t1[0].expected);
  assert.equal(solveDynamicPrompt(t1[1].prompt), t1[1].expected);
  assert.equal(solveDynamicPrompt(t2[0].prompt), t2[0].expected);
});

test('RGS-2.0 awards A+ with Claude Live-Signed, GPT Encrypted Reasoning, Dynamic IQ, and transparent Gemini cached prefix (94/100)', async () => {
  const seenCache = new Set();
  const validSigs = new Set();

  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.endsWith('/v1/models')) {
      return new Response(
        JSON.stringify({
          data: [
            { id: 'claude-opus-5-6', pricing: { prompt: '0.000001', completion: '0.000005' } },
            { id: 'claude-fable-5-2', pricing: { prompt: '0.000001', completion: '0.000005' } },
            { id: 'gpt-6.3-astra', pricing: { prompt: '0.0000005', completion: '0.000002' } },
            { id: 'gemini-4-hydrogen', pricing: { prompt: '0.0000002', completion: '0.000001' } },
            { id: 'deepseek-v4-1-flash', pricing: { prompt: '0.0000001', completion: '0.0000003' } },
          ],
        }),
        { status: 200 },
      );
    }
    const body = JSON.parse(init.body || '{}');
    if (body.stream) {
      const s = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('data: {"choices":[{"delta":{"content":"OK"}}]}\n\n')); c.close(); } });
      return new Response(s, { status: 200 });
    }
    if (u.endsWith('/v1/messages')) {
      if (body.thinking) {
        const msgs = body.messages || [];
        const asst = msgs.find(m => m.role === 'assistant');
        if (asst) {
          const tb = asst.content.find(b => b.type === 'thinking');
          if (!tb || !validSigs.has(tb.signature)) {
            return new Response(JSON.stringify({ error: { type: 'invalid_request_error', message: 'Invalid `signature` in `thinking` block' } }), { status: 400 });
          }
          assert.equal(body.output_config?.effort, 'medium', 'Turn 2 must use medium effort');
          const m1 = String(msgs[0].content).match(/(\d+)\s*\*\s*(\d+)/);
          const m2 = String(msgs[2].content).match(/add (\d+).*multiply the sum by (\d+)/i);
          const ans = String((Number(m1[1]) * Number(m1[2]) + Number(m2[1])) * Number(m2[2]));
          const sig2 = `CAQS_T2_${Math.random().toString(36).slice(2)}_${'Z'.repeat(56)}`;
          validSigs.add(sig2);
          return new Response(JSON.stringify({ model: body.model, content: [{ type: 'thinking', thinking: 'step2', signature: sig2 }, { type: 'text', text: ans }], usage: { input_tokens: 70, output_tokens: 30 } }), { status: 200 });
        }
        const m1 = String(msgs[0].content).match(/(\d+)\s*\*\s*(\d+)/);
        const prod = String(Number(m1[1]) * Number(m1[2]));
        const sig1 = `CAQS_T1_${Math.random().toString(36).slice(2)}_${'Y'.repeat(56)}`;
        validSigs.add(sig1);
        return new Response(JSON.stringify({ model: body.model, content: [{ type: 'thinking', thinking: 'step1', signature: sig1 }, { type: 'text', text: prod }], usage: { input_tokens: 30, output_tokens: 40 } }), { status: 200 });
      }
      if (body.tools) {
        return new Response(JSON.stringify({ model: body.model, content: [{ type: 'tool_use', id: 't1', name: 'get_fx_rate', input: { pair: 'USD/RUB' } }], usage: { input_tokens: 40, output_tokens: 15 } }), { status: 200 });
      }
      const userTxt = String(body.messages?.[body.messages.length - 1]?.content || '');
      const iqAns = solveDynamicPrompt(userTxt);
      if (iqAns) {
        return new Response(JSON.stringify({ model: body.model, content: [{ type: 'text', text: iqAns }], usage: { input_tokens: 55, output_tokens: 10 } }), { status: 200 });
      }
      const sysStr = Array.isArray(body.system) ? body.system[0]?.text || '' : '';
      const warm = sysStr && seenCache.has(sysStr.slice(0, 40));
      if (sysStr) seenCache.add(sysStr.slice(0, 40));
      return new Response(JSON.stringify({ model: body.model, content: [{ type: 'text', text: 'OK' }], usage: sysStr ? (warm ? { input_tokens: 15, cache_read_input_tokens: 2100, output_tokens: 3 } : { input_tokens: 15, cache_creation_input_tokens: 2100, output_tokens: 3 }) : { input_tokens: 16, output_tokens: 2 } }), { status: 200 });
    }
    if (u.endsWith('/v1/responses')) {
      if (Array.isArray(body.include) && body.include.includes('reasoning.encrypted_content')) {
        const inp = String(body.input || '');
        const m2 = inp.match(/\((\d+)\s*\*\s*(\d+)\)\s*\+\s*\((\d+)\s*\*\s*(\d+)\)/);
        const m1 = inp.match(/(\d+)\s*\*\s*(\d+)/);
        const ans = m2 ? String(Number(m2[1]) * Number(m2[2]) + Number(m2[3]) * Number(m2[4])) : m1 ? String(Number(m1[1]) * Number(m1[2])) : '0';
        return new Response(
          JSON.stringify({
            model: body.model,
            output: [
              { type: 'reasoning', id: 'rs_1', encrypted_content: 'gAAAAAB_' + 'E'.repeat(240) },
              { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: ans }] },
            ],
            usage: { input_tokens: 18, output_tokens: 24 },
          }),
          { status: 200 },
        );
      }
      const key = body.prompt_cache_key || '';
      const warm = key && seenCache.has(key);
      if (key) seenCache.add(key);
      return new Response(JSON.stringify({ model: body.model, output_text: 'OK', usage: key ? { input_tokens: 2400, input_tokens_details: { cached_tokens: warm ? 2250 : 0 }, output_tokens: 4 } : { input_tokens: 9, output_tokens: 3 } }), { status: 200 });
    }

    const lastUser = body.messages?.[body.messages.length - 1];
    const userTxt = typeof lastUser?.content === 'string' ? lastUser.content : '';
    const iqAns = solveDynamicPrompt(userTxt);
    if (iqAns) {
      return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: iqAns } }], usage: { prompt_tokens: 58, completion_tokens: 12 } }), { status: 200 });
    }
    if (Array.isArray(lastUser?.content)) {
      return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: 'Image received' } }], usage: { prompt_tokens: 60, completion_tokens: 5 } }), { status: 200 });
    }
    if (body.tools) {
      return new Response(JSON.stringify({ model: body.model, choices: [{ message: { tool_calls: [{ id: 'tc1', type: 'function', function: { name: 'lookup_city_weather', arguments: '{"city":"Moscow"}' } }] } }], usage: { prompt_tokens: 35, completion_tokens: 12 } }), { status: 200 });
    }
    if (body.response_format?.type === 'json_schema') return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: '{"ok":true,"sum":42}' } }], usage: { prompt_tokens: 24, completion_tokens: 8 } }), { status: 200 });
    if (body.response_format?.type === 'json_object') return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: '{"status":"ok","family":"deepseek"}' } }], usage: { prompt_tokens: 24, completion_tokens: 8 } }), { status: 200 });
    const mul = userTxt.match(/(\d+)\s*\*\s*(\d+)/);
    if (mul) return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: String(Number(mul[1]) * Number(mul[2])), reasoning_content: 'ok' } }], usage: { prompt_tokens: 42, completion_tokens: 6 } }), { status: 200 });
    const sys = body.messages?.[0]?.role === 'system' ? String(body.messages[0].content) : '';
    const needle = sys.match(/СЕКРЕТНЫЙ_КОД_АУДИТА:\s*(RGS2-[A-Z0-9]+)/);
    const warm = sys && seenCache.has(sys.slice(0, 48));
    if (sys) seenCache.add(sys.slice(0, 48));
    // Simulate Gemini 816 cached upstream prefix on minimal "Reply strictly OK"
    if (!sys && /gemini/i.test(body.model || '')) {
      return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: 'OK' } }], usage: { prompt_tokens: 816, prompt_tokens_details: { cached_tokens: 816 }, completion_tokens: 1 } }), { status: 200 });
    }
    return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: needle ? needle[1] : 'OK' } }], usage: { prompt_tokens: sys ? 2200 : 9, prompt_cache_hit_tokens: warm ? 2050 : 0, completion_tokens: 4 } }), { status: 200 });
  };

  const report = await runRgs2Audit({ baseUrl: 'https://api.goodrelay.ru/v1', apiKey: 'sk-secret-never-leak', pauseMs: 0, fetchImpl: mockFetch });
  assert.equal(report.standard, 'RGS-2.0');
  assert.equal(report.verdict.grade, 'A+');
  assert.equal(report.verdict.claudeLiveSigned, true);
  assert.equal(report.verdict.gptEncryptedReasoning, true);
  assert.equal(report.verdict.avgIqPassRatePct, 100);
  assert.equal(report.families.claude.score, 100);
  assert.equal(report.families.gpt.score, 100);
  assert.equal(report.families.deepseek.score, 100);
  // Gemini gets transparent UPSTREAM_CACHED_PREFIX (9/15 for prefix, 8/20 for non-digit mock OCR = 82, no red flag!)
  assert.equal(report.families.gemini.prefixClassification, 'UPSTREAM_CACHED_PREFIX');
  assert.equal(report.verdict.flags.includes('HIDDEN_PROMPT_INJECTION'), false);
  assert.equal(report.verdict.prefixNotes.length, 1);
  assert.equal(report.verdict.prefixNotes[0].family, 'gemini');

  const md = formatRgs2MarkdownReport(report);
  assert.match(md, /RGS-2\.0 Gateway Audit Report/);
  assert.match(md, /Prompt Prefix Transparency Notes/);

  // Test 1-click anonymized crowd upload sanitizer (must NEVER leak secret key)
  let uploadedBody = null;
  const uploadRes = await submitRgs2CrowdReport(report, {
    region: 'RU-MSK',
    fetchImpl: async (_u, init) => {
      uploadedBody = init.body;
      return new Response(JSON.stringify({ ok: true, id: 77, url: 'https://rullm.org/audit/#rgs2-crowd' }), { status: 200 });
    },
  });
  assert.equal(uploadRes.ok, true);
  assert.equal(uploadRes.id, 77);
  assert.ok(uploadedBody && !uploadedBody.includes('sk-secret-never-leak'));
  const parsedUp = JSON.parse(uploadedBody);
  assert.equal(parsedUp.gateway_host, 'api.goodrelay.ru');
  assert.equal(parsedUp.standard, 'RGS-2.0');
  assert.equal(parsedUp.families.gemini.prefixClassification, 'UPSTREAM_CACHED_PREFIX');
});

test('RGS-2.0 flags INTELLIGENCE_DEGRADED and blocks A+ when model fails dynamic IQ variants', async () => {
  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.endsWith('/v1/models')) return new Response(JSON.stringify({ data: [{ id: 'gpt-6.3-astra' }, { id: 'deepseek-v4-1-flash' }] }), { status: 200 });
    const body = JSON.parse(init.body || '{}');
    if (body.stream) return new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('data: {"choices":[{"delta":{"content":"OK"}}]}\n\n')); c.close(); } }), { status: 200 });
    if (u.endsWith('/v1/responses')) return new Response(JSON.stringify({ model: body.model, output_text: '999999', usage: { input_tokens: 2400, input_tokens_details: { cached_tokens: 2100 }, output_tokens: 4 } }), { status: 200 });
    return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: '999999' } }], usage: { prompt_tokens: 14, prompt_cache_hit_tokens: 0, completion_tokens: 3 } }), { status: 200 });
  };
  const rep = await runRgs2Audit({ baseUrl: 'https://api.downgraded.ru/v1', apiKey: 'sk-d', pauseMs: 0, fetchImpl: mockFetch });
  assert.ok(rep.verdict.flags.includes('INTELLIGENCE_DEGRADED'));
  assert.ok(rep.verdict.overallScore <= 74);
  assert.notEqual(rep.verdict.grade, 'A+');
});

test('sanitizeRgs2CrowdPayload blocks localhost and private IP hosts', () => {
  assert.equal(sanitizeRgs2CrowdPayload({ baseUrl: 'http://127.0.0.1:3000/v1', families: { gpt: { tested: true, score: 90 } } }), null);
  assert.equal(sanitizeRgs2CrowdPayload({ baseUrl: 'https://localhost/v1', families: { gpt: { tested: true, score: 90 } } }), null);
});
