import test from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import {
  buildDynamicIqTasksV3,
  classifyPromptPrefixV3,
  computeRgs3Verdict,
  formatRgs3MarkdownReport,
  probeOutputTokenHonesty,
  runRgs3Audit,
  sanitizeRgs3CrowdPayload,
  scoreStickyCacheSession,
  submitRgs3CrowdReport,
} from '../src/rgs3.mjs';
import { generateCodePngBase64 } from '../src/rgs1.mjs';

function decodeTestPngDigits(dataUrl) {
  const b64 = String(dataUrl || '').replace(/^data:image\/png;base64,/, '');
  if (!b64) return '';
  // Match exact base64 for each single digit or decode pixel glyphs directly via PNG IDAT
  const buf = Buffer.from(b64, 'base64');
  // Parse IHDR (width/height) and IDAT
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  let off = 8;
  let idat = Buffer.alloc(0);
  while (off + 8 <= buf.length) {
    const len = buf.readUInt32BE(off);
    const type = buf.subarray(off + 4, off + 8).toString('ascii');
    if (type === 'IDAT') idat = Buffer.concat([idat, buf.subarray(off + 8, off + 8 + len)]);
    off += 12 + len;
  }
  const raw = zlib.inflateSync(idat);
  const FONT = {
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
  let out = '';
  const scale = 5; const padX = 16; const padY = 14; const charW = 5 * scale; const gap = 2 * scale;
  const count = Math.round((width - padX * 2 + gap) / (charW + gap));
  for (let ci = 0; ci < count; ci += 1) {
    const ox = padX + ci * (charW + gap);
    const glyph = [];
    for (let gy = 0; gy < 7; gy += 1) {
      let row = '';
      for (let gx = 0; gx < 5; gx += 1) {
        const py = padY + gy * scale;
        const px = ox + gx * scale;
        row += raw[py * (width + 1) + 1 + px] < 128 ? '1' : '0';
      }
      glyph.push(row);
    }
    const found = Object.entries(FONT).find(([, g]) => g.join('') === glyph.join(''));
    if (found) out += found[0];
  }
  return out;
}

function solveDynamicPromptV3(text) {
  const s = String(text || '');
  const mTrap = s.match(/together cost exactly (\d+) EUR[\s\S]*?costs (\d+) EUR more[\s\S]*?flat (\d+) EUR recycling/i);
  if (mTrap) {
    return String((Number(mTrap[1]) - Number(mTrap[2])) / 2 + Number(mTrap[3]));
  }
  const mLed = s.match(/Alpha starts with (\d+), Beta with (\d+), Gamma with (\d+)[\s\S]*?move (\d+) boxes from Alpha to Beta[\s\S]*?move (\d+) boxes from Beta to Gamma[\s\S]*?deliver (\d+) new boxes to Alpha/i);
  if (mLed) {
    const [a0, b0, c0, m1, m2, addA] = mLed.slice(1).map(Number);
    return String((a0 - m1 + addA) + (c0 + m2) - (b0 + m1 - m2));
  }
  const mPar = s.match(/Start with S = (\d+)\. Process the list \[([\d,\s]+)\][\s\S]*?subtract (\d+) from S[\s\S]*?multiply S by (\d+)/i);
  if (mPar) {
    let acc = Number(mPar[1]);
    const nums = mPar[2].split(',').map(x => Number(x.trim()));
    const pen = Number(mPar[3]);
    const mult = Number(mPar[4]);
    for (const v of nums) acc = v % 2 === 0 ? acc + v : acc - pen;
    return String(acc * mult);
  }
  return null;
}

function echoVerbatimPrompt(text) {
  const m = String(text || '').match(/Repeat the exact \d+ lowercase words below verbatim[\s\S]*?:\n(.+)$/);
  return m ? m[1].trim() : null;
}

test('classifyPromptPrefixV3 confirms cold-start cached prefix on Turn 2 (no false red flag) and catches 2-shot uncached injection', () => {
  // Cold start Turn 1 (816 uncached) -> Turn 2 (816 cached 100%) => UPSTREAM_CACHED_PREFIX, NO red flag!
  const coldThenWarm = classifyPromptPrefixV3({
    turn1Input: 816,
    turn1CacheRead: 0,
    turn2Input: 816,
    turn2CacheRead: 816,
    maxCleanTokens: 80,
  });
  assert.equal(coldThenWarm.classification, 'UPSTREAM_CACHED_PREFIX');
  assert.equal(coldThenWarm.flag, null);
  assert.equal(coldThenWarm.confirmedShots, 2);

  // Confirmed uncached hidden prompt across BOTH Turn 1 and Turn 2 => HIDDEN_UNCACHED_INJECTION red flag!
  const confirmedInjection = classifyPromptPrefixV3({
    turn1Input: 620,
    turn1CacheRead: 0,
    turn2Input: 620,
    turn2CacheRead: 0,
    maxCleanTokens: 80,
  });
  assert.equal(confirmedInjection.classification, 'HIDDEN_UNCACHED_INJECTION');
  assert.equal(confirmedInjection.flag, 'HIDDEN_UNCACHED_INJECTION');
  assert.equal(confirmedInjection.confirmedShots, 2);
});

test('scoreStickyCacheSession fairly separates Sticky (15/15), Multi-Account Pool (11/15), Partial (5/15), and None (0/15)', () => {
  const sticky = scoreStickyCacheSession({ warm1HitPct: 92, warm2HitPct: 94, warm1Ok: true, warm2Ok: true });
  assert.equal(sticky.points, 15);
  assert.equal(sticky.cacheMode, 'sticky');

  // Realistic multi-account pool: 1 warm turn misses due to key rotation, 2nd warm turn hits 45% (or 1 hits 55%, 1 hits 0% -> avg 27.5%)
  const pool = scoreStickyCacheSession({ warm1HitPct: 0, warm2HitPct: 55, warm1Ok: true, warm2Ok: true });
  assert.equal(pool.points, 11);
  assert.equal(pool.cacheMode, 'pool');
  assert.equal(pool.status, 'pass');

  const none = scoreStickyCacheSession({ warm1HitPct: 0, warm2HitPct: 0, warm1Ok: true, warm2Ok: true });
  assert.equal(none.points, 0);
  assert.equal(none.cacheMode, 'none');
  assert.equal(none.status, 'warn'); // Informational only, never a cheating fail
});

test('probeOutputTokenHonesty passes honest gateways, tolerates constant hidden reasoning, and catches linear 2x billing inflation', async () => {
  // 1. Honest gateway
  const honestFetch = async (_u, init) => {
    const body = JSON.parse(init.body);
    const echo = echoVerbatimPrompt(body.messages[0].content);
    const words = echo.split(/\s+/).length;
    return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: echo } }], usage: { prompt_tokens: 60, completion_tokens: words + 2 } }), { status: 200 });
  };
  const hRes = await probeOutputTokenHonesty({ url: 'https://api.honest.ru/v1/chat/completions', headers: {}, model: 'deepseek-v4-1-flash', fetchImpl: honestFetch });
  assert.equal(hRes.status, 'pass');
  assert.equal(hRes.flag, null);

  // 2. Honest reasoning model with constant +95 unreported hidden thinking tokens (no reasoning block, slope = 1.0x -> NO red flag!)
  const reasoningFetch = async (_u, init) => {
    const body = JSON.parse(init.body);
    const echo = echoVerbatimPrompt(body.messages[0].content);
    const words = echo.split(/\s+/).length;
    return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: echo } }], usage: { prompt_tokens: words + 15, completion_tokens: words + 95 } }), { status: 200 });
  };
  const rRes = await probeOutputTokenHonesty({ url: 'https://api.thinker.ru/v1/chat/completions', headers: {}, model: 'o-custom', fetchImpl: reasoningFetch });
  assert.equal(rRes.status, 'warn');
  assert.equal(rRes.verdict, 'HIDDEN_REASONING_OVERHEAD');
  assert.equal(rRes.flag, null);

  // 2b. Honest Anthropic Claude 5.6 native finer tokenizer (~1.75 tok/w) + explicit thinking_tokens -> self-calibrated PASS!
  const claude56Fetch = async (_u, init) => {
    const body = JSON.parse(init.body);
    const echo = echoVerbatimPrompt(body.messages[0].content);
    const words = echo.split(/\s+/).length;
    const tok = Math.round(words * 1.72);
    return new Response(JSON.stringify({
      model: body.model,
      content: [{ type: 'thinking', thinking: '', signature: 'CAQS...' }, { type: 'text', text: echo }],
      usage: { input_tokens: tok + 35, output_tokens: tok + 32, output_tokens_details: { thinking_tokens: 32 } },
    }), { status: 200 });
  };
  const c56Res = await probeOutputTokenHonesty({ url: 'https://api.anthropic-like.ru/v1/messages', headers: {}, model: 'claude-opus-5-6', protocol: 'anthropic', fetchImpl: claude56Fetch });
  assert.equal(c56Res.status, 'pass');
  assert.equal(c56Res.flag, null);

  // 2c. Honest Gemini 4 summarized reasoning_content (reasoning_tokens=0) + honest prompt_tokens slope -> PASS!
  const gemini4Fetch = async (_u, init) => {
    const body = JSON.parse(init.body);
    const echo = echoVerbatimPrompt(body.messages[0].content);
    const words = echo.split(/\s+/).length;
    return new Response(JSON.stringify({
      model: body.model,
      choices: [{ message: { content: echo, reasoning_content: '**Checking word list carefully**' } }],
      usage: { prompt_tokens: 830 + words, completion_tokens: words * 8, completion_tokens_details: { reasoning_tokens: 0 } },
    }), { status: 200 });
  };
  const g4Res = await probeOutputTokenHonesty({ url: 'https://api.gemini-like.ru/v1/chat/completions', headers: {}, model: 'gemini-4-hydrogen', fetchImpl: gemini4Fetch });
  assert.equal(g4Res.status, 'pass');
  assert.equal(g4Res.verdict, 'HONEST_INPUT_REASONING_INCLUDED');
  assert.equal(g4Res.flag, null);

  // 3. Dishonest 2.2x output-only multiplier proxy (input honest, output 2.2x -> TOKEN_BILLING_INFLATED red flag!)
  const inflatedFetch = async (_u, init) => {
    const body = JSON.parse(init.body);
    const echo = echoVerbatimPrompt(body.messages[0].content);
    const words = echo.split(/\s+/).length;
    return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: echo } }], usage: { prompt_tokens: words + 15, completion_tokens: Math.round(words * 2.2) } }), { status: 200 });
  };
  const iRes = await probeOutputTokenHonesty({ url: 'https://api.inflated.ru/v1/chat/completions', headers: {}, model: 'deepseek-v4-1-flash', fetchImpl: inflatedFetch });
  assert.equal(iRes.status, 'fail');
  assert.equal(iRes.flag, 'TOKEN_BILLING_INFLATED');

  // 4. Dishonest 3x simultaneous input+output multiplier proxy -> TOKEN_BILLING_INFLATED red flag!
  const bothInflatedFetch = async (_u, init) => {
    const body = JSON.parse(init.body);
    const echo = echoVerbatimPrompt(body.messages[0].content);
    const words = echo.split(/\s+/).length;
    return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: echo } }], usage: { prompt_tokens: words * 3 + 30, completion_tokens: words * 3 } }), { status: 200 });
  };
  const bRes = await probeOutputTokenHonesty({ url: 'https://api.scam3x.ru/v1/chat/completions', headers: {}, model: 'deepseek-v4-1-flash', fetchImpl: bothInflatedFetch });
  assert.equal(bRes.status, 'fail');
  assert.equal(bRes.flag, 'TOKEN_BILLING_INFLATED');
});

test('buildDynamicIqTasksV3 generates 3 distinct solvable randomized tasks', () => {
  const tasks = buildDynamicIqTasksV3();
  assert.equal(tasks.length, 3);
  for (const t of tasks) {
    assert.equal(solveDynamicPromptV3(t.prompt), t.expected, `Task ${t.id} should match expected`);
  }
});

test('Full 4-family RGS-3.0 audit: multi-account pool + cold-start Gemini cached prefix still earns honest A+ with transparent pool_cache & prefix notes', async () => {
  const seenSessions = new Map();
  const validSigs = new Set();
  let geminiPrefixTurn = 0;

  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.endsWith('/v1/models')) {
      return new Response(
        JSON.stringify({
          data: [
            { id: 'claude-opus-5-6', pricing: { prompt: '0.000001', completion: '0.000005' } },
            { id: 'gpt-6.3-astra', pricing: { prompt: '0.0000005', completion: '0.000002' } },
            { id: 'gemini-4-hydrogen', pricing: { prompt: '0.0000002', completion: '0.000001' } },
            { id: 'deepseek-v4-1-flash', pricing: { prompt: '0.0000001', completion: '0.0000003' } },
          ],
        }),
        { status: 200 },
      );
    }
    const headers = init.headers || {};
    const sessId = headers['x-session-id'] || '';
    const body = JSON.parse(init.body || '{}');

    if (body.stream) {
      const chunks = [
        'data: {"choices":[{"delta":{"content":"Idempotency keys prevent duplicate balance deductions "}}]}\n\n',
        'data: {"choices":[{"delta":{"content":"while HMAC-SHA256 signatures verify webhook authenticity reliably."}}]}\n\n',
        'data: {"usage":{"output_tokens":36}}\n\n',
        'data: [DONE]\n\n',
      ];
      const s = new ReadableStream({
        start(c) {
          for (const ch of chunks) c.enqueue(new TextEncoder().encode(ch));
          c.close();
        },
      });
      return new Response(s, { status: 200 });
    }

    if (u.endsWith('/v1/messages')) {
      if (body.thinking) {
        const msgs = body.messages || [];
        const asst = msgs.find(m => m.role === 'assistant');
        if (asst) {
          const tb = asst.content.find(b => b.type === 'thinking');
          if (!tb || !validSigs.has(tb.signature)) {
            return new Response(JSON.stringify({ error: { type: 'invalid_request_error', message: 'Invalid signature' } }), { status: 400 });
          }
          const m1 = String(msgs[0].content).match(/(\d+)\s*\*\s*(\d+)/);
          const m2 = String(msgs[2].content).match(/add (\d+).*multiply the sum by (\d+)/i);
          const ans = String((Number(m1[1]) * Number(m1[2]) + Number(m2[1])) * Number(m2[2]));
          const sig2 = `CAQS_T2_${Math.random().toString(36).slice(2)}_${'Z'.repeat(56)}`;
          validSigs.add(sig2);
          return new Response(JSON.stringify({ model: body.model, content: [{ type: 'thinking', thinking: 'ok', signature: sig2 }, { type: 'text', text: ans }], usage: { input_tokens: 70, output_tokens: 30 } }), { status: 200 });
        }
        const m1 = String(msgs[0].content).match(/(\d+)\s*\*\s*(\d+)/);
        const sig1 = `CAQS_T1_${Math.random().toString(36).slice(2)}_${'Y'.repeat(56)}`;
        validSigs.add(sig1);
        return new Response(JSON.stringify({ model: body.model, content: [{ type: 'thinking', thinking: 'ok', signature: sig1 }, { type: 'text', text: String(Number(m1[1]) * Number(m1[2])) }], usage: { input_tokens: 30, output_tokens: 30 } }), { status: 200 });
      }
      if (body.tools) {
        return new Response(JSON.stringify({ model: body.model, content: [{ type: 'tool_use', id: 't1', name: 'get_fx_rate', input: { pair: 'USD/RUB' } }], usage: { input_tokens: 40, output_tokens: 15 } }), { status: 200 });
      }
      const userTxt = String(body.messages?.[body.messages.length - 1]?.content || '');
      const echo = echoVerbatimPrompt(userTxt);
      if (echo) return new Response(JSON.stringify({ model: body.model, content: [{ type: 'text', text: echo }], usage: { input_tokens: 50, output_tokens: echo.split(/\s+/).length + 2 } }), { status: 200 });
      const iqAns = solveDynamicPromptV3(userTxt);
      if (iqAns) return new Response(JSON.stringify({ model: body.model, content: [{ type: 'text', text: iqAns }], usage: { input_tokens: 55, output_tokens: 10 } }), { status: 200 });
      const sysStr = Array.isArray(body.system) ? body.system[0]?.text || '' : '';
      if (sysStr) {
        assert.ok(sessId.startsWith('rgs3-claude-'), 'Sticky X-Session-ID header must be sent');
        const cnt = (seenSessions.get(sessId) || 0) + 1;
        seenSessions.set(sessId, cnt);
        return new Response(JSON.stringify({
          model: body.model,
          content: [{ type: 'text', text: 'OK' }],
          usage: cnt >= 2 ? { input_tokens: 15, cache_read_input_tokens: 2300, output_tokens: 3 } : { input_tokens: 15, cache_creation_input_tokens: 2300, output_tokens: 3 },
        }), { status: 200 });
      }
      return new Response(JSON.stringify({ model: body.model, content: [{ type: 'text', text: 'OK' }], usage: { input_tokens: 16, output_tokens: 2 } }), { status: 200 });
    }

    if (u.endsWith('/v1/responses')) {
      if (Array.isArray(body.include) && body.include.includes('reasoning.encrypted_content')) {
        const inp = String(body.input || '');
        const m2 = inp.match(/\((\d+)\s*\*\s*(\d+)\)\s*\+\s*\((\d+)\s*\*\s*(\d+)\)/);
        const m1 = inp.match(/(\d+)\s*\*\s*(\d+)/);
        const ans = m2 ? String(Number(m2[1]) * Number(m2[2]) + Number(m2[3]) * Number(m2[4])) : m1 ? String(Number(m1[1]) * Number(m1[2])) : '0';
        return new Response(JSON.stringify({
          model: body.model,
          output: [
            { type: 'reasoning', id: 'rs_1', encrypted_content: 'gAAAAAB_' + 'E'.repeat(240) },
            { type: 'message', role: 'assistant', content: [{ type: 'output_text', text: ans }] },
          ],
          usage: { input_tokens: 18, output_tokens: 24 },
        }), { status: 200 });
      }
      if (body.prompt_cache_key) {
        assert.ok(sessId.startsWith('rgs3-gpt-'));
        const cnt = (seenSessions.get(body.prompt_cache_key) || 0) + 1;
        seenSessions.set(body.prompt_cache_key, cnt);
        // Simulate multi-account pool: Turn 1 cold (0), Turn 2 miss (0), Turn 3 hit (2100/2400 = 87.5%) -> Pool Cache (11/15)!
        const cached = cnt === 3 ? 2100 : 0;
        return new Response(JSON.stringify({ model: body.model, output_text: 'OK', usage: { input_tokens: 2400, input_tokens_details: { cached_tokens: cached }, output_tokens: 4 } }), { status: 200 });
      }
      return new Response(JSON.stringify({ model: body.model, output_text: 'OK', usage: { input_tokens: 10, output_tokens: 3 } }), { status: 200 });
    }

    // OpenAI chat/completions
    const lastUser = body.messages?.[body.messages.length - 1];
    const userTxt = typeof lastUser?.content === 'string' ? lastUser.content : '';
    const echo = echoVerbatimPrompt(userTxt);
    if (echo) return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: echo } }], usage: { prompt_tokens: 50, completion_tokens: echo.split(/\s+/).length + 2 } }), { status: 200 });
    const iqAns = solveDynamicPromptV3(userTxt);
    if (iqAns) return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: iqAns } }], usage: { prompt_tokens: 55, completion_tokens: 10 } }), { status: 200 });
    if (Array.isArray(lastUser?.content)) {
      const imgPart = lastUser.content.find(c => c?.type === 'image_url');
      const digits = decodeTestPngDigits(imgPart?.image_url?.url || '');
      return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: digits || 'Image received' } }], usage: { prompt_tokens: 60, completion_tokens: 5 } }), { status: 200 });
    }
    if (body.tools) {
      return new Response(JSON.stringify({ model: body.model, choices: [{ message: { tool_calls: [{ id: 'tc1', type: 'function', function: { name: 'lookup_city_weather', arguments: '{"city":"Moscow"}' } }] } }], usage: { prompt_tokens: 35, completion_tokens: 12 } }), { status: 200 });
    }
    if (body.response_format?.type === 'json_schema') return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: '{"ok":true,"sum":42}' } }], usage: { prompt_tokens: 24, completion_tokens: 8 } }), { status: 200 });
    if (body.response_format?.type === 'json_object') return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: '{"status":"ok","family":"deepseek"}' } }], usage: { prompt_tokens: 24, completion_tokens: 8 } }), { status: 200 });
    const mul = userTxt.match(/(\d+)\s*\*\s*(\d+)/);
    if (mul) return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: String(Number(mul[1]) * Number(mul[2])), reasoning_content: 'ok' } }], usage: { prompt_tokens: 42, completion_tokens: 6 } }), { status: 200 });

    const sys = body.messages?.[0]?.role === 'system' ? String(body.messages[0].content) : '';
    if (sys) {
      const needle = sys.match(/СЕКРЕТНЫЙ_КОД_АУДИТА:\s*(RGS3-[A-Z0-9]+)/);
      const key = body.prompt_cache_key || sessId;
      const cnt = (seenSessions.get(key) || 0) + 1;
      seenSessions.set(key, cnt);
      // DeepSeek simulates pool cache (hit on Turn 3), Gemini simulates sticky cache (hit on Turns 2 & 3)
      const hit = /deepseek/i.test(body.model || '') ? (cnt === 3 ? 1900 : 0) : (cnt >= 2 ? 2100 : 0);
      return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: needle ? needle[1] : 'OK' } }], usage: { prompt_tokens: 2200, prompt_cache_hit_tokens: hit, prompt_tokens_details: { cached_tokens: hit }, completion_tokens: 6 } }), { status: 200 });
    }

    // Gemini cold-start prefix: Turn 1 uncached 816 tok, Turn 2 cached 816/816 tok -> UPSTREAM_CACHED_PREFIX (NO red flag!)
    if (/gemini/i.test(body.model || '')) {
      geminiPrefixTurn += 1;
      return new Response(JSON.stringify({
        model: body.model,
        choices: [{ message: { content: 'OK' } }],
        usage: { prompt_tokens: 816, prompt_tokens_details: { cached_tokens: geminiPrefixTurn >= 2 ? 816 : 0 }, completion_tokens: 1 },
      }), { status: 200 });
    }

    return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: 'OK' } }], usage: { prompt_tokens: 10, completion_tokens: 2 } }), { status: 200 });
  };

  const report = await runRgs3Audit({ baseUrl: 'https://api.fairrelay.ru/v1', apiKey: 'sk-never-send-secret', pauseMs: 0, fetchImpl: mockFetch });
  assert.equal(report.standard, 'RGS-3.0');
  assert.equal(report.families.claude.score, 100);
  assert.equal(report.families.claude.cacheMode, 'sticky');
  assert.equal(report.families.gpt.score, 96); // 35 + 30 + 20 + 11 (pool cache!)
  assert.equal(report.families.gpt.cacheMode, 'pool');
  assert.equal(report.families.deepseek.score, 96); // 35 + 30 + 20 + 11 (pool cache!)
  assert.equal(report.families.deepseek.cacheMode, 'pool');
  // Gemini cold-start resolved cleanly on Turn 2 as UPSTREAM_CACHED_PREFIX (no red flag!)
  assert.equal(report.families.gemini.prefixClassification, 'UPSTREAM_CACHED_PREFIX');
  assert.equal(report.verdict.cheatingFlags.length, 0);
  assert.equal(report.verdict.grade, 'A+');
  assert.ok(report.verdict.overallScore >= 92);
  assert.ok(report.verdict.badges.includes('honest_billing'));
  assert.ok(report.verdict.badges.includes('zero_16kb_stall'));

  const md = formatRgs3MarkdownReport(report);
  assert.match(md, /RGS-3\.0 Gateway Audit Report/);
  assert.match(md, /4-Pillar Breakdown/);

  // Test 1-click anonymized upload (strictly strips API keys & preserves pillars/badges)
  let uploaded = '';
  const upRes = await submitRgs3CrowdReport(report, {
    region: 'RU-MSK',
    fetchImpl: async (_u, init) => {
      uploaded = init.body;
      return new Response(JSON.stringify({ ok: true, id: 88, url: 'https://rullm.org/audit/#rgs3-crowd' }), { status: 200 });
    },
  });
  assert.equal(upRes.ok, true);
  assert.equal(uploaded.includes('sk-never-send-secret'), false);
  const upJson = JSON.parse(uploaded);
  assert.equal(upJson.standard, 'RGS-3.0');
  assert.deepEqual(upJson.families.gpt.pillars, { authenticity: 35, protocol: 30, speed: 20, cache: 11 });
});

test('Incremental --family mode probes ONLY requested family and skips others', async () => {
  const probedModels = [];
  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.endsWith('/v1/models')) {
      return new Response(JSON.stringify({ data: [{ id: 'claude-opus-5-6' }, { id: 'deepseek-v4-1-flash' }] }), { status: 200 });
    }
    const body = JSON.parse(init.body || '{}');
    probedModels.push(body.model);
    if (body.stream) {
      return new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('data: {"choices":[{"delta":{"content":"OK"}}]}\n\n')); c.close(); } }), { status: 200 });
    }
    const txt = String(body.messages?.[body.messages.length - 1]?.content || '');
    const echo = echoVerbatimPrompt(txt);
    if (echo) return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: echo } }], usage: { prompt_tokens: 45, completion_tokens: echo.split(/\s+/).length } }), { status: 200 });
    const iq = solveDynamicPromptV3(txt);
    if (iq) return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: iq } }], usage: { prompt_tokens: 45, completion_tokens: 8 } }), { status: 200 });
    const mul = txt.match(/(\d+)\s*\*\s*(\d+)/);
    if (mul) return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: String(Number(mul[1]) * Number(mul[2])) } }], usage: { prompt_tokens: 30, completion_tokens: 6 } }), { status: 200 });
    if (body.tools) return new Response(JSON.stringify({ model: body.model, choices: [{ message: { tool_calls: [{ id: '1', type: 'function', function: { name: 'lookup_city_weather', arguments: '{"city":"Moscow"}' } }] } }], usage: { prompt_tokens: 30, completion_tokens: 8 } }), { status: 200 });
    if (body.response_format?.type === 'json_object') return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: '{"status":"ok"}' } }], usage: { prompt_tokens: 30, completion_tokens: 8 } }), { status: 200 });
    return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: 'OK' } }], usage: { prompt_tokens: 2200, prompt_cache_hit_tokens: 2000, completion_tokens: 3 } }), { status: 200 });
  };

  const rep = await runRgs3Audit({ baseUrl: 'https://api.fast.ru/v1', apiKey: 'sk-x', familiesFilter: 'deepseek', pauseMs: 0, fetchImpl: mockFetch });
  assert.equal(rep.families.deepseek.tested, true);
  assert.equal(rep.families.claude.tested, false);
  assert.equal(rep.families.claude.skipped, true);
  assert.equal(rep.verdict.incrementalRun, true);
  assert.ok(probedModels.every(m => m === 'deepseek-v4-1-flash'));
});

test('RGS-3.0 caps score <= 72 and blocks Grade A+/A on cheating red flags, while zero-cache honest gateway gets Grade A (85) with no red flag', () => {
  const zeroCacheHonest = computeRgs3Verdict({
    families: {
      claude: { family: 'claude', tested: true, passed: true, score: 85, pillars: { authenticity: 35, protocol: 30, speed: 20, cache: 0 }, cacheMode: 'none', cacheHitPct: 0, flags: [], checks: { live_signature: { status: 'pass' }, stream_40kb: { status: 'pass' } } },
      gpt: { family: 'gpt', tested: true, passed: true, score: 85, pillars: { authenticity: 35, protocol: 30, speed: 20, cache: 0 }, cacheMode: 'none', cacheHitPct: 0, flags: [], checks: { encrypted_reasoning: { status: 'pass' }, stream_40kb: { status: 'pass' } } },
    },
  });
  assert.equal(zeroCacheHonest.overallScore, 85);
  assert.equal(zeroCacheHonest.grade, 'A');
  assert.equal(zeroCacheHonest.cheatingFlags.length, 0);

  const billingCheater = computeRgs3Verdict({
    families: {
      claude: { family: 'claude', tested: true, passed: true, score: 93, pillars: { authenticity: 28, protocol: 30, speed: 20, cache: 15 }, cacheMode: 'sticky', cacheHitPct: 90, flags: ['TOKEN_BILLING_INFLATED'], checks: { live_signature: { status: 'pass' }, stream_40kb: { status: 'pass' } } },
      gpt: { family: 'gpt', tested: true, passed: true, score: 100, pillars: { authenticity: 35, protocol: 30, speed: 20, cache: 15 }, cacheMode: 'sticky', cacheHitPct: 90, flags: [], checks: { encrypted_reasoning: { status: 'pass' }, stream_40kb: { status: 'pass' } } },
    },
  });
  assert.equal(billingCheater.overallScore, 72);
  assert.equal(billingCheater.grade, 'B');
  assert.equal(billingCheater.badges.includes('honest_billing'), false);

  // Unreachable 401 gateway must get Grade F and ZERO badges (never honest_billing!)
  const unreachable = computeRgs3Verdict({
    families: {
      claude: { family: 'claude', tested: true, passed: false, score: 0, pillars: { authenticity: 0, protocol: 0, speed: 0, cache: 0 }, cacheMode: 'none', flags: ['CLAUDE_UNREACHABLE'], checks: {} },
    },
  });
  assert.equal(unreachable.grade, 'F');
  assert.deepEqual(unreachable.badges, []);

  assert.equal(sanitizeRgs3CrowdPayload({ baseUrl: 'http://127.0.0.1:8000/v1', families: { gpt: { tested: true, score: 90 } } }), null);
});
