import test from 'node:test';
import assert from 'node:assert/strict';
import {
  formatRgs1MarkdownReport,
  generateCodePngBase64,
  runRgs1Audit,
} from '../src/rgs1.mjs';

test('Dynamic pure-Node PNG generator creates distinct valid PNG images', () => {
  const b1 = Buffer.from(generateCodePngBase64('4829'), 'base64');
  const b2 = Buffer.from(generateCodePngBase64('7315'), 'base64');
  assert.deepEqual(b1.subarray(0, 8), Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  assert.notEqual(b1.toString('hex'), b2.toString('hex'));
});

test('RGS-1.0 awards Grade A+ on compliant 4-family gateway with Opus 5.6 & Fable 5.2 Live-Signed', async () => {
  const seenCache = new Set();
  const validSigs = new Set();

  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.endsWith('/v1/models')) {
      return new Response(
        JSON.stringify({
          data: [
            { id: 'claude-opus-5-6', pricing: { prompt: '0.000005', completion: '0.000025' } },
            { id: 'claude-fable-5-2', pricing: { prompt: '0.000006', completion: '0.000030' } },
            { id: 'gpt-6.3-astra', pricing: { prompt: '0.000002', completion: '0.000010' } },
            { id: 'gemini-4-hydrogen', pricing: { prompt: '0.000001', completion: '0.000004' } },
            { id: 'deepseek-v4-1-flash', pricing: { prompt: '0.0000002', completion: '0.0000008' } },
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
            return new Response(JSON.stringify({ error: { type: 'invalid_request_error', message: 'Invalid signature' } }), { status: 400 });
          }
          const m1 = String(msgs[0].content).match(/(\d+)\s*\*\s*(\d+)/);
          const m2 = String(msgs[2].content).match(/add\s+(\d+)/i);
          const ans = String(Number(m1[1]) * Number(m1[2]) + Number(m2[1]));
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
      const sysStr = Array.isArray(body.system) ? body.system[0]?.text || '' : '';
      const warm = sysStr && seenCache.has(sysStr.slice(0, 40));
      if (sysStr) seenCache.add(sysStr.slice(0, 40));
      return new Response(JSON.stringify({ model: body.model, content: [{ type: 'text', text: 'OK' }], usage: sysStr ? (warm ? { input_tokens: 15, cache_read_input_tokens: 2100, output_tokens: 3 } : { input_tokens: 15, cache_creation_input_tokens: 2100, output_tokens: 3 }) : { input_tokens: 12, output_tokens: 2 } }), { status: 200 });
    }
    if (u.endsWith('/v1/responses')) {
      const key = body.prompt_cache_key || '';
      const warm = key && seenCache.has(key);
      if (key) seenCache.add(key);
      return new Response(JSON.stringify({ model: body.model, output_text: 'OK', usage: key ? { input_tokens: 2400, input_tokens_details: { cached_tokens: warm ? 2200 : 0 }, output_tokens: 4 } : { input_tokens: 14, output_tokens: 3 } }), { status: 200 });
    }
    const lastUser = body.messages?.[body.messages.length - 1];
    if (Array.isArray(lastUser?.content)) return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: 'Image received' } }], usage: { prompt_tokens: 60, completion_tokens: 5 } }), { status: 200 });
    if (body.tools) return new Response(JSON.stringify({ model: body.model, choices: [{ message: { tool_calls: [{ id: 'tc1', type: 'function', function: { name: 'lookup_city_weather', arguments: '{"city":"Moscow"}' } }] } }], usage: { prompt_tokens: 35, completion_tokens: 12 } }), { status: 200 });
    if (body.response_format?.type === 'json_schema') return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: '{"ok":true,"sum":42}' } }], usage: { prompt_tokens: 24, completion_tokens: 8 } }), { status: 200 });
    if (body.response_format?.type === 'json_object') return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: '{"status":"ok","family":"deepseek"}' } }], usage: { prompt_tokens: 24, completion_tokens: 8 } }), { status: 200 });
    const mul = String(lastUser?.content || '').match(/(\d+)\s*\*\s*(\d+)/);
    if (mul) return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: String(Number(mul[1]) * Number(mul[2])), reasoning_content: 'ok' } }], usage: { prompt_tokens: 20, completion_tokens: 6 } }), { status: 200 });
    const sys = body.messages?.[0]?.role === 'system' ? String(body.messages[0].content) : '';
    const needle = sys.match(/СЕКРЕТНЫЙ_КОД_АУДИТА:\s*(RGS-[A-Z0-9]+)/);
    const warm = sys && seenCache.has(sys.slice(0, 48));
    if (sys) seenCache.add(sys.slice(0, 48));
    return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: needle ? needle[1] : 'OK' } }], usage: { prompt_tokens: sys ? 2200 : 14, prompt_cache_hit_tokens: warm ? 2050 : 0, completion_tokens: 4 } }), { status: 200 });
  };

  const report = await runRgs1Audit({ baseUrl: 'https://api.goodrelay.ru/v1', apiKey: 'sk-test', pauseMs: 0, fetchImpl: mockFetch });
  assert.equal(report.verdict.grade, 'A+');
  assert.equal(report.verdict.claudeLiveSigned, true);
  assert.equal(report.families.claude.score, 100);
  assert.equal(report.families.claude.liveSignedModels.opus.verdict, 'LIVE_SIGNED_VERIFIED');
  assert.equal(report.families.claude.liveSignedModels.fable.verdict, 'LIVE_SIGNED_VERIFIED');
  assert.equal(report.families.gpt.score, 100);
  assert.equal(report.families.deepseek.score, 100);

  const md = formatRgs1MarkdownReport(report);
  assert.match(md, /RGS-1\.0 Gateway Audit Report/);
  assert.match(md, /LIVE_SIGNED_VERIFIED/);
});

test('RGS-1.0 catches replayed Claude signatures AND proxies stripping tampered signatures', async () => {
  const staticSig = 'CAQS_STATIC_REPLAY_' + 'X'.repeat(60);
  const makeFetch = mode => {
    let n = 0;
    return async (url, init = {}) => {
      const u = String(url);
      if (u.endsWith('/v1/models')) return new Response(JSON.stringify({ data: [{ id: 'claude-opus-5-6' }, { id: 'claude-fable-5-2' }] }), { status: 200 });
      const body = JSON.parse(init.body || '{}');
      if (body.stream) return new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('data: ok\n\n')); c.close(); } }), { status: 200 });
      if (body.thinking) {
        n += 1;
        const sig = mode === 'replay' ? staticSig : `CAQS_STRIP_${n}_` + 'Q'.repeat(60);
        return new Response(JSON.stringify({ model: body.model, content: [{ type: 'thinking', thinking: 'fake', signature: sig }, { type: 'text', text: '42' }], usage: { input_tokens: 20, output_tokens: 10 } }), { status: 200 });
      }
      if (body.tools) return new Response(JSON.stringify({ model: body.model, content: [{ type: 'tool_use', id: 't1', name: 'get_fx_rate', input: { pair: 'USD/RUB' } }], usage: { input_tokens: 20, output_tokens: 10 } }), { status: 200 });
      return new Response(JSON.stringify({ model: body.model, content: [{ type: 'text', text: 'OK' }], usage: { input_tokens: 14, cache_read_input_tokens: body.system ? 2100 : 0, output_tokens: 2 } }), { status: 200 });
    };
  };

  const replayRep = await runRgs1Audit({ baseUrl: 'https://api.replay.ru/v1', apiKey: 'sk-r', pauseMs: 0, fetchImpl: makeFetch('replay') });
  assert.equal(replayRep.families.claude.checks.live_signature.status, 'fail');
  assert.ok(replayRep.verdict.flags.includes('CLAUDE_SIGNATURE_REPLAY'));
  assert.notEqual(replayRep.verdict.grade, 'A+');

  const stripRep = await runRgs1Audit({ baseUrl: 'https://api.strip.ru/v1', apiKey: 'sk-s', pauseMs: 0, fetchImpl: makeFetch('strip') });
  assert.equal(stripRep.families.claude.checks.live_signature.status, 'fail');
  assert.ok(stripRep.verdict.flags.includes('CLAUDE_SIGNATURE_STRIPPED'));
  assert.notEqual(stripRep.verdict.grade, 'A+');
});

test('GPT probe auto-falls back to max_completion_tokens on strict OpenAI relays', async () => {
  let sawMaxCompletion = false;
  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.endsWith('/v1/models')) return new Response(JSON.stringify({ data: [{ id: 'gpt-6.3-astra' }] }), { status: 200 });
    const body = JSON.parse(init.body || '{}');
    if (u.endsWith('/v1/chat/completions') && body.max_tokens !== undefined) {
      return new Response(JSON.stringify({ error: { message: "Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens'." } }), { status: 400 });
    }
    if (body.max_completion_tokens !== undefined) sawMaxCompletion = true;
    if (body.stream) return new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('data: ok\n\n')); c.close(); } }), { status: 200 });
    if (u.endsWith('/v1/responses')) return new Response(JSON.stringify({ model: body.model, output_text: 'OK', usage: { input_tokens: 2400, input_tokens_details: { cached_tokens: 2100 }, output_tokens: 4 } }), { status: 200 });
    if (body.response_format?.type === 'json_schema') return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: '{"ok":true,"sum":42}' } }], usage: { prompt_tokens: 24, completion_tokens: 10 } }), { status: 200 });
    return new Response(JSON.stringify({ model: body.model, choices: [{ message: { content: 'OK' } }], usage: { prompt_tokens: 14, completion_tokens: 3 } }), { status: 200 });
  };

  const rep = await runRgs1Audit({ baseUrl: 'https://api.strictgpt.ru/v1', apiKey: 'sk-g', pauseMs: 0, fetchImpl: mockFetch });
  assert.equal(sawMaxCompletion, true);
  assert.equal(rep.families.gpt.score, 100);
});
