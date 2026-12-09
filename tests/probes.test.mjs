import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  formatMarkdownReport,
  probeHiddenSystemPrompt,
  probeLargePayload16KB,
  probePromptCache,
  resolveEndpoint,
} from '../src/probes.mjs';

function startMockGateway() {
  const seenPrefixes = new Set();
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));

    if (body.stream) {
      res.writeHead(200, { 'content-type': 'text/event-stream' });
      res.write('data: {"type":"content_block_delta","delta":{"text":"OK"}}\n\n');
      res.write('data: [DONE]\n\n');
      res.end();
      return;
    }

    if (req.url === '/v1/messages') {
      const sys = body.system?.[0]?.text || '';
      if (!sys) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ model: 'deepseek-v4.1-flash', usage: { input_tokens: 14, output_tokens: 2 } }));
        return;
      }
      const warm = seenPrefixes.has(sys);
      seenPrefixes.add(sys);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          model: 'deepseek-v4.1-flash',
          usage: warm
            ? { input_tokens: 120, cache_creation_input_tokens: 0, cache_read_input_tokens: 2880, output_tokens: 4 }
            : { input_tokens: 3000, cache_creation_input_tokens: 0, cache_read_input_tokens: 0, output_tokens: 4 },
        }),
      );
      return;
    }

    if (req.url === '/v1/responses') {
      const key = body.prompt_cache_key || body.instructions || '';
      const warm = seenPrefixes.has(key);
      seenPrefixes.add(key);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          model: 'gpt-6.2-sol',
          usage: {
            input_tokens: 5000,
            input_tokens_details: { cached_tokens: warm ? 4800 : 0, cache_write_tokens: 0 },
            output_tokens: 5,
          },
        }),
      );
      return;
    }

    // OpenAI Chat Completions simulating hidden prompt injection
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ model: body.model, usage: { prompt_tokens: 940, completion_tokens: 2 } }));
  });

  return new Promise(resolve => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

test('resolveEndpoint normalizes trailing slash and /v1 suffix', () => {
  assert.equal(resolveEndpoint('https://api.example.com/', 'anthropic'), 'https://api.example.com/v1/messages');
  assert.equal(resolveEndpoint('https://api.example.com/v1', 'anthropic'), 'https://api.example.com/v1/messages');
  assert.equal(resolveEndpoint('https://api.example.com/v1/', 'responses'), 'https://api.example.com/v1/responses');
  assert.equal(resolveEndpoint('https://api.example.com', 'openai'), 'https://api.example.com/v1/chat/completions');
});

test('probes detect clean prompt, Cold->Warm cache hit on /v1/messages & /v1/responses, injection, and >16KB SSE stream', async () => {
  const { server, baseUrl } = await startMockGateway();
  try {
    const clean = await probeHiddenSystemPrompt({ baseUrl, apiKey: 'sk-test', model: 'deepseek-v4-1-flash', protocol: 'anthropic' });
    assert.equal(clean.ok, true);
    assert.equal(clean.verdict, 'CLEAN');

    const injected = await probeHiddenSystemPrompt({ baseUrl, apiKey: 'sk-test', model: 'gpt-6.2-sol', protocol: 'openai' });
    assert.equal(injected.ok, true);
    assert.equal(injected.verdict, 'WARN_HIDDEN_PROMPT');

    const cacheAnth = await probePromptCache({ baseUrl, apiKey: 'sk-test', model: 'deepseek-v4-1-flash', protocol: 'anthropic', pauseMs: 0 });
    assert.equal(cacheAnth.ok, true);
    assert.equal(cacheAnth.cacheVerified, true);
    assert.equal(cacheAnth.hitRatePct, 96);

    const cacheResp = await probePromptCache({ baseUrl, apiKey: 'sk-test', model: 'gpt-6.2-sol', protocol: 'responses', pauseMs: 0 });
    assert.equal(cacheResp.ok, true);
    assert.equal(cacheResp.cacheVerified, true);
    assert.equal(cacheResp.hitRatePct, 96);

    const stream = await probeLargePayload16KB({ baseUrl, apiKey: 'sk-test', model: 'deepseek-v4-1-flash', protocol: 'anthropic', targetKb: 36 });
    assert.equal(stream.ok, true);
    assert.ok(stream.bytesSent >= 36 * 1024);
    assert.equal(stream.verdict, 'STREAM_OK');

    const md = formatMarkdownReport({
      timestamp: '2026-12-09T08:00:00Z',
      baseUrl,
      protocol: 'anthropic',
      endpoint: `${baseUrl}/v1/messages`,
      model: 'deepseek-v4-1-flash',
      hiddenPrompt: clean,
      cache: cacheAnth,
      largePayload: stream,
    });
    assert.match(md, /CACHE_PASS/);
    assert.match(md, /STREAM_OK/);
    assert.match(md, /rullm\.org\/audit\//);
  } finally {
    server.close();
  }
});
