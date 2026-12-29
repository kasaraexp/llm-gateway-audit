#!/usr/bin/env node
import fs from 'node:fs';
import readline from 'node:readline/promises';
import {
  formatMarkdownReport,
  normalizeBaseUrl,
  probeHiddenSystemPrompt,
  probeLargePayload16KB,
  probePromptCache,
  resolveEndpoint,
} from '../src/probes.mjs';
import {
  formatRgs1MarkdownReport,
  runRgs1Audit,
} from '../src/rgs1.mjs';
import {
  formatRgs2MarkdownReport,
  probeClaudeLiveSignatureV2,
  runRgs2Audit,
  submitRgs2CrowdReport,
} from '../src/rgs2.mjs';
import {
  CLI_VERSION,
  DEFAULT_CROWD_REPORT_URL,
  formatRgs3MarkdownReport,
  runRgs3Audit,
  submitRgs3CrowdReport,
} from '../src/rgs3.mjs';

function printHelp() {
  console.log(`llm-gateway-audit v${CLI_VERSION} (RGS-3.0) — Zero-dependency AI API gateway benchmark, anti-downgrade & anti-spoofing CLI

Usage:
  # 1. Full 4-Family RGS-3.0 Audit (4 Universal Pillars: Authenticity 35 / Protocol 30 / Speed 20 / Cache 15)
  node ./bin/cli.mjs --rgs3 --base-url <url> --api-key <key> [--report] [--region RU-MSK] [--markdown] [--json] [--out <file>]

  # 2. Fast Incremental Single-Family RGS-3.0 Audit (e.g. re-check DeepSeek or Gemini for <$0.01)
  node ./bin/cli.mjs --rgs3 --family deepseek --base-url <url> --api-key <key>

  # 3. Quick Claude Opus 5.6 / Fable 5.2 Live-Signed 3-step cryptographic check
  node ./bin/cli.mjs --live-sign-only --base-url <url> --model claude-opus-5-6 --api-key <key>

  # 4. Legacy RGS-2.0 or RGS-1.0 4-family benchmark (100% backwards compatible)
  node ./bin/cli.mjs --rgs2 --base-url <url> --api-key <key>
  node ./bin/cli.mjs --rgs1 --base-url <url> --api-key <key>

  # 5. Single-Model Classic Audit (Prompt Caching + Hidden Prompt + 40 KB SSE)
  node ./bin/cli.mjs --base-url <url> --model <id> [--api-key <key>] [--protocol anthropic|responses|openai]

Options:
  --rgs3                  Run RGS-3.0 4-pillar benchmark (default when --rgs2/--rgs1/--model omitted)
  --family <list>         Comma-separated families for RGS-3.0 incremental audit (claude,gpt,gemini,deepseek)
  --rgs2                  Run legacy RGS-2.0 4-family benchmark
  --rgs1                  Run legacy RGS-1.0 4-family suite
  --live-sign-only        Run only the 3-step cryptographic Live-Signed check on --model
  --base-url <url>        Gateway base URL (e.g. https://api.example.com/v1)
  --api-key <key>         API key (or API_KEY / ANTHROPIC_API_KEY / OPENAI_API_KEY env)
  --model <id>            Model ID for single-model or --live-sign-only mode
  --claude <id>           Override Claude model ID
  --claude-opus <id>      Override Claude Opus 5.6/5.5 model ID for Live-Signed test
  --claude-fable <id>     Override Claude Fable 5.2 model ID for Live-Signed test
  --gpt <id>              Override GPT model ID
  --gemini <id>           Override Gemini model ID
  --deepseek <id>         Override DeepSeek model ID
  --report, --share       1-click publish anonymized report to https://rullm.org (API key is NEVER sent)
  --no-prompt             Do not prompt interactively to upload report after audit finishes
  --report-url <url>      Custom crowd report endpoint (default: ${DEFAULT_CROWD_REPORT_URL})
  --region <code>         Optional region tag for --report (e.g. RU-MSK, KZ-ALA, EU)
  --protocol <name>       anthropic (/v1/messages) | responses (/v1/responses) | openai (/v1/chat/completions)
  --repeats <n>           Russian specification repeats for single-model cache prefix (default: 24)
  --skip-16kb             Skip 40 KB streaming payload check (single-model mode)
  --json                  Output raw JSON report
  --markdown              Output Markdown report (ready for Habr / VC.ru / GitHub)
  --out <file>            Save report to file
  --version, -v           Print CLI version
  --help, -h              Show this help

RGS-3.0 Specification & Live Crowd Radar: https://rullm.org/methodology/#rgs3`);
}

function parseArgs(argv) {
  const opts = {
    rgs3: false,
    rgs2: false,
    rgs1: false,
    family: '',
    liveSignOnly: false,
    protocol: 'anthropic',
    repeats: 24,
    skip16kb: false,
    share: false,
    noPrompt: false,
    reportUrl: DEFAULT_CROWD_REPORT_URL,
    region: '',
    json: false,
    markdown: false,
    out: '',
    baseUrl: '',
    apiKey: process.env.API_KEY || process.env.ANTHROPIC_API_KEY || process.env.OPENAI_API_KEY || '',
    model: '',
    modelHints: { claude: '', claudeOpus: '', claudeFable: '', gpt: '', gemini: '', deepseek: '' },
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--help' || a === '-h') opts.help = true;
    else if (a === '--version' || a === '-v') opts.version = true;
    else if (a === '--rgs3') opts.rgs3 = true;
    else if (a === '--rgs2') opts.rgs2 = true;
    else if (a === '--rgs1') opts.rgs1 = true;
    else if (a === '--family' || a === '--families') opts.family = argv[++i] || '';
    else if (a === '--live-sign-only') opts.liveSignOnly = true;
    else if (a === '--base-url') opts.baseUrl = argv[++i] || '';
    else if (a === '--api-key') opts.apiKey = argv[++i] || '';
    else if (a === '--model') opts.model = argv[++i] || '';
    else if (a === '--claude') opts.modelHints.claude = argv[++i] || '';
    else if (a === '--claude-opus') opts.modelHints.claudeOpus = argv[++i] || '';
    else if (a === '--claude-fable') opts.modelHints.claudeFable = argv[++i] || '';
    else if (a === '--gpt') opts.modelHints.gpt = argv[++i] || '';
    else if (a === '--gemini') opts.modelHints.gemini = argv[++i] || '';
    else if (a === '--deepseek') opts.modelHints.deepseek = argv[++i] || '';
    else if (a === '--protocol') opts.protocol = (argv[++i] || 'anthropic').toLowerCase();
    else if (a === '--repeats') opts.repeats = Math.max(8, Number(argv[++i]) || 24);
    else if (a === '--skip-16kb') opts.skip16kb = true;
    else if (a === '--share' || a === '--report') opts.share = true;
    else if (a === '--no-prompt') opts.noPrompt = true;
    else if (a === '--report-url') opts.reportUrl = argv[++i] || DEFAULT_CROWD_REPORT_URL;
    else if (a === '--region') opts.region = (argv[++i] || '').slice(0, 24);
    else if (a === '--json') opts.json = true;
    else if (a === '--markdown') opts.markdown = true;
    else if (a === '--out') opts.out = argv[++i] || '';
  }
  return opts;
}

const opts = parseArgs(process.argv.slice(2));
if (opts.help) {
  printHelp();
  process.exit(0);
}
if (opts.version) {
  console.log(CLI_VERSION);
  process.exit(0);
}
if (!opts.baseUrl || !opts.apiKey) {
  console.error('Error: --base-url and --api-key (or API_KEY env) are required.\n');
  printHelp();
  process.exit(1);
}

const baseUrl = normalizeBaseUrl(opts.baseUrl);

if (opts.liveSignOnly) {
  const model = opts.model || opts.modelHints.claudeOpus || opts.modelHints.claudeFable || 'claude-opus-5-6';
  if (!opts.json) console.log(`\nRunning RGS-3.0 3-step Live-Signed cryptographic check on ${baseUrl} (${model})...`);
  const res = await probeClaudeLiveSignatureV2({ baseUrl, apiKey: opts.apiKey, model });
  const out = JSON.stringify(res, null, 2);
  if (opts.out) fs.writeFileSync(opts.out, `${out}\n`, 'utf8');
  console.log(out);
  process.exit(res.ok ? 0 : 1);
}

// Default to RGS-3.0 when --rgs3 is passed OR when user runs without --rgs2/--rgs1/--model
const runRgs3Mode = opts.rgs3 || (!opts.rgs2 && !opts.rgs1 && !opts.model);

if (runRgs3Mode) {
  const report = await runRgs3Audit({
    baseUrl,
    apiKey: opts.apiKey,
    modelHints: opts.modelHints,
    familiesFilter: opts.family || null,
    onProgress: !opts.json && !opts.markdown ? msg => console.log(`[RGS-3] ${msg}`) : undefined,
  });
  const output = opts.json ? JSON.stringify(report, null, 2) : formatRgs3MarkdownReport(report);
  if (opts.out) {
    fs.writeFileSync(opts.out, `${output}\n`, 'utf8');
    if (!opts.json) console.log(`Saved RGS-3.0 report to ${opts.out}`);
  } else {
    console.log(output);
  }

  let shouldUpload = opts.share;
  if (!shouldUpload && !opts.noPrompt && !opts.json && !opts.markdown && process.stdin.isTTY && process.stdout.isTTY) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    try {
      const answer = await rl.question(
        '\nОтправить анонимный отчёт RGS-3.0 на rullm.org? (API-ключ НЕ отправляется) [y/N]: ',
      );
      shouldUpload = /^y(es)?|д(а)?$/i.test(String(answer || '').trim());
    } catch {
      shouldUpload = false;
    } finally {
      rl.close();
    }
  }

  if (shouldUpload) {
    const up = await submitRgs3CrowdReport(report, {
      endpoint: opts.reportUrl,
      region: opts.region,
      cliVersion: CLI_VERSION,
    });
    if (!opts.json) {
      if (up.ok) {
        console.log(`\n✓ Anonymized RGS-3.0 crowd report published! Receipt #${up.id} -> ${up.url}`);
      } else {
        console.warn(`\n! Could not upload RGS-3.0 crowd report: ${up.error || 'UNKNOWN_ERROR'}`);
      }
    }
  }

  process.exit(report.verdict.overallScore >= 60 && !report.verdict.insufficientCredit ? 0 : 1);
}

if (opts.rgs2) {
  const report = await runRgs2Audit({
    baseUrl,
    apiKey: opts.apiKey,
    modelHints: opts.modelHints,
    onProgress: !opts.json && !opts.markdown ? msg => console.log(`[RGS-2] ${msg}`) : undefined,
  });
  const output = opts.json ? JSON.stringify(report, null, 2) : formatRgs2MarkdownReport(report);
  if (opts.out) {
    fs.writeFileSync(opts.out, `${output}\n`, 'utf8');
    if (!opts.json) console.log(`Saved RGS-2.0 report to ${opts.out}`);
  } else {
    console.log(output);
  }

  let shouldUpload = opts.share;
  if (!shouldUpload && !opts.noPrompt && !opts.json && !opts.markdown && process.stdin.isTTY && process.stdout.isTTY) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    try {
      const answer = await rl.question(
        '\nОтправить анонимный 4-семейный отчёт RGS-2.0 на rullm.org? (API-ключ НЕ отправляется) [y/N]: ',
      );
      shouldUpload = /^y(es)?|д(а)?$/i.test(String(answer || '').trim());
    } catch {
      shouldUpload = false;
    } finally {
      rl.close();
    }
  }

  if (shouldUpload) {
    const up = await submitRgs2CrowdReport(report, {
      endpoint: opts.reportUrl,
      region: opts.region,
      cliVersion: CLI_VERSION,
    });
    if (!opts.json) {
      if (up.ok) {
        console.log(`\n✓ Anonymized RGS-2.0 crowd report published! Receipt #${up.id} -> ${up.url}`);
      } else {
        console.warn(`\n! Could not upload RGS-2.0 crowd report: ${up.error || 'UNKNOWN_ERROR'}`);
      }
    }
  }

  process.exit(report.verdict.overallScore >= 55 && !report.verdict.insufficientCredit ? 0 : 1);
}

if (opts.rgs1) {
  const report = await runRgs1Audit({
    baseUrl,
    apiKey: opts.apiKey,
    modelHints: opts.modelHints,
    onProgress: !opts.json && !opts.markdown ? msg => console.log(`[RGS-1] ${msg}`) : undefined,
  });
  const output = opts.json ? JSON.stringify(report, null, 2) : formatRgs1MarkdownReport(report);
  if (opts.out) {
    fs.writeFileSync(opts.out, `${output}\n`, 'utf8');
    if (!opts.json) console.log(`Saved RGS-1.0 report to ${opts.out}`);
  } else {
    console.log(output);
  }
  if (opts.share) {
    const up = await submitRgs2CrowdReport(report, {
      endpoint: opts.reportUrl,
      region: opts.region,
      cliVersion: CLI_VERSION,
    });
    if (!opts.json) {
      if (up.ok) console.log(`\n✓ Anonymized crowd report published! Receipt #${up.id} -> ${up.url}`);
      else console.warn(`\n! Could not upload crowd report: ${up.error || 'UNKNOWN_ERROR'}`);
    }
  }
  process.exit(report.verdict.overallScore >= 55 && !report.verdict.insufficientCredit ? 0 : 1);
}

// Classic single-model audit mode (100% v1.x compatible)
const endpoint = resolveEndpoint(baseUrl, opts.protocol);
const timestamp = new Date().toISOString();

if (!opts.json && !opts.markdown) {
  console.log(`\nAuditing ${endpoint} (model=${opts.model}, protocol=${opts.protocol})...`);
}

const hiddenPrompt = await probeHiddenSystemPrompt({ baseUrl, apiKey: opts.apiKey, model: opts.model, protocol: opts.protocol });
const cache = await probePromptCache({ baseUrl, apiKey: opts.apiKey, model: opts.model, protocol: opts.protocol, repeats: opts.repeats });
const largePayload = opts.skip16kb ? null : await probeLargePayload16KB({ baseUrl, apiKey: opts.apiKey, model: opts.model, protocol: opts.protocol });

const report = { timestamp, baseUrl, protocol: opts.protocol, endpoint, model: opts.model, hiddenPrompt, cache, largePayload };
const md = formatMarkdownReport(report);
const output = opts.json ? JSON.stringify(report, null, 2) : md;

if (opts.out) {
  fs.writeFileSync(opts.out, `${output}\n`, 'utf8');
  if (!opts.json) console.log(`Saved report to ${opts.out}`);
} else {
  console.log(output);
}

if (opts.share) {
  let gatewayHost = '';
  try { gatewayHost = new URL(baseUrl).hostname.toLowerCase(); } catch {}
  if (gatewayHost && !/^(localhost|127\.|10\.|192\.168\.|172\.)/.test(gatewayHost)) {
    try {
      const shareRes = await fetch('https://rullm.org/api/audit/crowd-submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          gateway_host: gatewayHost,
          protocol: opts.protocol,
          requested_model: opts.model,
          returned_model: cache?.returnedModel || hiddenPrompt?.returnedModel || '',
          cold_ms: cache?.coldMs || 0,
          warm_ms: cache?.warmMs || 0,
          ttft_ms: largePayload?.ttftMs || 0,
          cyrillic_tokens: cache?.warm?.totalInput || cache?.cold?.totalInput || 0,
          cache_hit_pct: cache?.hitRatePct || 0,
          cache_verdict: cache?.verdict || 'UNKNOWN',
          hidden_prompt_tokens: hiddenPrompt?.totalInput || 0,
          hidden_verdict: hiddenPrompt?.verdict || 'UNKNOWN',
          ok_16kb: largePayload ? largePayload.verdict === 'STREAM_OK' : null,
          region: opts.region || '',
          cli_version: CLI_VERSION,
        }),
        signal: AbortSignal.timeout(10000),
      });
      const shareJson = await shareRes.json().catch(() => ({}));
      if (!opts.json) {
        if (shareRes.ok && shareJson.ok) console.log(`\n✓ Published anonymous crowd audit to ${shareJson.url || 'https://rullm.org/check/#crowd-feed'}`);
        else console.warn(`\n! Could not publish crowd audit: ${shareJson.error || `HTTP ${shareRes.status}`}`);
      }
    } catch (err) {
      if (!opts.json) console.warn(`\n! Network error while sharing result: ${err?.message || err}`);
    }
  }
}
