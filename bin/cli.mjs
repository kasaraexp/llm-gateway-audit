#!/usr/bin/env node
import fs from 'node:fs';
import {
  formatMarkdownReport,
  normalizeBaseUrl,
  probeHiddenSystemPrompt,
  probeLargePayload16KB,
  probePromptCache,
  resolveEndpoint,
} from '../src/probes.mjs';

function printHelp() {
  console.log(`llm-gateway-audit v1.0.0 — Audit any AI API gateway for Prompt Caching, hidden system prompts & >16 KB streaming

Usage:
  npx llm-gateway-audit --base-url <url> --model <id> [--api-key <key>] [--protocol anthropic|responses|openai]

Options:
  --base-url <url>      Gateway base URL (e.g. https://api.example.com/v1)
  --api-key <key>       API key (or set API_KEY / OPENAI_API_KEY / ANTHROPIC_API_KEY)
  --model <id>          Model ID to test (e.g. deepseek-v4-1-flash, claude-opus-5-5-kiro, gpt-6.2-sol)
  --protocol <name>     anthropic (/v1/messages) | responses (/v1/responses) | openai (/v1/chat/completions)
                        Default: anthropic
  --repeats <n>         Russian specification block repeats for cache prefix (default: 24)
  --skip-16kb           Skip the 40 KB streaming payload check
  --json                Output raw JSON report
  --markdown            Output Markdown report (ready for Habr / VC.ru / GitHub)
  --out <file>          Save report to file
  --help                Show this help

Reference benchmark of 18 RU/CIS gateways: https://rullm.org/audit/`);
}

function parseArgs(argv) {
  const opts = {
    protocol: 'anthropic',
    repeats: 24,
    skip16kb: false,
    json: false,
    markdown: false,
    out: '',
    baseUrl: '',
    apiKey: process.env.API_KEY || process.env.ANTHROPIC_API_KEY || process.env.OPENAI_API_KEY || '',
    model: '',
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--help' || a === '-h') { opts.help = true; }
    else if (a === '--version' || a === '-v') { opts.version = true; }
    else if (a === '--base-url') { opts.baseUrl = argv[++i] || ''; }
    else if (a === '--api-key') { opts.apiKey = argv[++i] || ''; }
    else if (a === '--model') { opts.model = argv[++i] || ''; }
    else if (a === '--protocol') { opts.protocol = (argv[++i] || 'anthropic').toLowerCase(); }
    else if (a === '--repeats') { opts.repeats = Math.max(8, Number(argv[++i]) || 24); }
    else if (a === '--skip-16kb') { opts.skip16kb = true; }
    else if (a === '--json') { opts.json = true; }
    else if (a === '--markdown') { opts.markdown = true; }
    else if (a === '--out') { opts.out = argv[++i] || ''; }
  }
  return opts;
}

const opts = parseArgs(process.argv.slice(2));
if (opts.help) {
  printHelp();
  process.exit(0);
}
if (opts.version) {
  console.log('1.0.0');
  process.exit(0);
}
if (!opts.baseUrl || !opts.model || !opts.apiKey) {
  console.error('Error: --base-url, --model, and --api-key (or API_KEY env) are required.\n');
  printHelp();
  process.exit(1);
}

const baseUrl = normalizeBaseUrl(opts.baseUrl);
const endpoint = resolveEndpoint(baseUrl, opts.protocol);
const timestamp = new Date().toISOString();

if (!opts.json && !opts.markdown) {
  console.log(`\nAuditing ${endpoint} (model=${opts.model}, protocol=${opts.protocol})...`);
}

const hiddenPrompt = await probeHiddenSystemPrompt({
  baseUrl,
  apiKey: opts.apiKey,
  model: opts.model,
  protocol: opts.protocol,
});

const cache = await probePromptCache({
  baseUrl,
  apiKey: opts.apiKey,
  model: opts.model,
  protocol: opts.protocol,
  repeats: opts.repeats,
});

const largePayload = opts.skip16kb
  ? null
  : await probeLargePayload16KB({
      baseUrl,
      apiKey: opts.apiKey,
      model: opts.model,
      protocol: opts.protocol,
    });

const report = { timestamp, baseUrl, protocol: opts.protocol, endpoint, model: opts.model, hiddenPrompt, cache, largePayload };
const md = formatMarkdownReport(report);
const output = opts.json ? JSON.stringify(report, null, 2) : md;

if (opts.out) {
  fs.writeFileSync(opts.out, output, 'utf8');
}
console.log(output);
