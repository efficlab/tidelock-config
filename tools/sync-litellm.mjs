#!/usr/bin/env node
// Daily API-price check: compares feeds/price-catalog.json with LiteLLM's public price file
// (BerriAI/litellm model_prices_and_context_window.json, MIT) and writes the proposed catalog in place.
// - price changes for tracked models (sources/litellm-map.json says which LiteLLM key tracks which model)
// - new Anthropic / OpenAI / Gemini chat models not covered by the catalog and not in sources/litellm-ignore.json
// Long-context tiers, context windows of listed models, plans and pools are not touched (edited by hand).
// Usage: node tools/sync-litellm.mjs [--litellm <file>] [--now <iso>] [--summary <file>] [--body <file>]
// Prints `changed=true|false` (for $GITHUB_OUTPUT); the feed is only rewritten when something changed.
// Exits 3 (after writing summary and body) when a tracked model is missing from LiteLLM: prices cannot be called checked.
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { matchModel } from './catalog-match.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, all) => (a.startsWith('--') ? [...acc, [a.slice(2), all[i + 1]]] : acc), []));
const LITELLM_URL = 'https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json';
const SOURCES = {
  Anthropic: 'https://platform.claude.com/docs/en/about-claude/pricing',
  OpenAI: 'https://developers.openai.com/api/docs/pricing',
  Google: 'https://ai.google.dev/gemini-api/docs/pricing',
};
const FIELDS = [
  ['input', 'input_cost_per_token'],
  ['output', 'output_cost_per_token'],
  ['cacheRead', 'cache_read_input_token_cost'],
  ['cacheWrite', 'cache_creation_input_token_cost'],
  ['cacheWriteExtended', 'cache_creation_input_token_cost_above_1hr'],
];

const now = args.now ? new Date(args.now) : new Date();
const feedPath = join(root, 'feeds', 'price-catalog.json');
const catalog = JSON.parse(readFileSync(feedPath, 'utf8'));
const map = JSON.parse(readFileSync(join(root, 'sources', 'litellm-map.json'), 'utf8'));
const ignore = new Set(JSON.parse(readFileSync(join(root, 'sources', 'litellm-ignore.json'), 'utf8')));

const litellm = args.litellm
  ? JSON.parse(readFileSync(args.litellm, 'utf8'))
  : await (async () => {
      const r = await fetch(LITELLM_URL, { signal: AbortSignal.timeout(30_000) });
      if (!r.ok) throw new Error(`LiteLLM price file: HTTP ${r.status}`);
      return r.json();
    })();

const perMTok = (v) => (typeof v === 'number' && Number.isFinite(v) ? Math.round(v * 1e12) / 1e6 : null);
const same = (a, b) => Math.abs(a - b) <= 1e-9 * Math.max(1, Math.abs(a), Math.abs(b));

export function litellmKey(model) {
  if (Object.hasOwn(map, model.id)) return map[model.id];
  if (model.maker === 'Anthropic' || model.maker === 'OpenAI') return model.id;
  if (model.maker === 'Google') return `gemini/${model.id}`;
  return null;
}

// The rates in effect now: the latest dated schedule step that has started, else the base rates.
function effectiveRates(model) {
  const steps = (model.schedule ?? []).filter((s) => new Date(s.from) <= now).sort((a, b) => a.from.localeCompare(b.from));
  return steps.length ? { rates: steps[steps.length - 1].usdPerMTok, from: steps[steps.length - 1].from } : { rates: model.usdPerMTok, from: null };
}

const priceChanges = [];
const missing = [];
for (const model of catalog.models) {
  const key = litellmKey(model);
  if (!key) continue;
  const entry = litellm[key];
  if (!entry) { missing.push({ id: model.id, key }); continue; }
  const { rates, from: stepFrom } = effectiveRates(model);
  for (const [field, src] of FIELDS) {
    const next = perMTok(entry[src]);
    if (next == null) continue; // LiteLLM has no value: keep ours (e.g. implicit-cache writes priced as input)
    const prev = rates[field];
    if (prev != null && same(prev, next)) continue;
    if (prev == null && field === 'cacheWriteExtended') continue; // only track a 1-hour price the catalog already lists
    priceChanges.push({ id: model.id, name: model.name, field, from: prev ?? null, to: next, scheduledFrom: stepFrom });
    rates[field] = next;
  }
}

// New chat models from the three API vendors, not yet covered by any catalog entry.
const NOISE = /(image|tts|audio|realtime|live|transcribe|search|embed|vision|instruct|exp|latest|preview-\d|computer-use|deep-research|codex-mini)/;
const DATED = /-(\d{8}|\d{4}-\d{2}-\d{2}|\d{4})$/;
export function isRelevant(key, entry) {
  if (!entry || entry.mode !== 'chat' || DATED.test(key) || NOISE.test(key)) return false;
  if (entry.litellm_provider === 'anthropic') return /^claude-[a-z0-9.-]+$/.test(key);
  if (entry.litellm_provider === 'openai') return /^gpt-[a-z0-9.-]+$/.test(key);
  if (entry.litellm_provider === 'gemini') return /^gemini\/gemini-[a-z0-9.-]+$/.test(key);
  return false;
}
const makerOf = (entry) => ({ anthropic: 'Anthropic', openai: 'OpenAI', gemini: 'Google' })[entry.litellm_provider];
function displayName(id) {
  const words = [];
  for (const token of id.split('-')) {
    if (/^\d+(\.\d+)?$/.test(token) && words.length && /^\d/.test(words[words.length - 1])) words[words.length - 1] += `.${token}`;
    else words.push(token);
  }
  if (words[0] === 'gpt') return `GPT-${words.slice(1).map((w) => (/^\d/.test(w) ? w : w[0].toUpperCase() + w.slice(1))).join(' ')}`;
  return words.map((w) => (/^\d/.test(w) ? w : w[0].toUpperCase() + w.slice(1))).join(' ');
}

const newModels = [];
for (const [key, entry] of Object.entries(litellm)) {
  if (!isRelevant(key, entry) || ignore.has(key) || matchModel(catalog, key)) continue;
  const id = key.replace(/^gemini\//, '');
  const input = perMTok(entry.input_cost_per_token);
  const output = perMTok(entry.output_cost_per_token);
  if (input == null || output == null) continue;
  const rates = { input, output, cacheRead: perMTok(entry.cache_read_input_token_cost) ?? input, cacheWrite: perMTok(entry.cache_creation_input_token_cost) ?? input };
  const ext = perMTok(entry.cache_creation_input_token_cost_above_1hr);
  if (ext != null) rates.cacheWriteExtended = ext;
  const maker = makerOf(entry);
  // OpenAI is left out: Codex runs its models with a smaller window than the API figure LiteLLM lists.
  const contextWindow = maker !== 'OpenAI' && Number.isInteger(entry.max_input_tokens) ? { contextWindow: { tokens: entry.max_input_tokens } } : {};
  const model = { id, name: displayName(id), maker, match: [id], usdPerMTok: rates, ...contextWindow, note: 'auto-added from LiteLLM; check the name and long-context tier', source: SOURCES[maker], checkedAt: now.toISOString().slice(0, 10) };
  catalog.models.push(model);
  newModels.push({ id, key, name: model.name, input, output });
}

const changed = priceChanges.length > 0 || newModels.length > 0;
if (changed) {
  const today = now.toISOString().slice(0, 10);
  const [date, n] = String(catalog.version).split('.');
  catalog.version = date === today ? `${today}.${Number(n || 0) + 1}` : `${today}.1`;
  catalog.generatedAt = now.toISOString().replace(/\.\d{3}Z$/, 'Z');
  catalog.checkedAt = catalog.generatedAt;
  for (const c of priceChanges) {
    const model = catalog.models.find((m) => m.id === c.id);
    model.checkedAt = today;
  }
  writeFileSync(feedPath, `${JSON.stringify(catalog, null, 1)}\n`);
}

const fmt = (v) => (v == null ? '—' : `$${v}`);
const pct = (c) => (c.from ? Math.round(((c.to - c.from) / c.from) * 100) : null);
const lines = [`价格表自动核对（LiteLLM 公开价格文件）· ${now.toISOString().slice(0, 10)} · 新版本 ${catalog.version}`, ''];
if (priceChanges.length) {
  lines.push('### 价格变化', '', '| 模型 | 项目 | 原价 | 新价 | 变动 |', '| --- | --- | --- | --- | --- |');
  for (const c of priceChanges) {
    const p = pct(c);
    lines.push(`| ${c.name} | ${c.field}${c.scheduledFrom ? `（定时价格档，自 ${c.scheduledFrom.slice(0, 10)} 起）` : ''} | ${fmt(c.from)} | ${fmt(c.to)} | ${p == null ? '新增' : `${p > 0 ? '+' : ''}${p}%`}${p != null && Math.abs(p) >= 50 ? ' **可疑**' : ''} |`);
  }
  lines.push('');
}
if (newModels.length) {
  lines.push('### 新模型（已按 LiteLLM 价格加入，请核对名称和长上下文价）', '', '| 模型 | LiteLLM key | 输入 | 输出 |', '| --- | --- | --- | --- |');
  for (const m of newModels) lines.push(`| ${m.name} | \`${m.key}\` | ${fmt(m.input)} | ${fmt(m.output)} |`);
  lines.push('', '不想跟踪的模型，把 key 加进 `sources/litellm-ignore.json`。', '');
}
if (missing.length) {
  lines.push('### LiteLLM 里找不到（价格未核对）', '', ...missing.map((m) => `- ${m.id}（\`${m.key}\`）`), '',
    '处理：在 `sources/litellm-map.json` 里把这个模型改成新的 key，或者设为 `null`（不再跟踪，比如已退役），推送后第二天恢复核对。', '');
}
lines.push('核对来源：', ...Object.entries(SOURCES).map(([k, v]) => `- ${k}：${v}`));
if (!missing.length) lines.push('', '合并即确认：发布流程会验证签名并上线，App 一天内更新。');
const summary = { changed, version: catalog.version, priceChanges, newModels, missing };
if (args.summary) writeFileSync(args.summary, `${JSON.stringify(summary, null, 1)}\n`);
if (args.body) writeFileSync(args.body, `${lines.join('\n')}\n`);
console.log(`changed=${changed}`);
if (missing.length) {
  console.error(`tracked models missing from LiteLLM: ${missing.map((m) => m.key).join(', ')}`);
  process.exit(3);
}
