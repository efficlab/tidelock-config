#!/usr/bin/env node
// Weekly best-effort check of the subscription pricing pages linked from the catalog's plans (`source`):
// is each plan's price (e.g. "$199.99") still shown on its page? Plan prices are never edited automatically.
// A plan whose state changes to "missing" (price no longer on the page) or "unreachable" produces an issue body;
// sources/plan-pages.json remembers each plan's last state so the same finding is reported once. Plans that were
// already missing or unreachable when first recorded are listed in every alert but never alert on their own.
// Usage: node tools/check-plan-pages.mjs [--body <file>]   prints alert=true|false for $GITHUB_OUTPUT
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const bodyArg = process.argv.indexOf('--body');
const catalog = JSON.parse(readFileSync(join(root, 'feeds', 'price-catalog.json'), 'utf8'));
const statePath = join(root, 'sources', 'plan-pages.json');
const previous = JSON.parse(readFileSync(statePath, 'utf8'));

const pages = new Map();
for (const url of new Set(catalog.plans.map((p) => p.source).filter(Boolean))) {
  try {
    const r = await fetch(url, {
      headers: { 'User-Agent': 'tidelock-config price check (+https://github.com/efficlab/tidelock-config)' },
      signal: AbortSignal.timeout(20_000),
    });
    pages.set(url, r.ok ? { text: (await r.text()).replace(/<[^>]+>/g, ' ') } : { error: `HTTP ${r.status}` });
  } catch (e) {
    pages.set(url, { error: String(e.message || e) });
  }
}

const shown = (text, price) => {
  const s = Number.isInteger(price) ? `${price}(?:\\.00)?` : price.toFixed(2).replace('.', '\\.');
  // `$20`, `$20.00`, `$20.` at a sentence end; not `$200` or `$20.5`.
  return new RegExp(`\\$\\s?${s}(?!\\d)(?!\\.\\d)`).test(text);
};
const state = {};
const findings = [];
for (const plan of catalog.plans) {
  const page = pages.get(plan.source);
  const now = !page ? 'unreachable' : page.error ? 'unreachable' : shown(page.text, plan.priceUsd) ? 'found' : 'missing';
  state[plan.id] = now;
  const before = previous[plan.id];
  if (now !== 'found' && before !== undefined && before !== now) findings.push({ plan, now, before, error: page?.error });
}
writeFileSync(statePath, `${JSON.stringify(state, null, 1)}\n`);

const label = { missing: '页面上找不到这个价格', unreachable: '页面打不开或被拦' };
const lines = ['每周套餐价格页检查（只提醒，不会自动改价格）', ''];
for (const f of findings) {
  lines.push(`- ${f.plan.id}（${f.plan.name} $${f.plan.priceUsd}）：${label[f.now]}${f.error ? `（${f.error}）` : ''}，上次是 ${f.before}。来源：${f.plan.source}`);
}
const unmonitored = catalog.plans.filter((p) => state[p.id] !== 'found' && !findings.some((f) => f.plan.id === p.id));
if (unmonitored.length) lines.push('', `一直无法在页面上核对的套餐（请偶尔手动看一眼）：${unmonitored.map((p) => `${p.id}（${state[p.id]}）`).join('、')}`);
lines.push('', '请打开来源页面核对。需要改价格时：编辑 `feeds/price-catalog.json` 的 `plans`，`node tools/sign.mjs price-catalog`，推送。');
if (bodyArg > 0) writeFileSync(process.argv[bodyArg + 1], `${lines.join('\n')}\n`);
console.log(`alert=${findings.length > 0}`);
