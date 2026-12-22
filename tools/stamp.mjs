#!/usr/bin/env node
// Daily re-sign of the built site: sets each selected feed's top-level `checkedAt` to now and signs again,
// so the apps can tell "prices unchanged and checked today" from "the pipeline stopped". Content otherwise stays as in the repo.
// Runs after tools/build.mjs on site/v1; needs the private key (TIDELOCK_FEED_KEY_DIR, see tools/sign.mjs).
// Usage: node tools/stamp.mjs [--now <iso>] [feed-name ...]   (omitting feed names stamps all feeds)
import { createHash, createPrivateKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const site = join(root, 'site', 'v1');
const args = process.argv.slice(2);
let nowOverride = null;
const requestedNames = [];
for (let i = 0; i < args.length; i += 1) {
  const arg = args[i];
  if (arg === '--now') {
    if (i + 1 >= args.length) throw new Error('stamp.mjs: --now requires an ISO timestamp argument');
    nowOverride = args[++i];
  } else if (arg.startsWith('--now=')) {
    nowOverride = arg.slice('--now='.length);
    if (!nowOverride) throw new Error('stamp.mjs: --now= requires a non-empty ISO timestamp');
  } else if (arg.startsWith('-')) {
    throw new Error(`stamp.mjs: unknown option "${arg}"`);
  } else {
    requestedNames.push(arg);
  }
}
const parsedDate = nowOverride ? new Date(nowOverride) : new Date();
if (Number.isNaN(parsedDate.getTime())) {
  throw new Error(`stamp.mjs: invalid timestamp "${nowOverride}"`);
}
const now = parsedDate.toISOString().replace(/\.\d{3}Z$/, 'Z');
const keyDir = process.env.TIDELOCK_FEED_KEY_DIR || join(homedir(), '.config', 'efficlab', 'price-catalog');

const index = JSON.parse(readFileSync(join(site, 'index.json'), 'utf8'));
const knownNames = new Set(index.feeds.map((entry) => entry.name));
const unknownNames = requestedNames.filter((name) => !knownNames.has(name));
if (unknownNames.length > 0) {
  throw new Error(`unknown feed name(s) in stamp.mjs: ${unknownNames.join(', ')}`);
}
const targetSet = requestedNames.length > 0 ? new Set(requestedNames) : null;
let stamped = 0;
for (const entry of index.feeds) {
  if (targetSet && !targetSet.has(entry.name)) continue;
  const file = join(site, `${entry.name}.json`);
  const feed = JSON.parse(readFileSync(file, 'utf8'));
  feed.checkedAt = now;
  const bytes = Buffer.from(`${JSON.stringify(feed, null, 1)}\n`);
  const signature = sign(null, bytes, createPrivateKey(readFileSync(join(keyDir, `${feed.keyId}.pem`))));
  writeFileSync(file, bytes);
  writeFileSync(`${file}.sig`, `${signature.toString('base64')}\n`);
  Object.assign(entry, { checkedAt: now, sha256: createHash('sha256').update(bytes).digest('hex') });
  stamped += 1;
}
writeFileSync(join(site, 'index.json'), `${JSON.stringify(index, null, 1)}\n`);
console.log(`stamped ${stamped} feed(s) checkedAt=${now}`);
