#!/usr/bin/env node
// Daily re-sign of the built site: sets each feed's top-level `checkedAt` to now and signs again, so the apps can
// tell "prices unchanged and checked today" from "the pipeline stopped". Content otherwise stays as in the repo.
// Runs after tools/build.mjs on site/v1; needs the private key (TIDELOCK_FEED_KEY_DIR, see tools/sign.mjs).
import { createHash, createPrivateKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const site = join(root, 'site', 'v1');
const nowArg = process.argv.indexOf('--now');
const now = (nowArg > 0 ? new Date(process.argv[nowArg + 1]) : new Date()).toISOString().replace(/\.\d{3}Z$/, 'Z');
const keyDir = process.env.TIDELOCK_FEED_KEY_DIR || join(homedir(), '.config', 'efficlab', 'price-catalog');

const index = JSON.parse(readFileSync(join(site, 'index.json'), 'utf8'));
for (const entry of index.feeds) {
  const file = join(site, `${entry.name}.json`);
  const feed = JSON.parse(readFileSync(file, 'utf8'));
  feed.checkedAt = now;
  const bytes = Buffer.from(`${JSON.stringify(feed, null, 1)}\n`);
  const signature = sign(null, bytes, createPrivateKey(readFileSync(join(keyDir, `${feed.keyId}.pem`))));
  writeFileSync(file, bytes);
  writeFileSync(`${file}.sig`, `${signature.toString('base64')}\n`);
  Object.assign(entry, { checkedAt: now, sha256: createHash('sha256').update(bytes).digest('hex') });
}
writeFileSync(join(site, 'index.json'), `${JSON.stringify(index, null, 1)}\n`);
console.log(`stamped ${index.feeds.length} feed(s) checkedAt=${now}`);
