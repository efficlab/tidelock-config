#!/usr/bin/env node
// Signs one feed: feeds/<name>.json -> feeds/<name>.json.sig (base64 Ed25519 signature over the exact file bytes).
// The private key named by the feed's `keyId` is read from TIDELOCK_FEED_KEY_DIR
// (default ~/.config/efficlab/price-catalog/<keyId>.pem) and never enters this repository.
import { createPrivateKey, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyFeed } from './verify.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const name = process.argv[2];
if (!name || !/^[a-z0-9-]+$/.test(name)) {
  console.error('usage: node tools/sign.mjs <feed-name>   (e.g. price-catalog)');
  process.exit(1);
}
const file = join(root, 'feeds', `${name}.json`);
const bytes = readFileSync(file);
const feed = JSON.parse(bytes.toString('utf8'));
for (const key of ['schema', 'version', 'keyId', 'checkedAt']) {
  if (!(key in feed)) throw new Error(`${name}.json is missing "${key}"`);
}
const keyDir = process.env.TIDELOCK_FEED_KEY_DIR || join(homedir(), '.config', 'efficlab', 'price-catalog');
const privateKey = createPrivateKey(readFileSync(join(keyDir, `${feed.keyId}.pem`)));
const signature = sign(null, bytes, privateKey).toString('base64');
writeFileSync(`${file}.sig`, `${signature}\n`);
verifyFeed(root, name);
console.log(`signed ${name} ${feed.version} with ${feed.keyId}`);
