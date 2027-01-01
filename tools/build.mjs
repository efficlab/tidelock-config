#!/usr/bin/env node
// Builds the static site deployed to GitHub Pages: every signed feed is verified, then published as
// site/v1/<name>.json + site/v1/<name>.json.sig, with site/v1/index.json listing versions and hashes.
import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyFeed } from './verify.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(root, 'site');
rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, 'v1'), { recursive: true });

const names = readdirSync(join(root, 'feeds')).filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5)).sort();
const index = [];
for (const name of names) {
  const { feed, bytes, signature } = verifyFeed(root, name);
  writeFileSync(join(out, 'v1', `${name}.json`), bytes);
  writeFileSync(join(out, 'v1', `${name}.json.sig`), `${signature.toString('base64')}\n`);
  index.push({
    name,
    schema: feed.schema,
    version: feed.version,
    checkedAt: feed.checkedAt,
    keyId: feed.keyId,
    sha256: createHash('sha256').update(bytes).digest('hex'),
  });
}
writeFileSync(join(out, 'v1', 'index.json'), `${JSON.stringify({ feeds: index }, null, 1)}\n`);
writeFileSync(join(out, 'index.html'), '<!doctype html><meta charset="utf-8"><title>Tidelock config</title><p>Signed configuration feeds for <a href="https://efficlab.com/tidelock/">Tidelock</a>. See <a href="v1/index.json">v1/index.json</a> (<a href="https://efficlab.com/tidelock/privacy.html">Privacy</a> · <a href="https://efficlab.com/tidelock/terms.html">Terms</a>).</p>\n');
writeFileSync(join(out, '.nojekyll'), '');
console.log(`built ${index.length} feed(s): ${index.map((f) => `${f.name}@${f.version}`).join(', ')}`);
