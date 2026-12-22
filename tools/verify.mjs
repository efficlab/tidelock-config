// Verifies feeds/<name>.json against feeds/<name>.json.sig with the public keys in keys/trusted-keys.json.
import { createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export function trustedKey(root, keyId) {
  const keys = JSON.parse(readFileSync(join(root, 'keys', 'trusted-keys.json'), 'utf8'));
  const raw = keys[keyId];
  if (!raw) throw new Error(`unknown keyId "${keyId}"`);
  // Wrap the raw 32-byte Ed25519 key in an SPKI header so Node can import it.
  const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(raw, 'base64')]);
  return createPublicKey({ key: spki, format: 'der', type: 'spki' });
}

export function verifyFeed(root, name) {
  const bytes = readFileSync(join(root, 'feeds', `${name}.json`));
  const signature = Buffer.from(readFileSync(join(root, 'feeds', `${name}.json.sig`), 'utf8').trim(), 'base64');
  const feed = JSON.parse(bytes.toString('utf8'));
  if (!verify(null, bytes, trustedKey(root, feed.keyId), signature)) {
    throw new Error(`${name}.json: signature does not match (re-run tools/sign.mjs ${name})`);
  }
  return { feed, bytes, signature };
}
