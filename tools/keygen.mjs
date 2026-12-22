#!/usr/bin/env node
// Generates an Ed25519 signing key pair for Tidelock config feeds.
// The private key is written outside the repository (mode 0600); the raw public key is printed
// so it can be added to keys/trusted-keys.json and to the app's built-in trusted keys.
import { generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

const keyId = process.argv[2];
if (!keyId || !/^[a-z0-9-]{1,16}$/.test(keyId)) {
  console.error('usage: node tools/keygen.mjs <keyId>   (e.g. k1, k2)');
  process.exit(1);
}
const dir = process.env.TIDELOCK_FEED_KEY_DIR || join(homedir(), '.config', 'efficlab', 'price-catalog');
const file = join(dir, `${keyId}.pem`);
if (existsSync(file)) {
  console.error(`refusing to overwrite existing key ${file}`);
  process.exit(1);
}
mkdirSync(dir, { recursive: true, mode: 0o700 });
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
writeFileSync(file, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
const raw = publicKey.export({ format: 'jwk' }).x; // base64url raw 32-byte key
const b64 = Buffer.from(raw, 'base64url').toString('base64');
console.log(`private key: ${file}`);
console.log(`public key (${keyId}): ${b64}`);
