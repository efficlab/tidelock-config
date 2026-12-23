import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  compareFeedVersions,
  diffHarnessRegistries,
  validateHarnessRegistryBytes,
} from './validate-harness-registry.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const trustedKeys = JSON.parse(readFileSync(join(root, 'keys', 'trusted-keys.json'), 'utf8'));
const currentBytes = readFileSync(join(root, 'feeds', 'harness-registry.json'));
const currentFeed = JSON.parse(currentBytes.toString('utf8'));
const clone = () => structuredClone(currentFeed);
const byId = (feed, id) => {
  const found = feed.harnesses.find((h) => h.id === id);
  assert.ok(found, `expected harness "${id}"`);
  return found;
};

test('current feeds/harness-registry.json validates cleanly', () => {
  const res = validateHarnessRegistryBytes(currentBytes, { trustedKeys, requireKey: 'k1' });
  assert.equal(res.ok, true, res.errors.join('; '));
  assert.ok(res.feed.harnesses.length >= 1);
});

test('compareFeedVersions compares sequence numbers numerically, not lexicographically', () => {
  assert.equal(compareFeedVersions('2026-12-23.10', '2026-12-23.2'), 1);
  assert.equal(compareFeedVersions('2026-12-23.1', '2026-12-22.99'), 1);
  assert.equal(compareFeedVersions('2026-12-22.1', '2026-12-22.1'), 0);
  assert.equal(compareFeedVersions('2026-12-21.5', '2026-12-22.1'), -1);
});

test('rejects forbidden shell binaries, unsafe scriptURL, and restricted-mode bypass flags', () => {
  const badBin = clone();
  byId(badBin, 'agy').binaries = ['bash'];
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badBin), { trustedKeys }).ok, false);

  const badUrl = clone();
  const nativeRecipe = byId(badUrl, 'agy').installRecipes.find((r) => r.channel === 'native_script');
  assert.ok(nativeRecipe);
  nativeRecipe.scriptURL = 'http://example.com/install.sh';
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badUrl), { trustedKeys }).ok, false);

  const badBypass = clone();
  byId(badBypass, 'claude_code').defaultProfile.relaySpec.permissionModeArgs.plan = ['--dangerously-skip-permissions'];
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badBypass), { trustedKeys }).ok, false);

  const badModeVal = clone();
  byId(badModeVal, 'claude_code').defaultProfile.relaySpec.permissionModeArgs.ask = ['--permission-mode', 'bypassPermissions'];
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badModeVal), { trustedKeys }).ok, false);
});

test('rejects unknown keyId, mismatched requireKey, strict ISO checkedAt, and bad auth/pty/regex rules', () => {
  const badKey = clone();
  badKey.keyId = 'k99';
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badKey), { trustedKeys }).ok, false);
  assert.equal(validateHarnessRegistryBytes(currentBytes, { trustedKeys, requireKey: 'k2' }).ok, false);

  const looseDate = clone();
  looseDate.checkedAt = '2026-12-23';
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(looseDate), { trustedKeys }).ok, false);

  const badPath = clone();
  const fileCheck = byId(badPath, 'agy').defaultProfile.authChecks.find((c) => c.type === 'file_non_empty');
  assert.ok(fileCheck);
  fileCheck.path = '/etc/passwd';
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badPath), { trustedKeys }).ok, false);

  const badProbe = clone();
  byId(badProbe, 'agy').defaultProfile.usageSpec.ptyProbe.probeCommand = '/usage;id';
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badProbe), { trustedKeys }).ok, false);

  const badRegex = clone();
  byId(badRegex, 'agy').defaultProfile.usageSpec.ptyProbe.patterns[0].regex = '([unclosed';
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badRegex), { trustedKeys }).ok, false);

  const badFlag = clone();
  byId(badFlag, 'agy').defaultProfile.versionArgs = ['-e', 'evil'];
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badFlag), { trustedKeys }).ok, false);
});

test('rejects omitted required Swift Codable fields (source, optionalFlags, displayCommand, fallbacks)', () => {
  const noSource = clone();
  delete byId(noSource, 'claude_code').defaultProfile.source;
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(noSource), { trustedKeys }).ok, false);

  const noOptFlags = clone();
  delete byId(noOptFlags, 'claude_code').defaultProfile.relaySpec.optionalFlags;
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(noOptFlags), { trustedKeys }).ok, false);

  const badPermObj = clone();
  byId(badPermObj, 'claude_code').defaultProfile.relaySpec.permissionModeArgs = [];
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badPermObj), { trustedKeys }).ok, false);

  const noFallbacks = clone();
  delete byId(noFallbacks, 'claude_code').defaultProfile.usageSpec.fallbacks;
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(noFallbacks), { trustedKeys }).ok, false);
});

test('diffHarnessRegistries detects normal hotfix vs privilege-shrinkage fields (including brewIsCask, removed, new native_script)', () => {
  const [curDate, curSeq] = String(currentFeed.version).split('.');
  const nextVer = (offset) => `${curDate}.${Number(curSeq) + offset}`;

  const hotfix = clone();
  hotfix.version = nextVer(1);
  const cc = byId(hotfix, 'claude_code');
  cc.versionProfiles.push({
    ...structuredClone(cc.defaultProfile),
    versionConstraint: '>=2.1.0',
  });
  const d1 = diffHarnessRegistries(currentFeed, hotfix);
  assert.equal(d1.versionOrder, 1);
  assert.deepEqual(d1.changedHarnesses, ['claude_code']);
  assert.equal(d1.needsAppRelease, false);

  const restricted = clone();
  restricted.version = nextVer(2);
  byId(restricted, 'claude_code').brewIsCask = true;
  restricted.harnesses.push({
    ...structuredClone(byId(restricted, 'agy')),
    id: 'new_harness',
  });
  const d2 = diffHarnessRegistries(currentFeed, restricted);
  assert.equal(d2.needsAppRelease, true);
  assert.deepEqual(
    d2.privilegeShrinkageChanges,
    [
      { id: 'claude_code', fields: ['brewIsCask'] },
      { id: 'new_harness', fields: ['installRecipes(native_script)'] },
    ],
  );

  const removed = clone();
  removed.version = nextVer(3);
  removed.harnesses = removed.harnesses.filter((h) => h.id !== 'comate');
  const d3 = diffHarnessRegistries(currentFeed, removed);
  assert.deepEqual(d3.removedHarnesses, ['comate']);
  assert.equal(d3.needsAppRelease, true);
});
