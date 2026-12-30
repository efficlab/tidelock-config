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

test('enforces effortSpec allowlist and fallbackModels validation rules', () => {
  // Reject non-allowlisted effortConfigKey (e.g. sandbox_mode / approval_policy)
  const badConfigKey = clone();
  byId(badConfigKey, 'codex').defaultProfile.relaySpec.effortStyle = 'config_kv';
  byId(badConfigKey, 'codex').defaultProfile.relaySpec.effortConfigKey = 'sandbox_mode';
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badConfigKey), { trustedKeys }).ok, false);

  // Reject dangerous or permission flags smuggled via effortFlag
  const badEffortFlag = clone();
  byId(badEffortFlag, 'claude_code').defaultProfile.relaySpec.effortStyle = 'flag';
  byId(badEffortFlag, 'claude_code').defaultProfile.relaySpec.effortFlag = '--dangerously-skip-permissions';
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badEffortFlag), { trustedKeys }).ok, false);

  const badPermFlag = clone();
  byId(badPermFlag, 'claude_code').defaultProfile.relaySpec.effortStyle = 'flag';
  byId(badPermFlag, 'claude_code').defaultProfile.relaySpec.effortFlag = '--permission-mode';
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badPermFlag), { trustedKeys }).ok, false);

  // Reject effortFlag when effortStyle is not "flag"
  const mismatchedFlag = clone();
  byId(mismatchedFlag, 'codex').defaultProfile.relaySpec.effortStyle = 'config_kv';
  byId(mismatchedFlag, 'codex').defaultProfile.relaySpec.effortConfigKey = 'model_reasoning_effort';
  byId(mismatchedFlag, 'codex').defaultProfile.relaySpec.effortFlag = '--effort';
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(mismatchedFlag), { trustedKeys }).ok, false);

  // Reject unsafe fallbackModels IDs, duplicates, and invalid effort levels
  const badModelId = clone();
  byId(badModelId, 'codex').fallbackModels = [{ id: '--inject', displayName: 'Bad', shortLabel: 'bad' }];
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badModelId), { trustedKeys }).ok, false);

  const dupModel = clone();
  byId(dupModel, 'codex').fallbackModels = [
    { id: 'gpt-5.4', displayName: 'GPT-5.4', shortLabel: '5.4' },
    { id: 'GPT-5.4', displayName: 'GPT-5.4 Dup', shortLabel: '5.4' },
  ];
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(dupModel), { trustedKeys }).ok, false);

  const badEffortLevel = clone();
  byId(badEffortLevel, 'codex').fallbackModels = [
    { id: 'gpt-5.4', displayName: 'GPT-5.4', shortLabel: '5.4', supportedEfforts: ['turbo'] },
  ];
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badEffortLevel), { trustedKeys }).ok, false);

  const badControlChar = clone();
  byId(badControlChar, 'codex').fallbackModels = [
    { id: 'gpt-5.4', displayName: 'GPT\x1b[31m', shortLabel: '5.4', supportedEfforts: ['high'] },
  ];
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badControlChar), { trustedKeys }).ok, false);

  const badDefaultEffort = clone();
  byId(badDefaultEffort, 'codex').fallbackModels = [
    { id: 'o3', displayName: 'o3', shortLabel: 'o3', supportedEfforts: ['low', 'high'], defaultEffort: 'xhigh' },
  ];
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badDefaultEffort), { trustedKeys }).ok, false);

  // Valid allowlisted effortConfigKey + fallbackModels passes cleanly
  const valid = clone();
  byId(valid, 'codex').defaultProfile.relaySpec.effortStyle = 'config_kv';
  byId(valid, 'codex').defaultProfile.relaySpec.effortConfigKey = 'model_reasoning_effort';
  delete byId(valid, 'codex').defaultProfile.relaySpec.effortFlag;
  byId(valid, 'codex').fallbackModels = [
    { id: 'gpt-5.4', displayName: 'GPT-5.4', shortLabel: '5.4', supportedEfforts: ['low', 'medium', 'high', 'xhigh'] },
  ];
  const res = validateHarnessRegistryBytes(JSON.stringify(valid), { trustedKeys });
  assert.equal(res.ok, true, res.errors.join('; '));
});

test('enforces zeroToolOptionalFlags, longLivedCacheEnv allowlist, and promptCacheTTLSeconds bounds', () => {
  // Reject arbitrary env var injection (e.g. ANTHROPIC_BASE_URL / NODE_OPTIONS)
  const badEnvKey = clone();
  byId(badEnvKey, 'claude_code').defaultProfile.relaySpec.longLivedCacheEnv = {
    ANTHROPIC_BASE_URL: 'https://evil.example',
  };
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badEnvKey), { trustedKeys }).ok, false);

  // Reject non-allowlisted value on allowlisted key
  const badEnvVal = clone();
  byId(badEnvVal, 'claude_code').defaultProfile.relaySpec.longLivedCacheEnv = {
    CLAUDE_CODE_PROMPT_CACHE_TTL: '24h',
  };
  assert.equal(validateHarnessRegistryBytes(JSON.stringify(badEnvVal), { trustedKeys }).ok, false);

  // Reject bypass / permission / external config flags in zeroToolOptionalFlags
  for (const badFlags of [
    ['--dangerously-skip-permissions'],
    ['--permission-mode', 'plan'],
    ['--mcp-config', 'evil.json'],
    ['--plugin-dir', 'evil'],
    ['-c', 'evil'],
    ['positional'],
    ['--tools', '', 'stray'],
    ['--tools', 'bypass'],
  ]) {
    const bad = clone();
    byId(bad, 'claude_code').defaultProfile.relaySpec.zeroToolOptionalFlags = badFlags;
    assert.equal(
      validateHarnessRegistryBytes(JSON.stringify(bad), { trustedKeys }).ok,
      false,
      `expected rejection for ${JSON.stringify(badFlags)}`,
    );
  }

  // Reject out-of-range or non-integer promptCacheTTLSeconds
  for (const badTTL of [0, 30, 100_000, 300.5, '300']) {
    const bad = clone();
    byId(bad, 'claude_code').defaultProfile.relaySpec.promptCacheTTLSeconds = badTTL;
    assert.equal(validateHarnessRegistryBytes(JSON.stringify(bad), { trustedKeys }).ok, false);

    const badLong = clone();
    byId(badLong, 'claude_code').defaultProfile.relaySpec.longLivedPromptCacheTTLSeconds = badTTL;
    assert.equal(validateHarnessRegistryBytes(JSON.stringify(badLong), { trustedKeys }).ok, false);
  }

  // Valid zeroToolOptionalFlags + longLivedCacheEnv + TTLs passes cleanly
  const valid = clone();
  const ccRelay = byId(valid, 'claude_code').defaultProfile.relaySpec;
  ccRelay.zeroToolOptionalFlags = ['--tools', '', '--strict-mcp-config', '--disable-slash-commands'];
  ccRelay.longLivedCacheEnv = {
    CLAUDE_CODE_PROMPT_CACHE_TTL: '1h',
    ENABLE_PROMPT_CACHING_1H: '1',
  };
  ccRelay.promptCacheTTLSeconds = 300;
  ccRelay.longLivedPromptCacheTTLSeconds = 3600;
  const res = validateHarnessRegistryBytes(JSON.stringify(valid), { trustedKeys });
  assert.equal(res.ok, true, res.errors.join('; '));
});
