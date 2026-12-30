#!/usr/bin/env node
// Validates feeds/harness-registry.json against the same Codable schema and security rules enforced
// by the Tidelock apps (HarnessRegistryTrust + HarnessRegistryValidator).
//
// Usage:
//   node tools/validate-harness-registry.mjs [file]
//     [--keys <trusted-keys.json>]
//     [--require-key <keyId>]
//     [--against-ref <git-ref> | --against-file <path>]
//     [--diff-json]
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const MAX_BYTES = 2 * 1024 * 1024;
const STRICT_ISO8601_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const ALLOWED_SHELLS = new Set(['bash', 'sh']);
const ALLOWED_CHANNELS = new Set(['native_script', 'brew_cask', 'brew_formula', 'npm', 'pnpm', 'bun']);
const ALLOWED_PROFILE_SOURCES = new Set(['bundled', 'remote', 'user_auto_locked', 'user_manual']);
const ALLOWED_AUTH_TYPES = new Set(['command_exit_zero', 'file_non_empty', 'directory_non_empty', 'app_bundle']);
const ALLOWED_LOGIN_MODES = new Set(['interactive_terminal', 'open_app']);
const ALLOWED_USAGE_STRATEGIES = new Set(['cli_json', 'pty_probe', 'passive_only', 'app_managed']);
const ALLOWED_PERCENT_SEMANTICS = new Set(['auto', 'remaining', 'used']);
const ALLOWED_PROMPT_STYLES = new Set(['flag_equals', 'double_dash', 'flag_separate', 'none']);
const ALLOWED_RELAY_TIERS = new Set(['acp', 'bidirectional_stream_json', 'oneshot_stream_json', 'raw_pty']);
const ALLOWED_PERMISSION_MODES = new Set(['ask', 'accept-edits', 'plan', 'auto']);
const ALLOWED_EFFORT_STYLES = new Set(['flag', 'config_kv', 'acp_config', 'model_variant']);
const ALLOWED_EFFORT_CONFIG_KEYS = new Set(['model_reasoning_effort']);
const ALLOWED_EFFORT_LEVELS = new Set(['none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max']);
const ALLOWED_LONG_LIVED_CACHE_ENV = {
  CLAUDE_CODE_PROMPT_CACHE_TTL: new Set(['5m', '1h']),
  ENABLE_PROMPT_CACHING_1H: new Set(['1', 'true']),
};
const PROMPT_CACHE_TTL_MIN_SECONDS = 60;
const PROMPT_CACHE_TTL_MAX_SECONDS = 86_400;
const SAFE_MODEL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}$/;

const FORBIDDEN_SHELL_EXECUTABLES = new Set([
  'sh', 'bash', 'zsh', 'dash', 'fish', 'csh', 'tcsh', 'ksh',
  'python', 'python3', 'perl', 'ruby', 'node', 'deno', 'bun', 'osascript',
  'curl', 'wget', 'env', 'sudo', 'su', 'awk', 'sed', 'xargs', 'eval', 'exec',
  'open', 'launchctl', 'security', 'nc', 'ncat', 'ssh', 'scp', 'rsync',
]);

const FORBIDDEN_PROFILE_ARG_FLAGS = new Set(['-c', '-e', '--eval', '--exec', '-x']);

const FORBIDDEN_ZERO_TOOL_FLAGS = new Set([
  '--mcp-config',
  '--plugin-dir',
  '--settings',
  '--setting-sources',
  '--add-dir',
  '--agent',
  '--agents',
  '--allowed-tools',
  '--allowedtools',
  '--system-prompt',
  '--system-prompt-file',
  '--append-system-prompt',
  '--append-system-prompt-file',
]);

const DANGEROUS_BYPASS_FLAGS = new Set([
  '-y',
  '--dangerously-skip-permissions',
  '--dangerously-bypass-approvals-and-sandbox',
  '--yolo',
  '--no-sandbox',
  '--full-auto',
]);

const PERMISSION_OR_SANDBOX_FLAGS = new Set([
  '--approval-mode',
  '--permission-mode',
  '--mode',
  '--sandbox',
]);

const DANGEROUS_MODE_VALUES = new Set([
  'yolo',
  'bypasspermissions',
  'bypass',
  'auto',
  'danger-full-access',
  'never',
  'off',
  'disabled',
]);

const PRIVILEGE_SHRINKAGE_FIELDS = [
  'binaries',
  'installRecipes',
  'appBundlePath',
  'brewPackageName',
  'brewIsCask',
  'npmPackageName',
];

const isPlainObject = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const isStringArray = (v) => Array.isArray(v) && v.every((x) => typeof x === 'string');

export function parseFeedVersion(raw) {
  if (typeof raw !== 'string') return null;
  const m = raw.match(/^(\d{4}-\d{2}-\d{2})\.(\d+)$/);
  if (!m) return null;
  const seq = Number(m[2]);
  if (!Number.isSafeInteger(seq) || seq < 0) return null;
  return { date: m[1], seq };
}

export function compareFeedVersions(aRaw, bRaw) {
  const a = parseFeedVersion(aRaw);
  const b = parseFeedVersion(bRaw);
  if (!a || !b) return null;
  if (a.date !== b.date) return a.date < b.date ? -1 : 1;
  if (a.seq !== b.seq) return a.seq < b.seq ? -1 : 1;
  return 0;
}

export function isSafeExecutableToken(token) {
  if (typeof token !== 'string' || !token || token.startsWith('-') || token.includes('/') || token.includes(' ') || token.includes('..')) {
    return false;
  }
  if (FORBIDDEN_SHELL_EXECUTABLES.has(token.toLowerCase())) return false;
  return /^[A-Za-z0-9._-]+$/.test(token);
}

export function isSafePackageToken(token) {
  if (typeof token !== 'string' || !token || token.startsWith('-') || token.includes('..')) return false;
  if (/[: ;&|`$]/.test(token)) return false;
  return /^[A-Za-z0-9._/@-]+$/.test(token);
}

export function isSafeAppBundlePath(p) {
  if (typeof p !== 'string' || !p || p.includes('..') || /[\0\n\r]/.test(p)) return false;
  return (p.startsWith('/Applications/') || p.startsWith('~/Applications/')) && p.endsWith('.app');
}

export function isSafeFlagToken(token) {
  return typeof token === 'string' && /^-{1,2}[A-Za-z0-9][A-Za-z0-9_-]{0,48}$/.test(token);
}

export function isSafeSubcommandToken(token) {
  return typeof token === 'string' && /^[a-z][a-z0-9_-]{0,31}$/.test(token);
}

export function isSafeRelayArgument(token) {
  if (typeof token !== 'string' || !token || token === '--' || token.length > 66 || token.includes('..')) return false;
  return /^-{0,2}[A-Za-z0-9][A-Za-z0-9._:=-]{0,63}$/.test(token);
}

export function isSafeProfileCLIArg(token) {
  if (typeof token !== 'string' || !token || token.length > 96 || token.includes('..')) return false;
  if (/[\0\n\r;|&`$<>]/.test(token)) return false;
  const lower = token.toLowerCase();
  const flagPrefix = lower.split('=', 1)[0];
  if (FORBIDDEN_PROFILE_ARG_FLAGS.has(lower) || FORBIDDEN_PROFILE_ARG_FLAGS.has(flagPrefix)) return false;
  return /^-{0,2}[A-Za-z0-9][A-Za-z0-9._:/=-]{0,93}$/.test(token);
}

export function isSafeAuthCheckPath(p) {
  if (typeof p !== 'string' || !p || p.length > 260 || p.includes('..') || /[\0\n\r]/.test(p)) return false;
  return p.startsWith('~/') || p.startsWith('/Applications/');
}

function validateRegexPattern(pattern, label) {
  if (typeof pattern !== 'string' || !pattern || pattern.length > 256) {
    return `${label}: regex must be 1..256 characters`;
  }
  try {
    // eslint-disable-next-line no-new
    new RegExp(pattern, 'i');
  } catch (e) {
    return `${label}: invalid regex (${e.message})`;
  }
  return null;
}

function isValidVersionConstraint(raw) {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  if (!trimmed || trimmed === '*') return true;
  const clauses = trimmed.split(',').map((s) => s.trim()).filter(Boolean);
  if (!clauses.length) return false;
  return clauses.every((c) => c === '*' || /^(?:==|>=|<=|>|<)?\s*v?\d+(?:\.\d+)*(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?$/.test(c));
}

function validateRecipe(recipe, harnessId) {
  if (!isPlainObject(recipe)) return `${harnessId}: installRecipe must be an object`;
  if (!ALLOWED_CHANNELS.has(recipe.channel)) return `${harnessId}: unsupported install channel "${recipe.channel}"`;
  if (typeof recipe.displayCommand !== 'string' || !recipe.displayCommand.trim()) {
    return `${harnessId}: installRecipe.displayCommand must be a non-empty string`;
  }
  if (recipe.channel === 'native_script') {
    if (typeof recipe.scriptURL !== 'string' || !recipe.scriptURL) {
      return `${harnessId}: native_script requires scriptURL`;
    }
    let parsed;
    try { parsed = new URL(recipe.scriptURL); } catch { return `${harnessId}: invalid scriptURL "${recipe.scriptURL}"`; }
    if (parsed.protocol !== 'https:' || !parsed.hostname) {
      return `${harnessId}: scriptURL must use https:// with a non-empty host`;
    }
    const shell = String(recipe.shell ?? 'bash').toLowerCase();
    if (!ALLOWED_SHELLS.has(shell)) return `${harnessId}: unsupported install script shell "${shell}"`;
    return null;
  }
  if (!isSafePackageToken(recipe.packageName)) {
    return `${harnessId}: invalid packageName "${recipe.packageName}"`;
  }
  if (recipe.brewTap != null && recipe.brewTap !== '' && !isSafePackageToken(recipe.brewTap)) {
    return `${harnessId}: invalid brewTap "${recipe.brewTap}"`;
  }
  return null;
}

function validateRelaySpec(relay, harnessId) {
  if (!isPlainObject(relay)) return `${harnessId}: relaySpec must be an object`;
  if (!ALLOWED_RELAY_TIERS.has(relay.tier)) return `${harnessId}: invalid relaySpec.tier "${relay.tier}"`;
  if (!isStringArray(relay.baseArgs)) return `${harnessId}: relaySpec.baseArgs must be a string array`;
  if (!isStringArray(relay.optionalFlags)) return `${harnessId}: relaySpec.optionalFlags must be a string array`;
  if (!isPlainObject(relay.permissionModeArgs)) return `${harnessId}: relaySpec.permissionModeArgs must be an object`;
  if (!isStringArray(relay.requiredHelpTokens)) return `${harnessId}: relaySpec.requiredHelpTokens must be a string array`;

  const { baseArgs, optionalFlags, permissionModeArgs, requiredHelpTokens } = relay;
  if (baseArgs.length > 24) return `${harnessId}: relaySpec.baseArgs exceeds limit (24)`;
  if (optionalFlags.length > 16) return `${harnessId}: relaySpec.optionalFlags exceeds limit (16)`;
  if (requiredHelpTokens.length > 12) return `${harnessId}: relaySpec.requiredHelpTokens exceeds limit (12)`;

  for (const arg of [...baseArgs, ...optionalFlags]) {
    if (!isSafeRelayArgument(arg)) return `${harnessId}: invalid relaySpec arg "${arg}"`;
  }
  for (const flag of optionalFlags) {
    if (!isSafeFlagToken(flag)) return `${harnessId}: relaySpec.optionalFlags must be a valid flag "${flag}"`;
  }
  for (const [modeKey, modeArgs] of Object.entries(permissionModeArgs)) {
    if (!ALLOWED_PERMISSION_MODES.has(modeKey)) {
      return `${harnessId}: relaySpec.permissionModeArgs unknown key "${modeKey}"`;
    }
    if (!isStringArray(modeArgs) || modeArgs.length > 12) {
      return `${harnessId}: relaySpec.permissionModeArgs[${modeKey}] must be a string array (<=12)`;
    }
    const isRestricted = modeKey === 'ask' || modeKey === 'plan';
    for (let i = 0; i < modeArgs.length; i += 1) {
      const arg = modeArgs[i];
      if (!isSafeRelayArgument(arg)) {
        return `${harnessId}: relaySpec.permissionModeArgs[${modeKey}] invalid arg "${arg}"`;
      }
      if (isRestricted) {
        const lower = arg.toLowerCase();
        const eqIdx = lower.indexOf('=');
        const flagName = eqIdx >= 0 ? lower.slice(0, eqIdx) : lower;
        if (DANGEROUS_BYPASS_FLAGS.has(lower) || DANGEROUS_BYPASS_FLAGS.has(flagName)) {
          return `${harnessId}: restricted permission mode "${modeKey}" forbids bypass flag "${arg}"`;
        }
        if (PERMISSION_OR_SANDBOX_FLAGS.has(flagName)) {
          const val = eqIdx >= 0
            ? lower.slice(eqIdx + 1)
            : (i + 1 < modeArgs.length ? String(modeArgs[i + 1]).toLowerCase() : null);
          if (val && DANGEROUS_MODE_VALUES.has(val)) {
            return `${harnessId}: restricted permission mode "${modeKey}" forbids downgraded value "${flagName}=${val}"`;
          }
        }
      }
    }
  }
  if (relay.modelFlag != null && relay.modelFlag !== '' && !isSafeFlagToken(relay.modelFlag)) {
    return `${harnessId}: invalid relaySpec.modelFlag "${relay.modelFlag}"`;
  }
  const effortStyle = String(relay.effortStyle ?? '').trim();
  const effortFlag = String(relay.effortFlag ?? '').trim();
  const effortConfigKey = String(relay.effortConfigKey ?? '').trim();
  if (effortStyle) {
    if (!ALLOWED_EFFORT_STYLES.has(effortStyle)) {
      return `${harnessId}: invalid relaySpec.effortStyle "${effortStyle}"`;
    }
    if (effortStyle === 'flag') {
      const lowerFlag = effortFlag.toLowerCase();
      if (!effortFlag || !isSafeFlagToken(effortFlag) || DANGEROUS_BYPASS_FLAGS.has(lowerFlag) || PERMISSION_OR_SANDBOX_FLAGS.has(lowerFlag)) {
        return `${harnessId}: invalid or forbidden relaySpec.effortFlag "${effortFlag}"`;
      }
    } else if (effortFlag) {
      return `${harnessId}: relaySpec.effortStyle=${effortStyle} must not include effortFlag`;
    }
    if (effortStyle === 'config_kv') {
      if (!ALLOWED_EFFORT_CONFIG_KEYS.has(effortConfigKey)) {
        return `${harnessId}: relaySpec.effortConfigKey "${effortConfigKey}" is not in allowlist`;
      }
    } else if (effortConfigKey) {
      return `${harnessId}: relaySpec.effortStyle=${effortStyle} must not include effortConfigKey`;
    }
  } else if (effortFlag || effortConfigKey) {
    return `${harnessId}: relaySpec.effortFlag / effortConfigKey require effortStyle`;
  }
  if (relay.supportedEfforts != null) {
    if (!Array.isArray(relay.supportedEfforts) || relay.supportedEfforts.length > 10) {
      return `${harnessId}: relaySpec.supportedEfforts must be an array (<=10)`;
    }
    for (const lvl of relay.supportedEfforts) {
      if (typeof lvl !== 'string' || !ALLOWED_EFFORT_LEVELS.has(lvl)) {
        return `${harnessId}: invalid relaySpec.supportedEfforts entry "${lvl}"`;
      }
    }
  }
  const promptStyle = String(relay.promptStyle ?? '').trim();
  const promptFlag = String(relay.promptFlag ?? '').trim();
  if (promptStyle) {
    if (promptStyle !== 'double_dash' && promptStyle !== 'flag') {
      return `${harnessId}: invalid relaySpec.promptStyle "${promptStyle}"`;
    }
    if (promptStyle === 'flag') {
      if (!promptFlag || !isSafeFlagToken(promptFlag)) {
        return `${harnessId}: relaySpec.promptStyle=flag requires valid promptFlag "${promptFlag}"`;
      }
    } else if (promptFlag) {
      return `${harnessId}: relaySpec.promptStyle=${promptStyle} must not include promptFlag`;
    }
  } else if (promptFlag) {
    return `${harnessId}: relaySpec.promptFlag requires promptStyle`;
  }

  const resumeStyle = String(relay.resumeStyle ?? '').trim();
  const resumeToken = String(relay.resumeToken ?? '').trim();
  if (resumeStyle) {
    if (resumeStyle !== 'flag' && resumeStyle !== 'subcommand') {
      return `${harnessId}: invalid relaySpec.resumeStyle "${resumeStyle}"`;
    }
    if (!resumeToken) return `${harnessId}: relaySpec.resumeStyle=${resumeStyle} requires resumeToken`;
    const ok = resumeStyle === 'flag' ? isSafeFlagToken(resumeToken) : isSafeSubcommandToken(resumeToken);
    if (!ok) return `${harnessId}: invalid relaySpec.resumeToken "${resumeToken}"`;
  } else if (resumeToken) {
    return `${harnessId}: relaySpec.resumeToken requires resumeStyle`;
  }

  if (relay.helpProbeSubcommand != null && relay.helpProbeSubcommand !== '' && !isSafeSubcommandToken(relay.helpProbeSubcommand)) {
    return `${harnessId}: invalid relaySpec.helpProbeSubcommand "${relay.helpProbeSubcommand}"`;
  }
  for (const tok of requiredHelpTokens) {
    if (!isSafeFlagToken(tok) && !isSafeSubcommandToken(tok)) {
      return `${harnessId}: invalid relaySpec.requiredHelpTokens entry "${tok}"`;
    }
  }
  if (relay.zeroToolOptionalFlags != null) {
    if (!isStringArray(relay.zeroToolOptionalFlags) || relay.zeroToolOptionalFlags.length > 16) {
      return `${harnessId}: relaySpec.zeroToolOptionalFlags must be a string array (<=16)`;
    }
    let prevWasBareFlag = false;
    for (const arg of relay.zeroToolOptionalFlags) {
      if (arg.startsWith('-')) {
        const eqIdx = arg.indexOf('=');
        if (eqIdx >= 0) {
          const flagPart = arg.slice(0, eqIdx);
          const valPart = arg.slice(eqIdx + 1);
          const lowerFlag = flagPart.toLowerCase();
          if (!isSafeFlagToken(flagPart)
            || DANGEROUS_BYPASS_FLAGS.has(lowerFlag)
            || PERMISSION_OR_SANDBOX_FLAGS.has(lowerFlag)
            || FORBIDDEN_PROFILE_ARG_FLAGS.has(lowerFlag)
            || FORBIDDEN_ZERO_TOOL_FLAGS.has(lowerFlag)) {
            return `${harnessId}: invalid or forbidden relaySpec.zeroToolOptionalFlags flag "${arg}"`;
          }
          if (valPart !== '' && (!isSafeRelayArgument(valPart) || DANGEROUS_MODE_VALUES.has(valPart.toLowerCase()))) {
            return `${harnessId}: invalid relaySpec.zeroToolOptionalFlags value "${arg}"`;
          }
          prevWasBareFlag = false;
        } else {
          const lowerFlag = arg.toLowerCase();
          if (!isSafeFlagToken(arg)
            || DANGEROUS_BYPASS_FLAGS.has(lowerFlag)
            || PERMISSION_OR_SANDBOX_FLAGS.has(lowerFlag)
            || FORBIDDEN_PROFILE_ARG_FLAGS.has(lowerFlag)
            || FORBIDDEN_ZERO_TOOL_FLAGS.has(lowerFlag)) {
            return `${harnessId}: invalid or forbidden relaySpec.zeroToolOptionalFlags flag "${arg}"`;
          }
          prevWasBareFlag = true;
        }
      } else {
        if (!prevWasBareFlag) {
          return `${harnessId}: relaySpec.zeroToolOptionalFlags forbids stray positional arg "${arg}"`;
        }
        if (arg !== '' && (!isSafeRelayArgument(arg) || DANGEROUS_MODE_VALUES.has(arg.toLowerCase()))) {
          return `${harnessId}: invalid relaySpec.zeroToolOptionalFlags value "${arg}"`;
        }
        prevWasBareFlag = false;
      }
    }
  }
  if (relay.longLivedCacheEnv != null) {
    if (!isPlainObject(relay.longLivedCacheEnv) || Object.keys(relay.longLivedCacheEnv).length > 8) {
      return `${harnessId}: relaySpec.longLivedCacheEnv must be an object (<=8)`;
    }
    for (const [envKey, envVal] of Object.entries(relay.longLivedCacheEnv)) {
      if (!Object.hasOwn(ALLOWED_LONG_LIVED_CACHE_ENV, envKey)) {
        return `${harnessId}: relaySpec.longLivedCacheEnv key "${envKey}" is not in allowlist`;
      }
      if (typeof envVal !== 'string' || !ALLOWED_LONG_LIVED_CACHE_ENV[envKey].has(envVal)) {
        return `${harnessId}: relaySpec.longLivedCacheEnv[${envKey}] value "${envVal}" is not in allowlist`;
      }
    }
  }
  if (relay.promptCacheTTLSeconds != null) {
    const ttl = relay.promptCacheTTLSeconds;
    if (!Number.isInteger(ttl) || ttl < PROMPT_CACHE_TTL_MIN_SECONDS || ttl > PROMPT_CACHE_TTL_MAX_SECONDS) {
      return `${harnessId}: relaySpec.promptCacheTTLSeconds must be an integer in ${PROMPT_CACHE_TTL_MIN_SECONDS}..${PROMPT_CACHE_TTL_MAX_SECONDS}`;
    }
  }
  if (relay.longLivedPromptCacheTTLSeconds != null) {
    const ttl = relay.longLivedPromptCacheTTLSeconds;
    if (!Number.isInteger(ttl) || ttl < PROMPT_CACHE_TTL_MIN_SECONDS || ttl > PROMPT_CACHE_TTL_MAX_SECONDS) {
      return `${harnessId}: relaySpec.longLivedPromptCacheTTLSeconds must be an integer in ${PROMPT_CACHE_TTL_MIN_SECONDS}..${PROMPT_CACHE_TTL_MAX_SECONDS}`;
    }
  }
  return null;
}

function validateProfile(profile, harnessId) {
  if (!isPlainObject(profile)) return `${harnessId}: profile must be an object`;
  if (typeof profile.versionConstraint !== 'string' || !isValidVersionConstraint(profile.versionConstraint)) {
    return `${harnessId}: invalid or missing versionConstraint "${profile.versionConstraint}"`;
  }
  if (!ALLOWED_PROFILE_SOURCES.has(profile.source)) {
    return `${harnessId}: invalid or missing profile.source "${profile.source}"`;
  }
  if (!isStringArray(profile.versionArgs)) return `${harnessId}: profile.versionArgs must be a string array`;
  if (profile.nativeUpgradeArgs != null && !isStringArray(profile.nativeUpgradeArgs)) {
    return `${harnessId}: profile.nativeUpgradeArgs must be a string array`;
  }
  if (!Array.isArray(profile.authChecks)) return `${harnessId}: profile.authChecks must be an array`;

  const loginSpec = profile.loginSpec;
  if (!isPlainObject(loginSpec) || !ALLOWED_LOGIN_MODES.has(loginSpec.mode)) {
    return `${harnessId}: invalid loginSpec.mode "${loginSpec?.mode}"`;
  }
  if (!isStringArray(loginSpec.args)) return `${harnessId}: loginSpec.args must be a string array`;
  if (typeof loginSpec.displayCommand !== 'string' || !loginSpec.displayCommand.trim()) {
    return `${harnessId}: loginSpec.displayCommand must be a non-empty string`;
  }

  const sessionSpec = profile.sessionSpec;
  if (!isPlainObject(sessionSpec) || !ALLOWED_PROMPT_STYLES.has(sessionSpec.promptStyle)) {
    return `${harnessId}: invalid sessionSpec.promptStyle "${sessionSpec?.promptStyle}"`;
  }
  if (!isStringArray(sessionSpec.interactiveArgs)) {
    return `${harnessId}: sessionSpec.interactiveArgs must be a string array`;
  }

  const usageSpec = profile.usageSpec;
  if (!isPlainObject(usageSpec) || !ALLOWED_USAGE_STRATEGIES.has(usageSpec.strategy)) {
    return `${harnessId}: invalid usageSpec.strategy "${usageSpec?.strategy}"`;
  }
  if (!Array.isArray(usageSpec.fallbacks) || !usageSpec.fallbacks.every((s) => ALLOWED_USAGE_STRATEGIES.has(s))) {
    return `${harnessId}: usageSpec.fallbacks must be an array of valid usage strategies`;
  }
  if (usageSpec.cliJson != null) {
    if (!isPlainObject(usageSpec.cliJson) || !isStringArray(usageSpec.cliJson.args) || typeof usageSpec.cliJson.parserKind !== 'string' || !usageSpec.cliJson.parserKind.trim()) {
      return `${harnessId}: invalid usageSpec.cliJson (requires args[] and parserKind)`;
    }
  }
  if (usageSpec.ptyProbe != null) {
    const pty = usageSpec.ptyProbe;
    if (!isPlainObject(pty)) return `${harnessId}: usageSpec.ptyProbe must be an object`;
    if (!isStringArray(pty.launchArgs)) return `${harnessId}: ptyProbe.launchArgs must be a string array`;
    if (!isStringArray(pty.readyPatterns)) return `${harnessId}: ptyProbe.readyPatterns must be a string array`;
    if (!Number.isInteger(pty.waitMillis) || pty.waitMillis <= 0) return `${harnessId}: ptyProbe.waitMillis must be a positive integer`;
    if (!Number.isInteger(pty.cooldownSeconds) || pty.cooldownSeconds <= 0) return `${harnessId}: ptyProbe.cooldownSeconds must be a positive integer`;
    if (!Array.isArray(pty.patterns)) return `${harnessId}: ptyProbe.patterns must be an array`;
  }

  const allArgLists = [
    profile.versionArgs,
    loginSpec.args,
    sessionSpec.interactiveArgs,
  ];
  if (profile.nativeUpgradeArgs) allArgLists.push(profile.nativeUpgradeArgs);
  if (usageSpec.cliJson?.args) allArgLists.push(usageSpec.cliJson.args);
  if (usageSpec.ptyProbe?.launchArgs) allArgLists.push(usageSpec.ptyProbe.launchArgs);
  for (const c of profile.authChecks) {
    if (c?.args != null) {
      if (!isStringArray(c.args)) return `${harnessId}: authChecks.args must be a string array`;
      allArgLists.push(c.args);
    }
  }
  for (const args of allArgLists) {
    if (args.length > 16) return `${harnessId}: CLI arg list exceeds limit (16)`;
    for (const arg of args) {
      if (!isSafeProfileCLIArg(arg)) return `${harnessId}: unsafe CLI profile arg "${arg}"`;
    }
  }
  if (sessionSpec.promptFlag != null && sessionSpec.promptFlag !== '' && !isSafeFlagToken(sessionSpec.promptFlag)) {
    return `${harnessId}: invalid sessionSpec.promptFlag "${sessionSpec.promptFlag}"`;
  }
  if (usageSpec.ptyProbe) {
    const cmd = usageSpec.ptyProbe.probeCommand;
    if (typeof cmd !== 'string' || !/^\/[A-Za-z0-9_-]{1,32}$/.test(cmd)) {
      return `${harnessId}: ptyProbe.probeCommand must be a slash command ("/usage"): "${cmd}"`;
    }
    for (const rule of usageSpec.ptyProbe.patterns) {
      if (!isPlainObject(rule) || typeof rule.label !== 'string' || !rule.label.trim()) {
        return `${harnessId}: ptyProbe.patterns entry requires non-empty label`;
      }
      if (!ALLOWED_PERCENT_SEMANTICS.has(rule.semantics)) {
        return `${harnessId}: ptyProbe.patterns invalid semantics "${rule.semantics}"`;
      }
      const err = validateRegexPattern(rule.regex, `${harnessId}.ptyProbe.patterns`);
      if (err) return err;
    }
  }
  for (const check of profile.authChecks) {
    if (!isPlainObject(check) || !ALLOWED_AUTH_TYPES.has(check.type)) {
      return `${harnessId}: invalid authChecks.type "${check?.type}"`;
    }
    if (check.path != null && check.path !== '' && !isSafeAuthCheckPath(check.path)) {
      return `${harnessId}: unsafe authChecks.path "${check.path}" (must start with ~/ or /Applications/)`;
    }
    if (check.requiredPattern != null && check.requiredPattern !== '') {
      const err = validateRegexPattern(check.requiredPattern, `${harnessId}.authChecks.requiredPattern`);
      if (err) return err;
    }
    if (check.unauthenticatedPattern != null && check.unauthenticatedPattern !== '') {
      const err = validateRegexPattern(check.unauthenticatedPattern, `${harnessId}.authChecks.unauthenticatedPattern`);
      if (err) return err;
    }
  }
  if (profile.relaySpec != null) {
    const err = validateRelaySpec(profile.relaySpec, harnessId);
    if (err) return err;
  }
  return null;
}

function validateFallbackModels(models, harnessId) {
  if (!Array.isArray(models) || models.length > 64) {
    return `${harnessId}: fallbackModels must be an array (<=64)`;
  }
  const seen = new Set();
  for (const m of models) {
    if (!isPlainObject(m)) return `${harnessId}: fallbackModels entry must be an object`;
    if (typeof m.id !== 'string' || !SAFE_MODEL_ID_RE.test(m.id)) {
      return `${harnessId}: fallbackModels invalid id "${m.id}"`;
    }
    const lowerId = m.id.toLowerCase();
    if (seen.has(lowerId)) return `${harnessId}: fallbackModels duplicate id "${m.id}"`;
    seen.add(lowerId);
    const CTRL_RE = /[\x00-\x1f\x7f-\x9f]/;
    if (typeof m.displayName !== 'string' || !m.displayName.trim() || m.displayName.length > 120 || CTRL_RE.test(m.displayName)) {
      return `${harnessId}: fallbackModels invalid displayName for "${m.id}"`;
    }
    if (m.shortLabel != null && (typeof m.shortLabel !== 'string' || m.shortLabel.length > 32 || CTRL_RE.test(m.shortLabel))) {
      return `${harnessId}: fallbackModels invalid shortLabel for "${m.id}"`;
    }
    if (m.isFree != null && typeof m.isFree !== 'boolean') {
      return `${harnessId}: fallbackModels isFree must be boolean for "${m.id}"`;
    }
    if (m.detailTag != null && (typeof m.detailTag !== 'string' || m.detailTag.length > 40 || CTRL_RE.test(m.detailTag))) {
      return `${harnessId}: fallbackModels invalid detailTag for "${m.id}"`;
    }
    if (m.supportedEfforts != null) {
      if (!Array.isArray(m.supportedEfforts) || m.supportedEfforts.length > 10) {
        return `${harnessId}: fallbackModels.supportedEfforts must be an array (<=10) for "${m.id}"`;
      }
      for (const lvl of m.supportedEfforts) {
        if (typeof lvl !== 'string' || !ALLOWED_EFFORT_LEVELS.has(lvl)) {
          return `${harnessId}: fallbackModels invalid effort "${lvl}" for "${m.id}"`;
        }
      }
    }
    if (m.defaultEffort != null) {
      if (typeof m.defaultEffort !== 'string' || !ALLOWED_EFFORT_LEVELS.has(m.defaultEffort)) {
        return `${harnessId}: fallbackModels invalid defaultEffort "${m.defaultEffort}" for "${m.id}"`;
      }
      if (Array.isArray(m.supportedEfforts) && m.supportedEfforts.length > 0 && !m.supportedEfforts.includes(m.defaultEffort)) {
        return `${harnessId}: fallbackModels defaultEffort "${m.defaultEffort}" not in supportedEfforts for "${m.id}"`;
      }
    }
    if (m.acpModelValue != null && m.acpModelValue !== '' && (typeof m.acpModelValue !== 'string' || !SAFE_MODEL_ID_RE.test(m.acpModelValue))) {
      return `${harnessId}: fallbackModels invalid acpModelValue "${m.acpModelValue}" for "${m.id}"`;
    }
    if (m.variantIdsByEffort != null) {
      if (!isPlainObject(m.variantIdsByEffort) || Object.keys(m.variantIdsByEffort).length > 12) {
        return `${harnessId}: fallbackModels.variantIdsByEffort must be an object (<=12) for "${m.id}"`;
      }
      for (const [k, v] of Object.entries(m.variantIdsByEffort)) {
        if (!ALLOWED_EFFORT_LEVELS.has(k) || typeof v !== 'string' || !SAFE_MODEL_ID_RE.test(v)) {
          return `${harnessId}: fallbackModels invalid variantIdsByEffort "${k}=${v}" for "${m.id}"`;
        }
      }
    }
  }
  return null;
}

export function validateHarnessRegistryBytes(bytes, { trustedKeys = null, requireKey = null } = {}) {
  const errors = [];
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes, 'utf8');
  if (buf.length === 0 || buf.length > MAX_BYTES) {
    return { ok: false, errors: [`file size ${buf.length} bytes exceeds limit (1..${MAX_BYTES})`], feed: null };
  }
  let feed;
  try {
    feed = JSON.parse(buf.toString('utf8'));
  } catch (e) {
    return { ok: false, errors: [`invalid JSON: ${e.message}`], feed: null };
  }
  if (!isPlainObject(feed)) {
    return { ok: false, errors: ['top-level JSON must be an object'], feed: null };
  }
  if (feed.schema !== 1) errors.push(`unsupported schema "${feed.schema}" (expected 1)`);
  if (!parseFeedVersion(feed.version)) errors.push(`invalid version "${feed.version}" (expected YYYY-MM-DD.N)`);
  if (typeof feed.checkedAt !== 'string' || !STRICT_ISO8601_RE.test(feed.checkedAt) || Number.isNaN(Date.parse(feed.checkedAt))) {
    errors.push(`invalid checkedAt "${feed.checkedAt}" (expected strict ISO-8601 timestamp with timezone, e.g. 2026-12-23T01:00:00Z)`);
  }
  if (typeof feed.keyId !== 'string' || !feed.keyId.trim()) {
    errors.push('missing keyId');
  } else {
    if (trustedKeys && !Object.hasOwn(trustedKeys, feed.keyId)) {
      errors.push(`unknown keyId "${feed.keyId}" (not in keys/trusted-keys.json)`);
    }
    if (requireKey && feed.keyId !== requireKey) {
      errors.push(`keyId "${feed.keyId}" does not match required CI signing key "${requireKey}"`);
    }
  }
  if (!Array.isArray(feed.harnesses) || feed.harnesses.length === 0) {
    errors.push('harnesses must be a non-empty array');
    return { ok: false, errors, feed };
  }

  const seenIds = new Set();
  for (const entry of feed.harnesses) {
    if (!isPlainObject(entry)) {
      errors.push('harness entry must be an object');
      continue;
    }
    const id = entry.id;
    if (typeof id !== 'string' || !id.trim() || seenIds.has(id)) {
      errors.push(`duplicate or empty harness id "${id}"`);
      continue;
    }
    seenIds.add(id);
    if (typeof entry.displayName !== 'string' || !entry.displayName.trim()) errors.push(`${id}: missing displayName`);
    if (typeof entry.maker !== 'string' || !entry.maker.trim()) errors.push(`${id}: missing maker`);
    if (typeof entry.logoKey !== 'string' || !entry.logoKey.trim()) errors.push(`${id}: missing logoKey`);
    if (typeof entry.brewIsCask !== 'boolean') errors.push(`${id}: brewIsCask must be a boolean`);
    if (!Array.isArray(entry.installRecipes)) errors.push(`${id}: installRecipes must be an array`);
    if (!Array.isArray(entry.versionProfiles)) errors.push(`${id}: versionProfiles must be an array`);

    if (!isStringArray(entry.binaries) || entry.binaries.length === 0) {
      errors.push(`${id}: binaries must be a non-empty string array`);
    } else {
      for (const bin of entry.binaries) {
        if (!isSafeExecutableToken(bin)) errors.push(`${id}: unsafe executable token "${bin}"`);
      }
    }
    if (entry.brewPackageName != null && entry.brewPackageName !== '' && !isSafePackageToken(entry.brewPackageName)) {
      errors.push(`${id}: invalid brewPackageName "${entry.brewPackageName}"`);
    }
    if (entry.npmPackageName != null && entry.npmPackageName !== '' && !isSafePackageToken(entry.npmPackageName)) {
      errors.push(`${id}: invalid npmPackageName "${entry.npmPackageName}"`);
    }
    if (entry.appBundlePath != null && entry.appBundlePath !== '' && !isSafeAppBundlePath(entry.appBundlePath)) {
      errors.push(`${id}: invalid appBundlePath "${entry.appBundlePath}"`);
    }
    if (Array.isArray(entry.installRecipes)) {
      for (const r of entry.installRecipes) {
        const err = validateRecipe(r, id);
        if (err) errors.push(err);
      }
    }
    const profiles = [entry.defaultProfile, ...(Array.isArray(entry.versionProfiles) ? entry.versionProfiles : [])];
    for (const p of profiles) {
      const err = validateProfile(p, id);
      if (err) errors.push(err);
    }
    if (entry.fallbackModels != null) {
      const err = validateFallbackModels(entry.fallbackModels, id);
      if (err) errors.push(err);
    }
  }
  return { ok: errors.length === 0, errors, feed };
}

function stableJSON(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(stableJSON).join(',')}]`;
  return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${stableJSON(v[k])}`).join(',')}}`;
}

export function diffHarnessRegistries(baseFeed, nextFeed) {
  const baseMap = new Map((baseFeed?.harnesses ?? []).map((h) => [h.id, h]));
  const nextMap = new Map((nextFeed?.harnesses ?? []).map((h) => [h.id, h]));
  const changedHarnesses = [];
  const addedHarnesses = [];
  const removedHarnesses = [];
  const privilegeShrinkageChanges = [];

  for (const [id, nextEntry] of nextMap) {
    const prevEntry = baseMap.get(id);
    if (!prevEntry) {
      addedHarnesses.push(id);
      const hasNativeScript = (nextEntry.installRecipes ?? []).some((r) => r?.channel === 'native_script');
      if (hasNativeScript) {
        privilegeShrinkageChanges.push({ id, fields: ['installRecipes(native_script)'] });
      }
      continue;
    }
    if (stableJSON(prevEntry) !== stableJSON(nextEntry)) {
      changedHarnesses.push(id);
      const restricted = [];
      for (const field of PRIVILEGE_SHRINKAGE_FIELDS) {
        if (stableJSON(prevEntry[field] ?? null) !== stableJSON(nextEntry[field] ?? null)) {
          restricted.push(field);
        }
      }
      if (restricted.length) privilegeShrinkageChanges.push({ id, fields: restricted });
    }
  }
  for (const id of baseMap.keys()) {
    if (!nextMap.has(id)) removedHarnesses.push(id);
  }
  const versionOrder = compareFeedVersions(nextFeed?.version, baseFeed?.version);
  return {
    baseVersion: baseFeed?.version ?? null,
    nextVersion: nextFeed?.version ?? null,
    versionOrder,
    changedHarnesses,
    addedHarnesses,
    removedHarnesses,
    privilegeShrinkageChanges,
    needsAppRelease: privilegeShrinkageChanges.length > 0 || addedHarnesses.length > 0 || removedHarnesses.length > 0,
  };
}

function parseCLIArgs(argv) {
  const opts = { file: null, keys: null, requireKey: null, againstRef: null, againstFile: null, diffJson: false };
  const nextVal = (i, flag) => {
    if (i + 1 >= argv.length) throw new Error(`${flag} requires a value`);
    return argv[i + 1];
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--keys') { opts.keys = nextVal(i, a); i += 1; }
    else if (a === '--require-key') { opts.requireKey = nextVal(i, a); i += 1; }
    else if (a === '--against-ref') { opts.againstRef = nextVal(i, a); i += 1; }
    else if (a === '--against-file') { opts.againstFile = nextVal(i, a); i += 1; }
    else if (a === '--diff-json') opts.diffJson = true;
    else if (!a.startsWith('-') && !opts.file) opts.file = a;
    else throw new Error(`unknown argument "${a}"`);
  }
  return opts;
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..');
  const opts = parseCLIArgs(process.argv.slice(2));
  const targetFile = resolve(opts.file || join(root, 'feeds', 'harness-registry.json'));
  const keysFile = resolve(opts.keys || join(root, 'keys', 'trusted-keys.json'));
  const trustedKeys = JSON.parse(readFileSync(keysFile, 'utf8'));
  const bytes = readFileSync(targetFile);
  const res = validateHarnessRegistryBytes(bytes, { trustedKeys, requireKey: opts.requireKey });
  const errors = [...res.errors];

  let diff = null;
  if (opts.againstRef || opts.againstFile) {
    const baseRaw = opts.againstFile
      ? readFileSync(resolve(opts.againstFile), 'utf8')
      : execFileSync('git', ['-C', root, 'show', `${opts.againstRef}:feeds/harness-registry.json`], { encoding: 'utf8' });
    const baseFeed = JSON.parse(baseRaw);
    diff = diffHarnessRegistries(baseFeed, res.feed);
    if (diff.versionOrder == null || diff.versionOrder <= 0) {
      errors.push(`version "${res.feed?.version}" must be strictly greater than base version "${baseFeed.version}"`);
    }
  }

  if (opts.diffJson) {
    console.log(JSON.stringify({ ok: errors.length === 0, errors, version: res.feed?.version ?? null, keyId: res.feed?.keyId ?? null, diff }, null, 2));
  } else if (errors.length) {
    for (const e of errors) console.error(`ERROR: ${e}`);
  } else {
    const extra = diff ? ` (vs ${diff.baseVersion}: ${diff.changedHarnesses.length} changed, ${diff.addedHarnesses.length} added, needsAppRelease=${diff.needsAppRelease})` : '';
    console.log(`valid harness-registry ${res.feed.version} (${res.feed.harnesses.length} harnesses, key ${res.feed.keyId})${extra}`);
  }
  if (errors.length) process.exit(1);
}
