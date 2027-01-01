# tidelock-config

Signed configuration feeds for [Tidelock](https://efficlab.com/tidelock/) (macOS, iOS and the `tide` CLI): data that changes more often
than the apps ship, such as subscription plan prices and model API prices.

Published with GitHub Pages:

- `https://tidelock-config.efficlab.com/v1/index.json` (fallback `https://efficlab.github.io/tidelock-config/v1/index.json`)
- `/v1/<feed>.json` and `/v1/<feed>.json.sig` for each feed

## Feeds

| Feed | Contents |
| --- | --- |
| `price-catalog` | Subscription plans and monthly prices, API token prices and context window per model, quota pool layout used by the 比价 (price comparison) tab |
| `harness-registry` | Declarative CLI command, auth probe, usage parser, and structured relay mappings for official AI coding harnesses used by the Harness tab and `tide` CLI |

## Trust model

Every feed carries `schema`, `version`, `keyId` and `checkedAt`, and is signed with Ed25519 over its exact bytes.
The apps ship the public keys in `keys/trusted-keys.json` (a current key and a standby key) and discard any feed
whose signature, key or schema they do not recognise, keeping the copy they already have. Private keys are never
stored in this repository: the owner keeps them offline, and the current key is also a secret of the `feed-signing`
environment for `daily.yml` and `pages.yml` (`sign-feeds`).

## One-time setup

1. Repository settings, Pages: source "GitHub Actions".
2. Environment `feed-signing` (deployment branches: `main` only) with the secret `TIDELOCK_FEED_KEY_K1` = the PEM of `k1`.
3. Organisation settings, Actions, Workflow permissions: allow GitHub Actions to create pull requests (otherwise proposals arrive as issues).
4. DNS: `CNAME tidelock-config -> efficlab.github.io`; then set the custom domain in Pages settings and turn on Enforce HTTPS. Verify `efficlab.com` for the organisation so no other account can claim the subdomain.

## Automation

| Workflow | When | What |
| --- | --- | --- |
| `pr-check.yml` | pull requests to `main` touching feeds, keys or tools | validates `harness-registry.json` against app security rules and checks monotonic `version` increase when it changes; verifies `price-catalog` when touched |
| `pages.yml` | pushes to `main` that touch feeds, keys or the build tools | if an unsigned `harness-registry` PR was merged, validates and signs `harness-registry.json.sig` in `feed-signing` and commits `[skip ci]` to `main`; then verifies all signatures, publishes the site from that exact commit, and runs `daily.yml` to stamp `price-catalog` |
| `daily.yml` | daily 03:17 UTC | compares API prices with LiteLLM's public price file; on a change or a new model, signs the proposal on branch `auto/price-catalog` and opens a PR (merging it = approval; if the organisation forbids Actions PRs, an issue with a one-click compare link instead). The branch is never overwritten once someone else commits to it. Otherwise re-stamps `checkedAt` on `price-catalog` and re-signs it (`harness-registry` keeps its committed `checkedAt`). Stops re-stamping if the check fails (including a tracked model disappearing from LiteLLM) or a proposal has waited more than 7 days |
| `plans.yml` | Mondays | checks that each plan's price still appears on its vendor page; opens an issue when one disappears or the page becomes unreachable (plan prices are only edited by hand). Plans that were never found on their page (JavaScript-rendered or blocked pages) are listed in each alert but cannot alert on their own |

Signing in CI uses the `TIDELOCK_FEED_KEY_K1` secret of the `feed-signing` environment (main branch only).
`sources/litellm-map.json` maps catalog models to LiteLLM keys (`null` = not tracked); keys in
`sources/litellm-ignore.json` are never proposed as new models.

## Context windows

`models[].contextWindow` in `price-catalog` is what the apps show as the limit when a harness does not report one itself:
`tokens` for the model, and `byHarness` where a harness runs it with a smaller window (Codex: `context_window` in
[models.json](https://github.com/openai/codex/blob/main/codex-rs/models-manager/models.json)). Models that need an explicit
opt-in for 1M, such as `claude-opus-4-6[1m]`, are listed with their default window. It is edited by hand; the daily check
only fills it in for new Anthropic and Google models. Apps that do not know the field ignore it.

## Updating a feed

1. Edit `feeds/<feed>.json` and bump `version` (`YYYY-MM-DD.N`) and `checkedAt`.
2. `node tools/sign.mjs <feed>` (needs the private key, see `AGENTS.md`).
3. Commit and push to `main`; the workflow verifies every signature and publishes the site.
