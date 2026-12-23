# tidelock-config

Public repository of signed configuration feeds for the Tidelock apps, published with GitHub Pages by pushes to `main` that touch feeds, keys or the build tools (and stamped daily).

## Rules
- **Public repository**: never commit private keys (`*.pem` is git-ignored), credentials, internal workspace paths, private repository names or internal hostnames. Feed content must be public information with a `source` link where it has one.
- **Every feed is signed.** A feed is `feeds/<name>.json` plus `feeds/<name>.json.sig` (base64 Ed25519 over the exact file bytes). Edit the JSON, bump `version` (`YYYY-MM-DD.N`, never reuse or lower it) and `checkedAt`, then run `node tools/sign.mjs <name>`. Never hand-edit a `.sig` file. Unsigned `harness-registry` PRs validated by `pr-check.yml` and merged to `main` are signed automatically by `pages.yml`'s `sign-feeds` job (`feed-signing` environment) before publishing; other feeds must already carry a valid `.sig`.
- **Keys**: private keys live on the owner's machine (`~/.config/efficlab/price-catalog/<keyId>.pem`, backed up in the owner's password manager); the current key is also the `TIDELOCK_FEED_KEY_K1` secret of the `feed-signing` environment, nowhere else. `keys/trusted-keys.json` lists the public keys; it must match the keys built into the apps. To rotate, sign with the standby key, then add a new standby key in the next app release.
- **Automation** (`pages.yml`, `pr-check.yml`, `daily.yml`, `plans.yml`, see README): never merge a price PR without opening the linked vendor pages for the flagged rows; to stop tracking a proposed model, add its LiteLLM key to `sources/litellm-ignore.json`; when a tracked model disappears from LiteLLM (the daily check fails), point it at its new key or `null` in `sources/litellm-map.json`. The CI signing key is the `TIDELOCK_FEED_KEY_K1` secret of the `feed-signing` environment; rotate it together with the owner's local key. PR and issue texts written for the owner are Chinese.
- **Schema changes** need a matching app release: the apps reject feeds whose `schema` they do not know.
- Language: English for code, docs and commit messages; feed values may contain Chinese UI labels.

## Commands
- `node tools/sign.mjs <feed>` - sign one feed (also verifies it)
- `node tools/validate-harness-registry.mjs [--against-ref main] [--diff-json]` - validate `feeds/harness-registry.json` against app security rules (and optionally compare against a base ref)
- `node --test tools/validate-harness-registry.test.mjs` - run harness-registry validator tests
- `node tools/build.mjs` - verify all feeds and build `site/` (what the Pages workflow runs)
- `node tools/keygen.mjs <keyId>` - generate a new key pair (refuses to overwrite)
- `node tools/sync-litellm.mjs [--litellm <file>]` - propose price updates in place (what `daily.yml` runs); `git checkout feeds/price-catalog.json` to discard
- `node tools/check-plan-pages.mjs` - the weekly plan page check (updates `sources/plan-pages.json`)

## Git
Commit directly on `main` and push after every commit (pushes that touch feeds or keys publish). Write the commit message to a file and use `git commit -F`.
