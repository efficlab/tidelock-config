# tidelock-config

Signed configuration feeds for the Tidelock apps (macOS, iOS and the `tide` CLI): data that changes more often
than the apps ship, such as subscription plan prices and model API prices.

Published with GitHub Pages:

- `https://tidelock-config.efficlab.com/v1/index.json` (fallback `https://efficlab.github.io/tidelock-config/v1/index.json`)
- `/v1/<feed>.json` and `/v1/<feed>.json.sig` for each feed

## Feeds

| Feed | Contents |
| --- | --- |
| `price-catalog` | Subscription plans and monthly prices, API token prices per model, quota pool layout used by the 比价 (price comparison) tab |

## Trust model

Every feed carries `schema`, `version`, `keyId` and `checkedAt`, and is signed with Ed25519 over its exact bytes.
The apps ship the public keys in `keys/trusted-keys.json` (a current key and a standby key) and discard any feed
whose signature, key or schema they do not recognise, keeping the copy they already have. Private keys are never
stored in this repository.

## One-time setup

1. Repository settings, Pages: source "GitHub Actions".
2. DNS: `CNAME tidelock-config -> efficlab.github.io`; then set the custom domain in Pages settings and turn on Enforce HTTPS. Verify `efficlab.com` for the organisation so no other account can claim the subdomain.

## Updating a feed

1. Edit `feeds/<feed>.json` and bump `version` (`YYYY-MM-DD.N`) and `checkedAt`.
2. `node tools/sign.mjs <feed>` (needs the private key, see `AGENTS.md`).
3. Commit and push to `main`; the workflow verifies every signature and publishes the site.
