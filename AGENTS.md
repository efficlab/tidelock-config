# tidelock-config

Public repository of signed configuration feeds for the Tidelock apps, published with GitHub Pages on every push to `main`.

## Rules
- **Public repository**: never commit private keys (`*.pem` is git-ignored), credentials, internal workspace paths, private repository names or internal hostnames. Feed content must be public information with a `source` link where it has one.
- **Every feed is signed.** A feed is `feeds/<name>.json` plus `feeds/<name>.json.sig` (base64 Ed25519 over the exact file bytes). Edit the JSON, bump `version` (`YYYY-MM-DD.N`, never reuse or lower it) and `checkedAt`, then run `node tools/sign.mjs <name>`. Never hand-edit a `.sig` file.
- **Keys**: private keys live only on the owner's machine (`~/.config/efficlab/price-catalog/<keyId>.pem`, backed up in the owner's password manager). `keys/trusted-keys.json` lists the public keys; it must match the keys built into the apps. To rotate, sign with the standby key, then add a new standby key in the next app release.
- **Schema changes** need a matching app release: the apps reject feeds whose `schema` they do not know.
- Language: English for code, docs and commit messages; feed values may contain Chinese UI labels.

## Commands
- `node tools/sign.mjs <feed>` - sign one feed (also verifies it)
- `node tools/build.mjs` - verify all feeds and build `site/` (what the Pages workflow runs)
- `node tools/keygen.mjs <keyId>` - generate a new key pair (refuses to overwrite)

## Git
Commit directly on `main` and push after every commit (each push publishes). Write the commit message to a file and use `git commit -F`.
