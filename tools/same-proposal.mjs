#!/usr/bin/env node
// Exits 0 when two catalog files are the same proposal, ignoring version and timestamps (so the daily job does
// not re-push an unchanged PR branch). Usage: node tools/same-proposal.mjs <a.json> <b.json>
import { readFileSync } from 'node:fs';

const strip = (file) => {
  const c = JSON.parse(readFileSync(file, 'utf8'));
  delete c.version; delete c.generatedAt; delete c.checkedAt;
  for (const m of c.models ?? []) delete m.checkedAt;
  return JSON.stringify(c);
};
process.exit(strip(process.argv[2]) === strip(process.argv[3]) ? 0 : 1);
