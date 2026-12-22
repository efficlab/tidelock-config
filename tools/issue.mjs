#!/usr/bin/env node
// One issue thread per finding, keyed by title (uses the gh CLI and GH_TOKEN).
//   node tools/issue.mjs <title> <body-file>          open the issue, or comment on the open one
//   node tools/issue.mjs --close <title> <comment>     close the open issue with that title, if any
//   node tools/issue.mjs --created-at <title>          print the open issue's creation time (empty if none)
import { execFileSync } from 'node:child_process';

const gh = (...args) => execFileSync('gh', args, { encoding: 'utf8' }).trim();
const findOpen = (title) => JSON.parse(gh('issue', 'list', '--state', 'open', '--limit', '100', '--json', 'number,title,createdAt')).find((i) => i.title === title);

const [first, ...rest] = process.argv.slice(2);
if (first === '--close') {
  const [title, comment] = rest;
  const existing = findOpen(title);
  if (existing) gh('issue', 'close', String(existing.number), '--comment', comment);
} else if (first === '--created-at') {
  console.log(findOpen(rest[0])?.createdAt ?? '');
} else {
  const [title, bodyFile] = [first, rest[0]];
  if (!title || !bodyFile) throw new Error('usage: node tools/issue.mjs <title> <body-file>');
  const existing = findOpen(title);
  if (existing) gh('issue', 'comment', String(existing.number), '--body-file', bodyFile);
  else gh('issue', 'create', '--title', title, '--body-file', bodyFile);
}
