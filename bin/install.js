#!/usr/bin/env node
'use strict';
// Copies the pdpl-audit skill into a Claude Code skills folder.
const fs = require('fs');
const os = require('os');
const path = require('path');

const args = process.argv.slice(2);
const known = ['--project', '--force', '--help', '-h'];
const unknown = args.filter((a) => !known.includes(a));
const usage = `Usage: npx github:AliCreating/PDPL [--project] [--force]
  (default)   install to ~/.claude/skills/pdpl-audit
  --project   install to ./.claude/skills/pdpl-audit
  --force     replace an existing installation`;

if (args.includes('--help') || args.includes('-h')) {
  console.log(usage);
  process.exit(0);
}
if (unknown.length) {
  console.error(`Unknown option: ${unknown.join(' ')}\n${usage}`);
  process.exit(1);
}

const source = path.join(__dirname, '..', 'pdpl-audit');
const base = args.includes('--project') ? process.cwd() : os.homedir();
const target = path.join(base, '.claude', 'skills', 'pdpl-audit');

let existing = null;
try {
  existing = fs.lstatSync(target);
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
}
if (existing) {
  if (!args.includes('--force')) {
    console.error(`Already installed at ${target}\nRun again with --force to replace it.`);
    process.exit(1);
  }
  // A symlink is removed as a link only, so the folder it points to is left alone.
  if (existing.isSymbolicLink()) fs.unlinkSync(target);
  else fs.rmSync(target, { recursive: true, force: true });
}

fs.mkdirSync(path.dirname(target), { recursive: true });
fs.cpSync(source, target, { recursive: true });
console.log(`Installed pdpl-audit to ${target}\nStart a new Claude Code session and run /pdpl-audit`);
