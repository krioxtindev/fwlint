#!/usr/bin/env node
// fwlint — iptables-save ruleset linter.
//
// Save a host's rules with `iptables-save > fw.rules`, then lint that file
// for the mistakes that are easy to miss in a long ruleset: permissive
// default policies, blanket accepts, management ports open to the world,
// unreachable rules, jumps to chains that do not exist, dead custom chains,
// LOG rules without a prefix and ICMP accepted from anywhere.

import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { ParseError, parseRuleset } from './src/parse.js';
import { lint } from './src/lint.js';
import { render, asJSON } from './src/report.js';
import { VERSION } from './src/version.js';

const DEMO = new URL('./fixtures/fw.rules', import.meta.url);
const DEMO_LABEL = 'fixtures/fw.rules';

const USAGE = `fwlint ${VERSION} — iptables-save ruleset linter

usage:
  fwlint check FILE [--json] [--color|--no-color]
  fwlint demo       [--json] [--color|--no-color]
  fwlint version
  fwlint help

check reads the output of \`iptables-save\` and lints its *filter table:
  FW001  default policy ACCEPT (CRIT on INPUT/FORWARD, WARN on OUTPUT)
  FW002  CRIT  blanket ACCEPT rule that matches every packet
  FW003  WARN  management port (tcp or udp) accepted from anywhere
  FW004  WARN  rule after an unconditional ACCEPT/DROP/REJECT can never match
  FW005  CRIT  jump to a chain that is not declared in the table
  FW006  WARN  custom chain that nothing references
  FW007  WARN  LOG rule without --log-prefix
  FW008  WARN  ICMP accepted from anywhere

Exit codes: 0 no findings · 1 warnings only · 2 critical finding or bad input
`;

const FLAGS = {
  check: new Set(['--json', '--color', '--no-color']),
  demo: new Set(['--json', '--color', '--no-color']),
};

class UsageError extends Error {}

function readError(err) {
  switch (err.code) {
    case 'ENOENT':
      return 'no such file or directory';
    case 'EACCES':
      return 'permission denied';
    case 'EISDIR':
      return 'is a directory';
    default:
      return err.message;
  }
}

function colorEnabled({ color, noColor }, isTTY) {
  if (noColor) return false;
  if (color) return true;
  if ((process.env.NO_COLOR || '') !== '') return false;
  if ((process.env.FORCE_COLOR || '') !== '') return true;
  return Boolean(isTTY);
}

function parseFlags(cmd, rest) {
  const opts = { json: false, color: false, noColor: false, file: '' };
  const allowed = FLAGS[cmd];
  for (const a of rest) {
    if (!allowed.has(a)) {
      if (a.startsWith('-')) throw new UsageError(`unknown flag ${a}`);
      if (cmd === 'demo') throw new UsageError(`unexpected argument ${JSON.stringify(a)}`);
      if (opts.file !== '') throw new UsageError(`unexpected argument ${JSON.stringify(a)}`);
      opts.file = a;
      continue;
    }
    if (a === '--json') opts.json = true;
    else if (a === '--color') opts.color = true;
    else if (a === '--no-color') opts.noColor = true;
  }
  if (cmd === 'check' && opts.file === '') {
    throw new UsageError('check needs a ruleset file (try: fwlint check fw.rules)');
  }
  return opts;
}

/** Run the CLI. Returns the process exit code; writes only through `io`. */
export function run(args, io) {
  const stdout = io.stdout;
  const stderr = io.stderr;
  const fail = (message) => {
    stderr.write(`fwlint: ${message}\n`);
    return 2;
  };

  if (args.length === 0 || args[0] === 'help' || args[0] === '--help' || args[0] === '-h') {
    stdout.write(USAGE);
    return 0;
  }
  if (args[0] === 'version' || args[0] === '--version') {
    stdout.write(`fwlint ${VERSION}\n`);
    return 0;
  }
  const cmd = args[0];
  if (!Object.prototype.hasOwnProperty.call(FLAGS, cmd)) {
    return fail(`unknown command ${JSON.stringify(cmd)} (try: fwlint help)`);
  }

  let opts;
  try {
    opts = parseFlags(cmd, args.slice(1));
  } catch (err) {
    if (err instanceof UsageError) return fail(err.message);
    throw err;
  }

  let text;
  let label;
  if (cmd === 'demo') {
    text = fs.readFileSync(DEMO, 'utf8');
    label = DEMO_LABEL;
  } else {
    try {
      text = fs.readFileSync(opts.file, 'utf8');
    } catch (err) {
      return fail(`cannot read ${opts.file}: ${readError(err)}`);
    }
    label = opts.file;
  }

  let report;
  try {
    report = lint(parseRuleset(text), label);
  } catch (err) {
    if (err instanceof ParseError) {
      return fail(`${label}: ${err.line ? `line ${err.line}: ` : ''}${err.message}`);
    }
    throw err;
  }
  if (opts.json) stdout.write(asJSON(report));
  else stdout.write(render(report, colorEnabled(opts, io.isTTY)));
  return report.exitCode;
}

function main() {
  const entry = process.argv[1] ? pathToFileURL(process.argv[1]).href : '';
  if (import.meta.url === entry) {
    const code = run(process.argv.slice(2), {
      stdout: process.stdout,
      stderr: process.stderr,
      isTTY: process.stdout.isTTY,
    });
    process.exitCode = code;
  }
}

main();
