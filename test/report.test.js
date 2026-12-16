import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { parseRuleset } from '../src/parse.js';
import { lint } from '../src/lint.js';
import { render, asJSON, truncate, padRight, wrapHanging } from '../src/report.js';
import { VERSION } from '../src/version.js';

const FIXTURE = fs.readFileSync(new URL('../fixtures/fw.rules', import.meta.url), 'utf8');
const RULE = ' ' + '─'.repeat(100);

function demoReport() {
  return lint(parseRuleset(FIXTURE), 'fixtures/fw.rules');
}

function lines(text) {
  return text.replace(/\n$/, '').split('\n');
}

function assertWidths(ls, limit = 101) {
  ls.forEach((line, i) => {
    const n = Array.from(line).length;
    assert.ok(n <= limit, `line ${i} is ${n} columns (limit ${limit}): ${JSON.stringify(line)}`);
  });
}

// Section header: "   FINDINGS" on the left, summary flush with column 97.
function header(meta) {
  return '   FINDINGS' + ' '.repeat(97 - 11 - Array.from(meta).length) + meta;
}

// A clean ruleset: strict policies, every accept scoped, nothing dead.
const CLEAN = `*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -s 203.0.113.0/24 -j ACCEPT
COMMIT
`;

// Warnings only: OUTPUT accepts by default and SSH is open to the world,
// but there is no critical finding.
const WARN_ONLY = `*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:LOGDROP - [0:0]
-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -j LOGDROP
-A LOGDROP -j LOG --log-prefix "[fw drop] "
-A LOGDROP -j DROP
COMMIT
`;

test('fixture report matches the documented layout', () => {
  const out = render(demoReport(), false);
  assert.equal(out.includes('\x1b['), false);
  const ls = lines(out);
  assert.equal(ls.length, 17);
  assertWidths(ls);
  const want = {
    0: ' fwlint 1.0.0  iptables-save ruleset linter' + ' '.repeat(46) + 'filter table',
    1: RULE,
    2: ' file        fixtures/fw.rules · filter table · 14 rules · 5 chains',
    3: ' checks      FW001–FW008 · policies · blanket accepts · open ports · unreachable · dead chains',
    4: ' result      2 critical · 6 warnings',
    5: RULE,
    6: header('2 critical · 6 warnings'),
    7: '   CRIT  FW005 INPUT    jump to undefined chain WEBCHAIN — iptables-restore would reject it',
    8: '   CRIT  FW002 INPUT    blanket ACCEPT rule — every packet that reaches this chain is accepted',
    9: '   WARN  FW008 INPUT    ICMP accepted from anywhere — the host replies to pings from everywhere',
    10: '   WARN  FW003 INPUT    tcp/22 (SSH) is open to the world — restrict the source with -s',
    11: '   WARN  FW007 INPUT    LOG rule without --log-prefix — log lines all share the default prefix',
    12: '   WARN  FW004 INPUT    unreachable rule after the unconditional ACCEPT — it can never match',
    13: '   WARN  FW001 OUTPUT   policy ACCEPT on OUTPUT — outgoing traffic is not filtered by default',
    14: '   WARN  FW006 SCAN     custom chain SCAN is never referenced — dead rules',
    15: RULE,
    16: ' verdict     2 critical · 6 warnings — fix the exposed ports and undefined jumps · exit 2',
  };
  for (const [i, line] of Object.entries(want)) {
    assert.equal(ls[i], line, `line ${i}`);
  }
  assert.equal(ls[0].length, 101);
  assert.equal(ls[6].length, 97);
});

test('coloured output only adds escape codes', () => {
  const plain = render(demoReport(), false);
  const coloured = render(demoReport(), true);
  const ansi = /\x1b\[[0-9;]*m/g;
  assert.equal(coloured.replace(ansi, ''), plain);
  for (const code of [
    '\x1b[1;36m fwlint 1.0.0',
    '\x1b[31;1mCRIT',
    '\x1b[33;1mWARN',
    '\x1b[31;1m2 critical',
    '\x1b[33;1m6 warnings',
    '\x1b[31;1m2 critical · 6 warnings — fix',
  ]) {
    assert.ok(coloured.includes(code), `missing ${JSON.stringify(code)}`);
  }
});

test('clean report', () => {
  const rep = lint(parseRuleset(CLEAN), 'clean.rules');
  assert.equal(rep.exitCode, 0);
  const ls = lines(render(rep, false));
  assert.equal(ls.length, 10);
  assertWidths(ls);
  assert.equal(ls[2], ' file        clean.rules · filter table · 3 rules · 3 chains');
  assert.equal(ls[4], ' result      0 critical · 0 warnings');
  assert.equal(ls[6], header('0 critical · 0 warnings'));
  assert.equal(ls[7], ' No findings: default policies are strict and every rule is reachable, scoped and labelled.');
  assert.equal(ls[9], ' verdict     ruleset is clean — strict policies, no open ports, no dead or unreachable rules · exit 0');
});

test('warning-only report', () => {
  const rep = lint(parseRuleset(WARN_ONLY), 'fixtures/fw.rules');
  assert.equal(rep.exitCode, 1);
  assert.equal(rep.critical, 0);
  assert.equal(rep.warnings, 2);
  const ls = lines(render(rep, false));
  assert.equal(ls.length, 11);
  assertWidths(ls);
  assert.equal(ls[4], ' result      0 critical · 2 warnings');
  assert.equal(ls[6], header('0 critical · 2 warnings'));
  assert.equal(ls[7], '   WARN  FW003 INPUT    tcp/22 (SSH) is open to the world — restrict the source with -s');
  assert.equal(ls[8], '   WARN  FW001 OUTPUT   policy ACCEPT on OUTPUT — outgoing traffic is not filtered by default');
  assert.equal(ls[10], ' verdict     2 warnings · 0 critical — review the ruleset when convenient · exit 1');
});

test('long paths, refs and titles stay inside the frame', () => {
  const rep = {
    file: '/var/backups/' + 'firewall-2026-01-15/'.repeat(5) + 'fw.rules',
    table: 'filter',
    chains: 3,
    rules: 2,
    findings: [
      {
        id: 'FW005',
        severity: 'CRIT',
        ref: 'C' + 'X'.repeat(40),
        line: 9,
        title: 'jump to undefined chain ' + 'LONGCHAIN'.repeat(5) + ' — iptables-restore would reject it',
      },
      {
        id: 'FW003',
        severity: 'WARN',
        ref: 'INPUT',
        line: 10,
        title: 'tcp/22 (SSH) is open to the world — restrict the source with -s',
      },
    ],
    critical: 1,
    warnings: 1,
    exitCode: 2,
  };
  const ls = lines(render(rep, false));
  assertWidths(ls);
  assert.match(ls[2], /^ file        ….*fw\.rules · filter table · 2 rules · 3 chains$/);
  assert.ok(ls[7].startsWith('   CRIT  FW005 CXXXXXX… jump to undefined chain'), JSON.stringify(ls[7]));
  assert.ok(ls[8].startsWith(' '.repeat(24)) && !ls[8].startsWith(' '.repeat(25)),
    `continuation should align under the title: ${JSON.stringify(ls[8])}`);
  assert.ok(ls[9].startsWith('   WARN  FW003 INPUT    tcp/22 (SSH)'), JSON.stringify(ls[9]));
  assert.equal(ls[10], RULE);
  assert.ok(ls[11].startsWith(' verdict     1 critical · 1 warning — fix'));
});

test('JSON output', () => {
  const out = asJSON(demoReport());
  assert.ok(out.endsWith('\n'));
  assert.equal(out.includes('\x1b['), false);
  const got = JSON.parse(out);
  assert.equal(got.tool, 'fwlint');
  assert.equal(got.version, VERSION);
  assert.equal(got.file, 'fixtures/fw.rules');
  assert.equal(got.table, 'filter');
  assert.equal(got.chains, 5);
  assert.equal(got.rules, 14);
  assert.deepEqual(got.summary, { critical: 2, warnings: 6 });
  assert.equal(got.exit_code, 2);
  assert.equal(got.findings.length, 8);
  assert.deepEqual(got.findings[0], {
    id: 'FW005',
    severity: 'CRIT',
    ref: 'INPUT',
    line: 14,
    title: 'jump to undefined chain WEBCHAIN — iptables-restore would reject it',
  });
  assert.match(out, /"critical": 2/);
});

test('JSON for a clean ruleset carries an empty findings array', () => {
  const out = asJSON(lint(parseRuleset(CLEAN), 'clean.rules'));
  const got = JSON.parse(out);
  assert.deepEqual(got.findings, []);
  assert.deepEqual(got.summary, { critical: 0, warnings: 0 });
  assert.equal(got.exit_code, 0);
  assert.match(out, /"findings": \[\]/);
});

test('formatting helpers', () => {
  assert.equal(truncate('abcdef', 4), 'abc…');
  assert.equal(truncate('abc', 4), 'abc');
  assert.equal(truncate('', 3), '');
  assert.equal(padRight('ab', 5), 'ab   ');
  assert.equal(padRight('abcdef', 3), 'abcdef');
  assert.deepEqual(wrapHanging('', 10, 10, 2), ['']);
  assert.deepEqual(wrapHanging('one two three four', 12, 8, 4), ['one two', '    three', '    four']);
  assert.deepEqual(wrapHanging('abcdefghijkl', 10, 6, 2), ['abcdefghij', '  kl']);
  // Continuation budgets are clamped to 8 columns so a long word cannot
  // collapse into single-character lines.
  assert.deepEqual(wrapHanging('abcdefghij', 6, 4, 2), ['abcdefgh', '  ij']);
});
