import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { run } from '../fwlint.js';
import { parseRuleset } from '../src/parse.js';
import { lint } from '../src/lint.js';
import { render, asJSON } from '../src/report.js';
import { VERSION } from '../src/version.js';

const FIXTURE = fs.readFileSync(new URL('../fixtures/fw.rules', import.meta.url), 'utf8');
const demoSrc = 'fixtures/fw.rules';

const CLEAN = `*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -s 203.0.113.0/24 -j ACCEPT
COMMIT
`;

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

function execute(args, extra = {}) {
  let out = '';
  let err = '';
  const io = {
    stdout: { write: (s) => (out += s) },
    stderr: { write: (s) => (err += s) },
    ...extra,
  };
  const code = run(args, io);
  return { code, out, err };
}

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'fwlint-'));
}

function withEnv(vars, fn) {
  const saved = {};
  for (const k of Object.keys(vars)) {
    saved[k] = process.env[k];
    if (vars[k] === undefined) delete process.env[k];
    else process.env[k] = vars[k];
  }
  try {
    return fn();
  } finally {
    for (const k of Object.keys(saved)) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  }
}

test('version and help', () => {
  for (const args of [['version'], ['--version']]) {
    assert.deepEqual(execute(args), { code: 0, out: `fwlint ${VERSION}\n`, err: '' });
  }
  for (const args of [[], ['help'], ['--help'], ['-h']]) {
    const r = execute(args);
    assert.equal(r.code, 0);
    assert.equal(r.err, '');
    for (const want of [
      'usage:',
      'fwlint check FILE',
      'fwlint demo',
      'FW001',
      'FW008',
      'Exit codes: 0 no findings',
    ]) {
      assert.ok(r.out.includes(want), `help missing ${want}`);
    }
  }
});

test('usage errors exit 2 with an empty stdout', () => {
  const cases = [
    [['frobnicate'], 'unknown command "frobnicate"'],
    [['check'], 'check needs a ruleset file (try: fwlint check fw.rules)'],
    [['check', '--json'], 'check needs a ruleset file'],
    [['check', '--color'], 'check needs a ruleset file'],
    [['check', 'fw.rules', '--bogus'], 'unknown flag --bogus'],
    [['check', '--out', 'x'], 'unknown flag --out'],
    [['check', '--color', 'a.rules', 'b.rules'], 'unexpected argument "b.rules"'],
    [['check', 'a.rules', 'extra'], 'unexpected argument "extra"'],
    [['demo', 'extra'], 'unexpected argument "extra"'],
    [['demo', '--file', 'x.rules'], 'unknown flag --file'],
    [['demo', '--json', 'extra'], 'unexpected argument "extra"'],
  ];
  for (const [args, want] of cases) {
    const r = execute(args);
    assert.equal(r.code, 2, `args ${args.join(' ')}`);
    assert.equal(r.out, '');
    assert.ok(r.err.startsWith('fwlint: '), r.err);
    assert.ok(r.err.includes(want), `${args.join(' ')} -> ${JSON.stringify(r.err)} missing ${JSON.stringify(want)}`);
  }
});

test('demo prints the rendered report and the JSON report', () => {
  const expected = lint(parseRuleset(FIXTURE), demoSrc);
  const plain = execute(['demo', '--no-color']);
  assert.equal(plain.code, 2);
  assert.equal(plain.err, '');
  assert.equal(plain.out, render(expected, false));
  assert.equal(plain.out.includes('\x1b['), false);

  const json = execute(['demo', '--json']);
  assert.equal(json.code, 2);
  assert.equal(json.err, '');
  assert.equal(json.out, asJSON(expected));
  const got = JSON.parse(json.out);
  assert.equal(got.file, 'fixtures/fw.rules');
  assert.equal(got.exit_code, 2);
  assert.equal(got.findings.length, 8);
});

test('check against files returns the exit code of the worst finding', () => {
  const dir = tmpDir();
  const critical = path.join(dir, 'crit.rules');
  const warn = path.join(dir, 'warn.rules');
  const clean = path.join(dir, 'clean.rules');
  fs.writeFileSync(critical, FIXTURE);
  fs.writeFileSync(warn, WARN_ONLY);
  fs.writeFileSync(clean, CLEAN);

  let r = execute(['check', clean, '--no-color']);
  assert.equal(r.code, 0);
  assert.equal(r.err, '');
  assert.equal(r.out.includes('\x1b['), false);
  assert.ok(r.out.includes('ruleset is clean — strict policies, no open ports, no dead or unreachable rules · exit 0'));
  assert.ok(r.out.includes(`file        ${clean} · filter table · 3 rules · 3 chains`));
  assert.ok(r.out.includes('No findings:'));

  r = execute(['check', warn, '--json']);
  assert.equal(r.code, 1);
  assert.equal(r.err, '');
  const warnJson = JSON.parse(r.out);
  assert.deepEqual(warnJson.summary, { critical: 0, warnings: 2 });
  assert.deepEqual(warnJson.findings.map((f) => f.id), ['FW003', 'FW001']);
  assert.equal(warnJson.file, warn);

  r = execute(['check', warn, '--no-color']);
  assert.equal(r.code, 1);
  assert.ok(r.out.includes('2 warnings · 0 critical — review the ruleset when convenient · exit 1'));

  r = execute(['check', critical, '--json']);
  assert.equal(r.code, 2);
  assert.equal(r.err, '');
  assert.equal(JSON.parse(r.out).summary.critical, 2);
  assert.equal(JSON.parse(r.out).file, critical);

  // Flags may come before or after the file name.
  const a = execute(['check', '--json', critical]);
  const b = execute(['check', critical, '--json']);
  assert.deepEqual(a, b);
  assert.equal(a.code, 2);
});

test('unreadable files and malformed rulesets are reported cleanly', () => {
  const dir = tmpDir();
  const missing = path.join(dir, 'nope.rules');
  let r = execute(['check', missing]);
  assert.deepEqual(r, { code: 2, out: '', err: `fwlint: cannot read ${missing}: no such file or directory\n` });

  const bad = path.join(dir, 'bad.rules');
  fs.writeFileSync(bad, '*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 99999 -j ACCEPT\nCOMMIT\n');
  r = execute(['check', bad]);
  assert.equal(r.code, 2);
  assert.equal(r.out, '');
  assert.equal(r.err, `fwlint: ${bad}: line 3: --dport value "99999" is not a valid port or port range\n`);

  const nat = path.join(dir, 'nat.rules');
  fs.writeFileSync(nat, '*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n');
  r = execute(['check', nat]);
  assert.equal(r.code, 2);
  assert.equal(r.out, '');
  assert.equal(r.err, `fwlint: ${nat}: no *filter table found — only the filter table is linted\n`);

  const empty = path.join(dir, 'empty.rules');
  fs.writeFileSync(empty, '# nothing here yet\n');
  r = execute(['check', empty]);
  assert.equal(r.code, 2);
  assert.equal(r.out, '');
  assert.equal(r.err, `fwlint: ${empty}: no tables found (expected iptables-save output starting with *filter)\n`);

  r = execute(['check', dir]);
  assert.equal(r.code, 2);
  assert.equal(r.out, '');
  assert.ok(r.err.startsWith(`fwlint: cannot read ${dir}: `), r.err);
  assert.ok(r.err.includes('is a directory'), r.err);

  // JSON mode reports errors the same way.
  r = execute(['check', bad, '--json']);
  assert.equal(r.code, 2);
  assert.equal(r.out, '');
  assert.ok(r.err.includes('line 3: --dport value "99999"'));
});

test('colour precedence', () => {
  const demo = ['demo'];
  withEnv({ NO_COLOR: undefined, FORCE_COLOR: undefined }, () => {
    // not a TTY, nothing forced: plain
    let r = execute(demo);
    assert.equal(r.out.includes('\x1b['), false);
    // TTY: colour
    r = execute(demo, { isTTY: true });
    assert.ok(r.out.startsWith('\x1b[1;36m fwlint'));
    // --no-color beats a TTY
    r = execute([...demo, '--no-color'], { isTTY: true });
    assert.equal(r.out.includes('\x1b['), false);
    // --color beats a pipe
    r = execute([...demo, '--color']);
    assert.equal(r.out.includes('\x1b['), true);

    // --color wins over NO_COLOR; NO_COLOR wins over FORCE_COLOR
    withEnv({ NO_COLOR: '1', FORCE_COLOR: '1' }, () => {
      r = execute(demo);
      assert.equal(r.out.includes('\x1b['), false);
      r = execute([...demo, '--color']);
      assert.equal(r.out.includes('\x1b['), true);
    });
    withEnv({ NO_COLOR: undefined, FORCE_COLOR: '1' }, () => {
      r = execute(demo);
      assert.equal(r.out.includes('\x1b['), true);
      r = execute([...demo, '--no-color']);
      assert.equal(r.out.includes('\x1b['), false);
    });
  });

  // JSON never carries escapes, even with --color.
  const j = execute(['demo', '--json', '--color']);
  assert.equal(j.out.includes('\x1b['), false);
  assert.equal(JSON.parse(j.out).tool, 'fwlint');

  // Flag order does not matter.
  const a = execute(['demo', '--no-color', '--json']);
  const b = execute(['demo', '--json', '--no-color']);
  assert.equal(a.out, b.out);

  // check honours --color as well.
  const dir = tmpDir();
  const file = path.join(dir, 'fw.rules');
  fs.writeFileSync(file, FIXTURE);
  const plain = execute(['check', file, '--no-color']);
  const coloured = execute(['check', file, '--color']);
  assert.equal(plain.code, coloured.code);
  assert.equal(plain.out.includes('\x1b['), false);
  assert.ok(coloured.out.includes('\x1b['));
  assert.equal(coloured.out.replace(/\x1b\[[0-9;]*m/g, ''), plain.out);
});
