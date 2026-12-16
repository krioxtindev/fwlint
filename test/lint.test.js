import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { ParseError, parseRuleset } from '../src/parse.js';
import { lint, SEV, MGMT_PORTS } from '../src/lint.js';

const FIXTURE = fs.readFileSync(new URL('../fixtures/fw.rules', import.meta.url), 'utf8');

function lintText(text) {
  return lint(parseRuleset(text), 'test.rules');
}

// A small clean ruleset with the given rules inserted into INPUT.
function input(rules, { policy = 'DROP', output = 'DROP' } = {}) {
  const body = Array.isArray(rules) ? rules : [rules];
  return `*filter
:INPUT ${policy} [0:0]
:FORWARD DROP [0:0]
:OUTPUT ${output} [0:0]
${body.map((r) => `-A INPUT ${r}`).join('\n')}
COMMIT
`;
}

const base = [
  '-m state --state ESTABLISHED,RELATED -j ACCEPT',
  '-i lo -j ACCEPT',
  '-p tcp -m tcp --dport 22 -s 203.0.113.0/24 -j ACCEPT',
  '-j DROP',
];

function findings(rep, id) {
  return rep.findings.filter((f) => f.id === id);
}

test('the demo fixture produces the documented findings', () => {
  const rep = lint(parseRuleset(FIXTURE), 'fixtures/fw.rules');
  assert.equal(rep.file, 'fixtures/fw.rules');
  assert.equal(rep.table, 'filter');
  assert.equal(rep.chains, 5);
  assert.equal(rep.rules, 14);
  assert.deepEqual(rep.findings, [
    { id: 'FW005', severity: SEV.CRIT, ref: 'INPUT', line: 14,
      title: 'jump to undefined chain WEBCHAIN — iptables-restore would reject it' },
    { id: 'FW002', severity: SEV.CRIT, ref: 'INPUT', line: 16,
      title: 'blanket ACCEPT rule — every packet that reaches this chain is accepted' },
    { id: 'FW008', severity: SEV.WARN, ref: 'INPUT', line: 10,
      title: 'ICMP accepted from anywhere — the host replies to pings from everywhere' },
    { id: 'FW003', severity: SEV.WARN, ref: 'INPUT', line: 11,
      title: 'tcp/22 (SSH) is open to the world — restrict the source with -s' },
    { id: 'FW007', severity: SEV.WARN, ref: 'INPUT', line: 15,
      title: 'LOG rule without --log-prefix — log lines all share the default prefix' },
    { id: 'FW004', severity: SEV.WARN, ref: 'INPUT', line: 17,
      title: 'unreachable rule after the unconditional ACCEPT — it can never match' },
    { id: 'FW001', severity: SEV.WARN, ref: 'OUTPUT', line: 5,
      title: 'policy ACCEPT on OUTPUT — outgoing traffic is not filtered by default' },
    { id: 'FW006', severity: SEV.WARN, ref: 'SCAN', line: 7,
      title: 'custom chain SCAN is never referenced — dead rules' },
  ]);
  assert.equal(rep.critical, 2);
  assert.equal(rep.warnings, 6);
  assert.equal(rep.exitCode, 2);
});

test('a clean ruleset exits 0 with no findings', () => {
  const rep = lintText(input(base));
  assert.deepEqual(rep.findings, []);
  assert.equal(rep.critical, 0);
  assert.equal(rep.warnings, 0);
  assert.equal(rep.exitCode, 0);
  assert.equal(rep.rules, 4);
  assert.equal(rep.chains, 3);
});

test('lint requires a filter table', () => {
  assert.throws(() => lint(parseRuleset('*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n'), 'nat.rules'), (err) => {
    assert.ok(err instanceof ParseError);
    assert.equal(err.line, 0);
    assert.equal(err.message, 'no *filter table found — only the filter table is linted');
    return true;
  });
});

test('FW001 default ACCEPT policies', () => {
  const tcp = 'tcp/22';
  let rep = lintText(input(base, { policy: 'ACCEPT' }));
  assert.deepEqual(rep.findings, [{
    id: 'FW001', severity: SEV.CRIT, ref: 'INPUT', line: 2,
    title: 'policy ACCEPT on INPUT — traffic is accepted unless a rule drops it',
  }]);
  assert.equal(rep.exitCode, 2);

  rep = lintText(`*filter
:INPUT DROP [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT DROP [0:0]
COMMIT
`);
  assert.deepEqual(rep.findings, [{
    id: 'FW001', severity: SEV.CRIT, ref: 'FORWARD', line: 3,
    title: 'policy ACCEPT on FORWARD — traffic is accepted unless a rule drops it',
  }]);

  rep = lintText(input(base, { output: 'ACCEPT' }));
  assert.deepEqual(rep.findings, [{
    id: 'FW001', severity: SEV.WARN, ref: 'OUTPUT', line: 4,
    title: 'policy ACCEPT on OUTPUT — outgoing traffic is not filtered by default',
  }]);
  assert.equal(rep.exitCode, 1);

  // -P can flip a declared DROP policy back to ACCEPT.
  rep = lintText('*filter\n:INPUT DROP [0:0]\n:OUTPUT DROP [0:0]\n-P INPUT ACCEPT\n-A INPUT -s 10.0.0.0/8 -j ACCEPT\nCOMMIT\n');
  assert.deepEqual(rep.findings.map((f) => `${f.id} ${f.severity} ${f.ref}`), ['FW001 CRIT INPUT']);

  // DROP everywhere is clean.
  rep = lintText('*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\nCOMMIT\n');
  assert.equal(rep.findings.length, 0);
  void tcp;
});

test('FW002 blanket ACCEPT rules', () => {
  const cases = [
    '-j ACCEPT',
    '-s 0.0.0.0/0 -d 0.0.0.0/0 -j ACCEPT',
    '-m comment --comment "temporary, remove on Friday" -j ACCEPT',
    '-p all -j ACCEPT',
    '-s 0.0.0.0/0 -p all -d ::/0 -j ACCEPT',
  ];
  for (const rule of cases) {
    const rep = lintText(input(['-s 10.0.0.0/8 -j ACCEPT', rule]));
    const got = findings(rep, 'FW002');
    assert.equal(got.length, 1, rule);
    assert.equal(got[0].severity, 'CRIT');
    assert.equal(got[0].ref, 'INPUT');
    assert.equal(got[0].line, 6);
    assert.equal(got[0].title, 'blanket ACCEPT rule — every packet that reaches this chain is accepted');
    assert.equal(rep.exitCode, 2);
  }

  const notBlanket = [
    '-i lo -j ACCEPT',
    '-s 10.0.0.0/8 -j ACCEPT',
    '! -s 10.0.0.0/8 -j ACCEPT',
    '-p tcp -j ACCEPT',
    '-d 203.0.113.0/24 -j ACCEPT',
    '-m limit --limit 5/min -j ACCEPT',
    '-m state --state ESTABLISHED -j ACCEPT',
    '-o lo -j ACCEPT',
  ];
  for (const rule of notBlanket) {
    const rep = lintText(input(['-p tcp -m tcp --dport 8080 -s 10.0.0.0/8 -j ACCEPT', rule]));
    assert.equal(findings(rep, 'FW002').length, 0, rule);
  }

  // A blanket DROP is not FW002 (and is not a finding at all).
  const rep = lintText(input(['-s 10.0.0.0/8 -j ACCEPT', '-j DROP']));
  assert.equal(rep.findings.length, 0);
});

test('FW003 management ports accepted from anywhere', () => {
  const cases = [
    ['-p tcp -m tcp --dport 22 -j ACCEPT', 'tcp/22 (SSH)'],
    ['-p udp -m udp --dport 6379 -j ACCEPT', 'udp/6379 (Redis)'],
    ['-p tcp --dport 3389 -j ACCEPT', 'tcp/3389 (RDP)'],
    ['-p tcp -s 0.0.0.0/0 --dport 3306 -j ACCEPT', 'tcp/3306 (MySQL)'],
    ['! -s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT', 'tcp/22 (SSH)'],
    ['-p tcp -m multiport --dports 80,443,5900 -j ACCEPT', 'tcp/5900 (VNC)'],
    ['-p tcp -m multiport --dports 22,3306 -j ACCEPT', 'tcp/22 (SSH)'],
  ];
  for (const [rule, label] of cases) {
    const rep = lintText(input(['-i lo -j ACCEPT', rule]));
    const got = findings(rep, 'FW003');
    assert.ok(got.length >= 1, rule);
    assert.equal(got[0].ref, 'INPUT');
    assert.equal(got[0].line, 6);
    assert.ok(got[0].title.startsWith(`${label} is open to the world — restrict the source with -s`), got[0].title);
    if (rule.includes('22,3306')) {
      assert.ok(got[0].title.startsWith('tcp/22 (SSH)'));
      assert.ok(got[1].title.startsWith('tcp/3306 (MySQL)'));
    }
    assert.equal(rep.critical, 0);
    assert.equal(rep.exitCode, 1);
  }

  // A port range exposes every management port inside it, in numeric order.
  const range = lintText(input(['-p tcp --dport 20:25 -j ACCEPT']));
  const rangeTitles = findings(range, 'FW003').map((f) => f.title);
  assert.equal(rangeTitles.length, 2);
  assert.ok(rangeTitles[0].startsWith('tcp/22 (SSH) is open to the world'));
  assert.ok(rangeTitles[1].startsWith('tcp/23 (Telnet) is open to the world'));

  const notFlagged = [
    '-p tcp -m tcp --dport 22 -s 203.0.113.0/24 -j ACCEPT',
    '-p tcp -m tcp --dport 8080 -j ACCEPT',
    '-p udp --dport 53 -j ACCEPT',
    '-p tcp --dport 22 -j DROP',
    '-p tcp --dport 22 -j REJECT',
    '-p tcp ! --dport 22 -j ACCEPT',
    '-p tcp --sport 22 -j ACCEPT',
    '-p icmp --dport 22 -j ACCEPT',
  ];
  for (const rule of notFlagged) {
    const rep = lintText(input(['-i lo -j ACCEPT', rule]));
    assert.equal(findings(rep, 'FW003').length, 0, rule);
  }

  // Source listed as 0.0.0.0/0 is the same as no source.
  assert.equal(MGMT_PORTS.get(22), 'SSH');
  assert.equal(MGMT_PORTS.get(5432), 'PostgreSQL');
  assert.equal(MGMT_PORTS.get(27017), 'MongoDB');
});

test('FW004 unreachable rules after an unconditional verdict', () => {
  const rep = lintText(input([
    '-s 10.0.0.0/8 -j ACCEPT',
    '-j ACCEPT',
    '-p tcp --dport 8080 -s 10.0.0.0/8 -j ACCEPT',
    '-p tcp --dport 9090 -s 10.0.0.0/8 -j DROP',
  ]));
  const got = findings(rep, 'FW004');
  assert.deepEqual(got, [
    { id: 'FW004', severity: 'WARN', ref: 'INPUT', line: 7,
      title: 'unreachable rule after the unconditional ACCEPT — it can never match' },
    { id: 'FW004', severity: 'WARN', ref: 'INPUT', line: 8,
      title: 'unreachable rule after the unconditional ACCEPT — it can never match' },
  ]);

  for (const verdict of ['DROP', 'REJECT']) {
    const r = lintText(input(['-i lo -j ACCEPT', `-j ${verdict}`, '-s 10.0.0.0/8 -j ACCEPT']));
    const f = findings(r, 'FW004');
    assert.equal(f.length, 1, verdict);
    assert.ok(f[0].title.includes(`after the unconditional ${verdict}`));
  }

  // Conditional verdicts, RETURN and jumps do not make later rules unreachable.
  const live = lintText(`*filter
:INPUT DROP [0:0]
:OUTPUT DROP [0:0]
:LOGDROP - [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -s 10.0.0.0/8 --dport 8080 -j ACCEPT
-A INPUT ! -s 10.0.0.0/8 -j DROP
-A INPUT -p icmp -j RETURN
-A INPUT -s 10.0.0.0/8 -j LOGDROP
-A LOGDROP -s 10.0.0.0/8 -j DROP
COMMIT
`);
  assert.equal(findings(live, 'FW004').length, 0);
  assert.deepEqual(live.findings, []);

  // A later chain is independent of an earlier chain's blanket verdict.
  const twoChains = lintText(`*filter
:INPUT DROP [0:0]
:OUTPUT DROP [0:0]
:EXTRA - [0:0]
-A INPUT -j ACCEPT
-A EXTRA -i lo -j ACCEPT
-A INPUT -j EXTRA
COMMIT
`);
  assert.equal(findings(twoChains, 'FW004').length, 1);
  assert.equal(findings(twoChains, 'FW004')[0].line, 7);

  // Warnings only -> exit 1.
  const warnOnly = lintText(input(['-i lo -j ACCEPT', '-j DROP', '-s 10.0.0.0/8 -j ACCEPT']));
  assert.equal(warnOnly.exitCode, 1);
  assert.equal(warnOnly.critical, 0);
  assert.equal(warnOnly.warnings, 1);
});

test('FW005 jumps to undefined chains', () => {
  for (const flag of ['-j', '-g']) {
    const rep = lintText(input(['-s 10.0.0.0/8 -j ACCEPT', `${flag} GHOST`]));
    assert.deepEqual(findings(rep, 'FW005'), [{
      id: 'FW005', severity: 'CRIT', ref: 'INPUT', line: 6,
      title: 'jump to undefined chain GHOST — iptables-restore would reject it',
    }]);
    assert.equal(rep.exitCode, 2);
  }

  const fine = lintText(`*filter
:INPUT DROP [0:0]
:OUTPUT DROP [0:0]
:CUSTOM - [0:0]
-A INPUT -s 10.0.0.0/8 -j CUSTOM
-A CUSTOM -s 10.0.0.0/8 -j LOG --log-prefix "[custom] "
-A CUSTOM -s 10.0.0.0/8 -j REJECT
-A OUTPUT -o lo -j ACCEPT
-A OUTPUT -o eth0 -j MASQUERADE
-A OUTPUT -o eth0 -j NFLOG
-A OUTPUT -o eth0 -p tcp --dport 53 -j QUEUE
COMMIT
`);
  assert.deepEqual(fine.findings, []);
  void base;
});

test('FW006 unused custom chains', () => {
  const rep = lintText(`*filter
:INPUT DROP [0:0]
:OUTPUT DROP [0:0]
:USED - [0:0]
:SPARE - [0:0]
:VIA_GOTO - [0:0]
-A INPUT -s 10.0.0.0/8 -j USED
-A INPUT -s 10.0.0.0/8 -g VIA_GOTO
-A USED -s 10.0.0.0/8 -j DROP
-A SPARE -s 10.0.0.0/8 -j DROP
-A VIA_GOTO -s 10.0.0.0/8 -j RETURN
COMMIT
`);
  assert.deepEqual(findings(rep, 'FW006'), [{
    id: 'FW006', severity: 'WARN', ref: 'SPARE', line: 5,
    title: 'custom chain SPARE is never referenced — dead rules',
  }]);

  // Referenced only from an unreachable rule still counts as referenced.
  const behind = lintText(`*filter
:INPUT DROP [0:0]
:OUTPUT DROP [0:0]
:OLD - [0:0]
-A INPUT -s 10.0.0.0/8 -j ACCEPT
-A INPUT -j ACCEPT
-A INPUT -j OLD
-A OLD -s 10.0.0.0/8 -j DROP
COMMIT
`);
  assert.deepEqual(findings(behind, 'FW006'), []);
  assert.equal(findings(behind, 'FW004').length, 1);
  assert.equal(findings(behind, 'FW004')[0].line, 7);
  assert.equal(findings(behind, 'FW002').length, 1);

  // Rules inside an unused chain are still linted.
  const dirty = lintText(`*filter
:INPUT DROP [0:0]
:OUTPUT DROP [0:0]
:ORPHAN - [0:0]
-A ORPHAN -p tcp --dport 22 -j ACCEPT
-A ORPHAN -j LOG
COMMIT
`);
  assert.deepEqual(dirty.findings.map((f) => `${f.id} ${f.ref} ${f.line}`), [
    'FW006 ORPHAN 4', 'FW003 ORPHAN 5', 'FW007 ORPHAN 6',
  ]);
});

test('FW007 LOG rules without a prefix', () => {
  let rep = lintText(input(['-p tcp -m tcp --dport 8080 -s 10.0.0.0/8 -j LOG', '-s 10.0.0.0/8 -j ACCEPT']));
  assert.deepEqual(findings(rep, 'FW007'), [{
    id: 'FW007', severity: 'WARN', ref: 'INPUT', line: 5,
    title: 'LOG rule without --log-prefix — log lines all share the default prefix',
  }]);

  // --log-level alone does not count as a prefix.
  rep = lintText(input(['-p tcp -m tcp --dport 8080 -s 10.0.0.0/8 -j LOG --log-level 4', '-s 10.0.0.0/8 -j ACCEPT']));
  assert.equal(findings(rep, 'FW007').length, 1);

  // An empty prefix is as bad as none.
  rep = lintText(input(['-p tcp -m tcp --dport 8080 -s 10.0.0.0/8 -j LOG --log-prefix ""', '-s 10.0.0.0/8 -j ACCEPT']));
  assert.equal(findings(rep, 'FW007').length, 1);

  // With a prefix it is fine, and a non-LOG target ignores --log-prefix.
  rep = lintText(input(['-p tcp -m tcp --dport 8080 -s 10.0.0.0/8 -j LOG --log-prefix "[in drop] "', '-s 10.0.0.0/8 -j ACCEPT']));
  assert.equal(rep.findings.length, 0);
});

test('FW008 ICMP accepted from anywhere', () => {
  const cases = [
    '-p icmp -j ACCEPT',
    '-p icmpv6 -j ACCEPT',
    '-p 1 -j ACCEPT',
    '-s 0.0.0.0/0 -p icmp -d 0.0.0.0/0 -j ACCEPT',
    '! -s 10.0.0.0/8 -p icmp -j ACCEPT',
    '-p icmp -m comment --comment "ping" -j ACCEPT',
  ];
  for (const rule of cases) {
    const rep = lintText(input(['-i lo -j ACCEPT', rule]));
    const got = findings(rep, 'FW008');
    assert.equal(got.length, 1, rule);
    assert.equal(got[0].ref, 'INPUT');
    assert.equal(got[0].line, 6);
    assert.equal(got[0].title, 'ICMP accepted from anywhere — the host replies to pings from everywhere');
    assert.equal(rep.exitCode, 1);
  }

  const notFlagged = [
    '-p icmp -s 10.0.0.0/8 -j ACCEPT',
    '-p icmp --icmp-type echo-request -j ACCEPT',
    '-p icmpv6 --icmpv6-type 128 -j ACCEPT',
    '-p icmp -j DROP',
    '-p tcp --dport 8080 -j ACCEPT',
    '-p icmp -i lo -j ACCEPT',
  ];
  for (const rule of notFlagged) {
    const rep = lintText(input(['-i lo -j ACCEPT', rule]));
    assert.equal(findings(rep, 'FW008').length, 0, rule);
  }
});

test('findings are sorted critical-first, then by chain and line', () => {
  const rep = lintText(`*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:UNUSED - [0:0]
:BROKEN - [0:0]
-A INPUT -p icmp -j ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT
-A INPUT -j NOPE
-A INPUT -j ACCEPT
-A INPUT -s 10.0.0.0/8 -j DROP
-A BROKEN -p tcp --dport 23 -j ACCEPT
-A OUTPUT -p tcp --dport 8080 -s 10.0.0.0/8 -j LOG
COMMIT
`);
  assert.deepEqual(rep.findings.map((f) => `${f.severity} ${f.id} ${f.ref} ${f.line}`), [
    'CRIT FW001 INPUT 2',
    'CRIT FW005 INPUT 9',
    'CRIT FW002 INPUT 10',
    'WARN FW006 BROKEN 6',
    'WARN FW003 BROKEN 12',
    'WARN FW008 INPUT 7',
    'WARN FW003 INPUT 8',
    'WARN FW004 INPUT 11',
    'WARN FW001 OUTPUT 4',
    'WARN FW007 OUTPUT 13',
    'WARN FW006 UNUSED 5',
  ]);
  assert.equal(rep.critical, 3);
  assert.equal(rep.warnings, 8);
  assert.equal(rep.exitCode, 2);
});
