import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { ParseError, parseRuleset, parsePorts, tokenize, isOpenAddr } from '../src/parse.js';

const FIXTURE = fs.readFileSync(new URL('../fixtures/fw.rules', import.meta.url), 'utf8');

const wrap = (body) => `*filter\n:INPUT DROP [0:0]\n:OUTPUT DROP [0:0]\n${body}COMMIT\n`;

test('tokenize splits on whitespace and honours quotes and backslashes', () => {
  assert.deepEqual(tokenize('-A INPUT -j LOG --log-prefix "[fw drop] "', 1), [
    '-A', 'INPUT', '-j', 'LOG', '--log-prefix', '[fw drop] ',
  ]);
  assert.deepEqual(tokenize('-A INPUT -m comment --comment "two words" -j DROP', 1), [
    '-A', 'INPUT', '-m', 'comment', '--comment', 'two words', '-j', 'DROP',
  ]);
  assert.deepEqual(tokenize('-A INPUT --comment "say \\"hi\\"" -j DROP', 1), [
    '-A', 'INPUT', '--comment', 'say "hi"', '-j', 'DROP',
  ]);
  assert.deepEqual(tokenize('-A INPUT --log-prefix "" -j LOG', 1), ['-A', 'INPUT', '--log-prefix', '', '-j', 'LOG']);
  assert.throws(() => tokenize('-A INPUT --comment "unterminated', 7), (err) => {
    assert.ok(err instanceof ParseError);
    assert.equal(err.line, 7);
    assert.equal(err.message, 'unterminated double quote');
    return true;
  });
});

test('parsePorts accepts single ports, ranges and lists', () => {
  assert.deepEqual(parsePorts('22', '--dport', 1), [{ lo: 22, hi: 22 }]);
  assert.deepEqual(parsePorts('8000:8010', '--dport', 1), [{ lo: 8000, hi: 8010 }]);
  assert.deepEqual(parsePorts('22,80,443', '--dports', 1), [
    { lo: 22, hi: 22 }, { lo: 80, hi: 80 }, { lo: 443, hi: 443 },
  ]);
  for (const bad of ['0', '65536', '1:0', '90:80', 'ssh', '22,', ':22', '22:', '1:2:3', '']) {
    assert.throws(() => parsePorts(bad, '--dport', 4), (err) => {
      assert.ok(err instanceof ParseError);
      assert.equal(err.line, 4);
      assert.match(err.message, /is not a valid port or port range/);
      return true;
    }, `expected ${JSON.stringify(bad)} to be rejected`);
  }
});

test('isOpenAddr recognises the unrestricted source forms', () => {
  for (const v of ['', '0.0.0.0/0', '::/0', '0/0', undefined, null]) assert.equal(isOpenAddr(v), true, String(v));
  for (const v of ['10.0.0.0/8', '203.0.113.5', '192.168.1.0/24']) assert.equal(isOpenAddr(v), false, v);
});

test('parseRuleset reads the demo fixture', () => {
  const tables = parseRuleset(FIXTURE);
  assert.deepEqual([...tables.keys()], ['filter']);
  const t = tables.get('filter');
  assert.equal(t.name, 'filter');
  assert.deepEqual(t.chainOrder, ['INPUT', 'FORWARD', 'OUTPUT', 'LOGDROP', 'SCAN']);
  assert.equal(t.chains.get('INPUT').policy, 'DROP');
  assert.equal(t.chains.get('FORWARD').policy, 'DROP');
  assert.equal(t.chains.get('OUTPUT').policy, 'ACCEPT');
  assert.equal(t.chains.get('LOGDROP').policy, '-');
  assert.equal(t.chains.get('SCAN').policy, '-');
  assert.equal(t.chains.get('INPUT').line, 3);
  assert.equal(t.chains.get('OUTPUT').line, 5);
  assert.equal(t.chains.get('LOGDROP').line, 6);

  const input = t.chains.get('INPUT').rules;
  assert.equal(input.length, 10);
  const total = t.chainOrder.reduce((n, name) => n + t.chains.get(name).rules.length, 0);
  assert.equal(total, 14);

  const est = input[0];
  assert.equal(est.line, 8);
  assert.equal(est.target, 'ACCEPT');
  assert.equal(est.state, 'ESTABLISHED,RELATED');
  assert.deepEqual(est.restrict, ['state']);

  const lo = input[1];
  assert.equal(lo.inIface, 'lo');
  assert.equal(lo.target, 'ACCEPT');
  assert.deepEqual(lo.restrict, ['iface']);

  const icmp = input[2];
  assert.equal(icmp.proto, 'icmp');
  assert.equal(icmp.target, 'ACCEPT');

  const ssh = input[3];
  assert.equal(ssh.proto, 'tcp');
  assert.deepEqual(ssh.ports, [{ lo: 22, hi: 22 }]);
  assert.deepEqual(ssh.modules, ['tcp']);
  assert.deepEqual(ssh.restrict, ['proto', 'port']);
  assert.equal(ssh.line, 11);

  const web = input[4];
  assert.equal(web.source, '203.0.113.0/24');
  assert.deepEqual(web.ports, [{ lo: 8080, hi: 8080 }]);

  const jump = input[5];
  assert.equal(jump.target, 'LOGDROP');
  assert.deepEqual(jump.restrict, []);

  const webchain = input[6];
  assert.equal(webchain.target, 'WEBCHAIN');
  assert.equal(webchain.line, 14);

  const log = input[7];
  assert.equal(log.target, 'LOG');
  assert.equal(log.logPrefix, null);

  const blanket = input[8];
  assert.equal(blanket.target, 'ACCEPT');
  assert.deepEqual(blanket.restrict, []);
  assert.equal(blanket.line, 16);

  const logdrop = t.chains.get('LOGDROP').rules;
  assert.equal(logdrop[0].logPrefix, '[fw drop] ');
  assert.equal(logdrop[1].target, 'DROP');
  assert.equal(t.chains.get('SCAN').rules[0].ports[0].lo, 23);
  assert.equal(t.chains.get('FORWARD').rules.length, 0);
});

test('parseRuleset handles comments, blank lines and CRLF', () => {
  const text = '# saved rules\r\n\r\n*filter\r\n:INPUT DROP [0:0]\r\n-A INPUT -i lo -j ACCEPT\r\nCOMMIT\r\n';
  const t = parseRuleset(text).get('filter');
  assert.equal(t.chains.get('INPUT').rules.length, 1);
  assert.equal(t.chains.get('INPUT').rules[0].line, 5);
});

test('parseRuleset supports the -N and -P forms', () => {
  const text = `*filter
:INPUT DROP [0:0]
:OUTPUT ACCEPT [0:0]
-N EXTRA
-P OUTPUT DROP
-P INPUT ACCEPT
-A EXTRA -j DROP
-A INPUT -j EXTRA
-A INPUT -j EXTRA
COMMIT
`;
  const t = parseRuleset(text).get('filter');
  assert.deepEqual(t.chainOrder, ['INPUT', 'OUTPUT', 'EXTRA']);
  assert.equal(t.chains.get('EXTRA').policy, '-');
  assert.equal(t.chains.get('EXTRA').line, 4);
  assert.equal(t.chains.get('OUTPUT').policy, 'DROP');
  assert.equal(t.chains.get('INPUT').policy, 'ACCEPT');
});

test('parseRuleset understands protocol aliases, negation and quoted options', () => {
  const text = wrap(
    '-A INPUT -p 6 -m tcp --dport 22 -j ACCEPT\n' +
    '-A INPUT -p all -j ACCEPT\n' +
    '-A INPUT -p 1 -j ACCEPT\n' +
    '-A INPUT ! -s 10.0.0.0/8 -j DROP\n' +
    '-A INPUT -s ! 10.1.0.0/16 -d 0.0.0.0/0 -j DROP\n' +
    '-A INPUT -p tcp --dport ! 22 -j ACCEPT\n' +
    '-A INPUT -m comment --comment "ssh from bastion, see RFC 5737" -j ACCEPT\n' +
    '-A INPUT -m limit --limit 5/min -j ACCEPT\n'
  );
  const rules = parseRuleset(text).get('filter').chains.get('INPUT').rules;
  assert.equal(rules[0].proto, 'tcp');
  assert.deepEqual(rules[0].restrict, ['proto', 'port']);
  assert.equal(rules[1].proto, '');
  assert.deepEqual(rules[1].restrict, []);
  assert.equal(rules[2].proto, 'icmp');
  assert.equal(rules[3].source, '10.0.0.0/8');
  assert.equal(rules[3].sourceNeg, true);
  assert.deepEqual(rules[3].restrict, ['source']);
  assert.equal(rules[4].source, '10.1.0.0/16');
  assert.equal(rules[4].sourceNeg, true);
  assert.equal(rules[4].dest, '0.0.0.0/0');
  assert.deepEqual(rules[4].restrict, ['source']);
  assert.equal(rules[5].portNeg, true);
  assert.deepEqual(rules[5].ports, [{ lo: 22, hi: 22 }]);
  assert.equal(rules[6].comment, 'ssh from bastion, see RFC 5737');
  assert.deepEqual(rules[6].restrict, []);
  assert.deepEqual(rules[7].restrict, ['extra']);
  assert.equal(rules[7].target, 'ACCEPT');
});

test('parseRuleset keeps other tables and reads multiple tables', () => {
  const text = `*nat
:PREROUTING ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A PREROUTING -p tcp --dport 443 -j REDIRECT --to-ports 8443
COMMIT
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
-A INPUT -i lo -j ACCEPT
COMMIT
*mangle
:PREROUTING ACCEPT [0:0]
COMMIT
`;
  const tables = parseRuleset(text);
  assert.deepEqual([...tables.keys()], ['nat', 'filter', 'mangle']);
  assert.equal(tables.get('nat').chains.get('PREROUTING').rules[0].target, 'REDIRECT');
  assert.equal(tables.get('filter').chains.get('INPUT').rules.length, 1);
});

test('parseRuleset rejects bad input with a line number', () => {
  const cases = [
    ['empty input', '', 0, 'no tables found (expected iptables-save output starting with *filter)'],
    ['only comments', '# nothing\n\n', 0, 'no tables found'],
    ['rule before table', '-A INPUT -j ACCEPT\n', 1, 'expected a *table declaration'],
    ['bad table name', '*fi lter\n', 1, 'invalid table name "fi lter"'],
    ['duplicate table', '*filter\n:INPUT DROP [0:0]\nCOMMIT\n*filter\n:INPUT DROP [0:0]\nCOMMIT\n', 4, 'table *filter appears twice'],
    ['table without commit', '*filter\n:INPUT DROP [0:0]\n-A INPUT -j ACCEPT\n', 1, 'table *filter has no COMMIT line'],
    ['nested table', '*filter\n*nat\n', 2, 'new table *nat before COMMIT of *filter'],
    ['commit without table', '*filter\n:INPUT DROP [0:0]\nCOMMIT\nCOMMIT\n', 4, 'COMMIT without an open *table'],
    ['malformed chain', '*filter\n:INPUT\nCOMMIT\n', 2, 'malformed chain declaration ":INPUT"'],
    ['bad chain name', '*filter\n:IN PUT DROP [0:0]\nCOMMIT\n', 2, 'unsupported policy "PUT" for chain IN (expected ACCEPT, DROP or -)'],
    ['bad policy', '*filter\n:INPUT REJECT [0:0]\nCOMMIT\n', 2, 'unsupported policy "REJECT" for chain INPUT (expected ACCEPT, DROP or -)'],
    ['bad counters', '*filter\n:INPUT DROP [x:y]\nCOMMIT\n', 2, 'malformed packet/byte counters "[x:y]" for chain INPUT (expected [packets:bytes])'],
    ['extra chain fields', '*filter\n:INPUT DROP [0:0] extra\nCOMMIT\n', 2, 'unexpected extra fields in the declaration of chain INPUT'],
    ['duplicate chain', '*filter\n:INPUT DROP [0:0]\n:INPUT DROP [0:0]\nCOMMIT\n', 3, 'chain INPUT declared twice'],
    ['rule missing chain', '*filter\n:INPUT DROP [0:0]\n-A\nCOMMIT\n', 3, '-A needs a chain name'],
    ['rule for undeclared chain', '*filter\n:INPUT DROP [0:0]\n-A OUTPUT -j ACCEPT\nCOMMIT\n', 3, 'rule refers to chain OUTPUT which was not declared'],
    ['unexpected line', '*filter\n:INPUT DROP [0:0]\nDROP everything\nCOMMIT\n', 3, 'unexpected line in *filter: expected an -A rule, -N/-P or COMMIT'],
    ['stray token without dash', '*filter\n:INPUT DROP [0:0]\n-A INPUT lo -j ACCEPT\nCOMMIT\n', 3, 'unexpected token "lo" in rule for chain INPUT'],
    ['option without value', '*filter\n:INPUT DROP [0:0]\n-A INPUT -p\nCOMMIT\n', 3, 'option -p needs a value'],
    ['tcp-flags needs two values', '*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --tcp-flags SYN\nCOMMIT\n', 3, 'option --tcp-flags needs two values'],
    ['bad dport', '*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 99999 -j ACCEPT\nCOMMIT\n', 3, '--dport value "99999" is not a valid port or port range'],
    ['bad dports', '*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m multiport --dports 22,ssh -j ACCEPT\nCOMMIT\n', 3, '--dports value "22,ssh" is not a valid port or port range'],
    ['bad sport', '*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --sport abc -j ACCEPT\nCOMMIT\n', 3, '--sport value "abc" is not a valid port or port range'],
    ['-N extra args', '*filter\n-N A B\nCOMMIT\n', 2, '-N takes exactly one chain name'],
    ['-N existing', '*filter\n:INPUT DROP [0:0]\n-N INPUT\nCOMMIT\n', 3, 'chain INPUT declared twice'],
    ['-P short', '*filter\n:INPUT DROP [0:0]\n-P INPUT\nCOMMIT\n', 3, '-P takes a chain name and a policy'],
    ['-P undeclared', '*filter\n:INPUT DROP [0:0]\n-P OUTPUT DROP\nCOMMIT\n', 3, '-P refers to chain OUTPUT which was not declared'],
    ['-P bad policy', '*filter\n:INPUT DROP [0:0]\n-P INPUT REJECT\nCOMMIT\n', 3, 'unsupported policy "REJECT" for chain INPUT (expected ACCEPT or DROP)'],
    ['-P custom chain', '*filter\n:INPUT DROP [0:0]\n:EXTRA - [0:0]\n-P EXTRA DROP\nCOMMIT\n', 4, 'cannot set a policy on custom chain EXTRA'],
  ];
  for (const [name, text, line, want] of cases) {
    assert.throws(() => parseRuleset(text), (err) => {
      assert.ok(err instanceof ParseError, `${name}: expected ParseError, got ${err}`);
      assert.equal(err.line, line, `${name}: line`);
      assert.ok(err.message.includes(want), `${name}: ${JSON.stringify(err.message)} should include ${JSON.stringify(want)}`);
      return true;
    }, name);
  }
});

test('line numbers count comment and blank lines', () => {
  const text = '# header\n\n*filter\n\n:INPUT DROP [0:0]\n:OUTPUT DROP [0:0]\n\n-A INPUT -p tcp --dport 22 -j ACCEPT\n# tail\n-A INPUT -j GHOST\nCOMMIT\n';
  assert.throws(() => parseRuleset(text.replace('-j GHOST', '-j GHOST x')), (err) => {
    assert.equal(err.line, 10);
    assert.equal(err.message, 'unexpected token "x" in rule for chain INPUT');
    return true;
  });
});

test('ParseError without a line reports line 0', () => {
  const err = new ParseError('no line');
  assert.equal(err.line, 0);
  assert.equal(err.name, 'ParseError');
  assert.equal(err.message, 'no line');
});
