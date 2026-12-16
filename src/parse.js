// Parser for `iptables-save` output (the iptables-restore format).
//
// A ruleset is a list of tables:
//
//   *filter
//   :INPUT DROP [0:0]          chain declaration: built-in chain + policy
//   :LOGDROP - [0:0]           user chain (policy "-")
//   -N EXTRA                   alternative user-chain declaration
//   -P INPUT DROP              alternative way to set a built-in policy
//   -A INPUT -p tcp --dport 22 -j ACCEPT
//   COMMIT
//
// Only the structure is handled here; the lint rules live in lint.js.

export class ParseError extends Error {
  constructor(message, line) {
    super(message);
    this.name = 'ParseError';
    this.line = line || 0;
  }
}

const CHAIN_NAME = /^[A-Za-z0-9_.-]+$/;
const TABLE_NAME = /^[a-z][a-z0-9_]*$/i;
const COUNTERS = /^\[\d+:\d+\]$/;

/** Split a rule line into tokens, honouring double quotes and backslashes. */
export function tokenize(line, lineNo) {
  const tokens = [];
  let cur = '';
  let inQuote = false;
  let started = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuote) {
      if (ch === '"') {
        inQuote = false;
      } else if (ch === '\\' && i + 1 < line.length) {
        cur += line[++i];
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === '"') {
      inQuote = true;
      started = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (started) {
        tokens.push(cur);
        cur = '';
        started = false;
      }
      continue;
    }
    cur += ch;
    started = true;
  }
  if (inQuote) throw new ParseError('unterminated double quote', lineNo);
  if (started) tokens.push(cur);
  return tokens;
}

// Options we understand. The value is how many arguments the option takes.
const ARITY = {
  '-p': 1, '--protocol': 1,
  '-s': 1, '--source': 1,
  '-d': 1, '--destination': 1,
  '-i': 1, '--in-interface': 1,
  '-o': 1, '--out-interface': 1,
  '-j': 1, '--jump': 1,
  '-g': 1, '--goto': 1,
  '-m': 1, '--match': 1,
  '--dport': 1, '--destination-port': 1,
  '--dports': 1, '--destination-ports': 1,
  '--sport': 1, '--source-port': 1,
  '--sports': 1, '--source-ports': 1,
  '--state': 1, '--ctstate': 1,
  '--comment': 1,
  '--log-prefix': 1, '--log-level': 1, '--log-tcp-sequence': 0, '--log-tcp-options': 0,
  '--log-ip-options': 0, '--log-uid': 0,
  '--tcp-flags': 2, '--syn': 0,
  '--icmp-type': 1, '--icmpv6-type': 1,
  '--reject-with': 1,
  '--to-destination': 1, '--to-source': 1, '--to-ports': 1,
  '--limit': 1, '--limit-burst': 1,
};

const PROTO_ALIASES = { '0': '', all: '', '6': 'tcp', '17': 'udp', '1': 'icmp', '58': 'icmpv6' };

function normalizeProto(value) {
  const v = String(value).toLowerCase();
  return Object.prototype.hasOwnProperty.call(PROTO_ALIASES, v) ? PROTO_ALIASES[v] : v;
}

/** True for a source/destination that does not restrict anything. */
export function isOpenAddr(value) {
  const v = String(value || '').trim();
  return v === '' || v === '0.0.0.0/0' || v === '::/0' || v === '0/0' || v === '::0/0';
}

/** Parse "22" or "8000:8010" or "22,80,443" into [{lo, hi}] ranges. */
export function parsePorts(value, flag, lineNo) {
  const out = [];
  for (const item of String(value).split(',')) {
    const m = /^(\d+)(?::(\d+))?$/.exec(item);
    if (!m) {
      throw new ParseError(`${flag} value ${JSON.stringify(value)} is not a valid port or port range`, lineNo);
    }
    const lo = Number(m[1]);
    const hi = m[2] === undefined ? lo : Number(m[2]);
    if (lo < 1 || hi > 65535 || lo > hi) {
      throw new ParseError(`${flag} value ${JSON.stringify(value)} is not a valid port or port range`, lineNo);
    }
    out.push({ lo, hi });
  }
  return out;
}

function parseRule(tokens, lineNo, raw) {
  const chain = tokens[1];
  const rule = {
    chain,
    line: lineNo,
    raw,
    target: '',
    goto: false,
    proto: '',
    source: '',
    dest: '',
    sourceNeg: false,
    destNeg: false,
    inIface: '',
    outIface: '',
    ports: [],
    portNeg: false,
    state: '',
    comment: '',
    logPrefix: null,
    icmpType: '',
    modules: [],
    // Everything that narrows which packets a rule matches. An empty list
    // means the rule matches every packet that reaches the chain.
    restrict: [],
  };

  let neg = false;
  let i = 2;
  while (i < tokens.length) {
    const tok = tokens[i];
    if (tok === '!') {
      neg = true;
      i++;
      continue;
    }
    if (!tok.startsWith('-')) {
      throw new ParseError(`unexpected token ${JSON.stringify(tok)} in rule for chain ${chain}`, lineNo);
    }
    let arity = ARITY[tok];
    if (arity === undefined) {
      // Unknown option: assume it takes a value when one follows.
      const next = tokens[i + 1];
      arity = next !== undefined && !next.startsWith('-') && next !== '!' ? 1 : 0;
    }
    const args = [];
    let j = i + 1;
    for (let k = 0; k < arity; k++) {
      if (j < tokens.length && tokens[j] === '!') {
        neg = true;
        j++;
      }
      if (j >= tokens.length) {
        throw new ParseError(`option ${tok} needs ${arity === 1 ? 'a value' : 'two values'}`, lineNo);
      }
      args.push(tokens[j]);
      j++;
    }

    switch (tok) {
      case '-p':
      case '--protocol': {
        const proto = normalizeProto(args[0]);
        rule.proto = proto;
        if (proto !== '') rule.restrict.push('proto');
        break;
      }
      case '-s':
      case '--source': {
        rule.source = args[0];
        if (neg) rule.sourceNeg = true;
        if (rule.sourceNeg || !isOpenAddr(rule.source)) rule.restrict.push('source');
        break;
      }
      case '-d':
      case '--destination': {
        rule.dest = args[0];
        if (neg) rule.destNeg = true;
        if (rule.destNeg || !isOpenAddr(rule.dest)) rule.restrict.push('dest');
        break;
      }
      case '-i':
      case '--in-interface':
        rule.inIface = args[0];
        rule.restrict.push('iface');
        break;
      case '-o':
      case '--out-interface':
        rule.outIface = args[0];
        rule.restrict.push('iface');
        break;
      case '-j':
      case '--jump':
        rule.target = args[0];
        break;
      case '-g':
      case '--goto':
        rule.target = args[0];
        rule.goto = true;
        break;
      case '-m':
      case '--match':
        rule.modules.push(args[0].toLowerCase());
        break;
      case '--dport':
      case '--destination-port':
      case '--dports':
      case '--destination-ports':
        rule.ports.push(...parsePorts(args[0], tok, lineNo));
        if (neg) rule.portNeg = true;
        rule.restrict.push('port');
        break;
      case '--sport':
      case '--source-port':
      case '--sports':
      case '--source-ports':
        // Source ports never expose a service, but they do restrict which
        // packets match, so the rule is not a blanket accept.
        for (const item of String(args[0]).split(',')) {
          if (!/^\d+(?::\d+)?$/.test(item)) {
            throw new ParseError(`${tok} value ${JSON.stringify(args[0])} is not a valid port or port range`, lineNo);
          }
        }
        rule.restrict.push('port');
        break;
      case '--state':
      case '--ctstate':
        rule.state = args[0];
        rule.restrict.push('state');
        break;
      case '--comment':
        rule.comment = args[0];
        break;
      case '--log-prefix':
        rule.logPrefix = args[0];
        break;
      case '--log-level':
      case '--log-tcp-sequence':
      case '--log-tcp-options':
      case '--log-ip-options':
      case '--log-uid':
        break;
      case '--tcp-flags':
      case '--syn':
        rule.restrict.push('tcp-flags');
        break;
      case '--icmp-type':
      case '--icmpv6-type':
        rule.icmpType = args[0];
        rule.restrict.push('icmp-type');
        break;
      default:
        // Any other match (--limit, --to-destination, module options, ...)
        // still narrows the rule in some way.
        rule.restrict.push('extra');
        break;
    }
    neg = false;
    i = j;
  }
  return rule;
}

function addChain(table, name, policy, lineNo) {
  table.chains.set(name, { name, policy, line: lineNo, rules: [] });
  table.chainOrder.push(name);
}

/**
 * Parse iptables-save output into a Map of table name ->
 * { name, line, chains: Map(name -> {name, policy, line, rules}), chainOrder }.
 */
export function parseRuleset(text) {
  const tables = new Map();
  let table = null;
  const lines = String(text).split('\n');
  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const rawLine = lines[i].replace(/\r$/, '');
    const line = rawLine.trim();
    if (line === '' || line.startsWith('#')) continue;

    if (line.startsWith('*')) {
      if (table) throw new ParseError(`new table ${line} before COMMIT of *${table.name}`, lineNo);
      const name = line.slice(1).trim();
      if (!TABLE_NAME.test(name)) throw new ParseError(`invalid table name ${JSON.stringify(name)}`, lineNo);
      if (tables.has(name)) throw new ParseError(`table *${name} appears twice`, lineNo);
      table = { name, line: lineNo, chains: new Map(), chainOrder: [] };
      continue;
    }
    if (line === 'COMMIT') {
      if (!table) throw new ParseError('COMMIT without an open *table', lineNo);
      tables.set(table.name, table);
      table = null;
      continue;
    }
    if (!table) {
      throw new ParseError('expected a *table declaration (for example *filter) before this line', lineNo);
    }

    if (line.startsWith(':')) {
      const parts = line.split(/\s+/);
      const name = parts[0].slice(1);
      if (parts.length < 2) {
        throw new ParseError(`malformed chain declaration ${JSON.stringify(line)} (expected ":NAME POLICY [packets:bytes]")`, lineNo);
      }
      if (!CHAIN_NAME.test(name) || name.length > 28) {
        throw new ParseError(`invalid chain name ${JSON.stringify(name)}`, lineNo);
      }
      const policy = parts[1];
      if (policy !== 'ACCEPT' && policy !== 'DROP' && policy !== '-') {
        throw new ParseError(`unsupported policy ${JSON.stringify(policy)} for chain ${name} (expected ACCEPT, DROP or -)`, lineNo);
      }
      if (parts.length > 2 && !COUNTERS.test(parts[2])) {
        throw new ParseError(`malformed packet/byte counters ${JSON.stringify(parts[2])} for chain ${name} (expected [packets:bytes])`, lineNo);
      }
      if (parts.length > 3) {
        throw new ParseError(`unexpected extra fields in the declaration of chain ${name}`, lineNo);
      }
      if (table.chains.has(name)) throw new ParseError(`chain ${name} declared twice`, lineNo);
      addChain(table, name, policy, lineNo);
      continue;
    }

    const tokens = tokenize(line, lineNo);
    const op = tokens[0];
    if (op === '-A') {
      if (tokens.length < 2) throw new ParseError('-A needs a chain name', lineNo);
      if (!table.chains.has(tokens[1])) {
        throw new ParseError(`rule refers to chain ${tokens[1]} which was not declared`, lineNo);
      }
      table.chains.get(tokens[1]).rules.push(parseRule(tokens, lineNo, rawLine));
      continue;
    }
    if (op === '-N') {
      if (tokens.length !== 2) throw new ParseError('-N takes exactly one chain name', lineNo);
      if (!CHAIN_NAME.test(tokens[1])) throw new ParseError(`invalid chain name ${JSON.stringify(tokens[1])}`, lineNo);
      if (table.chains.has(tokens[1])) throw new ParseError(`chain ${tokens[1]} declared twice`, lineNo);
      addChain(table, tokens[1], '-', lineNo);
      continue;
    }
    if (op === '-P') {
      if (tokens.length !== 3) throw new ParseError('-P takes a chain name and a policy', lineNo);
      const chain = table.chains.get(tokens[1]);
      if (!chain) throw new ParseError(`-P refers to chain ${tokens[1]} which was not declared`, lineNo);
      if (chain.policy === '-') {
        throw new ParseError(`cannot set a policy on custom chain ${tokens[1]}`, lineNo);
      }
      if (tokens[2] !== 'ACCEPT' && tokens[2] !== 'DROP') {
        throw new ParseError(`unsupported policy ${JSON.stringify(tokens[2])} for chain ${tokens[1]} (expected ACCEPT or DROP)`, lineNo);
      }
      chain.policy = tokens[2];
      continue;
    }
    throw new ParseError(`unexpected line in *${table.name}: expected an -A rule, -N/-P or COMMIT`, lineNo);
  }
  if (table) throw new ParseError(`table *${table.name} has no COMMIT line`, table.line);
  if (tables.size === 0) {
    throw new ParseError('no tables found (expected iptables-save output starting with *filter)', 0);
  }
  return tables;
}
