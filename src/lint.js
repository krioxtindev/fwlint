// FW001–FW008: the lint rules for a parsed iptables-save ruleset.
// Only the `filter` table is linted (that is where the policies and the
// service-accept rules live).

import { ParseError, isOpenAddr } from './parse.js';

export const SEV = { CRIT: 'CRIT', WARN: 'WARN' };

// Targets that do not refer to a chain in the same table.
export const BUILTIN_TARGETS = new Set([
  'ACCEPT', 'DROP', 'REJECT', 'RETURN', 'QUEUE', 'LOG', 'NFLOG', 'ULOG',
  'MARK', 'CONNMARK', 'CONNSECMARK', 'SECMARK', 'CLASSIFY', 'DSCP', 'TOS',
  'TTL', 'HL', 'TCPMSS', 'TPROXY', 'TEE', 'CT', 'NOTRACK', 'TRACE', 'AUDIT',
  'CHECKSUM', 'IDLETIMER', 'LED', 'LIMIT', 'NETMAP', 'RATEEST', 'SNAT',
  'DNAT', 'MASQUERADE', 'REDIRECT', 'NETMAP', 'SET', 'MAP', 'SYNPROXY',
]);

// Service ports that should not be reachable by the whole internet. The
// first group is flagged with its common name in the title.
export const MGMT_PORTS = new Map([
  [22, 'SSH'],
  [23, 'Telnet'],
  [3389, 'RDP'],
  [5900, 'VNC'],
  [3306, 'MySQL'],
  [5432, 'PostgreSQL'],
  [6379, 'Redis'],
  [27017, 'MongoDB'],
  [11211, 'memcached'],
]);

const TERMINAL = new Set(['ACCEPT', 'DROP', 'REJECT']);

function severity(a, b) {
  if (a.severity !== b.severity) return a.severity === SEV.CRIT ? -1 : 1;
  if (a.ref !== b.ref) return a.ref < b.ref ? -1 : 1;
  if (a.line !== b.line) return a.line - b.line;
  if (a.id !== b.id) return a.id < b.id ? -1 : 1;
  return 0;
}

/**
 * Lint the filter table of a parsed ruleset.
 * `fileLabel` is stored on the report for display and JSON output.
 */
export function lint(tables, fileLabel) {
  const table = tables.get('filter');
  if (!table) {
    throw new ParseError('no *filter table found — only the filter table is linted', 0);
  }

  const findings = [];
  const add = (id, sev, ref, line, title) => {
    findings.push({ id, severity: sev, ref, line, title });
  };

  // Targets referenced from anywhere in the table; used for FW006.
  const referenced = new Set();
  for (const name of table.chainOrder) {
    for (const rule of table.chains.get(name).rules) {
      if (rule.target !== '') referenced.add(rule.target);
    }
  }

  let ruleCount = 0;
  for (const name of table.chainOrder) {
    const chain = table.chains.get(name);
    const custom = chain.policy === '-';
    ruleCount += chain.rules.length;

    // FW006 — custom chain that nothing jumps to.
    if (custom && !referenced.has(name)) {
      add('FW006', SEV.WARN, name, chain.line, `custom chain ${name} is never referenced — dead rules`);
    }

    // FW001 — default ACCEPT policy on a built-in chain.
    if (!custom && chain.policy === 'ACCEPT') {
      const ref = name;
      if (name === 'OUTPUT') {
        add('FW001', SEV.WARN, ref, chain.line, 'policy ACCEPT on OUTPUT — outgoing traffic is not filtered by default');
      } else if (name === 'INPUT' || name === 'FORWARD') {
        add('FW001', SEV.CRIT, ref, chain.line,
          `policy ACCEPT on ${name} — traffic is accepted unless a rule drops it`);
      } else {
        add('FW001', SEV.WARN, ref, chain.line, `policy ACCEPT on ${name} — traffic is accepted unless a rule drops it`);
      }
    }

    let dead = null; // set to { target } once an unconditional verdict is seen
    for (const rule of chain.rules) {
      // FW004 — this rule sits behind an unconditional verdict.
      if (dead) {
        add('FW004', SEV.WARN, name, rule.line,
          `unreachable rule after the unconditional ${dead.target} — it can never match`);
      }

      const target = rule.target;
      const openSource = rule.source === '' || isOpenAddr(rule.source) || rule.sourceNeg;
      const blanket = rule.restrict.length === 0;

      // FW005 — jump/goto to a chain that is not declared in this table.
      if (target !== '' && !BUILTIN_TARGETS.has(target) && !table.chains.has(target)) {
        add('FW005', SEV.CRIT, name, rule.line,
          `jump to undefined chain ${target} — iptables-restore would reject it`);
      }

      if (target === 'ACCEPT') {
        // FW002 — ACCEPT with no match criteria at all.
        if (blanket) {
          add('FW002', SEV.CRIT, name, rule.line,
            'blanket ACCEPT rule — every packet that reaches this chain is accepted');
        }

        // FW008 — ICMP accepted from anywhere, with no type restriction.
        if ((rule.proto === 'icmp' || rule.proto === 'icmpv6')
          && rule.restrict.every((r) => r === 'proto' || r === 'source') && openSource) {
          add('FW008', SEV.WARN, name, rule.line,
            'ICMP accepted from anywhere — the host replies to pings from everywhere');
        }

        // FW003 — management port accepted from anywhere.
        if ((rule.proto === 'tcp' || rule.proto === 'udp') && !rule.portNeg && openSource) {
          const exposed = new Set();
          for (const range of rule.ports) {
            for (const port of MGMT_PORTS.keys()) {
              if (port >= range.lo && port <= range.hi) exposed.add(port);
            }
          }
          for (const port of [...exposed].sort((a, b) => a - b)) {
            add('FW003', SEV.WARN, name, rule.line,
              `${rule.proto}/${port} (${MGMT_PORTS.get(port)}) is open to the world — restrict the source with -s`);
          }
        }
      }

      // FW007 — LOG without an explicit prefix.
      if (target === 'LOG' && (rule.logPrefix === null || rule.logPrefix === '')) {
        add('FW007', SEV.WARN, name, rule.line,
          'LOG rule without --log-prefix — log lines all share the default prefix');
      }

      // An unconditional ACCEPT/DROP/REJECT makes every later rule in the
      // chain unreachable.
      if (blanket && TERMINAL.has(target)) {
        dead = { target };
      }
    }
  }

  findings.sort(severity);
  let critical = 0;
  let warnings = 0;
  for (const f of findings) {
    if (f.severity === SEV.CRIT) critical++;
    else warnings++;
  }
  return {
    file: fileLabel,
    table: 'filter',
    chains: table.chainOrder.length,
    rules: ruleCount,
    findings,
    critical,
    warnings,
    exitCode: critical > 0 ? 2 : warnings > 0 ? 1 : 0,
  };
}
