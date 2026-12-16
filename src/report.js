// Terminal layout and JSON output for fwlint.

import { VERSION } from './version.js';
import { SEV } from './lint.js';

const REPORT_WIDTH = 100; // plus the leading space = 101 columns
const RIGHT_EDGE = 97;
const REF_WIDTH = 8;
const RULE = ' ' + '─'.repeat(REPORT_WIDTH);

const ANSI_RESET = '\x1b[0m';
const SEV_COLOR = { CRIT: '31;1', WARN: '33;1' };
const RESULT_COLOR = { 0: '32;1', 1: '33;1', 2: '31;1' };
const EXIT_COLOR = { 0: '32', 1: '33;1', 2: '31;1' };

function paint(on, code, text) {
  return on ? `\x1b[${code}m${text}${ANSI_RESET}` : text;
}

export function truncate(text, width) {
  const chars = Array.from(text);
  if (chars.length <= width) return text;
  return chars.slice(0, Math.max(0, width - 1)).join('') + '…';
}

export function padRight(text, width) {
  const len = Array.from(text).length;
  return len >= width ? text : text + ' '.repeat(width - len);
}

/**
 * Word-wrap so the first line fits firstBudget and later lines fit
 * contBudget, indenting continuation lines with `indent` spaces.
 */
export function wrapHanging(text, firstBudget, contBudget, indent) {
  const lines = [];
  let current = '';
  const budget = () => Math.max(8, lines.length === 0 ? firstBudget : contBudget);
  for (let word of text.split(/\s+/).filter(Boolean)) {
    while (Array.from(word).length > budget()) {
      if (current !== '') {
        lines.push(current);
        current = '';
      }
      const b = budget();
      const chars = Array.from(word);
      lines.push(chars.slice(0, b).join(''));
      word = chars.slice(b).join('');
    }
    if (current === '') {
      current = word;
    } else if (Array.from(current).length + 1 + Array.from(word).length <= budget()) {
      current += ' ' + word;
    } else {
      lines.push(current);
      current = word;
    }
  }
  if (current !== '') lines.push(current);
  if (lines.length === 0) return [''];
  return [lines[0], ...lines.slice(1).map((l) => ' '.repeat(indent) + l)];
}

function section(color, title, meta) {
  const left = '   ' + title;
  const pad = Math.max(1, RIGHT_EDGE - Array.from(left).length - Array.from(meta).length);
  return paint(color, '1', left) + ' '.repeat(pad) + paint(color, '2', meta);
}

function plural(count, word) {
  return `${count} ${word}${count === 1 ? '' : 's'}`;
}

// Keep ` label     file · tail` inside 100 columns, shortening long paths
// from the left with an ellipsis so the file name stays visible.
function fileLine(color, label, file, tail) {
  const prefix = ' ' + padRight(label, 12);
  const suffix = ' · ' + tail;
  let shown = file;
  const budget = REPORT_WIDTH + 1 - prefix.length - suffix.length;
  const chars = Array.from(file);
  if (chars.length > budget) {
    shown = '…' + chars.slice(chars.length - (budget - 1)).join('');
  }
  return `${prefix}${paint(color, '1', shown)}${suffix}`;
}

function verdict(rep) {
  switch (rep.exitCode) {
    case 2:
      return `${rep.critical} critical · ${plural(rep.warnings, 'warning')} — fix the exposed ports and undefined jumps`;
    case 1:
      return `${plural(rep.warnings, 'warning')} · 0 critical — review the ruleset when convenient`;
    default:
      return 'ruleset is clean — strict policies, no open ports, no dead or unreachable rules';
  }
}

/** Render the terminal report. Pass color=true/false to force colours. */
export function render(rep, color) {
  const out = [];
  const titleLeft = ` fwlint ${VERSION}  `;
  const subtitle = 'iptables-save ruleset linter';
  const right = 'filter table';
  const pad = Math.max(1, REPORT_WIDTH + 1 - (titleLeft + subtitle).length - right.length);
  out.push(paint(color, '1;36', titleLeft) + paint(color, '2', subtitle) + ' '.repeat(pad) + paint(color, '90', right));
  out.push(paint(color, '90', RULE));

  out.push(fileLine(color, 'file', rep.file, `filter table · ${plural(rep.rules, 'rule')} · ${plural(rep.chains, 'chain')}`));
  out.push(
    ' ' +
      paint(color, '2', padRight('checks', 12)) +
      'FW001–FW008 · policies · blanket accepts · open ports · unreachable · dead chains',
  );
  out.push(
    ' ' +
      paint(color, '2', padRight('result', 12)) +
      paint(color, SEV_COLOR.CRIT, `${rep.critical} critical`) +
      ' · ' +
      paint(color, SEV_COLOR.WARN, plural(rep.warnings, 'warning')),
  );
  out.push(paint(color, '90', RULE));

  const meta = `${rep.critical} critical · ${plural(rep.warnings, 'warning')}`;
  out.push(section(color, 'FINDINGS', meta));
  if (rep.findings.length === 0) {
    out.push(' ' + paint(color, '32', 'No findings: default policies are strict and every rule is reachable, scoped and labelled.'));
  }

  const prefixLen = 3 + 5 + 1 + 5 + 1 + REF_WIDTH + 1;
  const content = RIGHT_EDGE - prefixLen;
  for (const f of rep.findings) {
    const head =
      '   ' +
      paint(color, SEV_COLOR[f.severity], padRight(f.severity, 5)) +
      ' ' +
      padRight(f.id, 5) +
      ' ' +
      paint(color, '2', padRight(truncate(f.ref, REF_WIDTH), REF_WIDTH)) +
      ' ';
    const chunks = wrapHanging(f.title, content, content, prefixLen);
    out.push(head + chunks[0]);
    for (const cont of chunks.slice(1)) out.push(cont);
  }
  out.push(paint(color, '90', RULE));
  out.push(
    ' ' +
      paint(color, '2', padRight('verdict', 12)) +
      paint(color, RESULT_COLOR[rep.exitCode], verdict(rep)) +
      ' · ' +
      paint(color, EXIT_COLOR[rep.exitCode], `exit ${rep.exitCode}`),
  );
  return out.join('\n') + '\n';
}

/** Render the machine-readable report. */
export function asJSON(rep) {
  const payload = {
    tool: 'fwlint',
    version: VERSION,
    file: rep.file,
    table: rep.table,
    chains: rep.chains,
    rules: rep.rules,
    summary: { critical: rep.critical, warnings: rep.warnings },
    findings: rep.findings,
    exit_code: rep.exitCode,
  };
  return JSON.stringify(payload, null, 2) + '\n';
}
