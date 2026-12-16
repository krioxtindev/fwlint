# fwlint

**iptables-save ruleset linter.** Save a host's rules with `iptables-save > fw.rules`, commit that file, and lint it for the mistakes that are easy to miss in a long ruleset: permissive default policies, blanket accepts, management ports open to the world, unreachable rules, jumps to chains that do not exist, dead custom chains, unlabelled LOG rules and ICMP accepted from anywhere. Zero dependencies, Node 18+ (ESM).

![fwlint demo output](docs/screenshot.png)

```
 fwlint 1.0.0  iptables-save ruleset linter                                              filter table
 ────────────────────────────────────────────────────────────────────────────────────────────────────
 file        fixtures/fw.rules · filter table · 14 rules · 5 chains
 checks      FW001–FW008 · policies · blanket accepts · open ports · unreachable · dead chains
 result      2 critical · 6 warnings
 ────────────────────────────────────────────────────────────────────────────────────────────────────
   FINDINGS                                                               2 critical · 6 warnings
   CRIT  FW005 INPUT    jump to undefined chain WEBCHAIN — iptables-restore would reject it
   CRIT  FW002 INPUT    blanket ACCEPT rule — every packet that reaches this chain is accepted
   WARN  FW008 INPUT    ICMP accepted from anywhere — the host replies to pings from everywhere
   WARN  FW003 INPUT    tcp/22 (SSH) is open to the world — restrict the source with -s
   WARN  FW007 INPUT    LOG rule without --log-prefix — log lines all share the default prefix
   WARN  FW004 INPUT    unreachable rule after the unconditional ACCEPT — it can never match
   WARN  FW001 OUTPUT   policy ACCEPT on OUTPUT — outgoing traffic is not filtered by default
   WARN  FW006 SCAN     custom chain SCAN is never referenced — dead rules
 ────────────────────────────────────────────────────────────────────────────────────────────────────
 verdict     2 critical · 6 warnings — fix the exposed ports and undefined jumps · exit 2
```

## Quick start

```bash
# no install step: it is a single executable ESM script
sudo iptables-save > fw.rules
./fwlint.js check fw.rules
./fwlint.js check fw.rules --json
./fwlint.js demo                 # lint the bundled fixture
npm test                         # node --test
```

`fwlint` only reads the file you give it — it never touches the live netfilter tables. To inspect a remote host, pull its ruleset first: `ssh host sudo iptables-save > host.rules`.

## Checks

Only the `*filter` table is linted; that is where the policies and the service-accept rules live. Other tables (`*nat`, `*mangle`, …) are parsed for structure and ignored.

| ID    | Severity | Rule |
|-------|----------|------|
| FW001 | CRIT/WARN | A built-in chain has the default policy `ACCEPT`. CRIT for `INPUT` and `FORWARD`, WARN for `OUTPUT`. A `-P` line that flips a declared `DROP` back to `ACCEPT` counts too — the policy is taken after the whole table is parsed. |
| FW002 | CRIT     | An `ACCEPT` rule with no match criteria at all: no interface, protocol, address range, state, port, match option or negation. Comment-only rules (`-m comment --comment "..."`) still count as blanket. |
| FW003 | WARN     | A management port is accepted from anywhere over `tcp` or `udp`. One finding per port, including ranges (`--dport 20:25` flags 22 and 23): SSH 22, Telnet 23, RDP 3389, VNC 5900, MySQL 3306, PostgreSQL 5432, Redis 6379, MongoDB 27017, memcached 11211. A specific `-s` source, a negated port (`! --dport 22`) or a `-j DROP` is fine. |
| FW004 | WARN     | A rule appears after an unconditional `ACCEPT`, `DROP` or `REJECT` in the same chain and can never match. Each unreachable rule is reported with the verdict that shadowed it. |
| FW005 | CRIT     | `-j` or `-g` targets a chain that is not a built-in target and is not declared in the table. `iptables-restore` would reject the file. |
| FW006 | WARN     | A custom chain (declared with `:NAME -` or `-N NAME`) that nothing in the table jumps or goes to. Rules inside it are still linted. |
| FW007 | WARN     | A `LOG` rule without `--log-prefix` (or with an empty one). |
| FW008 | WARN     | `icmp` or `icmpv6` accepted from anywhere with no type restriction: the host answers pings from everywhere. |

Findings are sorted critical-first, then by chain name, then by line number. Exit codes: `0` no findings, `1` warnings only, `2` at least one critical finding or bad input.

## Input format

Any `iptables-save` output works. The parser understands:

- `*table` … `COMMIT` blocks, comments (`#`), blank lines and CRLF.
- `:CHAIN POLICY [packets:bytes]` declarations with `ACCEPT`, `DROP` or `-` (custom chain), and the `-N NAME` / `-P CHAIN POLICY` forms.
- `-A CHAIN` rules with `-p/--protocol` (number aliases `6→tcp`, `17→udp`, `1→icmp`, `58→icmpv6`, `0`/`all` mean any), `-s/--source`, `-d/--destination`, `-i`, `-o`, `-j/--jump`, `-g/--goto`, `-m`, `--dport`/`--dports`, `--sport`, `--state`/`--ctstate`, `--comment`, `--log-prefix` and common module options.
- `!` negation before an option or its value; double-quoted values with `\"` escapes.
- Port lists and ranges (`22`, `8000:8010`, `22,80,443`); source ports are shape-checked but never treated as exposing a service.

Malformed input aborts with the file and line number:

```
fwlint: fw.rules: line 3: --dport value "99999" is not a valid port or port range
fwlint: fw.rules: line 9: rule refers to chain OUTPUT which was not declared
fwlint: nat.rules: no *filter table found — only the filter table is linted
```

An undefined jump target inside a declared chain is not a parse error — it is reported as FW005.

## Usage

```
fwlint check FILE [--json] [--color|--no-color]
fwlint demo       [--json] [--color|--no-color]
fwlint version
fwlint help
```

- Colours are enabled when stdout is a terminal, or with `--color`; disabled by `--no-color` or a non-empty `NO_COLOR` (`NO_COLOR` beats `FORCE_COLOR`, `--color` beats both). `--json` never contains escape codes.
- Bad usage, unreadable files, a missing `*filter` table and parse errors all print one line to stderr and exit `2`.

JSON output:

```json
{
  "tool": "fwlint",
  "version": "1.0.0",
  "file": "fixtures/fw.rules",
  "table": "filter",
  "chains": 5,
  "rules": 14,
  "summary": { "critical": 2, "warnings": 6 },
  "findings": [
    {
      "id": "FW005",
      "severity": "CRIT",
      "ref": "INPUT",
      "line": 14,
      "title": "jump to undefined chain WEBCHAIN — iptables-restore would reject it"
    }
  ],
  "exit_code": 2
}
```

`ref` is the chain name and `line` is the 1-based line in the source file. A clean ruleset produces `"findings": []` and `"exit_code": 0`.

### Using it in a pre-deploy hook

```bash
# fail the rollout if the new ruleset has a critical finding
iptables-restore --test < candidate.rules &&
  fwlint check candidate.rules --json > fw.json || echo "fwlint found problems, review fw.json"
```

## Project layout

```
fwlint.js              CLI entry point (shebang, flag parsing, file input)
src/parse.js           iptables-save parser: tables, chains, rules, tokenizer
src/lint.js            FW001–FW008 rules, management-port table, ordering
src/report.js          terminal layout, wrapping and JSON output
src/version.js         version string
fixtures/fw.rules      demo ruleset (5 chains, 14 rules, 8 findings)
test/parse.test.js     tokenizer, ports, aliases, negation, error line numbers
test/lint.test.js      every rule, boundaries, ordering, exit codes
test/report.test.js    exact layout, column limits, colour, JSON, helpers
test/cli.test.js       usage errors, exit codes, file errors, colour precedence
docs/screenshot.png    demo run
```

## Tests

```bash
npm test          # or: node --test
```

37 tests on the built-in `node:test` runner: quoted/escaped tokens, port ranges and rejects, protocol aliases, negation, `-N`/`-P` forms, multi-table files, parse errors with line numbers, every rule and its boundaries (blanket vs scoped accepts, management ports in ranges, negation, source ports, unreachable rules behind ACCEPT/DROP/REJECT vs conditional verdicts, undefined jumps, unused chains, LOG prefixes, ICMP types), finding order, exit codes, the exact rendered layout within 101 columns, JSON shape, CLI errors and colour precedence.

## License

MIT
