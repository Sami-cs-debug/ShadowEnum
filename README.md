# ShadowEnum Analyzer

[![CI](https://github.com/Sami-cs-debug/ShadowEnum/actions/workflows/ci.yml/badge.svg)](https://github.com/Sami-cs-debug/ShadowEnum/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Nmap and Shodan tell you which ports are open. They do not tell you what an attacker could do with an open port, or what the defender should do about it. ShadowEnum Analyzer is a Python CLI that sits on top of the discovery step and fills that gap: it finds subdomains and services, matches them against YAML rules, prioritises CVEs, and then explains each finding from two sides. The attacker view is a Lockheed Martin Cyber Kill Chain scenario written at technique level only (no commands or exploit code). The defender view is a set of Lockheed Martin Courses of Action (Detect, Deny, Disrupt, Degrade, Destroy). It was built as a university cyber security course project.

ShadowEnum is **not** a replacement for Subfinder, Amass, BBOT or AutoRecon. Its enumeration is deliberately basic (DNS brute force plus a handful of public OSINT sources). Its value is the analysis and guidance layer after discovery.

> **Legal and Third-Party Data Notice**
>
> Use ShadowEnum Analyzer **only** on domains and IP ranges you own or have explicit written authorization to test. Unauthorized scanning is illegal under the Computer Fraud and Abuse Act (CFAA), the UK Computer Misuse Act, and equivalent laws worldwide.
>
> When passive OSINT or Shodan/InternetDB enrichment is enabled, target domain names and discovered IP addresses are sent to third-party services (`crt.sh`, AlienVault OTX, HackerTarget, RapidDNS, VirusTotal, SecurityTrails, Shodan, and Shodan InternetDB). Shodan InternetDB is free for **non-commercial use only**. Use `--no-osint` (or omit `--osint`/`--shodan`) to stay offline against local resolvers.
>
> Live CVE lookups (`--intel nvd,kev,epss`) also contact NIST NVD, CISA and FIRST.org. CVE identifiers and software versions derived from your scan are sent to those services.

<!-- demo GIF goes here -->

## Quick start

```bash
git clone https://github.com/Sami-cs-debug/ShadowEnum.git
cd ShadowEnum
pip install -e .[dev]
shadowenum --version
```

Three examples, all run against the bundled local lab (everything stays on `127.0.0.x`). Start the lab in one terminal and keep it open:

```bash
# Linux/macOS: ports 21/22/23/80 need root
sudo python lab/run_lab.py
# Windows (PowerShell): python lab\run_lab.py
```

**1. Fully offline: DNS discovery only, no third-party requests**

```bash
shadowenum scan -d lab.test --resolver 127.0.0.1:5353 -w lab/lab_wordlist.txt --no-osint
```

**2. Offline demo CVE intelligence** (needs [Nmap](https://nmap.org/) installed, because findings come from detected services)

```bash
shadowenum scan -d lab.test --resolver 127.0.0.1:5353 -w lab/lab_wordlist.txt --no-osint \
  --nmap --confirm-authorized --scope lab/scope.txt \
  --intel-offline lab/intel
```

The files in `lab/intel/` use clearly fake IDs (`CVE-2099-xxxx`) and invented scores. They demonstrate the priority logic and say nothing about real software.

**3. HTML report**

```bash
shadowenum scan -d lab.test --resolver 127.0.0.1:5353 -w lab/lab_wordlist.txt --no-osint \
  --nmap --confirm-authorized --scope lab/scope.txt \
  --format html -o ./output
```

Without `--format`, a scan writes `json,csv,html`. `md` is also available. Reports are written to `./output` unless `-o` is given.

Live CVE lookups use `--intel nvd,kev,epss` instead of `--intel-offline`. Passive OSINT is `--osint`; Shodan is `--shodan` (key from the environment) or keyless `--internetdb`.

## How the analysis works

1. **Rule match.** Each discovered service is compared against 21 YAML rules in `src/shadowenum/data/rules/services.yaml`. A match becomes a finding with a severity, a plain-English "why", and a recommended fix.
2. **CVE priority.** If CVE intelligence is enabled, CVEs linked to the detected software get a priority from `data/rules/cve_thresholds.yaml`:
   - **P1**: listed in CISA KEV, or EPSS >= 0.5
   - **P2**: EPSS >= 0.1, or CVSS >= 9.0 with EPSS >= 0.01
   - **P3**: CVSS >= 7.0, or EPSS >= 0.01
   - **P4**: everything else (a missing score never raises the priority)
3. **Guidance.** Each finding is looked up in `data/rules/guidance.yaml` and gets an attacker view (Kill Chain stages) and a defender view (Courses of Action). In the HTML report each Kill Chain stage is a native `<details>/<summary>` element: the phase name is visible and clicking it reveals the stage text. There is no JavaScript.

**Example: `SVC-TELNET-001` (Telnet exposed on TCP/23, severity high)**

*Attacker scenario: credential capture or guessing against a clear-text remote shell.* Some of the Kill Chain stages, paraphrased from the guidance file:

- **Reconnaissance**: port 23 answers with a login prompt, confirming an unencrypted remote shell.
- **Weaponization**: no software flaw is needed. Either read the session off the network path (nothing is encrypted) or try default and commonly reused credentials.
- **Actions on Objectives**: replay harvested passwords on other systems, read device configuration for more secrets.

*Defender view:*

- **Deny**: stop the Telnet daemon, block TCP/23 at host and perimeter firewalls, move administrators to key-based SSH.
- **Detect**: alert on any inbound connection to TCP/23 and on interactive logins that arrive through it.

The full text, including all six stages, is in `src/shadowenum/data/rules/guidance.yaml`. Every one of the 21 service rules has an entry, and so does `DNS-TAKEOVER-001` (subdomain takeover, HIGH when a provider matched and MEDIUM for a dangling CNAME alone), plus a fallback for CVE findings (`CVE`) and one for unmatched ports (`SVC-UNKNOWN-PORT`).

## Features

| Area | What exists |
|---|---|
| Subdomain discovery | Async DNS brute force with a packaged wordlist (or `-w` your own); optional OSINT from crt.sh, AlienVault OTX, HackerTarget, RapidDNS, VirusTotal, SecurityTrails; `--verify` re-resolves hosts against 2 resolvers |
| Wildcard handling | Wildcard DNS zones are detected and filtered out |
| Enrichment | Optional Shodan Host API (`--shodan`) and keyless Shodan InternetDB (`--internetdb`) |
| Active scanning | Optional Nmap service detection (`--nmap`, `--top-ports`), gated behind `--confirm-authorized` and `--scope` |
| Analyzer | 21 YAML service rules; custom rules with `--rules FILE`; see [docs/RULES.md](docs/RULES.md) |
| CVE intelligence | Offline demo mode (`--intel-offline DIR`) and live lookups (`--intel nvd,kev,epss`) against NIST NVD, CISA KEV (falls back to CISA's GitHub mirror if the main site is unreachable) and FIRST.org EPSS. Provider failures are caught and recorded in `sources_status`; they do not crash the scan |
| Guidance | Per-finding attacker Kill Chain scenarios and defender Courses of Action, no runnable commands or exploit code |
| ATT&CK / CWE tags | Verified MITRE ATT&CK and CWE IDs from `data/rules/attack_mapping.yaml` are merged into each finding's `attack_ids` |
| Reports | JSON, CSV, HTML, Markdown. The HTML report is self-contained, supports dark/light mode, ships a Content-Security-Policy that blocks scripts, and escapes every scanned value, so a hostile banner such as `<script>` is rendered as inert text. ATT&CK and CWE IDs link to the official sites only when they match the strict ID format |
| Scan diff | `shadowenum diff old.json new.json [--fail-on-new] [--format text\|json]` reports new/removed hosts, new/closed ports, new/resolved findings and changed severities |
| Rules tooling | `shadowenum rules list` and `shadowenum rules validate FILE` |
| Local lab | `lab/run_lab.py` emulates SSH, FTP, nginx HTTP, Telnet, MySQL/MariaDB, a wildcard DNS zone and a dangling-CNAME host, on loopback only |
| CI | GitHub Actions: ruff + pytest on Ubuntu and Windows, Python 3.10, 3.11, 3.12 |
| Secrets handling | API keys come from environment variables or `config.toml`; the legacy key flags still work but emit a deprecation warning |

### Safety gates

Active scanning sends packets, so it is blocked by default. `--nmap` requires **both** `--confirm-authorized` and `--scope FILE`. If either is missing, nothing is sent and the program exits with code 2. Nmap targets must fall inside the scope file's ranges, or be loopback/private addresses (so the local lab works).

## Command reference

```
shadowenum [-h] [--version] {scan,diff,watch,rules} ...
```

| Subcommand | Purpose |
|---|---|
| `scan` | Run a subdomain reconnaissance and analysis scan |
| `diff` | Compare two ScanResult JSON files |
| `watch` | Periodic drift checks (**placeholder, not implemented**) |
| `rules` | `rules list` and `rules validate FILE` |

`shadowenum scan` options, grouped as in `--help`:

| Group | Options |
|---|---|
| Target | `-d/--domain DOMAIN` (required), `--preset {quick,standard,deep}` |
| Enumeration and analysis | `--bruteforce`, `--no-brute`, `--osint`, `--no-osint`, `--shodan`, `--internetdb`, `--all`, `--verify`, `--nmap`, `--top-ports N` (default 100, max 1000), `--takeover`, `--takeover-http`, `--intel nvd,kev,epss`, `--intel-offline DIR` |
| DNS | `-w/--wordlist`, `-t/--threads` (default 150), `--resolver HOST[:PORT]` (repeatable), `-r/--resolvers FILE`, `--timeout` (default 3.0 s) |
| Scope and authorization | `--scope FILE`, `--confirm-authorized` |
| Deprecated key flags | `--shodan-key`, `--vt-key`, `--st-key` (use environment variables or `config.toml`) |
| Output and diagnostics | `-o/--output DIR` (default `./output`), `--format json,csv,html,md`, `--json`, `--csv`, `--silent`, `--cache-dir`, `--no-cache`, `--plugins-dir` (**not implemented**), `--rules FILE`, `-v/--verbose`, `--log-file FILE` |

Run `shadowenum scan --help` for the full text. For backward compatibility, `shadowenum -d example.com` is treated as `shadowenum scan -d example.com`.

### API keys

Do not pass API keys on the command line: they end up in shell history and process listings. Preferred sources, in order:

1. Environment variables: `SHODAN_API_KEY`, `VT_API_KEY`, `ST_API_KEY`, `NVD_API_KEY`
2. Config file: `~/.config/shadowenum/config.toml` (Linux/macOS) or `%APPDATA%\shadowenum\config.toml` (Windows)

```toml
[api_keys]
shodan = "replace-me"
virustotal = "replace-me"
securitytrails = "replace-me"
nvd = "replace-me"
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success, including a scan that really found 0 hosts |
| 1 | Runtime error, or `diff --fail-on-new` found changes |
| 2 | Consent or scope error (nothing was sent) |
| 3 | Invalid user input |
| 4 | DNS resolver unreachable: every brute-force query failed |

Code 4 is separate from 1 so scripts can tell "the resolver is down" from other failures. The error is printed to stderr (also with `--silent`), reports are still written, and `dns_brute` shows `failed` in `sources_status`. A query counts as failed on a timeout, SERVFAIL, refusal or connection error; NXDOMAIN and empty answers are normal. If the first 10 queries all fail, the rest of the wordlist is skipped. If only some queries fail, the exit code stays 0 and the `dns_brute` message says how many failed. This check applies only when brute force runs.

## Subdomain takeover detection

`--takeover` follows each host's CNAME chain (passive DNS) and reports dangling targets. `--takeover-http` also fetches the page of hosts that point to a known provider and looks for that provider's "unclaimed" fingerprint. It needs `--confirm-authorized` and `--scope FILE`.

Results are `potential`, `not_vulnerable` or `unknown`. `potential` means "verify this by hand", not proof of a takeover. A finding is HIGH when a provider matched and MEDIUM for a dangling CNAME with no known provider.

Safety rules:

- Detection only: nothing is ever registered, claimed or modified.
- Only `GET /`, with no redirects, a 5 second timeout and at most 64 KB of body read.
- HTTP probes are sent only to hosts inside a scope **domain**. The target IP is usually a third-party provider, so it is not checked against scope IPs.
- TLS certificates are not verified for these probes; nothing sensitive is sent.
- Response bodies are never copied into reports.

Fingerprints come from [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz).

## Known limitations / roadmap

These are **not** implemented. Some have a CLI entry point that does nothing useful yet.

- **Takeover detection is narrow.** Provider matching covers only upstream entries that list a CNAME suffix. GitHub Pages, Heroku, Netlify, Shopify and others list none, so they are not identified. Upstream Ngrok, WordPress, Ghost and Worksites strings look like patterns and may never match literally (reported as `unknown`).
- **Dangling-CNAME discovery has not been checked against a live resolver.** It is covered by unit tests and by the lab DNS, which answers like a real resolver (NXDOMAIN with the CNAME kept in the answer).
- **`shadowenum watch`**: the subcommand and its arguments exist, but it only prints a message and exits with an error.
- **`--plugins-dir`**: the flag is accepted and stored in the config, but no plugin loading exists.
- **MITRE ATT&CK / CWE tagging is curated, not exhaustive.** `data/rules/attack_mapping.yaml` maps the 21 service rules, `DNS-TAKEOVER-001` and the CVE fallback to verified ATT&CK/CWE IDs; `SVC-UNKNOWN-PORT` has no mapping. IDs and names were checked against the MITRE ATT&CK Enterprise STIX data (release 20.1) and the MITRE CWE catalog (5.1). The set is small on purpose: only mappings that fit the rule were added. See `TODO_VERIFY.md`.
- **Live OSINT/Shodan response formats are not independently verified**: the crt.sh, OTX, HackerTarget, RapidDNS, VirusTotal, SecurityTrails, Shodan Host and InternetDB parsers are implemented, but their field names were not checked against live responses. See [TODO_VERIFY.md](TODO_VERIFY.md). RapidDNS parsing scrapes HTML and is fragile.
- **Nmap probes against the lab are not verified with a real Nmap run** (also in `TODO_VERIFY.md`). Unit tests use recorded Nmap XML fixtures.
- **Rule severities and CVE thresholds are starting defaults** and should be reviewed for your environment.
- **Enumeration coverage is intentionally limited.** Use dedicated tools for deep discovery, and use ShadowEnum on the output.

## Project layout

```
src/shadowenum/
  cli.py, config.py, context.py, engine.py, models.py,
  validation.py, scope.py, retry.py, logging_setup.py, guidance.py
  analyzer/    engine.py, rules_loader.py, attack_mapping.py
  modules/     resolver, dns_brute, wildcard, osint, shodan_enricher,
               nmap_scanner, cve_intel
  output/      reporter, csv_export, html_report, markdown_report, diff
  data/        presets/*.yaml
               rules/services.yaml        (21 service rules)
               rules/guidance.yaml        (attacker/defender entries)
               rules/attack_mapping.yaml  (verified ATT&CK/CWE map)
               rules/cve_thresholds.yaml
               schema/scan_result.schema.json
               wordlists/subdomains.txt
lab/           run_lab.py, fake_services.py, lab_dns.py, zone.json,
               scope.txt, lab_wordlist.txt, intel/*.json
tests/         unit/ (offline unit tests), lab/ (lab-marked integration tests), fixtures/
docs/          RULES.md
.github/       workflows/ci.yml, dependabot.yml
```

## Running tests and lint

```bash
ruff check src/shadowenum lab tests
pytest -m "not lab" --cov=shadowenum --cov-report=term-missing
```

`pytest -m "not lab"` runs the offline unit tests, which need no network and no lab. The `lab` marker covers opt-in tests that CI skips: loopback integration tests that start the lab services in-process, and tests that call the real NVD, CISA KEV and FIRST EPSS APIs (these need internet access). Run them with `pytest -m lab -v`.

To explore the lab by hand, run `python lab/run_lab.py` (with `sudo` on Linux), then in a second terminal:

```bash
shadowenum scan -d lab.test --resolver 127.0.0.1:5353 -w lab/lab_wordlist.txt --no-osint
```

Without root on Linux, add `--port-offset 10000` to the lab command. That is enough for DNS-only tests, but Nmap's `--top-ports` only checks standard ports, so Nmap examples need the root version. More detail is in [lab/README.md](lab/README.md).

## Sample output

<!-- sample HTML report screenshot goes here -->

## License

MIT License. Copyright (c) 2026 Muhammad Abdus Sami. See [LICENSE](LICENSE).
