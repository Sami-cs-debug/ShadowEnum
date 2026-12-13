# Changelog

All notable changes to **ShadowEnum Analyzer** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned (Phases 3 and 4)
- CVE intelligence providers (Shodan CVEDB, CISA KEV, FIRST EPSS, NVD) with offline fixtures and P1-P4 prioritization.
- Subdomain takeover verification module (DNS CNAME chain and authorized read-only HTTP fingerprint probes).
- Self-contained single-file HTML report, Markdown summary, and `shadowenum diff`.
- Explicit `--plugins-dir` loader, `shadowenum watch`, MITRE ATT&CK/CWE mapping, and full documentation set.

## [1.0.0] - 2026-03-01

### Added (Phase 2: Local Lab, Nmap Scanner, Defensive Rules Analyzer)
- Pure-Python loopback lab under `lab/` (`lab_dns.py`, `fake_services.py`, `run_lab.py`, `zone.json`, `lab_wordlist.txt`, `scope.txt`, `lab/README.md`) with zero Docker or dnsmasq dependencies.
- Authorized Nmap service-detection module (`shadowenum.modules.nmap_scanner`) enforcing `--confirm-authorized` and `--scope`, allowlisted `-sT -sV -Pn -T3 --top-ports N -oX - --host-timeout 120s` arguments, 3-host concurrency cap, hard timeouts, 5 MB XML cap, XXE rejection, and graceful handling if `nmap` is missing.
- Rules-as-data defensive analyzer (`shadowenum.analyzer.rules_loader`, `shadowenum.analyzer.engine`) with strict YAML schema and line-numbered validation.
- 21 packaged defensive service rules in `src/shadowenum/data/rules/services.yaml` covering Telnet, FTP, SSH, SMTP, DNS, HTTP without HTTPS, POP3/IMAP, rpcbind, SMB/RPC, LDAP, MSSQL, MySQL, PostgreSQL, Docker API, RDP, VNC, Redis, Elasticsearch, Memcached, MongoDB, and alternate HTTP/HTTPS ports, plus info-level reporting for unclassified open ports.
- CLI subcommands `shadowenum rules validate [FILE]` and `shadowenum rules list`.
- Rule authoring guide in `docs/RULES.md`.
- Guaranteed `sources_status` reporting for every pipeline stage (including explicit `failed` status when an unimplemented stage is requested, never silently ignored).

### Added (Phase 1: Foundations, Validation, Scope Guard, Wildcard Filtering)
- Installable `src/` layout (`pyproject.toml`, `shadowenum` console script, `python -m shadowenum`, MIT `LICENSE`).
- Secret-safe configuration via environment variables (`SHODAN_API_KEY`, `VT_API_KEY`, `ST_API_KEY`, `NVD_API_KEY`) and `config.toml`, with automatic log/snapshot redaction and deprecation warnings on legacy CLI key flags.
- RFC/IDNA domain validator (`shadowenum.validation`), custom-port resolver parser (`127.0.0.1:5353`), and fail-closed authorization scope parser (`shadowenum.scope`).
- 3-canary wildcard DNS detection and optional `--verify` cross-resolver confirmation (`shadowenum.modules.wildcard`).
- Typed `ScanResult` v1.0 dataclasses (`shadowenum.models`) validated against Draft 2020-12 `scan_result.schema.json`.
- Migrated async DNS brute-force, OSINT, and Shodan/InternetDB enrichment modules with retry/backoff, rate limiting, and formula-safe CSV export including sanitized banners.
- GitHub Actions CI matrix (Ubuntu + Windows, Python 3.10-3.12) with `ruff`, `pytest`, coverage, and `pip-audit`, plus Dependabot config.
