# ShadowEnum Analyzer

[![CI](https://github.com/Sami-cs-debug/ShadowEnum/actions/workflows/ci.yml/badge.svg)](https://github.com/Sami-cs-debug/ShadowEnum/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

ShadowEnum Analyzer is a defensive attack-surface reconnaissance and analysis CLI written in Python 3.10+.
Instead of stopping at raw subdomain lists and port numbers, it builds a structured, schema-validated inventory that turns discovered hosts, services, and CVEs into clear defensive recommendations traceable to YAML rules.

> **Legal and Third-Party Data Notice**
>
> Use ShadowEnum Analyzer **only** on domains and IP ranges you own or have explicit written authorization to test. Unauthorized scanning is illegal under the Computer Fraud and Abuse Act (CFAA), the UK Computer Misuse Act, and equivalent laws worldwide.
>
> When passive OSINT or Shodan/InternetDB enrichment is enabled, target domain names and discovered IP addresses are sent to third-party services (`crt.sh`, AlienVault OTX, HackerTarget, RapidDNS, VirusTotal, SecurityTrails, Shodan, and Shodan InternetDB). Shodan InternetDB is free for **non-commercial use only**. Use `--no-osint` (or omit `--osint`/`--shodan`) to stay offline against local resolvers.

## Quick Start (Phase 1)

```bash
git clone https://github.com/Sami-cs-debug/ShadowEnum.git
cd ShadowEnum
pip install -e .[dev]
```

Run a passive or custom-resolver scan:

```bash
# Validate installation
shadowenum --version

# Local resolver / offline brute force (no third-party OSINT queries)
shadowenum -d example.com --resolver 127.0.0.1:5353 --no-osint --format json,csv

# OSINT + Shodan enrichment using environment variables (preferred over CLI flags)
export SHODAN_API_KEY="your-shodan-key"
shadowenum -d example.com --osint --shodan --output ./results
```

## API Keys and Secrets

Do not pass API keys on the command line (they are stored in shell history and visible in process listings). The legacy `--shodan-key`, `--vt-key`, and `--st-key` flags still work for backward compatibility but emit a deprecation warning.

Preferred sources (in order of precedence):

1. Environment variables: `SHODAN_API_KEY`, `VT_API_KEY`, `ST_API_KEY`, `NVD_API_KEY`
2. Config file:
   - Linux/macOS: `~/.config/shadowenum/config.toml`
   - Windows: `%APPDATA%\shadowenum\config.toml`

Example `config.toml`:

```toml
[api_keys]
shodan = "replace-me"
virustotal = "replace-me"
securitytrails = "replace-me"
nvd = "replace-me"
```

## Running Tests and Linter

```bash
ruff check src/shadowenum tests
pytest -m "not lab" --cov=shadowenum --cov-report=term-missing
```

## License

MIT License. Copyright (c) 2026 Muhammad Abdus Sami. See [LICENSE](LICENSE).
