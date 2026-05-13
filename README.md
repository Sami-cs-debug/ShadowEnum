# ShadowEnum 🔍
**Fast Async Subdomain Enumeration & Recon Tool**

> ⚠️ **Legal Notice:** Only use on domains you own or have explicit written permission to test.
> Unauthorized scanning is illegal under the Computer Fraud and Abuse Act (CFAA) and equivalent laws worldwide.

---

## Features

| Module | Description |
|--------|-------------|
| **DNS Brute Force** | Async concurrent DNS resolution with rotating resolvers |
| **OSINT Collection** | crt.sh, AlienVault OTX, HackerTarget, RapidDNS, VirusTotal, SecurityTrails |
| **Shodan Enrichment** | Open ports, banners, org info, known CVEs per IP |
| **Rich Output** | Live progress bars, color-coded results table |
| **Export** | JSON and CSV reports with timestamps |

---

## Installation

```bash
git clone https://github.com/yourname/shadowenum
cd shadowenum
pip install -r requirements.txt
```

---

## Usage

```bash
# Basic brute force
python shadowenum.py -d example.com

# With custom wordlist and more threads
python shadowenum.py -d example.com -w /path/to/wordlist.txt -t 300

# Full OSINT + Shodan enrichment
python shadowenum.py -d example.com --osint --shodan --shodan-key YOUR_KEY

# All modules + save JSON and CSV
python shadowenum.py -d example.com --all --shodan-key KEY --vt-key KEY --json --csv

# Silent mode (results only, no live output)
python shadowenum.py -d example.com --osint --silent --json
```

---

## Options

```
Target:
  -d, --domain          Target domain (required)

Enumeration Modes:
  --bruteforce          DNS brute force (default: enabled)
  --osint               OSINT sources: crt.sh, AlienVault, HackerTarget
  --shodan              Shodan enrichment (requires API key)
  --all                 Enable all modules

DNS / Brute Force Config:
  -w, --wordlist        Path to wordlist file
  -t, --threads         Concurrent DNS tasks (default: 150)
  -r, --resolvers       Custom resolvers file
  --timeout             DNS query timeout in seconds (default: 3.0)

API Keys:
  --shodan-key          Shodan API key
  --vt-key              VirusTotal API key
  --st-key              SecurityTrails API key

Output:
  -o, --output          Output directory (default: ./output)
  --json                Save JSON report
  --csv                 Save CSV report
  --silent              Suppress live output
```

---

## OSINT Sources

| Source | Auth Required | Data |
|--------|--------------|------|
| crt.sh | No | Certificate transparency logs |
| AlienVault OTX | No | Passive DNS |
| HackerTarget | No | DNS lookup |
| RapidDNS | No | DNS database |
| VirusTotal | API Key | Subdomain database |
| SecurityTrails | API Key | Historical DNS |
| Shodan | API Key | Ports, banners, vulns |

---

## Output Example

```
╭──────────────────────────────────────────────────────────╮
│          ShadowEnum Results — example.com                │
├────────────────────────┬────────────────┬────────────────┤
│ Subdomain              │ IP(s)          │ Ports          │
├────────────────────────┼────────────────┼────────────────┤
│ api.example.com        │ 93.184.216.34  │ [80, 443, 8080]│
│ dev.example.com        │ 93.184.216.35  │ [22, 80, 443]  │
│ staging.example.com    │ 93.184.216.36  │ [80, 443]      │
╰────────────────────────┴────────────────┴────────────────╯
```

---

## Project Structure

```
shadowenum/
├── shadowenum.py          # Entry point
├── requirements.txt
├── wordlists/
│   ├── subdomains.txt     # Default wordlist (~200 entries)
│   └── resolvers.txt      # Custom DNS resolvers (optional)
├── core/
│   ├── config.py          # Configuration dataclass
│   └── engine.py          # Orchestration engine
├── modules/
│   ├── resolver.py        # Async DNS resolver + result model
│   ├── dns_brute.py       # Brute force module
│   ├── osint.py           # OSINT collection module
│   └── shodan_enricher.py # Shodan enrichment module
└── output/
    └── reporter.py        # Rich output + JSON/CSV export
```

---

## Authorized Use Cases

- Bug bounty reconnaissance on in-scope domains
- Penetration testing with signed scope agreement
- Security assessment of your own infrastructure
- CTF challenges

---

## Legal

This tool is for **authorized security testing only.**
The author assumes no liability for misuse.
Always get written permission before scanning any target.
