# TODO_VERIFY.md

Items marked `# VERIFY` in the codebase cannot be guaranteed without checking
live upstream documentation or running against a live endpoint. Each entry
must be confirmed before cutting a public release.

## Phase 1

1. **Shodan InternetDB response fields** (`src/shadowenum/modules/shodan_enricher.py`)
   - Endpoint: `https://internetdb.shodan.io/{ip}`
   - Fields currently read: `ip`, `ports`, `cpes`, `hostnames`, `tags`, `vulns`.
   - Action: Verify field names and 404/rate-limit behavior against live InternetDB documentation, and keep the note that InternetDB is free for non-commercial use only.

2. **Shodan Host API response fields** (`src/shadowenum/modules/shodan_enricher.py`)
   - Endpoint: `https://api.shodan.io/shodan/host/{ip}`
   - Fields currently read: `ports`, `org`, `country_name`, `vulns`, `data[].port`, `data[].transport`, `data[].product`, `data[].version`, `data[].cpe` / `data[].cpe23`, `data[].data`.
   - Action: Verify whether Shodan returns `cpe` as list[str] vs `cpe23` and whether `vulns` is always a dict or list in current API responses.

3. **OSINT API response formats** (`src/shadowenum/modules/osint.py`)
   - `crt.sh`: `https://crt.sh/?q=%.{domain}&output=json` (`name_value` field).
   - AlienVault OTX: `https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns` (`passive_dns[].hostname`).
   - HackerTarget: `https://api.hackertarget.com/hostsearch/?q={domain}` (CSV `hostname,ip` lines).
   - RapidDNS: `https://rapiddns.io/subdomain/{domain}?full=1` (HTML `<td>` hostname table — fragile to markup changes).
   - VirusTotal v3: `https://www.virustotal.com/api/v3/domains/{domain}/subdomains` (`data[].id`).
   - SecurityTrails v1: `https://api.securitytrails.com/v1/domain/{domain}/subdomains` (`subdomains[]`).
   - Action: Re-verify rate limits, pagination limits, and response schemas against live docs before release.

## Phase 2

4. **Nmap XML service banner & version probes against local lab (`lab/fake_services.py`)**
   - Emulated banners in `lab/fake_services.py` (SSH, FTP, Telnet, MySQL/MariaDB v10 handshake, nginx HTTP, unclaimed-resource HTTP) were designed to match standard protocol handshakes.
   - Action: Run real `nmap -sT -sV` inside the Kali Linux VM against `sudo python3 lab/run_lab.py` to verify that Nmap reports non-empty `product`/`version` strings on every seeded port (especially Telnet and emulated MariaDB handshake).
   - Checked 2026-12-17 (real Nmap on Kali, `--nmap` lab scan): non-empty versions for SSH (OpenSSH 9.2p1), FTP (vsftpd 3.0.5), MariaDB (5.5.5-10.11.6) and nginx (1.24.0). Telnet returns the product (Linux telnetd) but an empty version, so Telnet CVE matching still uses the banner. The takeover simulator reports a product only.

5. **Service rule severities (`src/shadowenum/data/rules/services.yaml`)**
   - The 21 starting severities reflect common internet-exposed defensive baselines (e.g., Telnet/MySQL/Redis High, Docker TCP/2375 Critical, FTP/LDAP/POP3/IMAP Medium, HTTP-only/DNS Low, SSH/SMTP/8080-8443 Info).
   - Action: Review severities against your target environment (internal/loopback vs internet-facing) before production use.

## Upcoming Phases (tracked early)

6. **Phase 3 — Shodan CVEDB / FIRST EPSS / CISA KEV / NVD response schemas and priority thresholds**
   - Default thresholds (P1 KEV or EPSS>=0.5; P2 EPSS>=0.1 or CVSS>=9 & EPSS>=0.01; P3 CVSS>=7 or EPSS>=0.01) need review against organizational risk policy.

7. **Phase 3 — Subdomain takeover provider fingerprints**
   - 25 provider entries in `data/rules/takeover_fingerprints.yaml` were generated from `https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json`, retrieved 2026-12-16. `lab-unclaimed` is local.
   - `# VERIFY`: none of these fingerprints was tested against the live provider.
   - `# VERIFY`: Ngrok, WordPress, Ghost and Worksites strings look like regex/HTML and may never match as literal substrings.
   - `# VERIFY`: Helprace (301) and LaunchRock (500) match on status code alone, so false positives are possible.
   - `# VERIFY`: dangling-CNAME discovery is covered by unit tests and the lab DNS (which answers like a real resolver) but has not been checked against a live resolver.

8. **Phase 4 — MITRE ATT&CK / CWE mappings (verified 2026-12-16, independently re-checked 2026-12-17)**
   - Source for ATT&CK: `https://github.com/mitre-attack/attack-stix-data`, file `enterprise-attack/enterprise-attack.json`, release 20.1. All 27 distinct technique and sub-technique IDs in `data/rules/attack_mapping.yaml` exist, are not revoked or deprecated, and their names match the STIX data (re-checked by script 2026-12-17).
   - Source for CWE: `https://cwe.mitre.org/`, catalog 5.1. CWE-306, CWE-441, CWE-1327, CWE-406 and CWE-668 were re-checked against their official pages on 2026-12-17; the remaining CWE IDs rely on the 2026-12-16 scripted check against `cwec_latest.xml.zip`.
   - Verified mappings cover all 21 service rules, `DNS-TAKEOVER-001` (`T1584.001`), and the `CVE` fallback (`T1190`). All entries carry `name` and `source_url`.
   - Curation 2026-12-17: removed `T1210` from the MSSQL, MySQL and PostgreSQL rules (their guidance describes credential guessing, not flaw exploitation; it stays on SMB) and `T1505.003` from Redis (replaced by the already-checked `T1485`).
   - Left out on purpose: no CWE mapping for `DNS-TAKEOVER-001` (no CWE entry describes a dangling DNS record or unclaimed third-party target; CWE-350 is about reverse DNS), no CWE mapping for `CVE` or `SVC-UNKNOWN-PORT`, and no ATT&CK mapping for `SVC-UNKNOWN-PORT`.
   - Unverified candidates are not applied; they are listed as `# VERIFY` comments in `data/rules/attack_mapping.yaml`.
