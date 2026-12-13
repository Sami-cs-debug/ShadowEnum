# ShadowEnum Pure-Python Local Lab (`lab/`)

This local lab lets you reproduce every ShadowEnum finding safely on **Kali Linux (VirtualBox)** or **Windows 11** without Docker, without `dnsmasq`, and without scanning any external network.

## Safety Isolation

- Every listener in `lab/lab_dns.py` and `lab/fake_services.py` checks `ipaddress.ip_address(host).is_loopback` before binding.
- Nothing ever binds to `0.0.0.0` or any external/host-only NIC. All traffic stays strictly on `127.0.0.0/8`.
- Stopping `lab/run_lab.py` with `Ctrl+C` closes every UDP and TCP socket cleanly so zero listeners remain.

## Seeded Hosts and Emulated Services

All 6 TCP services in `lab/fake_services.py` and the DNS responder in `lab/lab_dns.py` are **emulated in pure Python** using realistic protocol banners (no real SSH/FTP/Telnet/MariaDB daemons are installed or exposed):

| Hostname | DNS Record | Loopback Endpoint | Status | Emulated Behavior |
|---|---|---|---|---|
| `ssh.lab.test` | `A 127.0.1.10` | `127.0.1.10:22` | Emulated | Sends `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3` |
| `www.lab.test` | `A 127.0.1.11` | `127.0.1.11:80` | Emulated | HTTP `200 OK` with `Server: nginx/1.24.0` (port 80 only, no 443) |
| `ftp.lab.test` | `A 127.0.1.12` | `127.0.1.12:21` | Emulated | Sends `220 (vsFTPd 3.0.5)` and handles basic `SYST`/`HELP`/`QUIT` |
| `telnet.lab.test` | `A 127.0.1.13` | `127.0.1.13:23` | Emulated | Sends Telnet IAC bytes and `lab-telnet login:` prompt |
| `db.lab.test` | `A 127.0.1.14` | `127.0.1.14:3306` | Emulated | Sends MySQL Protocol v10 greeting (`5.5.5-10.11.6-MariaDB-0+deb12u1`) |
| `takeover.lab.test` | `CNAME claim-me.unclaimed-service.lab.test` -> `127.0.1.15` | `127.0.1.15:80` | Emulated | HTTP `404 Not Found` returning `LAB-UNCLAIMED-RESOURCE` |
| `dangling.lab.test` | `CNAME missing-target.unclaimed.lab.test` | None (NXDOMAIN) | Emulated DNS | CNAME points to a non-existent domain (`NXDOMAIN`) |
| `*.wild.lab.test` | Wildcard `A 127.0.1.99` | None | Emulated DNS | Wildcard zone; `real.wild.lab.test` resolves to `127.0.1.77` |

## Running the Lab

### Kali Linux (VirtualBox)

Binding ports below 1024 (`21`, `22`, `23`, `80`) requires root privileges on Linux:

```bash
# Terminal 1 (keep open while testing)
sudo .venv/bin/python lab/run_lab.py
```

If you only want to test DNS and banner handling without `sudo`, pass `--port-offset 10000` (note: Nmap `--top-ports` scans standard ports, so use `sudo` when testing Nmap against standard ports).

### Windows 11

Ensure Nmap and Npcap are installed if you plan to run `--nmap`, then start the lab in PowerShell:

```powershell
# Terminal 1
.\.venv\Scripts\python.exe lab\run_lab.py
```

## Verification Commands (Terminal 2)

```bash
# 1. Authorized full scan with Nmap and defensive analyzer
shadowenum -d lab.test --resolver 127.0.0.1:5353 --wordlist lab/lab_wordlist.txt --no-osint --nmap --confirm-authorized --scope lab/scope.txt --format json,csv --output out/

# 2. Verify safety gate (without --confirm-authorized -> exits 2, zero packets sent)
shadowenum -d lab.test --resolver 127.0.0.1:5353 --wordlist lab/lab_wordlist.txt --no-osint --nmap --scope lab/scope.txt

# 3. Verify wildcard DNS filter keeps only real.wild.lab.test
shadowenum -d wild.lab.test --resolver 127.0.0.1:5353 --wordlist lab/lab_wordlist.txt --no-osint
```

Press `Ctrl+C` in Terminal 1 to stop all lab listeners. Verify no listeners remain on Linux with `ss -tulpn | grep 127.0.1`.
