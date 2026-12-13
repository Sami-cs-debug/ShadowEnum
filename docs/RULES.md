# Writing and Maintaining Analyzer Rules (`docs/RULES.md`)

ShadowEnum Analyzer separates **detection and defensive advice** from Python code.
All service findings come from YAML rule files (default: `src/shadowenum/data/rules/services.yaml`),
so security teams and students can add, tune, or remove rules without touching Python.

## Rule Schema

Each rule is an item in a YAML list with the following keys:

| Key | Required | Description |
|---|---|---|
| `rule_id` | Yes | Unique uppercase identifier (letters, digits, `-`, `_`), e.g. `SVC-TELNET-001`. |
| `match` | Yes | Mapping with at least one matcher (`port`, `ports`, `service_name`, `product_regex`) plus optional `proto` (`tcp`/`udp`) and `missing_port`. |
| `title` | Yes | Short, plain-English finding title. |
| `category` | Yes | One of: `exposed_service`, `legacy_protocol`, `vulnerable_version`, `web_exposure`, `dns_takeover`, `info_disclosure`. |
| `action_type` | Yes | Defensive action: `verify`, `enumerate`, `harden`, `patch`, `monitor`. |
| `severity` | Yes | One of: `critical`, `high`, `medium`, `low`, `info`. |
| `why` | Yes | Plain-English explanation of why this exposure matters. |
| `recommendation` | Yes | Concise next step for a defender. |
| `fix` | Yes | Specific defensive remediation steps (no exploit instructions). |
| `references` | No | List of official documentation URLs (default `[]`). |
| `attack_ids` | No | List of verified MITRE ATT&CK or CWE IDs (default `[]`). |

### Supported `match` Options

- `port`: Single integer port (`1..65535`).
- `ports`: Non-empty list of integer ports (matches if the open service is on any port in the list).
- `proto`: Optional protocol filter (`tcp` or `udp`).
- `service_name`: Case-insensitive exact match on the detected service name (e.g. `http`).
- `product_regex`: Regular expression matched against `product + version + banner`.
- `missing_port`: Rule fires only when this port is **not** open on the same host (used for `SVC-HTTP-ONLY-001`: port `80` open when port `443` is absent).

## Example: Adding a Custom Rule

Save a custom copy of `services.yaml` and add your rule:

```yaml
- rule_id: SVC-PROMETHEUS-001
  match:
    port: 9090
    proto: tcp
  title: Prometheus metrics endpoint exposed
  category: info_disclosure
  action_type: harden
  severity: medium
  why: Unauthenticated Prometheus servers expose internal hostnames, metrics, and runtime versions.
  recommendation: Restrict TCP/9090 to internal monitoring networks or put it behind an authenticated reverse proxy.
  fix: Bind Prometheus to 127.0.0.1 or a private VLAN, block TCP/9090 at the firewall, and require SSO or mutual TLS for remote access.
  references: []
  attack_ids: []
```

## Validating and Using Custom Rules

Validate before scanning (reports exact line numbers on syntax errors, unknown keys, invalid enums, or duplicate `rule_id`s):

```bash
shadowenum rules validate path/to/my_rules.yaml
shadowenum rules list
shadowenum -d lab.test --resolver 127.0.0.1:5353 --rules path/to/my_rules.yaml --nmap --confirm-authorized --scope lab/scope.txt
```

## Unknown Open Ports

Any open port not matched by a rule in `services.yaml` automatically produces an
informational `SVC-UNKNOWN-PORT` finding (`severity: info`, `action_type: verify`)
so unexpected services are never silently hidden.
