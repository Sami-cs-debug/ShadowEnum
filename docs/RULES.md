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
| `attack_ids` | No | Direct list of MITRE ATT&CK or CWE IDs for this rule (default `[]`). Merged with the verified IDs in `data/rules/attack_mapping.yaml`, de-duplicated in stable order. |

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

## ATT&CK and CWE Mapping (`attack_mapping.yaml`)

The analyzer also loads `src/shadowenum/data/rules/attack_mapping.yaml` with `importlib.resources`. The file is a mapping from rule ID to two lists:

```yaml
SVC-SSH-001:
  attack:
    - id: T1021.004
      name: "Remote Services: SSH"
      source_url: https://attack.mitre.org/techniques/T1021/004/
  cwe:
    - id: CWE-307
      name: "Improper Restriction of Excessive Authentication Attempts"
      source_url: https://cwe.mitre.org/data/definitions/307.html
```

Rules for editing the file:

- Each rule ID must be one of the bundled service rule IDs or a built-in finding type (`DNS-TAKEOVER-001`, `CVE`, `SVC-UNKNOWN-PORT`). Unknown rule IDs are rejected.
- ATT&CK IDs must match `T\d{4}` or `T\d{4}.\d{3}`; CWE IDs must match `CWE-\d{1,5}`. IDs must be unique within a rule.
- Every entry needs `id`, `name` and `source_url`. Check the name and source URL against the official MITRE ATT&CK or CWE catalog before adding an ID. Put unverified candidates in comments marked `# VERIFY`; comments are not applied.
- Loaded IDs are merged into each finding's `attack_ids` list after the rule's own `attack_ids` and the takeover finding's `T1584.001`. Duplicates are removed and order is stable. CWE IDs use the same list as strings such as `CWE-319`.
- In HTML and Markdown reports, an ID becomes a link only when it matches the strict format above. The link URL is built from the validated ID only; everything else is escaped and shown as plain text.
- Invalid IDs, missing `name` or `source_url`, duplicate IDs, and unknown rule IDs raise a clear validation error when the analyzer loads the file.

`SVC-UNKNOWN-PORT` and `CVE` intentionally have empty CWE lists, and `DNS-TAKEOVER-001` has no CWE mapping, because no single weakness class fits those finding types.

The mapping file is the bundled one. A custom rules file passed with `--rules` gets no mapping of its own, so give each custom rule its own `attack_ids`. Mapping IDs are still merged for any custom rule whose `rule_id` matches a bundled one.
