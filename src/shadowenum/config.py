"""Configuration dataclass, preset loader, and secret-safe settings loading."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from shadowenum.validation import InvalidInput

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - Python 3.10 fallback
    import tomli as tomllib


DEFAULT_PUBLIC_RESOLVERS: tuple[str, ...] = (
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "208.67.222.222",
    "208.67.220.220",
    "64.6.64.6",
    "84.200.69.80",
    "8.26.56.26",
)

VALID_PRESETS: tuple[str, ...] = ("quick", "standard", "deep")


def default_config_file_path() -> Path:
    """Return the platform-appropriate user config.toml path."""
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata) / "shadowenum" / "config.toml"
    return Path.home() / ".config" / "shadowenum" / "config.toml"


def load_config_toml(path: Path | None = None) -> dict[str, Any]:
    """Read optional TOML user configuration file if it exists."""
    config_path = path if path is not None else default_config_file_path()
    if not config_path.is_file():
        return {}
    try:
        with config_path.open("rb") as handle:
            data = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise InvalidInput(f"Failed to parse config file '{config_path}': {exc}") from exc
    return data if isinstance(data, dict) else {}


def load_preset(preset_name: str) -> dict[str, Any]:
    """Load a packaged YAML preset (`quick`, `standard`, `deep`) via importlib.resources."""
    normalized = preset_name.strip().lower()
    if normalized not in VALID_PRESETS:
        raise InvalidInput(
            f"Unknown preset '{preset_name}'. Choose one of: {', '.join(VALID_PRESETS)}."
        )

    preset_resource = (
        resources.files("shadowenum.data")
        .joinpath("presets")
        .joinpath(f"{normalized}.yaml")
    )
    raw = yaml.safe_load(preset_resource.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise InvalidInput(f"Preset '{normalized}' is malformed.")
    return raw


def load_api_keys(
    cli_shodan: str | None = None,
    cli_vt: str | None = None,
    cli_st: str | None = None,
    cli_nvd: str | None = None,
    env: dict[str, str] | None = None,
    config_file: Path | None = None,
) -> dict[str, str | None]:
    """Resolve API keys with precedence: CLI (deprecated) > env vars > config.toml."""
    environ = env if env is not None else dict(os.environ)
    toml_data = load_config_toml(config_file)
    toml_keys = toml_data.get("api_keys", {})
    if not isinstance(toml_keys, dict):
        toml_keys = {}

    def _pick(cli_val: str | None, env_name: str, toml_name: str) -> str | None:
        for candidate in (cli_val, environ.get(env_name), toml_keys.get(toml_name)):
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
        return None

    return {
        "shodan_key": _pick(cli_shodan, "SHODAN_API_KEY", "shodan"),
        "vt_key": _pick(cli_vt, "VT_API_KEY", "virustotal"),
        "st_key": _pick(cli_st, "ST_API_KEY", "securitytrails"),
        "nvd_key": _pick(cli_nvd, "NVD_API_KEY", "nvd"),
    }


@dataclass
class Config:
    """Runtime configuration for a single ShadowEnum scan invocation."""

    domain: str
    preset: str = "standard"

    # Enumeration and enrichment toggles
    use_bruteforce: bool = True
    use_osint: bool = False
    use_shodan: bool = False
    use_internetdb: bool = False
    use_nmap: bool = False
    use_takeover: bool = False
    use_takeover_http: bool = False
    use_analyzer: bool = True
    verify_dns: bool = False
    offline: bool = False

    # DNS / brute force settings
    wordlist: str | None = None
    resolvers: list[str] = field(default_factory=list)
    resolvers_file: str | None = None
    max_concurrency: int = 150
    timeout: float = 3.0

    # Active scan settings (enforced by scope guard)
    top_ports: int = 100
    scope_file: str | None = None
    confirm_authorized: bool = False

    # Secrets (never written to config_snapshot or logs)
    shodan_key: str | None = None
    vt_key: str | None = None
    st_key: str | None = None
    nvd_key: str | None = None

    # Output & diagnostics
    output_dir: str = "output"
    output_formats: list[str] = field(default_factory=lambda: ["json", "csv"])
    silent: bool = False
    verbose: bool = False
    log_file: str | None = None
    cache_dir: str | None = None
    no_cache: bool = False
    plugins_dir: str | None = None
    rules_file: str | None = None
    intel_providers: list[str] = field(default_factory=list)
    intel_offline_dir: str | None = None

    def get_resolvers(self) -> list[str]:
        """Return configured resolvers (CLI --resolver > resolvers_file > public defaults)."""
        if self.resolvers:
            return list(self.resolvers)

        if self.resolvers_file:
            path = Path(self.resolvers_file)
            if path.is_file():
                lines = [
                    line.split("#", 1)[0].strip()
                    for line in path.read_text(encoding="utf-8").splitlines()
                ]
                parsed = [line for line in lines if line]
                if parsed:
                    return parsed

        return list(DEFAULT_PUBLIC_RESOLVERS)

    def requires_active_scan(self) -> bool:
        """Return True if any active network probing module is enabled."""
        return bool(self.use_nmap or self.use_takeover_http)

    def secret_values(self) -> list[str]:
        """Return non-empty secret strings so loggers and error handlers can redact them."""
        secrets = [self.shodan_key, self.vt_key, self.st_key, self.nvd_key]
        return [s for s in secrets if s]

    def redact_secrets(self, text: str) -> str:
        """Replace every configured secret in `text` with `[REDACTED]`."""
        redacted = text
        for secret in self.secret_values():
            if secret in redacted:
                redacted = redacted.replace(secret, "[REDACTED]")
        return redacted

    def to_safe_snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of configuration WITHOUT any secret values."""
        return {
            "domain": self.domain,
            "preset": self.preset,
            "use_bruteforce": self.use_bruteforce,
            "use_osint": self.use_osint,
            "use_shodan": self.use_shodan,
            "use_internetdb": self.use_internetdb,
            "use_nmap": self.use_nmap,
            "use_takeover": self.use_takeover,
            "use_takeover_http": self.use_takeover_http,
            "use_analyzer": self.use_analyzer,
            "verify_dns": self.verify_dns,
            "offline": self.offline,
            "wordlist": self.wordlist or "bundled:subdomains.txt",
            "resolvers": self.get_resolvers(),
            "max_concurrency": self.max_concurrency,
            "timeout": self.timeout,
            "top_ports": self.top_ports,
            "scope_file": self.scope_file,
            "confirm_authorized": self.confirm_authorized,
            "output_dir": self.output_dir,
            "output_formats": list(self.output_formats),
            "api_keys_configured": {
                "shodan": bool(self.shodan_key),
                "virustotal": bool(self.vt_key),
                "securitytrails": bool(self.st_key),
                "nvd": bool(self.nvd_key),
            },
        }
