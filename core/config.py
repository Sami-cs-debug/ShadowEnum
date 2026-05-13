"""
Configuration dataclass for ShadowEnum
"""
from dataclasses import dataclass, field
from typing import Optional, List


@dataclass
class Config:
    domain: str
    wordlist: str = "wordlists/subdomains.txt"
    resolvers_file: str = "wordlists/resolvers.txt"
    max_concurrency: int = 150
    timeout: float = 3.0

    # Modules
    use_osint: bool = False
    use_shodan: bool = False

    # API Keys
    shodan_key: Optional[str] = None
    vt_key: Optional[str] = None
    st_key: Optional[str] = None

    # Output
    output_dir: str = "output"
    silent: bool = False

    # Default public resolvers (fallback if file not found)
    default_resolvers: List[str] = field(default_factory=lambda: [
        "8.8.8.8",        # Google
        "8.8.4.4",        # Google secondary
        "1.1.1.1",        # Cloudflare
        "1.0.0.1",        # Cloudflare secondary
        "9.9.9.9",        # Quad9
        "208.67.222.222", # OpenDNS
        "208.67.220.220", # OpenDNS secondary
        "64.6.64.6",      # Verisign
        "84.200.69.80",   # DNS.Watch
        "8.26.56.26",     # Comodo
    ])

    def get_resolvers(self) -> List[str]:
        """Load resolvers from file or fall back to defaults."""
        try:
            with open(self.resolvers_file) as f:
                resolvers = [line.strip() for line in f if line.strip() and not line.startswith("#")]
            return resolvers if resolvers else self.default_resolvers
        except FileNotFoundError:
            return self.default_resolvers
