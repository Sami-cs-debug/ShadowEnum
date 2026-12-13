"""Regression tests: real Nmap XML has a DOCTYPE; hostile XML must still be refused."""
import pytest

from shadowenum.modules import nmap_scanner

REAL = b'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n<nmaprun scanner="nmap"><host><address addr="127.0.0.1" addrtype="ipv4"/></host></nmaprun>'
XXE = b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun>&x;</nmaprun>'
OTHER = b'<?xml version="1.0"?><!DOCTYPE evil SYSTEM "http://evil/x.dtd"><nmaprun/>'

def test_forbidden_regex_allows_real_header():
    assert not nmap_scanner._FORBIDDEN_XML_DECL_RE.search(REAL)

@pytest.mark.parametrize("data", [XXE, OTHER])
def test_forbidden_regex_blocks_hostile_xml(data):
    assert nmap_scanner._FORBIDDEN_XML_DECL_RE.search(data)
