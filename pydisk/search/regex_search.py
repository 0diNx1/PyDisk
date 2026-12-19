"""Indicator regexes (IPv4/IPv6, domains, URLs, e-mail) and default suspicious keyword list."""
from __future__ import annotations

import ipaddress
import re
from typing import Iterator

IPV4 = re.compile(rb"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
URL = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,512}")
EMAIL = re.compile(rb"[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}")
DOMAIN = re.compile(rb"(?<![A-Za-z0-9@.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:com|net|org|info|biz|io|ru|cn|xyz|top|onion|tk|cc|co|us|uk|de|fr|su|me|ly|to|ws|pw|club|site|online|shop)(?![A-Za-z0-9-])", re.I)
IPV6 = re.compile(rb"(?<![:\w])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![:\w])")
DEFAULT_KEYWORDS = ["password", "credential", "powershell", "mimikatz", "rundll32", "schtasks", "cmd.exe", "malware", "ransomware"]
PATTERNS = {"ipv4": IPV4, "url": URL, "email": EMAIL, "domain": DOMAIN, "ipv6": IPV6}
_PRIVATE_OK = True


def valid_ip(b: bytes) -> bool:
    try:
        ipaddress.ip_address(b.decode())
        return True
    except ValueError:
        return False


def extract(kind: str, data: bytes) -> Iterator[tuple[int, str]]:
    """Yield (offset, text) of validated indicators of *kind* in *data*."""
    for m in PATTERNS[kind].finditer(data):
        t = m.group().decode("ascii", "replace")
        if kind in ("ipv4", "ipv6") and not valid_ip(m.group()):
            continue
        yield m.start(), t
