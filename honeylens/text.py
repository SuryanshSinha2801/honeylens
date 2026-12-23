"""Attacker commands as text (FR-TXT-01, FR-TXT-02), and making attacker text safe to show."""
import ipaddress
import re

import pandas as pd

# The first matching rule wins, so the most specific come first.
CATEGORIES = [
    ("mining", r"xmrig|minerd|cpuminer|stratum\+|monero|nanopool"),
    ("persistence", r"authorized_keys|\.ssh\b|crontab|systemctl enable|rc\.local|chattr|useradd|(?<!/etc/)\bpasswd\b|chpasswd"),
    ("download", r"\b(wget|curl|tftp|ftpget|scp|sftp)\b|^chmod \+x|^\./|^cd /tmp"),
    ("cleanup", r"history -c|HISTFILE|/var/log|\brm -rf?\b"),
    # IoT bots type these to escape a router's limited menu into a real shell.
    ("shell access", r"^(enable|system|shell|sh|linuxshell|start)$|/bin/busybox"),
    ("reconnaissance", r"\b(uname|whoami|lscpu|nproc|free|df|ifconfig|hostname|ls|id|w|top|ps|uptime)\b|/proc/|/etc/(passwd|issue|os-release)"),
]
_RULES = [(name, re.compile(pattern, re.IGNORECASE)) for name, pattern in CATEGORIES]
_TOKEN = re.compile(r"[A-Za-z0-9_./+:~-]+")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
# The same address written as one number, as in http://3232235777/
_IP_NUMBER = re.compile(r"(?<=://)(?:0x[0-9a-f]{8}|\d{8,10})(?=[:/\s]|$)", re.IGNORECASE)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def mask_ips(value: str) -> str:
    """Replace IP addresses inside attacker text, such as the server in a wget command (NFR-LEG-01)."""
    value = _IP_NUMBER.sub("[ip]", _IPV4.sub("[ip]", value))
    return _IPV6.sub(lambda m: "[ip]" if len(m[0]) > 2 and _is_ip(m[0]) else m[0], value)


def safe(value, limit: int = 300) -> str:
    """Attacker text for display: no IPs, no invisible or direction-changing characters, no endless strings."""
    value = "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in mask_ips(str(value)))
    return value if len(value) <= limit else value[:limit] + "..."


def safe_counts(counts: pd.Series, limit: int = 60) -> pd.Series:
    """Counts of attacker text with safe labels. Values that look the same once made safe are added together."""
    return counts.groupby([safe(v, limit) for v in counts.index], sort=False).sum().sort_values(ascending=False, kind="stable")


def categorise(command: str) -> str:
    return next((name for name, rule in _RULES if rule.search(command.strip())), "other")


def tokenise(command: str) -> list[str]:
    """Words of a command, lower-cased, with web addresses and long random strings made generic."""
    out = []
    for tok in _TOKEN.findall(command.lower()):
        if "://" in tok:
            tok = "<url>"
        elif "[ip]" in mask_ips(tok):
            tok = "<ip>"
        elif len(tok) > 40:
            tok = "<blob>"
        if tok.strip("-./:~+"):
            out.append(tok)
    return out
