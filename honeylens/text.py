"""Attacker commands as text (FR-TXT-01, FR-TXT-02)."""
import re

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


def categorise(command: str) -> str:
    return next((name for name, rule in _RULES if rule.search(command.strip())), "other")


def tokenise(command: str) -> list[str]:
    """Words of a command, lower-cased, with web addresses and long random strings made generic."""
    out = []
    for tok in _TOKEN.findall(command.lower()):
        if "://" in tok:
            tok = "<url>"
        elif len(tok) > 40:
            tok = "<blob>"
        if tok.strip("-./:~+"):
            out.append(tok)
    return out
