"""Check the project for security problems. Run it before every commit and push:

    python security_check.py

Needs the tools in requirements-dev.txt. Exits with an error if anything needs attention.
Only package names and versions leave the laptop (to PyPI's vulnerability database).
"""
import ipaddress
import json
import re
import subprocess
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# Known vulnerabilities that were read and do not affect this project. Review them again when a fix comes out.
ACCEPTED = {
    "PYSEC-2024-117": "D-Tale: the GitHub advisory covers versions up to 3.10.0 only, and notebook 05 opens it on 127.0.0.1",
    "CVE-2026-137940": "Pillow: crash in ImageMath division, which this project never calls. No fixed version yet",
    "PYSEC-2026-3447": "setuptools: only affects building packages on macOS. The fix removes a module ydata-profiling needs",
    "GHSA-xmj3-9gf7-h52w": "setuptools: only affects its old wheel installer, which pip does not use. Same reason for not updating",
}
NEVER_COMMIT = re.compile(r"^(data|outputs|\.venv)/|(^|/)\.env$|\.(mmdb|db|sqlite3?|pem|key|ppk|exe|dll|elf|so)$|(^|/)id_(rsa|ed25519)|cowrie\.json")
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")


def tool(module: str, *args: str) -> subprocess.CompletedProcess:
    return run(sys.executable, "-m", module, *args)


def files() -> list[str]:
    """Everything Git tracks or would add."""
    r = run("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if r.returncode:
        raise RuntimeError(r.stderr.strip())
    return [f for f in r.stdout.split("\0") if f and (ROOT / f).is_file()]


def _audit(*args: str) -> list[str]:
    r = tool("pip_audit", "--format", "json", "--progress-spinner", "off", *args)
    try:
        packages = json.loads(r.stdout)["dependencies"]
    except (ValueError, KeyError):
        raise RuntimeError(f"pip-audit did not run: {r.stderr.strip()[-300:]}") from None
    return sorted({f"{p['name']} {p['version']}: {v['id']} (fixed in {', '.join(v['fix_versions']) or 'no version yet'})"
                   for p in packages for v in p.get("vulns", []) if not ACCEPTED.keys() & {v["id"], *v["aliases"]}})


def installed_packages() -> list[str]:
    return _audit()


def locked_packages() -> list[str]:
    return _audit("--disable-pip", "--require-hashes", "-r", "requirements.lock")


def code() -> list[str]:
    r = tool("bandit", "-q", "-f", "json", "-r", "honeylens", "app.py", "run_pipeline.py", "create_db.py")
    try:
        found = json.loads(r.stdout)
    except ValueError:
        raise RuntimeError(f"bandit did not run: {r.stderr.strip()[-300:]}") from None
    return [f"{x['filename']}:{x['line_number']}: {x['issue_text']}" for x in found["results"]] + [str(e) for e in found["errors"]]


def secret_patterns() -> list[str]:
    # The two entropy checks flag every chart stored in a notebook, so they are off. own_secrets() covers our own keys.
    r = tool("detect_secrets", "scan", "--disable-plugin", "Base64HighEntropyString", "--disable-plugin", "HexHighEntropyString",
             "--exclude-files", r"^tests[\\/]", *files())
    try:
        found = json.loads(r.stdout)["results"]
    except (ValueError, KeyError):
        raise RuntimeError(f"detect-secrets did not run: {r.stderr.strip()[-300:]}") from None
    return [f"{f}:{x['line_number']}: {x['type']}" for f, hits in found.items() for x in hits]


def _published(skip: str = "") -> dict[str, str]:
    """Current files plus everything ever committed: deleting a file does not remove it from Git's history."""
    texts = {f: (ROOT / f).read_text(encoding="utf-8", errors="replace") for f in files() if f != skip}
    r = run("git", "log", "--all", "-p", "--text", "--format=%B", "--", ".", *([f":(exclude){skip}"] if skip else []))
    if r.returncode:
        raise RuntimeError(r.stderr.strip())
    return {**texts, "Git history": r.stdout}


def own_secrets() -> list[str]:
    """Our real API keys and IP salt must not appear in anything Git holds. Reports the name, never the value."""
    secrets = {}
    if (ROOT / ".env").exists():
        for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
            name, _, value = line.partition("=")
            if name.strip().endswith("_KEY"):
                secrets[name.strip()] = value.strip().strip("\"'")
    if (ROOT / "data" / "ip_salt.txt").exists():
        secrets["IP salt"] = (ROOT / "data" / "ip_salt.txt").read_text(encoding="utf-8").strip()
    return [f"{where}: contains {name}" for where, content in _published().items() for name, value in secrets.items()
            if len(value) >= 8 and value in content]


def attacker_ips() -> list[str]:
    """No public IP address in anything Git holds (NFR-LEG-01). requirements.lock is skipped: its version numbers can look like IPs."""
    out = []
    for where, content in _published(skip="requirements.lock").items():
        for ip in sorted(set(IPV4.findall(content))):
            try:
                if ipaddress.ip_address(ip).is_global:
                    out.append(f"{where}: {ip}")
            except ValueError:
                pass
    return out


def private_files() -> list[str]:
    r = run("git", "log", "--all", "--name-only", "--format=")
    return [f"{f}: must stay out of Git" for f in sorted({*files(), *r.stdout.splitlines()}) if NEVER_COMMIT.search(f)]


def dashboard_is_local() -> list[str]:
    server = tomllib.loads((ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8")).get("server", {})
    out = [] if server.get("address") in ("localhost", "127.0.0.1") else ["server.address must be localhost"]
    return out + [f"server.{k} must stay on" for k in ("enableCORS", "enableXsrfProtection") if server.get(k) is False]


CHECKS = [installed_packages, locked_packages, code, secret_patterns, own_secrets, attacker_ips, private_files, dashboard_is_local]


def attempt(check) -> list[str]:
    try:
        return check()
    except Exception as e:  # a check that could not run must never look like a pass
        return [f"COULD NOT RUN: {e}"]


if __name__ == "__main__":
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(attempt, CHECKS))
    for check, problems in zip(CHECKS, results):
        print(f"{'FAIL' if problems else 'ok':5}{check.__name__.replace('_', ' ')}")
        for p in problems:
            print(f"       {p}")
    print("\nAccepted after review:")
    for name, reason in ACCEPTED.items():
        print(f"  {name}: {reason}")
    sys.exit(any(results))
