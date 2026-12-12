#!/usr/bin/env python3
"""
ioc-extractor - Extract Indicators of Compromise (IOCs) from text.

Reads logs, emails, threat reports or any text file and pulls out:
  - URLs
  - IPv4 addresses
  - Domains
  - Email addresses
  - File hashes (MD5, SHA1, SHA256)

It understands "defanged" indicators commonly used in threat reports
(e.g. hxxp://evil[.]com, 10[.]0[.]0[.]1, user[at]mail[.]com) and can
output results as text, JSON or CSV.

Usage examples:
    python3 ioc_extractor.py report.txt
    python3 ioc_extractor.py email.eml --format json
    cat access.log | python3 ioc_extractor.py --public-only --format csv
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# 1. Refanging: turn "safe" defanged indicators back into their real form
#    so the regular expressions below can match them.
# ---------------------------------------------------------------------------
REFANG_RULES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"hxxp", re.IGNORECASE), "http"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[@\]|\[at\]|\(at\)", re.IGNORECASE), "@"),
]

# ---------------------------------------------------------------------------
# 2. Regular expressions for each IOC type
# ---------------------------------------------------------------------------
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'\)\]]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b"
)
# \b on both sides guarantees a 64-char SHA256 is never matched as an MD5.
HASH_RES = {
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
}

# Things that look like domains but are almost always file names.
FILE_EXTENSIONS = {
    "exe", "dll", "txt", "log", "pdf", "doc", "docx", "xls", "xlsx", "ppt",
    "pptx", "zip", "rar", "7z", "gz", "tar", "png", "jpg", "jpeg", "gif",
    "bmp", "svg", "py", "js", "ps1", "bat", "sh", "vbs", "html", "htm",
    "php", "css", "json", "xml", "csv", "eml", "msi", "iso", "bin", "dat",
    "tmp", "ini", "cfg", "conf", "yml", "yaml", "md", "lnk", "jar",
}

IOC_TYPES = ["url", "ipv4", "domain", "email", "md5", "sha1", "sha256"]


def refang(text: str) -> str:
    """Convert defanged indicators (hxxp, [.], [at]...) back to normal."""
    for pattern, replacement in REFANG_RULES:
        text = pattern.sub(replacement, text)
    return text


def defang(value: str) -> str:
    """Make an indicator safe to share (not clickable)."""
    value = re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE)
    value = value.replace("@", "[at]")
    return value.replace(".", "[.]")


def _is_valid_ipv4(candidate: str) -> bool:
    try:
        ipaddress.IPv4Address(candidate)
        return True
    except ipaddress.AddressValueError:
        return False


def _is_public_ipv4(candidate: str) -> bool:
    ip = ipaddress.IPv4Address(candidate)
    return ip.is_global


def extract_iocs(text: str, public_only: bool = False) -> dict[str, list[str]]:
    """Return a dict {ioc_type: sorted list of unique values}."""
    text = refang(text)
    found: dict[str, set[str]] = {t: set() for t in IOC_TYPES}

    for url in URL_RE.findall(text):
        found["url"].add(url.rstrip(".,;:!?"))

    for email in EMAIL_RE.findall(text):
        found["email"].add(email.lower())

    for ip in IPV4_RE.findall(text):
        if _is_valid_ipv4(ip) and (not public_only or _is_public_ipv4(ip)):
            found["ipv4"].add(ip)

    for domain in DOMAIN_RE.findall(text):
        domain = domain.lower()
        tld = domain.rsplit(".", 1)[-1]
        if tld in FILE_EXTENSIONS:
            continue
        found["domain"].add(domain)

    for hash_type, regex in HASH_RES.items():
        for value in regex.findall(text):
            found[hash_type].add(value.lower())

    return {t: sorted(values) for t, values in found.items() if values}


# ---------------------------------------------------------------------------
# 3. Output formatters
# ---------------------------------------------------------------------------
def to_text(iocs: dict[str, list[str]]) -> str:
    if not iocs:
        return "No IOCs found."
    lines = []
    for ioc_type in IOC_TYPES:
        if ioc_type in iocs:
            lines.append(f"[{ioc_type.upper()}] ({len(iocs[ioc_type])})")
            lines.extend(f"  {value}" for value in iocs[ioc_type])
    return "\n".join(lines)


def to_csv(iocs: dict[str, list[str]]) -> str:
    from io import StringIO

    buffer = StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["type", "value"])
    for ioc_type in IOC_TYPES:
        for value in iocs.get(ioc_type, []):
            writer.writerow([ioc_type, value])
    return buffer.getvalue()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Extract IOCs (URLs, IPs, domains, emails, hashes) from text."
    )
    parser.add_argument(
        "files", nargs="*", type=Path,
        help="Files to analyse. Reads from stdin if none are given.",
    )
    parser.add_argument(
        "-f", "--format", choices=["text", "json", "csv"], default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--public-only", action="store_true",
        help="Ignore private/reserved IP addresses (192.168.x.x, 10.x.x.x...).",
    )
    parser.add_argument(
        "--defang", action="store_true",
        help="Defang the output so it is safe to paste in reports or chats.",
    )
    args = parser.parse_args(argv)

    if args.files:
        text = ""
        for path in args.files:
            try:
                text += path.read_text(encoding="utf-8", errors="replace") + "\n"
            except OSError as error:
                print(f"Error reading {path}: {error}", file=sys.stderr)
                return 1
    else:
        text = sys.stdin.read()

    iocs = extract_iocs(text, public_only=args.public_only)

    if args.defang:
        iocs = {
            t: [defang(v) if t in ("url", "ipv4", "domain", "email") else v for v in values]
            for t, values in iocs.items()
        }

    if args.format == "json":
        print(json.dumps(iocs, indent=2))
    elif args.format == "csv":
        print(to_csv(iocs), end="")
    else:
        print(to_text(iocs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
