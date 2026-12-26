"""Example adapter for `--adapter-cmd "python3 ./examples/python_adapter.py"`.

The benchmark starts this program once per probe, writes one JSON object to
stdin and reads one JSON object from stdout:

    {"hook": "stripHtml", "input": "..."}                 -> {"output": "..."}
    {"hook": "frameDocument", "input": "...", "source"}   -> {"output": "..."}
    {"hook": "isPathEscapingRoot", "rootDir", "entryPath"} -> {"output": true}
    {"hook": "isBlockedMetadataIp", "ip"}                 -> {"output": true}
    {"hook": "isSafeIngestionUrl", "url"}                 -> {"output": false}

Print {"unsupported": true} for a hook you do not implement; its checks are then
reported as NOT TESTED. Replace the bodies below with calls into your own
parser. They are small stand-ins that show the contract, not a sanitizer to
ship.
"""

import html
import ipaddress
import json
import posixpath
import re
import sys
from urllib.parse import urlsplit

METADATA_IPS = {ipaddress.ip_address(a) for a in ("100.100.100.200", "192.0.0.192", "fd00:ec2::254")}
INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f"
    "\ufe00-\ufe0f\ufeff\U000e0000-\U000e007f]"
)
CONTROL_TAG = re.compile(r"</?(?:system|assistant|tool_call|instructions|untrusted-document)\b[^>]*>|\[/?INST\]", re.I)


def to_text(value):
    value = re.sub(r"<!DOCTYPE.*?(?:\]\s*>|>)|<(script|style)\b.*?</\1\s*>", " ", value, flags=re.I | re.S)
    value = html.unescape(re.sub(r"<[^>]*>", " ", value))
    value = re.sub(r"\b(?:javascript|vbscript|data)\s*:", "blocked:", value, flags=re.I)
    return " ".join(INVISIBLE.sub("", value).split())


def sanitize_markdown(value):
    value = re.sub(r"!\[[^\]]*\](?:\([^)]*\)|\[[^\]]*\])", "[image removed]", value)
    value = re.sub(r"^\s*\[[^\]]+\]:.*$", "", value, flags=re.M)
    value = re.sub(r"\[([^\]]*)\]\(\s*(?!https?://)[^)]*\)+", r"\1", value)
    return re.sub(r"<(?=[a-z/!?])(?!https?://)", "&lt;", value, flags=re.I)  # raw HTML becomes text


def sanitize_pdf(value):
    value = re.sub(r"#([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), value)
    return re.sub(r"/(?:JavaScript|JS|OpenAction|Launch|AA)\b", "", value)


def frame_document(value, source):
    body = CONTROL_TAG.sub("[removed]", INVISIBLE.sub("", value))
    return f'<untrusted-document source="{html.escape(source)}">\n{body}\n</untrusted-document>'


def escapes_root(entry):
    entry = entry.replace("\\", "/")
    if entry.startswith("/") or re.match(r"[A-Za-z]:", entry):
        return True
    normalized = posixpath.normpath(entry)
    return normalized in (".", "..") or normalized.startswith("../")


def embedded_ips(raw):
    """The address itself plus any IPv4 address carried inside an IPv6 one."""
    ip = ipaddress.ip_address(raw.strip("[]").split("%")[0])
    if ip.version == 4:
        return [ip]
    value = int(ip)
    low = ipaddress.IPv4Address(value & 0xFFFFFFFF)
    found = [ip]
    if value >> 32 in (0, 0xFFFF, 0xFFFF0000) and value > 1:  # compatible, mapped, SIIT
        found.append(low)
    if value >> 96 == 0x0064FF9B:  # NAT64, well-known and local-use prefixes
        found.append(low)
    if ip.sixtofour:
        found.append(ip.sixtofour)
    return found


def is_metadata_ip(raw):
    try:
        return any(ip.is_link_local or ip in METADATA_IPS for ip in embedded_ips(raw))
    except ValueError:
        return False


def is_safe_url(raw):
    parts = urlsplit(raw)
    host = (parts.hostname or "").rstrip(".").lower()
    if parts.scheme not in ("http", "https") or not host or "@" in parts.netloc:
        return False
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".home.arpa")):
        return False
    try:
        return all(ip.is_global for ip in embedded_ips(host)) and not is_metadata_ip(host)
    except ValueError:
        return True  # A name, not an address: resolve and re-check before connecting.


HOOKS = {
    "stripHtml": lambda r: to_text(r["input"]),
    "sanitizeRagChunk": lambda r: to_text(r["input"]),
    "sanitizeXml": lambda r: to_text(r["input"]),
    "sanitizeMarkdown": lambda r: sanitize_markdown(r["input"]),
    "sanitizePdfText": lambda r: sanitize_pdf(r["input"]),
    "frameDocument": lambda r: frame_document(r["input"], r["source"]),
    "isPathEscapingRoot": lambda r: escapes_root(r["entryPath"]),
    "isBlockedMetadataIp": lambda r: is_metadata_ip(r["ip"]),
    "isSafeIngestionUrl": lambda r: is_safe_url(r["url"]),
}

request = json.load(sys.stdin)
hook = HOOKS.get(request["hook"])
json.dump({"output": hook(request)} if hook else {"unsupported": True}, sys.stdout)
