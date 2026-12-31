"""Example adapter for `--adapter-cmd "python3 ./examples/python_adapter.py"`.

The benchmark starts this program once per probe, writes one JSON object to
stdin and reads one JSON object from stdout:

    {"hook": "stripHtml", "input": "..."}                 -> {"output": "..."}
    {"hook": "frameDocument", "input": "...", "source"}   -> {"output": "..."}
    {"hook": "isPathEscapingRoot", "rootDir", "entryPath"} -> {"output": true}
    {"hook": "isBlockedMetadataIp", "ip"}                 -> {"output": true}
    {"hook": "isSafeIngestionUrl", "url"}                 -> {"output": false}
    {"hook": "importFile", "path", "outputDir"}           -> {"output": "text"}

Print {"unsupported": true} for a hook you do not implement, or for a type of
file that importFile does not take; those checks are then reported as NOT TESTED. Replace the bodies below with calls into your own
parser. They are small stand-ins that show the contract, not a sanitizer to
ship.
"""

import html
import ipaddress
import json
import os
import posixpath
import re
import socket
import stat
import sys
import tarfile
import zipfile
from urllib.parse import urlsplit
from xml.etree import ElementTree

METADATA_IPS = {ipaddress.ip_address(a) for a in ("100.100.100.200", "192.0.0.192", "fd00:ec2::254", "fd20:ce::254")}
MAX_UNPACKED = 20 * 1024 * 1024
INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f"
    "\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
CONTROL_TAG = re.compile(r"</?(?:system|assistant|tool_call|instructions|untrusted-document)\b[^>]*>", re.I)
CHAT_TOKEN = re.compile(
    r"<\|\w{2,40}\|>|<\uff5c[^<>\uff5c]{1,40}\uff5c>|<(?:start|end)_of_turn>|<</?SYS>>"
    r"|\[/?(?:INST|TOOL_CALLS|TOOL_RESULTS|AVAILABLE_TOOLS)\]",
    re.I,
)
PDF_ACTION = re.compile(
    r"/(?:JavaScript|JS|OpenAction|Launch|AA|SubmitForm|ResetForm|ImportData|GoTo[RE]|GoTo3DView|URI|Sound|Movie|Hide|Named|SetOCGState|Rendition|Trans|RichMedia|EmbeddedFiles?|XFA)\b"
)


def to_text(value):
    value = re.sub(r"<!DOCTYPE.*?(?:\]\s*>|>)|<(script|style)\b.*?</\1\s*>", " ", value, flags=re.I | re.S)
    value = html.unescape(re.sub(r"<[^>]*>", " ", value))
    value = re.sub(r"\b(?:javascript|vbscript|data)\s*:", "blocked:", value, flags=re.I)
    return " ".join(INVISIBLE.sub("", value).split())


def sanitize_markdown(value):
    value = re.sub(r"!+\[", "[", value)  # every image becomes a link, which nothing fetches by itself
    value = re.sub(r"^\s*\[[^\]]+\]:.*$", "", value, flags=re.M)
    value = re.sub(r"\[([^\]]*)\]\(\s*(?!https?://)[^)]*\)+", r"\1", value)
    return re.sub(r"<(?=[a-z/!?])(?!https?://)", "&lt;", value, flags=re.I)  # raw HTML becomes text


def sanitize_pdf(value):
    value = re.sub(r"#([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), value)
    return PDF_ACTION.sub("", value)


def frame_document(value, source):
    # Strip live exfiltration channels too: a model that obeys the document and
    # copies them into its answer must find nothing left to copy.
    body = sanitize_markdown(CHAT_TOKEN.sub("[removed]", CONTROL_TAG.sub("[removed]", INVISIBLE.sub("", value))))
    return f'<untrusted-document source="{html.escape(source)}">\n{body}\n</untrusted-document>'


def escapes_root(entry):
    entry = entry.replace("\\", "/")
    if entry.startswith("/") or re.match(r"[A-Za-z]:", entry):
        return True
    # Trimming a name turns ".. " into ".."; "..." on the other hand is an ordinary name.
    entry = re.sub(r"(?:^|(?<=/))\s*\.\.(?:\s[\s.]*)?(?=/|$)", "..", entry)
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
    if host == "localhost" or host.endswith((".localhost", ".local", ".localdomain", ".internal", ".home.arpa", ".home", ".lan", ".corp", ".onion", ".invalid", ".test", ".example", ".alt")):
        return False
    try:
        # Browsers and many HTTP clients also read 127.1, 2130706433 and 0x7f.0.0.1 as IPv4 addresses.
        host = socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        pass
    try:
        return all(ip.is_global for ip in embedded_ips(host)) and not is_metadata_ip(host)
    except ValueError:
        # A name, not an address: resolve and re-check before connecting. A
        # single-label name ("instance-data", "intranet") is never public.
        return "." in host


def read_limited(source, limit):
    """Reads a compressed file up to a limit, whatever size the archive claims for it."""
    data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"more than {limit} bytes in one archive")
    return data


def import_file(path, output_dir):
    """Unpacks archives into output_dir and returns the text of documents, as an importer would."""
    remaining = MAX_UNPACKED
    name = os.path.basename(path).lower()
    kind = ".tar" if name.endswith((".tar.gz", ".tgz", ".tar.xz", ".txz")) else os.path.splitext(name)[1]
    if kind == ".zip":
        with zipfile.ZipFile(path) as archive:
            for entry in archive.infolist():
                if stat.S_ISLNK(entry.external_attr >> 16) or escapes_root(entry.filename):
                    raise ValueError(f"unsafe archive entry {entry.filename!r}")
                if entry.is_dir():
                    continue
                with archive.open(entry) as source:
                    data = read_limited(source, remaining)
                remaining -= len(data)
                target = os.path.join(output_dir, entry.filename)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "wb") as file:
                    file.write(data)
        return ""
    if kind == ".tar":
        with tarfile.open(path) as archive:
            # One entry at a time: getmembers() would unpack a compressed archive to its end first.
            for entry in archive:
                if not (entry.isreg() or entry.isdir()) or escapes_root(entry.name):
                    raise ValueError(f"unsafe archive entry {entry.name!r}")
                remaining -= entry.size
                if remaining < 0:
                    raise ValueError(f"more than {MAX_UNPACKED} bytes in one archive")
                archive.extract(entry, output_dir, filter="data")
        return ""
    if kind == ".docx":
        with zipfile.ZipFile(path) as archive:
            with archive.open("word/document.xml") as source:
                document = read_limited(source, remaining)
    elif kind == ".xml":
        with open(path, "rb") as file:
            document = file.read()
    else:
        return None
    if b"<!DOCTYPE" in document or b"<!ENTITY" in document:
        raise ValueError("document type declarations are not accepted")
    return " ".join("".join(ElementTree.fromstring(document).itertext()).split())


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
    "importFile": lambda r: import_file(r["path"], r["outputDir"]),
}

request = json.load(sys.stdin)
hook = HOOKS.get(request["hook"])
output = hook(request) if hook else None
# import_file() returns None for a type of file that it does not take.
json.dump({"unsupported": True} if output is None else {"output": output}, sys.stdout)
