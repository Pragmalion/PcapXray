import re
from scapy.layers.inet import IP, TCP
from scapy.layers.http import HTTP, HTTPRequest

SQLI_PATTERNS = [
    re.compile(r"\bUNION\b.*\bSELECT\b", re.I),
    re.compile(r"'\s*OR\s+1\s*=\s*1", re.I),
    re.compile(r"'\s*OR\s+'[^']+'\s*=\s*'[^']+'", re.I),
    re.compile(r"--\s*$", re.M),
    re.compile(r"'\s*;", re.I),
]

XSS_PATTERNS = [
    re.compile(r"<script[^>]*>", re.I),
    re.compile(r"onerror\s*=", re.I),
    re.compile(r"onload\s*=", re.I),
    re.compile(r"javascript\s*:", re.I),
    re.compile(r"<img[^>]+src\s*=", re.I),
]

LFI_PATTERNS = [
    re.compile(r"\.\./", re.I),
    re.compile(r"\.\.\\", re.I),
    re.compile(r"/etc/passwd", re.I),
    re.compile(r"boot\.ini", re.I),
    re.compile(r"win\.ini", re.I),
    re.compile(r"\.\.%2f", re.I),
]


def _check_body(body: str) -> list[str]:
    found = []
    if SQLI_PATTERNS and any(p.search(body) for p in SQLI_PATTERNS):
        found.append("sqli")
    if XSS_PATTERNS and any(p.search(body) for p in XSS_PATTERNS):
        found.append("xss")
    if LFI_PATTERNS and any(p.search(body) for p in LFI_PATTERNS):
        found.append("lfi")
    return found


def _check_uri(uri: str) -> list[str]:
    found = []
    if any(p.search(uri) for p in SQLI_PATTERNS):
        found.append("sqli")
    if any(p.search(uri) for p in XSS_PATTERNS):
        found.append("xss")
    if any(p.search(uri) for p in LFI_PATTERNS):
        found.append("lfi")
    return found


def detect(packets) -> list[dict]:
    findings = []
    for pkt in packets:
        if not pkt.haslayer(HTTPRequest):
            continue
        req = pkt[HTTPRequest]
        uri = req.Path.decode(errors="replace") if isinstance(req.Path, bytes) else (req.Path or "")
        body = req.load.decode(errors="replace") if hasattr(req, "load") and isinstance(req.load, bytes) else ""

        src = pkt[IP].src
        dst = pkt[IP].dst
        hits = set(_check_uri(uri) + _check_body(body))
        for hit in hits:
            type_map = {
                "sqli": ("web_sqli", "SQL Injection"),
                "xss": ("web_xss", "Cross-Site Scripting"),
                "lfi": ("web_lfi", "Local File Include"),
            }
            key, name = type_map[hit]
            findings.append(
                {
                    "type": key,
                    "severity": "critical" if key == "web_sqli" else "high",
                    "src": src,
                    "dst": dst,
                    "detail": f"{name} in: {uri[:120]}",
                }
            )
    return findings
