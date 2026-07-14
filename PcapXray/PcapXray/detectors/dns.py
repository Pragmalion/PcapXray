import math
import re
from collections import defaultdict
from scapy.layers.inet import IP
from scapy.layers.dns import DNS, DNSQR

EXFIL_THRESHOLD = 35
DGA_PATTERN = re.compile(r"^[a-z0-9]{15,}$")


def _entropy(s: str) -> float:
    if not s:
        return 0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    return -sum((c / len(s)) * math.log2(c / len(s)) for c in freq.values())


def detect(packets) -> list[dict]:
    findings = []
    seen_domains = defaultdict(int)

    for pkt in packets:
        if not pkt.haslayer(DNS) or not pkt.haslayer(DNSQR):
            continue
        qr = pkt[DNSQR]
        qname = qr.qname.decode(errors="replace").rstrip(".")
        src = pkt[IP].src
        dst = pkt[IP].dst
        qtype = qr.qtype

        labels = qname.split(".")
        subdomain = labels[0] if len(labels) >= 2 else ""

        if qtype == 10:
            findings.append(
                {
                    "type": "dns_null_type",
                    "severity": "high",
                    "src": src,
                    "dst": dst,
                    "detail": f"DNS NULL type query (qtype=10): {qname[:80]} — iodine tunnel",
                }
            )

        if len(subdomain) > EXFIL_THRESHOLD:
            findings.append(
                {
                    "type": "dns_exfil",
                    "severity": "medium",
                    "src": src,
                    "dst": dst,
                    "detail": f"DNS exfiltration: {qname[:80]}",
                }
            )

        if len(subdomain) >= 15 and DGA_PATTERN.match(subdomain):
            ent = _entropy(subdomain)
            if ent > 3.5:
                seen_domains[qname] += 1

    for domain, count in seen_domains.items():
        if count >= 2:
            findings.append(
                {
                    "type": "dns_dga",
                    "severity": "high",
                    "src": "multiple",
                    "dst": "multiple",
                    "detail": f"DGA detected: {count} DNS queries to random-like domain {domain[:60]} — possible C&C communication",
                }
            )

    return findings
