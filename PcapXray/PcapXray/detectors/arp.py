from scapy.layers.l2 import ARP


def detect(packets) -> list[dict]:
    request_map = {}
    findings = []

    for pkt in packets:
        if not pkt.haslayer(ARP):
            continue
        arp = pkt[ARP]
        if arp.op == 1:
            request_map[arp.psrc] = True
        elif arp.op == 2 and arp.psrc not in request_map:
            findings.append(
                {
                    "type": "arp_spoof",
                    "severity": "high",
                    "src": arp.psrc,
                    "dst": arp.pdst,
                    "detail": f"ARP reply without request from {arp.psrc} → {arp.pdst}",
                }
            )
    return findings
