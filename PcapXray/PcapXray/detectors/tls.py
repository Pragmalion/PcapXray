from scapy.layers.inet import IP, TCP
from scapy.packet import Raw


def detect(packets) -> list[dict]:
    findings = []
    seen = set()

    for pkt in packets:
        if not pkt.haslayer(IP) or not pkt.haslayer(TCP):
            continue
        tcp = pkt[TCP]
        if tcp.dport != 3389 and tcp.sport != 3389:
            continue
        if not tcp.payload:
            continue
        load = bytes(tcp.payload)
        if len(load) < 5:
            continue

        if load[0] == 0x16 and load[1] == 0x03:
            key = (pkt[IP].src, pkt[IP].dst)
            if key not in seen:
                seen.add(key)
                findings.append(
                    {
                        "type": "tls_rdp",
                        "severity": "medium",
                        "src": pkt[IP].src,
                        "dst": pkt[IP].dst,
                        "detail": f"TLS Client Hello on port 3389 (RDP) from {pkt[IP].src} to {pkt[IP].dst}",
                    }
                )

    return findings
