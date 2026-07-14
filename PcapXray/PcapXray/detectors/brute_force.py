from collections import defaultdict
from scapy.layers.inet import IP, TCP


BRUTE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP"}


def detect(packets) -> list[dict]:
    attempts = defaultdict(list)

    for pkt in packets:
        if not pkt.haslayer(IP) or not pkt.haslayer(TCP):
            continue
        tcp = pkt[TCP]
        dport = tcp.dport
        if dport not in BRUTE_PORTS:
            continue
        if tcp.flags & 0x10:
            continue
        if tcp.flags & 0x12:
            continue
        if tcp.flags & 0x14:
            attempts[(pkt[IP].src, pkt[IP].dst, dport)].append(float(pkt.time))

    findings = []
    for (src, dst, port), timestamps in attempts.items():
        if len(timestamps) >= 10:
            elapsed = timestamps[-1] - timestamps[0]
            findings.append(
                {
                    "type": "brute_force",
                    "severity": "high",
                    "src": src,
                    "dst": dst,
                    "detail": f"{len(timestamps)} RST packets to {BRUTE_PORTS[port]} (port {port}) in {elapsed:.1f}s",
                    "service": BRUTE_PORTS[port],
                }
            )
    return findings
