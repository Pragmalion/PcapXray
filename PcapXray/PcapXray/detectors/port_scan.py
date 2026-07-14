from collections import defaultdict
from scapy.layers.inet import IP, TCP


def detect(packets) -> list[dict]:
    hosts = defaultdict(lambda: defaultdict(set))
    time_range = defaultdict(lambda: [float("inf"), 0])

    for pkt in packets:
        if not pkt.haslayer(IP) or not pkt.haslayer(TCP):
            continue
        ip = pkt[IP]
        tcp = pkt[TCP]
        if tcp.flags & 0x02 and not tcp.flags & 0x10:
            src = ip.src
            dst = ip.dst
            hosts[src][dst].add(tcp.dport)
            ts = float(pkt.time)
            if ts < time_range[(src, dst)][0]:
                time_range[(src, dst)][0] = ts
            if ts > time_range[(src, dst)][1]:
                time_range[(src, dst)][1] = ts

    findings = []
    for src, targets in hosts.items():
        for dst, ports in targets.items():
            if len(ports) >= 10:
                elapsed = time_range[(src, dst)][1] - time_range[(src, dst)][0]
                findings.append(
                    {
                        "type": "port_scan",
                        "severity": "high",
                        "src": src,
                        "dst": dst,
                        "detail": f"{len(ports)} ports in {elapsed:.1f}s",
                        "ports": sorted(ports),
                    }
                )
    return findings
