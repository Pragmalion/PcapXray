from collections import defaultdict
from scapy.layers.inet import IP, TCP


def detect(packets) -> list[dict]:
    rst_to_target = defaultdict(lambda: defaultdict(int))

    for pkt in packets:
        if not pkt.haslayer(IP) or not pkt.haslayer(TCP):
            continue
        tcp = pkt[TCP]
        if not tcp.flags & 0x04:
            continue
        ip = pkt[IP]
        rst_to_target[(ip.dst, tcp.dport)][ip.src] += 1

    findings = []
    for (dst, dport), sources in rst_to_target.items():
        external = {s for s in sources if not s.startswith(("10.", "172.16.", "192.168."))}
        if len(external) >= 3 and dport == 443:
            total = sum(sources.values())
            findings.append(
                {
                    "type": "tcp_rst_flood",
                    "severity": "high",
                    "src": ", ".join(sorted(external)[:5]),
                    "dst": dst,
                    "detail": f"Mass TCP RST to {dst}:{dport} from {len(external)} external IPs ({total} packets) — connection reset attack",
                }
            )

    return findings
