from collections import defaultdict
from scapy.layers.inet import IP, UDP


def detect(packets) -> list[dict]:
    ntp_requests = defaultdict(list)

    for pkt in packets:
        if not pkt.haslayer(IP) or not pkt.haslayer(UDP):
            continue
        udp = pkt[UDP]
        if udp.dport != 123:
            continue
        ts = float(pkt.time)
        ntp_requests[(pkt[IP].src, pkt[IP].dst)].append(ts)

    findings = []
    for (src, dst), timestamps in ntp_requests.items():
        if len(timestamps) >= 5:
            elapsed = timestamps[-1] - timestamps[0]
            rate = len(timestamps) / elapsed if elapsed > 0 else 0
            if rate > 0.5:
                findings.append(
                    {
                        "type": "ntp_ddos",
                        "severity": "high",
                        "src": src,
                        "dst": dst,
                        "detail": f"NTP amplification scan: {len(timestamps)} NTP requests in {elapsed:.0f}s ({rate:.1f} req/s) from {src}",
                    }
                )

    return findings
