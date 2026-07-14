from collections import defaultdict
from scapy.layers.inet import IP, ICMP


def detect(packets) -> list[dict]:
    timestamps = []
    src_ips = defaultdict(int)

    for pkt in packets:
        if not pkt.haslayer(IP) or not pkt.haslayer(ICMP):
            continue
        timestamps.append(float(pkt.time))
        src_ips[pkt[IP].src] += 1

    if len(timestamps) < 50:
        return []

    total = len(timestamps)
    elapsed = timestamps[-1] - timestamps[0]
    rate = total / elapsed if elapsed > 0 else 0

    intervals = []
    for i in range(1, len(timestamps)):
        intervals.append(timestamps[i] - timestamps[i - 1])
    avg_interval = sum(intervals) / len(intervals) if intervals else 999

    findings = []

    if rate > 50 and avg_interval < 0.05:
        findings.append(
            {
                "type": "icmp_flood",
                "severity": "high",
                "src": ", ".join(sorted(src_ips, key=src_ips.get, reverse=True)[:5]),
                "dst": "multiple targets",
                "detail": f"ICMP flood: {total} packets in {elapsed:.1f}s ({rate:.0f} pps), avg interval {avg_interval:.3f}s, sources: {len(src_ips)}",
            }
        )

    mid = total // 2
    first_half = timestamps[:mid]
    second_half = timestamps[mid:]
    rate1 = mid / (first_half[-1] - first_half[0]) if len(first_half) > 1 and (first_half[-1] - first_half[0]) > 0 else 0
    rate2 = (total - mid) / (second_half[-1] - second_half[0]) if len(second_half) > 1 and (second_half[-1] - second_half[0]) > 0 else 0

    if rate1 > 100 and rate2 < rate1 * 0.3:
        findings.append(
            {
                "type": "icmp_anomaly",
                "severity": "medium",
                "src": ", ".join(sorted(src_ips, key=src_ips.get, reverse=True)[:3]),
                "dst": "multiple targets",
                "detail": f"ICMP traffic anomaly: spike ({rate1:.0f} pps) then plateau ({rate2:.0f} pps) — possible ICMP flood",
            }
        )

    return findings
