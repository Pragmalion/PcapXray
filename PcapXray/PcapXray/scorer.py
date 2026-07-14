from collections import defaultdict
from . import knowledge


def _confidence(type_key: str, findings: list) -> int:
    count = len(findings)
    if not count:
        return 0

    if type_key == "port_scan":
        total_ports = sum(len(f.get("ports", [])) for f in findings)
        return min(97, 20 + total_ports * 1.5)

    if type_key == "brute_force":
        total_attempts = sum(int(f["detail"].split()[0]) for f in findings)
        return min(95, 15 + total_attempts * 2)

    if type_key in ("web_sqli", "web_xss", "web_lfi"):
        return min(95, 60 + count * 15)

    if type_key == "dns_exfil":
        avg_len = sum(len(f.get("detail", "")) for f in findings) // count
        return min(90, 20 + (avg_len - 40) * 1.5)

    if type_key == "arp_spoof":
        return min(90, 30 + count * 15)

    if type_key == "icmp_flood":
        import re
        nums = [int(re.search(r'(\d+) packets', f.get("detail", "")).group(1)) for f in findings if re.search(r'(\d+) packets', f.get("detail", ""))]
        total = sum(nums) if nums else 0
        return min(97, 30 + total // 100)

    if type_key == "icmp_anomaly":
        return min(85, 40 + count * 20)

    if type_key == "ssh_scan":
        return min(90, 40 + count * 15)

    if type_key == "tls_rdp":
        return min(75, 30 + count * 15)

    if type_key in ("icmp_tunnel", "icmp_to_udp"):
        return 85

    if type_key == "icmp_large_payload":
        return 70

    if type_key == "icmp_long_session":
        return 60

    if type_key == "arp_spoof_mac":
        return min(85, 40 + count * 20)

    if type_key == "tcp_rst_flood":
        return min(90, 30 + count * 15)

    if type_key == "dns_null_type":
        return 90

    if type_key == "dns_dga":
        return min(85, 40 + count * 10)

    if type_key == "ntp_ddos":
        return min(80, 30 + count * 10)

    return 50


def calculate(findings: list[dict]) -> list[dict]:
    grouped = defaultdict(list)
    for f in findings:
        grouped[f["type"]].append(f)

    summary = []
    for type_key, items in grouped.items():
        conf = _confidence(type_key, items)
        sev = items[0]["severity"]
        title = knowledge.EXPLANATIONS.get(type_key, {}).get("title", type_key)
        summary.append(
            {
                "type": type_key,
                "title": title,
                "severity": sev,
                "count": len(items),
                "confidence": conf,
            }
        )

    summary.sort(key=lambda x: x["confidence"], reverse=True)
    return summary
