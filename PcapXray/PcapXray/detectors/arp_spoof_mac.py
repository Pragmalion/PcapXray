from scapy.layers.l2 import ARP
from scapy.layers.inet import IP


def detect(packets) -> list[dict]:
    ip_to_mac = {}
    mac_to_ips = {}

    for pkt in packets:
        if not pkt.haslayer(ARP):
            continue
        arp = pkt[ARP]
        if arp.op != 2:
            continue
        mac = arp.hwsrc
        ip = arp.psrc

        if ip not in ip_to_mac:
            ip_to_mac[ip] = mac
        elif ip_to_mac[ip] != mac:
            continue

        if mac not in mac_to_ips:
            mac_to_ips[mac] = set()
        mac_to_ips[mac].add(ip)

    findings = []
    for mac, ips in mac_to_ips.items():
        if len(ips) >= 2:
            findings.append(
                {
                    "type": "arp_spoof_mac",
                    "severity": "high",
                    "src": ", ".join(sorted(ips)[:5]),
                    "dst": mac,
                    "detail": f"Multiple IPs ({', '.join(sorted(ips)[:5])}) → single MAC ({mac}) — ARP spoofing / MITM",
                }
            )

    return findings
