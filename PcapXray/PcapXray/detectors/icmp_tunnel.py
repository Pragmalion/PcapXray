from collections import defaultdict
from scapy.layers.inet import IP, ICMP, UDP
from scapy.packet import Raw


def detect(packets) -> list[dict]:
    findings = []
    icmp_large = []
    icmp_by_id = defaultdict(list)
    icmp_sessions = defaultdict(list)
    yhans_found = set()
    udp_after_icmp = set()

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        ip = pkt[IP]
        src, dst = ip.src, ip.dst

        if pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            ts = float(pkt.time)
            ident = getattr(icmp, "id", 0)

            if pkt.haslayer(Raw):
                payload = bytes(pkt[Raw])
                if len(payload) > 100:
                    icmp_large.append((src, dst, len(payload), ts))

                if b"yhans" in payload.lower():
                    key = (src, dst)
                    if key not in yhans_found:
                        yhans_found.add(key)
                        findings.append(
                            {
                                "type": "icmp_tunnel",
                                "severity": "high",
                                "src": src,
                                "dst": dst,
                                "detail": f"ICMP tunnel (Hans) detected: 'yhans' in ICMP payload from {src} to {dst}",
                            }
                        )

            icmp_by_id[ident].append(ts)
            icmp_sessions[(src, dst, ident)].append(ts)

        if pkt.haslayer(UDP) and pkt.haslayer(Raw):
            for key in list(icmp_sessions.keys()):
                ip_src, ip_dst, _ = key
                if src == ip_dst or dst == ip_src:
                    udp_after_icmp.add(key)

    if icmp_large:
        srcs = set(s for s, _, _, _ in icmp_large)
        d, _, _, _ = icmp_large[0]
        total = len(icmp_large)
        findings.append(
            {
                "type": "icmp_large_payload",
                "severity": "medium",
                "src": ", ".join(sorted(srcs)[:3]),
                "dst": d,
                "detail": f"{total} ICMP packets with payload > 100 bytes — possible data tunneling",
            }
        )

    for ident, timestamps in icmp_by_id.items():
        if len(timestamps) >= 20:
            elapsed = timestamps[-1] - timestamps[0]
            if elapsed > 30:
                findings.append(
                    {
                        "type": "icmp_long_session",
                        "severity": "medium",
                        "src": "multiple",
                        "dst": "multiple",
                        "detail": f"Long ICMP session (ID={hex(ident)}): {len(timestamps)} packets over {elapsed:.0f}s — sustained tunnel",
                    }
                )

    for key in udp_after_icmp:
        ip_src, ip_dst, ident = key
        findings.append(
            {
                "type": "icmp_to_udp",
                "severity": "high",
                "src": ip_src,
                "dst": ip_dst,
                "detail": f"ICMP tunnel (ID={hex(ident)}) followed by UDP traffic — tunnel activated, proxied traffic detected",
            }
        )

    return findings
