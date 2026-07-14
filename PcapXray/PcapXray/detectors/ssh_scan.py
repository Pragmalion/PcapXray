import re
from scapy.layers.inet import IP, TCP


def detect(packets) -> list[dict]:
    findings = []
    tracked = {}

    for pkt in packets:
        if not pkt.haslayer(IP) or not pkt.haslayer(TCP):
            continue
        tcp = pkt[TCP]
        if tcp.dport != 22 and tcp.sport != 22:
            continue
        if not tcp.payload:
            continue
        load = bytes(tcp.payload)
        src = pkt[IP].src
        dst = pkt[IP].dst

        if load.startswith(b"SSH-"):
            key = (src, dst)
            if key not in tracked:
                tracked[key] = {"banners": []}
            tracked[key]["banners"].append(load.decode(errors="replace").strip()[:80])

    for (src, dst), data in tracked.items():
        if len(data["banners"]) >= 3:
            findings.append(
                {
                    "type": "ssh_scan",
                    "severity": "high",
                    "src": src,
                    "dst": dst,
                    "detail": f"SSH banner scanning: {len(data['banners'])} SSH handshakes from {src} to {dst} — nmap --script ssh*",
                }
            )

    return findings
