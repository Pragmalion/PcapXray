import argparse
import sys
from pathlib import Path

from .parser import load_pcap
from .detectors import port_scan, brute_force, web_attack, dns, arp, icmp, ssh_scan, tls, icmp_tunnel, arp_spoof_mac, tcp_rst, ntp_ddos
from .scorer import calculate as score
from .grouper import group as _group
from .reporter import save_report


DETECTORS = [
    ("Port Scan", port_scan.detect),
    ("Brute Force", brute_force.detect),
    ("Web Attack", web_attack.detect),
    ("DNS Anomaly", dns.detect),
    ("ARP Spoofing", arp.detect),
    ("ICMP Analysis", icmp.detect),
    ("SSH Scan", ssh_scan.detect),
    ("TLS/RDP", tls.detect),
    ("ICMP Tunnel", icmp_tunnel.detect),
    ("ARP MAC Spoofing", arp_spoof_mac.detect),
    ("TCP RST Flood", tcp_rst.detect),
    ("NTP DDoS", ntp_ddos.detect),
]


def main():
    parser = argparse.ArgumentParser(
        description="PcapXray — PCAP forensic analysis tool"
    )
    parser.add_argument("pcap", help="Path to .pcap or .pcapng file")
    parser.add_argument("--output", "-o", default=".", help="Output directory for report")
    args = parser.parse_args()

    pcap_path = Path(args.pcap)
    if not pcap_path.exists():
        print(f"Error: file not found: {pcap_path}")
        sys.exit(1)

    print(f"[+] Loading {pcap_path} ...")
    packets = load_pcap(str(pcap_path))
    print(f"    {len(packets)} packets loaded")

    findings = []
    for name, detector in DETECTORS:
        print(f"[+] Running {name} ...")
        try:
            result = detector(packets)
            findings.extend(result)
            print(f"    {len(result)} finding(s)")
        except Exception as e:
            print(f"    Error: {e}")

    summary = score(findings)
    if summary:
        print(f"\n[+] Threat Summary:")
        for s in summary:
            bar = "█" * (s["confidence"] // 10) + "░" * (10 - s["confidence"] // 10)
            print(f"    {bar} {s['confidence']:3d}%  {s['title']} ({s['count']} event(s))")

    groups = _group(findings)
    if groups:
        print(f"\n[+] Findings:")
        for g in groups:
            print(f"    {g['count']}×  {g['src']} → {g['dst']}  [{g['severity']}]")

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = save_report(str(output_dir), len(packets), findings, summary, groups, pcap_path.name)

    print(f"\n[+] Done! {len(findings)} total finding(s)")
    print(f"    Report: {report_path}")
