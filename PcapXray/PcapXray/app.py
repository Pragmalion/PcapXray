import tempfile
from pathlib import Path

from flask import Flask, render_template, request

from .parser import load_pcap
from .detectors import port_scan, brute_force, web_attack, dns, arp, icmp, ssh_scan, tls, icmp_tunnel, arp_spoof_mac, tcp_rst, ntp_ddos
from .knowledge import EXPLANATIONS
from .scorer import calculate as score
from .grouper import group
from .reporter import save_report

_HERE = Path(__file__).parent
app = Flask(
    __name__,
    template_folder=str(_HERE / "templates"),
    static_folder=str(_HERE / "static"),
    static_url_path="/static",
)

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


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "GET":
        return render_template("index.html", result=None)

    file = request.files.get("pcap")
    if not file or not file.filename:
        return render_template("index.html", error="Upload a .pcap file")

    tmp = tempfile.mkdtemp()
    pcap_path = Path(tmp) / file.filename
    file.save(str(pcap_path))

    try:
        packets = load_pcap(str(pcap_path))
    except Exception as e:
        return render_template("index.html", error=f"Failed to read pcap: {e}")

    findings = []
    for name, detector in DETECTORS:
        try:
            findings.extend(detector(packets))
        except Exception:
            pass

    summary = score(findings)

    groups = group(findings)

    return render_template(
        "index.html",
        result={
            "filename": file.filename,
            "packets": len(packets),
            "findings": findings,
            "groups": groups,
            "summary": summary,
            "knowledge": EXPLANATIONS,
        },
    )


if __name__ == "__main__":
    app.run(debug=True, port=5001)
