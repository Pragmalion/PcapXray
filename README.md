# PcapXray

**PCAP Forensic Analysis Tool** — анализ дампов трафика с автоматической детекцией атак, скорингом и пояснениями.

## Features

- **Port Scan** — SYN-скан (nmap, masscan), определение количества портов
- **Brute Force** — множественные попытки подключения к SSH/FTP/RDP
- **Web Attacks** — SQLi, XSS, LFI в HTTP-запросах
- **DNS Anomalies** — exfiltration (длинные поддомены), NULL type (iodine), DGA (C&C)
- **ICMP Flood** — ping-лавина, аномальный трафик
- **ICMP Tunnel** — Hans/yhans, ICMP → UDP, туннелирование
- **ARP Spoofing** — ARP-ответы без запроса, один MAC — много IP
- **TCP RST Flood** — массовые сбросы соединений на HTTPS
- **NTP DDoS** — amplification scan
- **SSH Scan** — nmap --script ssh*
- **TLS/RDP** — Client Hello на порту 3389
- Скоринг с процентной уверенностью для каждой аномалии
- Группировка повторяющихся алертов
- Каждая находка с пояснением: что произошло и почему это подозрительно
- CLI + Web-интерфейс (Flask) с drag-and-drop

## Install

```bash
pip install -r requirements.txt
```

## CLI Usage

```bash
python -m PcapXray capture.pcap
python -m PcapXray capture.pcap --output ./reports
```

## Web Interface

```bash
python -m PcapXray.app
```

Открой `http://127.0.0.1:5001`

## Detectors

| Detector | Type | Severity |
|---|---|---|
| Port Scan | SYN >10 ports | high |
| Brute Force | RST to SSH/FTP/RDP | high |
| SQL Injection | UNION, OR 1=1, etc. | critical |
| XSS | `<script>`, onerror, etc. | high |
| LFI | ../, /etc/passwd, etc. | high |
| DNS Exfiltration | subdomain >35 chars | medium |
| DNS NULL Type | qtype=10 (iodine) | high |
| DNS DGA | random subdomain, entropy >3.5 | high |
| ARP Spoofing | unsolicited ARP reply | high |
| ARP MAC Clash | many IP → one MAC | high |
| ICMP Flood | >50 packets, <0.05s interval | high |
| ICMP Tunnel | yhans (Hans), large payload | high |
| ICMP → UDP | ICMP followed by UDP | high |
| ICMP Anomaly | spike + plateau pattern | medium |
| SSH Scan | multiple banners | high |
| TLS/RDP | TLS on port 3389 | medium |
| TCP RST Flood | RST from external IPs | high |
| NTP DDoS | frequent NTP requests | high |

## Project Structure

```
PcapXray/
├── PcapXray/
│   ├── __init__.py
│   ├── __main__.py
│   ├── app.py              # Flask web-интерфейс
│   ├── cli.py              # CLI точка входа
│   ├── parser.py           # Загрузка PCAP
│   ├── knowledge.py        # База знаний по атакам
│   ├── scorer.py           # Расчёт вероятности
│   ├── grouper.py          # Группировка алертов
│   ├── reporter.py         # HTML-отчёт
│   └── detectors/
│       ├── port_scan.py
│       ├── brute_force.py
│       ├── web_attack.py
│       ├── dns.py
│       ├── arp.py
│       ├── arp_spoof_mac.py
│       ├── icmp.py
│       ├── icmp_tunnel.py
│       ├── ssh_scan.py
│       ├── tls.py
│       ├── tcp_rst.py
│       └── ntp_ddos.py
├── requirements.txt
└── README.md
```
