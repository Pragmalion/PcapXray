from scapy.utils import rdpcap


def load_pcap(path: str) -> list:
    return rdpcap(path)
