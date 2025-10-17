# utils/patterns.py
from scapy.layers.inet import TCP, IP
from scapy.layers.dns import DNS
from collections import defaultdict

def detect_port_scan(packets, port_threshold=20):
    """
    Return dict {src_ip: number_of_ports} for IPs that target many unique dst ports.
    """
    src_to_ports = defaultdict(set)
    for pkt in packets:
        if pkt.haslayer(IP) and pkt.haslayer(TCP):
            try:
                src = pkt[IP].src
                dport = pkt[TCP].dport
                # some packets may have non-int dport, ignore exceptions
                src_to_ports[src].add(int(dport))
            except Exception:
                continue
    suspicious = {ip: len(ports) for ip, ports in src_to_ports.items() if len(ports) > port_threshold}
    return suspicious

def detect_syn_flood(packets, syn_threshold=100, window_packets=1000):
    """
    Simple SYN flood heuristics: count SYNs without ACKs per src ip.
    """
    syn_count = defaultdict(int)
    acked = set()
    count = 0
    for pkt in packets:
        if pkt.haslayer(TCP):
            flags = pkt[TCP].flags
            if flags == 0x02:  # SYN
                try:
                    syn_count[pkt[0][1].src] += 1
                except Exception:
                    continue
        count += 1
        if count > window_packets:
            break

    return {ip: c for ip, c in syn_count.items() if c >= syn_threshold}

def detect_dns_tunneling(packets, length_threshold=50):
    """
    Flag DNS queries with unusually long qname length (simple heuristic).
    """
    suspicious = []
    for pkt in packets:
        if pkt.haslayer(DNS) and pkt[DNS].qd is not None:
            try:
                qname = pkt[DNS].qd.qname.decode() if isinstance(pkt[DNS].qd.qname, bytes) else str(pkt[DNS].qd.qname)
                if len(qname) > length_threshold:
                    suspicious.append(qname)
            except Exception:
                continue
    return suspicious