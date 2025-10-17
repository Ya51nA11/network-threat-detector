# analyzer.py
import sys
import os
from scapy.all import rdpcap, conf
from utils.patterns import detect_port_scan, detect_dns_tunneling, detect_syn_flood
from datetime import datetime

def read_pcap(path):
    # scapy rdpcap will read pcap and return a PacketList
    return rdpcap(path)

def generate_report(results, output_path="reports/analysis_report.txt"):
    now = datetime.utcnow().isoformat() + "Z"
    lines = [f"Network Threat Detector Report - {now}", "="*60, ""]
    for k, v in results.items():
        if k == "port_scans":
            lines.append("Potential Port Scans:")
            if v:
                for ip, count in v.items():
                    lines.append(f" - {ip} targeted {count} unique destination ports")
            else:
                lines.append(" - None detected")
            lines.append("")
        elif k == "syn_floods":
            lines.append("Potential SYN Floods:")
            if v:
                for ip, count in v.items():
                    lines.append(f" - {ip} sent {count} SYNs")
            else:
                lines.append(" - None detected")
            lines.append("")
        elif k == "dns_tunneling":
            lines.append("Suspicious DNS Queries (possible tunneling):")
            if v:
                for q in v:
                    lines.append(f" - {q}")
            else:
                lines.append(" - None detected")
            lines.append("")

    # Write file
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"[+] Report written to {output_path}")

def main(pcap_path):
    if not os.path.exists(pcap_path):
        print(f"[!] PCAP file not found: {pcap_path}")
        return

    print(f"[*] Reading {pcap_path} (this may take a few seconds)...")
    packets = read_pcap(pcap_path)
    print(f"[*] Packets loaded: {len(packets)}")

    results = {}
    results["port_scans"] = detect_port_scan(packets, port_threshold=20)
    results["syn_floods"] = detect_syn_flood(packets, syn_threshold=100, window_packets=2000)
    results["dns_tunneling"] = detect_dns_tunneling(packets, length_threshold=50)

    # print short summary
    if results["port_scans"]:
        print("[!} Potential port scan(s) detected:")
        for ip, count in results["port_scans"].items():
            print(f" - {ip} targeted {count} ports")
    else:
        print("No port scans detected.")

    if results["syn_floods"]:
        print("[!]️ Potential SYN flood(s) detected:")
        for ip, count in results["syn_floods"].items():
            print(f" - {ip} sent {count} SYNs")
    else:
        print("No SYN flood detected.")

    if results["dns_tunneling"]:
        print(f"[!] Suspicious DNS queries found: {len(results['dns_tunneling'])}")
    else:
        print("No suspicious DNS queries detected.")

    # produce report file
    os.makedirs("reports", exist_ok=True)
    generate_report(results)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python analyzer.py <pcap_path>")
    else:
        main(sys.argv[1])