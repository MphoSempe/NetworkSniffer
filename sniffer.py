#!/usr/bin/env python3
""" Basic Network Sniffer

Captures live packets with scapy and prints source/destination IPs,
protocol, ports, TCP flags and a payload preview. Optionally saves the
capture to a .pcap file (open it in Wireshark) and prints a summary.

Run with admin/root rights. Only capture on networks you own or have
written permission to monitor.
"""

import argparse
import signal
import sys
from collections import Counter
from datetime import datetime

from scapy.all import (
    ARP, DNS, ICMP, IP, IPv6, TCP, UDP, Ether, Raw,
    sniff, wrpcap,
)
from scapy.error import Scapy_Exception

stats = Counter()
captured = []

TCP_FLAGS = {
    "F": "FIN", "S": "SYN", "R": "RST", "P": "PSH",
    "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR",
}


def payload_preview(pkt, show_payload, limit=64):
    """Return a printable preview of the packet payload."""
    if not show_payload or not pkt.haslayer(Raw):
        return ""
    data = bytes(pkt[Raw].load)[:limit]
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return f"{text}{'...' if len(pkt[Raw].load) > limit else ''}"


def describe(pkt, show_payload):
    """Build one readable line (plus optional payload line) for a packet."""
    ts = datetime.now().strftime("%H:%M:%S")
    lines = []

    # ARP has no IP layer
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        op = "request" if arp.op == 1 else "reply" if arp.op == 2 else str(arp.op)
        stats["ARP"] += 1
        return f"[{ts}] ARP {op}: {arp.psrc} -> {arp.pdst} ({arp.hwsrc})"

    if pkt.haslayer(IP):
        src, dst = pkt[IP].src, pkt[IP].dst
        ttl = pkt[IP].ttl
    elif pkt.haslayer(IPv6):
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
        ttl = pkt[IPv6].hlim
    else:
        stats["Other"] += 1
        return f"[{ts}] Non-IP frame ({pkt.summary()})"

    if pkt.haslayer(TCP):
        proto = "TCP"
        t = pkt[TCP]
        flags = "+".join(TCP_FLAGS[f] for f in str(t.flags) if f in TCP_FLAGS)
        detail = f"{src}:{t.sport} -> {dst}:{t.dport} [{flags}] len={len(pkt)}"
    elif pkt.haslayer(UDP):
        proto = "UDP"
        u = pkt[UDP]
        detail = f"{src}:{u.sport} -> {dst}:{u.dport} len={len(pkt)}"
        if pkt.haslayer(DNS) and pkt[DNS].qd is not None:
            proto = "DNS"
            qname = pkt[DNS].qd.qname.decode(errors="ignore")
            detail += f" query={qname}"
    elif pkt.haslayer(ICMP):
        proto = "ICMP"
        detail = f"{src} -> {dst} type={pkt[ICMP].type} len={len(pkt)}"
    else:
        proto = "IP"
        detail = f"{src} -> {dst} len={len(pkt)}"

    stats[proto] += 1
    lines.append(f"[{ts}] {proto:<4} {detail} ttl={ttl}")

    preview = payload_preview(pkt, show_payload)
    if preview:
        lines.append(f"         payload: {preview}")
    return "\n".join(lines)


def print_summary():
    total = sum(stats.values())
    print("\n--- Capture summary ---")
    print(f"Total packets: {total}")
    for proto, count in stats.most_common():
        print(f"  {proto:<6} {count}")


def main():
    parser = argparse.ArgumentParser(description="Basic network sniffer (CodeAlpha Task 1)")
    parser.add_argument("-i", "--iface", help="Interface to sniff on (default: scapy's default)")
    parser.add_argument("-c", "--count", type=int, default=0, help="Stop after N packets (0 = until Ctrl+C)")
    parser.add_argument("-f", "--filter", default="", help="BPF filter, e.g. 'tcp port 80' or 'icmp'")
    parser.add_argument("-p", "--payload", action="store_true", help="Show a payload preview")
    parser.add_argument("-w", "--write", metavar="FILE.pcap", help="Save captured packets to a pcap file")
    args = parser.parse_args()

    def handle(pkt):
        print(describe(pkt, args.payload))
        if args.write:
            captured.append(pkt)

    def stop(_sig, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)

    print(f"Sniffing on {args.iface or 'default interface'}"
          f"{' | filter: ' + args.filter if args.filter else ''} ... Ctrl+C to stop")
    try:
        sniff(iface=args.iface, filter=args.filter or None,
              prn=handle, count=args.count, store=False)
    except PermissionError:
        sys.exit("Permission denied: run as root (Linux/macOS: sudo) or as Administrator (Windows).")
    except Scapy_Exception as e:
        sys.exit(f"Could not start the capture: {e}\nCheck your filter syntax, e.g. 'tcp port 80' or 'icmp'.")
    except KeyboardInterrupt:
        pass

    print_summary()
    if args.write and captured:
        wrpcap(args.write, captured)
        print(f"Saved {len(captured)} packets to {args.write}")


if __name__ == "__main__":
    main()