# CodeAlpha_NetworkSniffer

Basic network sniffer built for the **CodeAlpha Cyber Security Internship (Task 1)**.

It captures live packets with [scapy](https://scapy.net/) and shows how data moves across a network: source/destination IPs, protocol, ports, TCP flags, DNS queries and an optional payload preview.

## Features
- Decodes Ethernet, IPv4/IPv6, TCP, UDP, ICMP, ARP and DNS
- Shows TCP flags (SYN, ACK, FIN, ...) so you can follow a handshake
- Optional payload preview (`-p`)
- BPF filters (`-f "tcp port 80"`)
- Save to `.pcap` (`-w capture.pcap`) and open in Wireshark
- Protocol summary when you stop the capture

## Setup
```bash
pip install -r requirements.txt
```
Windows also needs [Npcap](https://npcap.com/).

## Usage
```bash
# Linux/macOS (needs root)
sudo python3 sniffer.py -c 20

# Windows (run terminal as Administrator)
python sniffer.py -c 20

# Examples
sudo python3 sniffer.py -f "icmp" -c 10          # only ping traffic
sudo python3 sniffer.py -f "udp port 53"         # DNS only
sudo python3 sniffer.py -p -w capture.pcap       # payload preview + save pcap
sudo python3 sniffer.py -i wlan0                 # choose an interface
```

## Sample output
```
[10:42:01] TCP  192.168.0.12:51544 -> 142.250.184.14:443 [SYN] len=74 ttl=64
[10:42:01] DNS  192.168.0.12:50211 -> 192.168.0.1:53 len=72 query=example.com. ttl=64
[10:42:02] ICMP 192.168.0.12 -> 8.8.8.8 type=8 len=98 ttl=64
```
(Replace with a screenshot of your own run.)

## What I learned
- How a TCP connection starts (SYN, SYN-ACK, ACK)
- How DNS lookups happen before most connections
- Why unencrypted traffic (HTTP) exposes payloads while HTTPS does not

## Legal / ethical use
Only capture traffic on networks you own or have written permission to monitor. Do not run this on workplace or hospital networks.
