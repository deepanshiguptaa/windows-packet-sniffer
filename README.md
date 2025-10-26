# Windows Packet Sniffer

A simple Python-based packet sniffer for Windows. This tool can capture and analyze network packets at both the IP and Ethernet layers.

## Features

- Capture IP packets (TCP, UDP, ICMP)
- Display Ethernet frame details (MAC addresses) if Scapy + Npcap are installed
- Automatic fallback to raw sockets if Scapy is not available (IP layer only)
- Cross-platform: works best on Windows, but compatible elsewhere

## Requirements

- Python 3.7+
- [Scapy](https://scapy.net/)
    - Install: `pip install scapy`
- [Npcap](https://nmap.org/npcap/) (for Ethernet/MAC sniffing on Windows)
    - Download and install with default options

## Usage

1. **Clone this repository**  
+
