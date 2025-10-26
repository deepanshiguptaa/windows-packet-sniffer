import socket
import struct
import textwrap

try:
    from scapy.all import sniff, Ether, IP
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

def print_packet(packet):
    # This function is used by Scapy's sniff
    print("="*40)
    if Ether in packet:
        ether = packet[Ether]
        print(f"Ethernet Frame: Src MAC: {ether.src}\nDst MAC: {ether.dst}\nType: {ether.type}")
    if IP in packet:
        ip = packet[IP]
        print(f"IP Packet: Src: {ip.src}\nDst: {ip.dst}\nProto: {ip.proto}")
    if packet.haslayer('TCP'):
        tcp = packet['TCP']
        print(f"TCP Segment: Src Port: {tcp.sport} Dst Port: {tcp.dport}")
    elif packet.haslayer('UDP'):
        udp = packet['UDP']
        print(f"UDP Segment: Src Port: {udp.sport} Dst Port: {udp.dport}")
    elif packet.haslayer('ICMP'):
        icmp = packet['ICMP']
        print(f"ICMP Packet: Type: {icmp.type} Code: {icmp.code}")
    print("="*40)

def ipv4(addr):
    return '.'.join(map(str, addr))

def ipv4_packet(data):
    version_header_length = data[0]
    version = version_header_length >> 4
    header_length = (version_header_length & 15) * 4
    ttl, proto, src, target = struct.unpack('! 8x B B 2x 4s 4s', data[:20])
    return version, header_length, ttl, proto, ipv4(src), ipv4(target), data[header_length:]

def icmp_packet(data):
    icmp_type, code, checksum = struct.unpack('! B B H', data[:4])
    return icmp_type, code, checksum, data[4:]

def tcp_segment(data):
    (src_port, dest_port, sequence, acknowledgment, offset_reserved_flags) = struct.unpack('! H H L L H', data[:14])
    offset = (offset_reserved_flags >> 12) * 4
    flags = offset_reserved_flags & 0x01FF
    return src_port, dest_port, sequence, acknowledgment, flags, data[offset:]

def udp_segment(data):
    src_port, dest_port, size = struct.unpack('! H H H', data[:6])
    return src_port, dest_port, size, data[8:]

def format_multi_line(prefix, string, size=80):
    size -= len(prefix)
    if isinstance(string, bytes):
        string = ''.join(r'\x{:02x}'.format(byte) for byte in string)
    return '\n'.join([prefix + line for line in textwrap.wrap(string, size)])

def sniff_with_scapy():
    print("Using Scapy to sniff full Ethernet frames (requires Npcap).")
    sniff(prn=print_packet, store=0)  # Runs indefinitely

def sniff_with_socket():
    print("Scapy not available. Falling back to raw IP packets (no MAC or Ethernet info).")
    host = socket.gethostbyname(socket.gethostname())
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    sock.bind((host, 0))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    # Enable promiscuous if available (admin required)
    if hasattr(socket, 'SIO_RCVALL'):
        sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
    print(f"Listening on {host} ...\n")
    try:
        while True:
            raw_data, addr = sock.recvfrom(65536)
            version, header_length, ttl, proto, src, target, data = ipv4_packet(raw_data)
            print("\nIPv4 Packet:")
            print(f"Version: {version}, Header Length: {header_length}, TTL: {ttl}")
            print(f"Protocol: {proto}, Source: {src}, Target: {target}")
            if proto == 1:  # ICMP
                icmp_type, code, checksum, data = icmp_packet(data)
                print(f"\tICMP Packet: Type: {icmp_type}, Code: {code}, Checksum: {checksum}")
            elif proto == 6:  # TCP
                src_port, dest_port, sequence, acknowledgment, flags, data = tcp_segment(data)
                print(f"\tTCP Segment: Src Port: {src_port}, Dst Port: {dest_port}, Sequence: {sequence}, Acknowledgment: {acknowledgment}, Flags: {flags}")
            elif proto == 17:  # UDP
                src_port, dest_port, size, data = udp_segment(data)
                print(f"\tUDP Segment: Src Port: {src_port}, Dst Port: {dest_port}, Length: {size}")
            else:
                print("\tOther Data:", format_multi_line('\t\t', data))
    except KeyboardInterrupt:
        if hasattr(socket, 'SIO_RCVALL'):
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        print("\nSniffer stopped.")

def main():
    if HAS_SCAPY:
        sniff_with_scapy()
    else:
        sniff_with_socket()

if __name__ == "__main__":
    main()
