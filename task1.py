
import argparse
import datetime

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw


def format_payload(payload_bytes, max_len=60):
    """Return a printable preview of the payload."""
    try:
        text = payload_bytes.decode("utf-8", errors="replace")
    except Exception:
        text = str(payload_bytes)
    text = text.replace("\n", "\\n").replace("\r", "\\r")
    if len(text) > max_len:
        text = text[:max_len] + "..."
    return text


def get_protocol_name(packet):
    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    else:
        return "OTHER"


def process_packet(packet):
    """Callback executed for every captured packet."""
    if not packet.haslayer(IP):
        return  # skip non-IP packets (e.g. ARP) for this basic sniffer

    ip_layer = packet[IP]
    src_ip = ip_layer.src
    dst_ip = ip_layer.dst
    proto = get_protocol_name(packet)
    timestamp = datetime.datetime.now().strftime("%H:%M:%S")

    src_port = dst_port = None
    if packet.haslayer(TCP):
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    src_port_str = f"port {src_port:<6}" if src_port else " " * 11
    dst_port_str = f"port {dst_port:<6}" if dst_port else " " * 11

    header = (
        f"[{timestamp}] {proto:5s} "
        f"{src_ip:15s} {src_port_str} -> "
        f"{dst_ip:15s} {dst_port_str} "
        f"(len={len(packet)})"
    )

    print(header)

    if packet.haslayer(Raw):
        data = bytes(packet[Raw].load)
        print("payload (Hex):", data.hex()[:100])


def main():
    parser = argparse.ArgumentParser(description="Basic Network Sniffer (CodeAlpha Task 1)")
    parser.add_argument("-i", "--interface", default=None,
                        help="Network interface to sniff on (default: scapy auto-selects)")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="Number of packets to capture (0 = infinite, stop with Ctrl+C)")
    parser.add_argument("-f", "--filter", default="",
                        help='BPF filter string, e.g. "tcp", "udp", "port 80"')
    args = parser.parse_args()

    print("=" * 60)
    print(" CodeAlpha - Basic Network Sniffer")
    print(" Press Ctrl+C to stop")
    print("=" * 60)

    try:
        sniff(
            iface=args.interface,
            filter=args.filter if args.filter else None,
            prn=process_packet,
            store=False,
            count=args.count if args.count > 0 else 0,
        )
    except PermissionError:
        print("\nPermission denied. Try running with sudo/administrator privileges.")
    except KeyboardInterrupt:
        print("\nStopped by user.")


if __name__ == "__main__":
    main()