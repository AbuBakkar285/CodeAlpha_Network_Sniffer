import sys
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
# Global dictionary to track statistics for your internship report
session_stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0, "TOTAL": 0}
def analyze_packet(packet):
    """
    Analyzes captured packets to understand their structure and content.
    Displays source/destination IPs, protocols, and payloads.
    """
    # 1. Analyze the Network Layer (IP Layer)
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto_num = packet[IP].proto
        # 2. Determine the Transport Layer Protocol
        protocol_name = "OTHER"
        if proto_num == 1:
            protocol_name = "ICMP"
        elif proto_num == 6:
            protocol_name = "TCP"
        elif proto_num == 17:
            protocol_name = "UDP"
        # Update session statistics
        session_stats[protocol_name] += 1
        session_stats["TOTAL"] += 1
        print(f"\n[+] Packet #{session_stats['TOTAL']}: {src_ip} -> {dst_ip}")
        print(f"    Protocol: {protocol_name}")
        # 3. Analyze the Application Layer (Payload Data)
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            # Display printable representation of raw data, capped at 80 characters
            print(f"    Payload: {repr(payload[:80])}...")
        else:
            print("    Payload: [No Raw Payload Data]")
def print_stats():
    """ Displays a summary table of the captured network traffic. """
    print("\n" + "="*35)
    print("      SESSION TRAFFIC REPORT       ")
    print("="*35)
    for proto, count in session_stats.items():
        print(f" {proto:<10} : {count} packets")
    print("="*35)
def main():
    print("=========================================")
    print("   CODEALPHA CYBER SECURITY SNIFFER      ")
    print("=========================================")
    print("[*] Initializing packet engine...")
    print("[*] Capturing all IP traffic. Press Ctrl+C to stop.\n")
    try:
        # Start sniffing via Scapy (store=False prevents high memory consumption)
        sniff(filter="ip", prn=analyze_packet, store=False)
    except KeyboardInterrupt:
        print("\n[-] Sniffing paused by user.")
        print_stats()
        print("[*] Exiting sniffer application.")
        sys.exit(0)
    except Exception as e:
        print(f"\n[!] Error occurred: {e}")
        print("[!] Ensure you are running this terminal as an ADMINISTRATOR.")
        sys.exit(1)
if __name__ == "__main__":
    main()